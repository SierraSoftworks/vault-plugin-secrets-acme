// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package acme

import (
	"context"

	"github.com/go-viper/mapstructure/v2"
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

// At 100 a cached certificate is served for the whole of its lifetime, so the
// last request before it drops out of the cache receives one with no usable
// life left. Where a consumer rotates below that is its own business and not
// something the engine can know, so this warns rather than refuses.
const cacheForRatioServesUntilExpiry = 100

func pathRoles(b *backend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "roles/?$",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.roleList,
				},
			},
		},
		{
			Pattern: "roles/" + framework.GenericNameRegex("role"),
			Fields: map[string]*framework.FieldSchema{
				// Every named path parameter must be declared, otherwise the
				// SDK panics while generating the OpenAPI document.
				"role": {
					Type:     framework.TypeString,
					Required: true,
				},
				"account": {
					Type:     framework.TypeString,
					Required: true,
				},
				"allowed_domains": {
					Type: framework.TypeCommaStringSlice,
				},
				"allow_bare_domains": {
					Type: framework.TypeBool,
				},
				"allow_subdomains": {
					Type: framework.TypeBool,
				},
				"allow_ip_sans": {
					Type:        framework.TypeBool,
					Description: "Allow IP addresses to be requested as names. Off by default: allowed_domains says nothing about addresses, so a role has to opt in before one is accepted.",
				},
				"disable_cache": {
					Type: framework.TypeBool,
				},
				"cache_for_ratio": {
					Type:    framework.TypeInt,
					Default: 70,
				},
				"revoke_on_lease_expiry": {
					Type:        framework.TypeBool,
					Description: "Revoke the certificate at the ACME provider once the last lease on it goes away. Off by default: a lease expiring is not on its own evidence that the certificate has stopped being used.",
				},
				"key_type": {
					Type:          framework.TypeString,
					Default:       defaultCertKeyType,
					AllowedValues: keyTypes,
					Description:   "Type of the private key generated for each certificate, named as for an account's key_type. EC384 by default for roles created or updated without an explicit value; pre-existing roles stored without one keep RSA2048 until rewritten.",
				},
				"profile": {
					Type:        framework.TypeString,
					Description: "ACME certificate profile to request from the provider (draft-ietf-acme-profiles). Empty uses the provider's default profile.",
				},
				"enable_common_name": {
					Type:        framework.TypeBool,
					Default:     true,
					Description: "Put the first requested name in the CSR's Subject Common Name. True by default to preserve historical behaviour; set to false when using ACME profiles or providers that omit or reject the Common Name.",
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.CreateOperation: &framework.PathOperation{
					Callback: b.roleCreateOrUpdate,
				},
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.roleRead,
				},
				logical.UpdateOperation: &framework.PathOperation{
					Callback: b.roleCreateOrUpdate,
				},
				logical.DeleteOperation: &framework.PathOperation{
					Callback: b.roleDelete,
				},
			},
			ExistenceCheck: b.pathExistenceCheck,
		},
	}
}

func (b *backend) roleCreateOrUpdate(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	if err := data.Validate(); err != nil {
		return nil, err
	}

	cacheForRatio := data.Get("cache_for_ratio").(int)
	if cacheForRatio <= 0 || cacheForRatio > 100 {
		return logical.ErrorResponse("cache_for_ratio should be greater than 0 and no greater than 100"), nil
	}

	keyType := data.Get("key_type").(string)
	if _, err := getKeyType(keyType); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	r := role{
		Account:             data.Get("account").(string),
		KeyType:             keyType,
		Profile:             data.Get("profile").(string),
		DisableCommonName:   !data.Get("enable_common_name").(bool),
		AllowedDomains:      data.Get("allowed_domains").([]string),
		AllowBareDomains:    data.Get("allow_bare_domains").(bool),
		AllowSubdomains:     data.Get("allow_subdomains").(bool),
		AllowIPSANs:         data.Get("allow_ip_sans").(bool),
		DisableCache:        data.Get("disable_cache").(bool),
		CacheForRatio:       cacheForRatio,
		RevokeOnLeaseExpiry: data.Get("revoke_on_lease_expiry").(bool),
	}
	if err := r.save(ctx, req.Storage, req.Path); err != nil {
		return nil, err
	}

	resp, err := b.roleRead(ctx, req, data)
	if err != nil {
		return nil, err
	}
	if resp != nil && cacheForRatio >= cacheForRatioServesUntilExpiry {
		resp.AddWarning(
			"cache_for_ratio of 100 serves a cached certificate for the whole of its lifetime, so a request " +
				"arriving just before the entry is dropped receives one that has expired or is about to. " +
				"Leave room for whatever renewal window the consumers of this role need.")
	}

	return resp, nil
}

func (b *backend) roleRead(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	r, err := getRole(ctx, req.Storage, req.Path)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return logical.ErrorResponse("This role does not exist"), nil
	}

	return &logical.Response{
		Data: map[string]interface{}{
			"account":                r.Account,
			"allowed_domains":        r.AllowedDomains,
			"allow_bare_domains":     r.AllowBareDomains,
			"allow_subdomains":       r.AllowSubdomains,
			"allow_ip_sans":          r.AllowIPSANs,
			"disable_cache":          r.DisableCache,
			"cache_for_ratio":        r.CacheForRatio,
			"revoke_on_lease_expiry": r.RevokeOnLeaseExpiry,
			"key_type":               r.keyTypeName(),
			"profile":                r.Profile,
			"enable_common_name":     !r.DisableCommonName,
		},
	}, nil
}

func (b *backend) roleDelete(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	return nil, req.Storage.Delete(ctx, req.Path)
}

func (b *backend) roleList(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	entries, err := req.Storage.List(ctx, "roles/")
	if err != nil {
		return nil, err
	}

	return logical.ListResponse(entries), nil
}

type role struct {
	Account          string
	AllowedDomains   []string
	AllowBareDomains bool
	AllowSubdomains  bool
	DisableCache     bool
	CacheForRatio    int
	// Kept out of the JSON encoding because getCacheKey hashes this struct:
	// revocation policy does not change the certificate that gets issued, so
	// toggling it must not orphan every cache entry under the role.
	// mapstructure ignores json tags, so the field still round-trips through
	// storage in save/getRole.
	RevokeOnLeaseExpiry bool `json:"-"`
	// Kept out of the JSON encoding for the same reason: which names a role
	// will accept is a policy question, and answering it differently must not
	// invalidate the certificates already cached under the role.
	AllowIPSANs bool `json:"-"`
	// The key type changes the certificate that gets issued, so it belongs in
	// the cache key hash. Every newly written role stores its key type
	// explicitly (never collapsed to ""); omitempty keeps untouched legacy
	// roles stored with KeyType == "" on the exact cache keys they already had.
	KeyType string `json:",omitempty"`
	// Both profile and Common Name inclusion change the issued certificate, so
	// both belong in the hash; omitempty keeps roles left at the defaults on
	// their existing cache keys. DisableCommonName is stored inverted so roles
	// written before the field existed keep enable_common_name=true.
	Profile           string `json:",omitempty"`
	DisableCommonName bool   `json:",omitempty"`
}

// defaultCertKeyType is the key type written when a role is created or updated
// without an explicit key_type.
const defaultCertKeyType = "EC384"

// legacyCertKeyType is what a pre-existing stored role with KeyType == ""
// resolves to, preserving behaviour and cache keys for untouched roles across
// upgrades.
const legacyCertKeyType = "RSA2048"

// keyTypeName returns the role's key type as a caller would have written it.
func (r *role) keyTypeName() string {
	if r.KeyType == "" {
		return legacyCertKeyType
	}
	return r.KeyType
}

func getRole(ctx context.Context, storage logical.Storage, path string) (*role, error) {
	storageEntry, err := storage.Get(ctx, path)
	if err != nil {
		return nil, err
	}
	if storageEntry == nil {
		return nil, nil
	}

	var d map[string]interface{}
	err = storageEntry.DecodeJSON(&d)
	if err != nil {
		return nil, err
	}

	var r *role
	err = mapstructure.Decode(d, &r)
	if err != nil {
		return nil, err
	}

	return r, nil
}

func (r *role) save(ctx context.Context, storage logical.Storage, path string) error {
	var data map[string]interface{}
	err := mapstructure.Decode(r, &data)
	if err != nil {
		return err
	}

	storageEntry, err := logical.StorageEntryJSON(path, data)
	if err != nil {
		return err
	}

	return storage.Put(ctx, storageEntry)
}
