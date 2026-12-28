// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package acme

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/SierraSoftworks/vault-plugin-secrets-acme/acme/sidecar"
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/require"
)

func TestValidateNames(t *testing.T) {
	_, b := getTestBackend(t)

	tcases := []struct {
		R        role
		Domain   []string
		Expected string
	}{
		{
			R:        role{Account: "account", AllowedDomains: []string{}, AllowBareDomains: false, AllowSubdomains: false},
			Domain:   []string{"lenstra.fr"},
			Expected: "'lenstra.fr' is not an allowed domain",
		},
		{
			R:        role{Account: "account", AllowedDomains: []string{}, AllowBareDomains: false, AllowSubdomains: false},
			Domain:   []string{""},
			Expected: "'' is not an allowed domain",
		},
		{
			R:        role{Account: "account", AllowedDomains: []string{"lenstra.fr"}, AllowBareDomains: false, AllowSubdomains: false},
			Domain:   []string{"sentry.lenstra.fr"},
			Expected: "'sentry.lenstra.fr' is not an allowed domain",
		},
		{
			R:        role{Account: "account", AllowedDomains: []string{"lenstra.fr"}, AllowBareDomains: false, AllowSubdomains: false},
			Domain:   []string{"lenstra.fr"},
			Expected: "'lenstra.fr' is not an allowed domain",
		},
		{
			R:        role{Account: "account", AllowedDomains: []string{"lenstra.fr"}, AllowBareDomains: true, AllowSubdomains: false},
			Domain:   []string{"sentry.lenstra.fr"},
			Expected: "'sentry.lenstra.fr' is not an allowed domain",
		},
		{
			R:        role{Account: "account", AllowedDomains: []string{"lenstra.fr"}, AllowBareDomains: true, AllowSubdomains: false},
			Domain:   []string{"lenstra.fr"},
			Expected: "",
		},
		{
			R:        role{Account: "account", AllowedDomains: []string{"lenstra.fr"}, AllowBareDomains: false, AllowSubdomains: true},
			Domain:   []string{"sentry.lenstra.fr"},
			Expected: "",
		},
		{
			R:        role{Account: "account", AllowedDomains: []string{"lenstra.fr"}, AllowBareDomains: true, AllowSubdomains: true},
			Domain:   []string{"sentry.lenstra.fr"},
			Expected: "",
		},
		{
			R:        role{Account: "account", AllowedDomains: []string{"lenstra.fr"}, AllowBareDomains: true, AllowSubdomains: true},
			Domain:   []string{"sentry.lenstra.fr", "grafana.lenstra.fr"},
			Expected: "",
		},
		{
			R:        role{Account: "account", AllowedDomains: []string{"lenstra.fr"}, AllowBareDomains: true, AllowSubdomains: true},
			Domain:   []string{"sentry.lenstra.fr", "foobar.fr"},
			Expected: "'foobar.fr' is not an allowed domain",
		},
		// An address is never matched against allowed_domains: the role's own
		// flag is the whole of the answer.
		{
			R:        role{Account: "account", AllowedDomains: []string{"lenstra.fr"}, AllowBareDomains: true, AllowSubdomains: true},
			Domain:   []string{"10.0.0.1"},
			Expected: "'10.0.0.1' is an IP address and the role does not allow IP SANs",
		},
		{
			R:        role{Account: "account", AllowedDomains: []string{"lenstra.fr"}, AllowBareDomains: true, AllowSubdomains: true, AllowIPSANs: true},
			Domain:   []string{"10.0.0.1"},
			Expected: "",
		},
		{
			R:        role{Account: "account", AllowedDomains: []string{}, AllowIPSANs: true},
			Domain:   []string{"127.0.0.1"},
			Expected: "",
		},
		{
			R:        role{Account: "account", AllowedDomains: []string{}, AllowIPSANs: true},
			Domain:   []string{"2001:db8::1"},
			Expected: "",
		},
		{
			R:        role{Account: "account", AllowedDomains: []string{}},
			Domain:   []string{"2001:db8::1"},
			Expected: "'2001:db8::1' is an IP address and the role does not allow IP SANs",
		},
		{
			R:        role{Account: "account", AllowedDomains: []string{"lenstra.fr"}, AllowSubdomains: true, AllowIPSANs: true},
			Domain:   []string{"sentry.lenstra.fr", "10.0.0.1"},
			Expected: "",
		},
		{
			R:        role{Account: "account", AllowedDomains: []string{"lenstra.fr"}, AllowSubdomains: true},
			Domain:   []string{"sentry.lenstra.fr", "10.0.0.1"},
			Expected: "'10.0.0.1' is an IP address and the role does not allow IP SANs",
		},
		// Allowing addresses says nothing about names.
		{
			R:        role{Account: "account", AllowedDomains: []string{"lenstra.fr"}, AllowIPSANs: true},
			Domain:   []string{"sentry.lenstra.fr"},
			Expected: "'sentry.lenstra.fr' is not an allowed domain",
		},
	}

	for _, tc := range tcases {
		t.Run(fmt.Sprintf("%s: %#v", tc.Domain, tc.R), func(t *testing.T) {
			err := validateNames(b, &tc.R, tc.Domain)

			if err == nil && tc.Expected == "" {
				// That's OK
				return
			}
			if tc.Expected == "" && err != nil {
				t.Fatalf("Was not expecting error but got '%s'", err.Error())
			}
			if err == nil && tc.Expected != "" {
				t.Fatalf("Was expecting '%s' but didn't get an error", tc.Expected)
			}
			if err.Error() != tc.Expected {
				t.Fatalf("Was expecting '%s' but got '%s'", tc.Expected, err.Error())
			}
		})
	}

}

// getTestBackend builds an in-memory backend without any external
// dependency. Use it for tests that only exercise storage and request
// handling and never talk to an ACME server.
func getTestBackend(t *testing.T) (*logical.BackendConfig, logical.Backend) {
	t.Helper()

	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	b, err := Factory("test")(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}

	return config, b
}

// getTestConfig starts a pebble ACME test server alongside the backend
// returned by getTestBackend. Only tests that actually contact an ACME
// server (registering an account, issuing a certificate, solving a
// challenge) need it.
func getTestConfig(t *testing.T) (*logical.BackendConfig, logical.Backend) {
	t.Helper()

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Setenv("EXEC_PROPAGATION_TIMEOUT", "5"); err != nil {
		t.Fatal(err)
	}
	if err = os.Setenv("EXEC_PATH", wd+"/../test/test_dns.sh"); err != nil {
		t.Fatal(err)
	}
	if err = os.Setenv("LEGO_CA_CERTIFICATES", wd+"/../test/certs/pebble.minica.pem"); err != nil {
		t.Fatal(err)
	}
	if err := os.Setenv("PEBBLE_VA_NOSLEEP", "1"); err != nil {
		t.Fatal(err)
	}

	peeble := exec.Command("pebble", "-dnsserver", "127.0.0.1:8053", "-config", "../test/config/pebble-config.json")
	peeble.Stdout = os.Stdout
	peeble.Stderr = os.Stderr
	if err := peeble.Start(); err != nil {
		t.Fatalf("failed to start pebble: %s", err)
	}
	t.Cleanup(func() {
		if err := peeble.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_, _ = peeble.Process.Wait()
	})

	challtestsrv := exec.Command("pebble-challtestsrv", "-http01", "", "-https01", "", "-tlsalpn01", "")
	challtestsrv.Stdout = os.Stdout
	challtestsrv.Stderr = os.Stderr
	if err := challtestsrv.Start(); err != nil {
		t.Fatalf("failed to start pebble-challtestsrv: %s", err)
	}
	t.Cleanup(func() {
		if err := challtestsrv.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_, _ = challtestsrv.Process.Wait()
	})
	time.Sleep(1 * time.Second)

	return getTestBackend(t)
}

func createAccount(t *testing.T, b logical.Backend, storage logical.Storage) {
	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "accounts/lenstra",
		Storage:   storage,
		Data: map[string]interface{}{
			"server_url":              "https://localhost:14000/dir",
			"contact":                 "remi@lenstra.fr",
			"terms_of_service_agreed": true,
			"provider":                "exec",
			"dns_resolvers":           []string{"127.0.0.1:8053"},
			"ignore_dns_propagation":  true,
		},
	}
	makeRequest(t, b, req, "")
}

func createRole(t *testing.T, b logical.Backend, storage logical.Storage) {
	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "roles/lenstra.fr",
		Storage:   storage,
		Data: map[string]interface{}{
			"account":          "lenstra",
			"allow_subdomains": true,
			"allowed_domains":  []string{"lenstra.fr"},
			// The certificate tests revoke a lease and expect the certificate
			// revoked at the provider, which a role now has to ask for.
			"revoke_on_lease_expiry": true,
		},
	}
	makeRequest(t, b, req, "")
}

func createXipRole(t *testing.T, b logical.Backend, storage logical.Storage) {
	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "roles/xip.io",
		Storage:   storage,
		Data: map[string]interface{}{
			"account":          "lenstra",
			"allow_subdomains": true,
			"allowed_domains":  []string{"xip.io"},
		},
	}
	makeRequest(t, b, req, "")
}

func TestNoChallenge(t *testing.T) {
	config, b := getTestConfig(t)

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "accounts/lenstra",
		Storage:   config.StorageView,
		Data: map[string]interface{}{
			"server_url":              "https://localhost:14000/dir",
			"contact":                 "remi@lenstra.fr",
			"terms_of_service_agreed": true,
		},
	}
	makeRequest(t, b, req, "")

	createRole(t, b, config.StorageView)

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "certs/lenstra.fr",
		Storage:   config.StorageView,
		Data: map[string]interface{}{
			"common_name": "sentry.lenstra.fr",
		},
	}

	resp, err := b.HandleRequest(context.Background(), req)
	if err == nil {
		t.Fatalf("Did not get error")
	}
	if !strings.Contains(err.Error(), "could not determine solvers") {
		t.Fatalf("Error did not contain 'could not determine solvers': %v", err)
	}
	if resp == nil {
		t.Fatalf("Did not get response")
	}
	if !resp.IsError() {
		t.Fatalf("Did not get error")
	}
	expected := "Failed to validate certificate signing request: resolver: one or more domains had a problem: [sentry.lenstra.fr: prober: could not determine solvers]"
	require.Equal(t, expected, resp.Error().Error())
}

func TestHTTP01Challenge(t *testing.T) {
	config, b := getTestConfig(t)

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "accounts/lenstra",
		Storage:   config.StorageView,
		Data: map[string]interface{}{
			"server_url":              "https://localhost:14000/dir",
			"contact":                 "remi@lenstra.fr",
			"terms_of_service_agreed": true,
			"enable_http_01":          true,
		},
	}
	makeRequest(t, b, req, "")

	createXipRole(t, b, config.StorageView)

	mockClient := sidecar.NewMockClient(b, config.StorageView)
	provider := sidecar.NewHTTP01Provider(mockClient, b.Logger())

	// pebble uses the 5002 port
	go func() { _ = provider.Listen(":5002") }()

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "certs/xip.io",
		Storage:   config.StorageView,
		Data: map[string]interface{}{
			"common_name": "127.0.0.1.xip.io",
		},
	}
	makeRequest(t, b, req, "")

	// An IP identifier (RFC 8738) is validated by connecting to the address
	// itself on the same port, so the provider already listening answers for
	// it too. It has to be this one: the sidecar registers its handler on the
	// default mux and the port is taken, so a second provider in this process
	// would serve neither.
	t.Run("IP address", func(t *testing.T) {
		req := &logical.Request{
			Operation: logical.CreateOperation,
			Path:      "roles/loopback",
			Storage:   config.StorageView,
			Data: map[string]interface{}{
				"account":       "lenstra",
				"allow_ip_sans": true,
			},
		}
		makeRequest(t, b, req, "")

		req = &logical.Request{
			Operation: logical.CreateOperation,
			Path:      "certs/loopback",
			Storage:   config.StorageView,
			Data: map[string]interface{}{
				"common_name": "127.0.0.1",
			},
		}
		resp := makeRequest(t, b, req, "")

		block, _ := pem.Decode([]byte(resp.Data["cert"].(string)))
		require.NotNil(t, block, "response did not carry a PEM certificate")
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)

		require.Len(t, cert.IPAddresses, 1)
		require.True(t, cert.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")), "got %s", cert.IPAddresses[0])
		require.Empty(t, cert.DNSNames)
	})
}

// The role has to say so before an address is accepted, and the request is
// refused before anything is asked of the ACME provider.
func TestIPIdentifierNeedsAllowIPSANs(t *testing.T) {
	config, b := getTestBackend(t)

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "roles/loopback",
		Storage:   config.StorageView,
		Data: map[string]interface{}{
			"account": "lenstra",
		},
	}
	makeRequest(t, b, req, "")

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "certs/loopback",
		Storage:   config.StorageView,
		Data: map[string]interface{}{
			"common_name": "127.0.0.1",
		},
	}
	makeRequest(t, b, req, "'127.0.0.1' is an IP address and the role does not allow IP SANs")
}

func TestTLSALPN01Challenge(t *testing.T) {
	config, b := getTestConfig(t)

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "accounts/lenstra",
		Storage:   config.StorageView,
		Data: map[string]interface{}{
			"server_url":              "https://localhost:14000/dir",
			"contact":                 "remi@lenstra.fr",
			"terms_of_service_agreed": true,
			"enable_tls_alpn_01":      true,
		},
	}
	makeRequest(t, b, req, "")

	createXipRole(t, b, config.StorageView)

	mockClient := sidecar.NewMockClient(b, config.StorageView)
	provider := sidecar.NewTLSALPN01Provider(mockClient, b.Logger())

	// pebble uses the 5001 port
	go func() { _ = provider.Listen(":5001") }()

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "certs/xip.io",
		Storage:   config.StorageView,
		Data: map[string]interface{}{
			"common_name": "127.0.0.1.xip.io",
		},
	}
	makeRequest(t, b, req, "")
}

func TestRoles(t *testing.T) {
	config, b := getTestBackend(t)

	// Test creating roles
	testCases := []struct {
		Path             string
		RequestData      map[string]interface{}
		ExpectedResponse map[string]interface{}
		Error            string
	}{
		{
			RequestData:      map[string]interface{}{"account": "lenstra"},
			ExpectedResponse: map[string]interface{}{"account": "lenstra", "allow_ip_sans": false, "allow_bare_domains": false, "allow_subdomains": false, "allowed_domains": []string{}, "cache_for_ratio": 70, "disable_cache": false, "revoke_on_lease_expiry": false, "key_type": "EC384", "profile": "", "enable_common_name": true},
		},
		{
			RequestData:      map[string]interface{}{"account": "lenstra", "allowed_domains": "sentry.lenstra.fr"},
			ExpectedResponse: map[string]interface{}{"account": "lenstra", "allow_ip_sans": false, "allow_bare_domains": false, "allow_subdomains": false, "allowed_domains": []string{"sentry.lenstra.fr"}, "cache_for_ratio": 70, "disable_cache": false, "revoke_on_lease_expiry": false, "key_type": "EC384", "profile": "", "enable_common_name": true},
		},
		{
			RequestData:      map[string]interface{}{"account": "lenstra", "allow_ip_sans": false, "allow_bare_domains": true},
			ExpectedResponse: map[string]interface{}{"account": "lenstra", "allow_ip_sans": false, "allow_bare_domains": true, "allow_subdomains": false, "allowed_domains": []string{}, "cache_for_ratio": 70, "disable_cache": false, "revoke_on_lease_expiry": false, "key_type": "EC384", "profile": "", "enable_common_name": true},
		},
		{
			RequestData:      map[string]interface{}{"account": "lenstra", "allow_subdomains": true, "allowed_domains": []string{"lenstra.fr"}, "cache_for_ratio": 50},
			ExpectedResponse: map[string]interface{}{"account": "lenstra", "allow_ip_sans": false, "allow_bare_domains": false, "allow_subdomains": true, "allowed_domains": []string{"lenstra.fr"}, "cache_for_ratio": 50, "disable_cache": false, "revoke_on_lease_expiry": false, "key_type": "EC384", "profile": "", "enable_common_name": true},
		},
		{
			RequestData:      map[string]interface{}{"account": "lenstra", "allow_subdomains": true, "allowed_domains": []string{"lenstra.fr"}, "disable_cache": true},
			ExpectedResponse: map[string]interface{}{"account": "lenstra", "allow_ip_sans": false, "allow_bare_domains": false, "allow_subdomains": true, "allowed_domains": []string{"lenstra.fr"}, "cache_for_ratio": 70, "disable_cache": true, "revoke_on_lease_expiry": false, "key_type": "EC384", "profile": "", "enable_common_name": true},
		},
		{
			RequestData:      map[string]interface{}{"account": "lenstra", "key_type": "EC256"},
			ExpectedResponse: map[string]interface{}{"account": "lenstra", "allow_ip_sans": false, "allow_bare_domains": false, "allow_subdomains": false, "allowed_domains": []string{}, "cache_for_ratio": 70, "disable_cache": false, "revoke_on_lease_expiry": false, "key_type": "EC256", "profile": "", "enable_common_name": true},
		},
		{
			RequestData:      map[string]interface{}{"account": "lenstra", "key_type": "RSA2048"},
			ExpectedResponse: map[string]interface{}{"account": "lenstra", "allow_ip_sans": false, "allow_bare_domains": false, "allow_subdomains": false, "allowed_domains": []string{}, "cache_for_ratio": 70, "disable_cache": false, "revoke_on_lease_expiry": false, "key_type": "RSA2048", "profile": "", "enable_common_name": true},
		},
		{
			RequestData:      map[string]interface{}{"account": "lenstra", "key_type": "RSA3072"},
			ExpectedResponse: map[string]interface{}{"account": "lenstra", "allow_ip_sans": false, "allow_bare_domains": false, "allow_subdomains": false, "allowed_domains": []string{}, "cache_for_ratio": 70, "disable_cache": false, "revoke_on_lease_expiry": false, "key_type": "RSA3072", "profile": "", "enable_common_name": true},
		},
		{
			RequestData:      map[string]interface{}{"account": "lenstra", "revoke_on_lease_expiry": true},
			ExpectedResponse: map[string]interface{}{"account": "lenstra", "allow_ip_sans": false, "allow_bare_domains": false, "allow_subdomains": false, "allowed_domains": []string{}, "cache_for_ratio": 70, "disable_cache": false, "revoke_on_lease_expiry": true, "key_type": "EC384", "profile": "", "enable_common_name": true},
		},
		{
			RequestData:      map[string]interface{}{"account": "lenstra", "allow_ip_sans": true},
			ExpectedResponse: map[string]interface{}{"account": "lenstra", "allow_ip_sans": true, "allow_bare_domains": false, "allow_subdomains": false, "allowed_domains": []string{}, "cache_for_ratio": 70, "disable_cache": false, "revoke_on_lease_expiry": false, "key_type": "EC384", "profile": "", "enable_common_name": true},
		},
		{
			RequestData:      map[string]interface{}{"account": "lenstra", "profile": "shortlived", "enable_common_name": false},
			ExpectedResponse: map[string]interface{}{"account": "lenstra", "allow_ip_sans": false, "allow_bare_domains": false, "allow_subdomains": false, "allowed_domains": []string{}, "cache_for_ratio": 70, "disable_cache": false, "revoke_on_lease_expiry": false, "key_type": "EC384", "profile": "shortlived", "enable_common_name": false},
		},
	}
	for _, tcase := range testCases {
		req := &logical.Request{
			Operation: logical.CreateOperation,
			Path:      "roles/lenstra.fr",
			Storage:   config.StorageView,
			Data:      tcase.RequestData,
		}
		resp := makeRequest(t, b, req, "")
		require.Equal(t, tcase.ExpectedResponse, resp.Data)
	}

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "roles/lenstra.fr",
		Storage:   config.StorageView,
		Data: map[string]interface{}{
			"account":          "lenstra",
			"allow_subdomains": true,
			"allowed_domains":  []string{"lenstra.fr"},
		},
	}
	makeRequest(t, b, req, "")

	// Read role
	req = &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "roles/lenstra.fr",
		Storage:   config.StorageView,
	}
	resp := makeRequest(t, b, req, "")
	require.Equal(
		t,
		resp.Data,
		map[string]interface{}{
			"account":                "lenstra",
			"allow_ip_sans":          false,
			"allow_bare_domains":     false,
			"allow_subdomains":       true,
			"allowed_domains":        []string{"lenstra.fr"},
			"cache_for_ratio":        70,
			"disable_cache":          false,
			"revoke_on_lease_expiry": false,
			"key_type":               "EC384",
			"profile":                "",
			"enable_common_name":     true,
		},
	)

	// Delete role
	req = &logical.Request{
		Operation: logical.DeleteOperation,
		Path:      "roles/lenstra.fr",
		Storage:   config.StorageView,
	}
	makeRequest(t, b, req, "")

	req = &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "roles/lenstra.fr",
		Storage:   config.StorageView,
	}
	makeRequest(t, b, req, "This role does not exist")
}

func makeRequest(t *testing.T, b logical.Backend, req *logical.Request, expectedError string) *logical.Response {
	t.Helper()

	resp, err := b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("failed to make request:\nreq:%#v\nresp:%#v\nerr:%s", req, resp, err)
	}
	if resp != nil && resp.IsError() && expectedError == "" {
		t.Fatalf("Was not expecting error but got '%s'", resp.Error().Error())
	}
	if expectedError != "" && !resp.IsError() {
		t.Fatalf("Was expecting error '%s' but did not get one", expectedError)
	}
	if resp != nil && resp.IsError() {
		err = resp.Error()
		if err.Error() != expectedError {
			t.Fatalf("Expected error '%s' but got '%s'", expectedError, err.Error())
		}
	}
	return resp
}

func TestRoleKeyType(t *testing.T) {
	config, b := getTestBackend(t)

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "roles/lenstra.fr",
		Storage:   config.StorageView,
		Data:      map[string]interface{}{"account": "lenstra", "key_type": "DSA"},
	}
	makeRequest(t, b, req, `"DSA" is not a supported key type`)

	// A role that omits key_type gets EC384 stored explicitly and shares its
	// cache key with a role that sets EC384 explicitly. Every key type is
	// stored verbatim (never collapsed to "") and gets its own cache key.
	keyFor := func(data map[string]interface{}) (string, *role) {
		t.Helper()
		req.Data = data
		makeRequest(t, b, req, "")
		r, err := getRole(context.Background(), config.StorageView, req.Path)
		require.NoError(t, err)
		require.NotNil(t, r)
		schema := pathCerts(&backend{}).Fields
		k, err := getCacheKey(r, &framework.FieldData{Raw: map[string]interface{}{"role": "lenstra.fr", "common_name": "www.lenstra.fr"}, Schema: schema})
		require.NoError(t, err)
		return k, r
	}

	unsetKey, unsetRole := keyFor(map[string]interface{}{"account": "lenstra"})
	require.Equal(t, "EC384", unsetRole.KeyType)
	ec384Key, ec384Role := keyFor(map[string]interface{}{"account": "lenstra", "key_type": "EC384"})
	require.Equal(t, "EC384", ec384Role.KeyType)
	require.Equal(t, unsetKey, ec384Key)

	// Explicit RSA2048 is stored as "RSA2048", not collapsed to "".
	rsa2048Key, rsa2048Role := keyFor(map[string]interface{}{"account": "lenstra", "key_type": "RSA2048"})
	require.Equal(t, "RSA2048", rsa2048Role.KeyType)
	require.NotEqual(t, unsetKey, rsa2048Key)

	rsa3072Key, rsa3072Role := keyFor(map[string]interface{}{"account": "lenstra", "key_type": "RSA3072"})
	require.Equal(t, "RSA3072", rsa3072Role.KeyType)
	require.NotEqual(t, unsetKey, rsa3072Key)
	require.NotEqual(t, rsa2048Key, rsa3072Key)

	ec256Key, _ := keyFor(map[string]interface{}{"account": "lenstra", "key_type": "EC256"})
	require.NotEqual(t, unsetKey, ec256Key)

	// A role stored with KeyType == "" resolves to RSA2048 on read and omits
	// KeyType from the cache key JSON so its cache entry stays intact.
	const legacyPayload = `{"Account":"lenstra","AllowedDomains":[],"AllowBareDomains":false,"AllowSubdomains":false,"DisableCache":false,"CacheForRatio":70}` +
		`{"alternative_names":[],"common_name":"www.lenstra.fr","role":"lenstra.fr"}`
	expectedLegacyKey := fmt.Sprintf("%s%x", cachePrefix, sha256.Sum256([]byte(legacyPayload)))

	legacy := &role{Account: "lenstra", AllowedDomains: []string{}, CacheForRatio: 70}
	require.NoError(t, legacy.save(context.Background(), config.StorageView, "roles/legacy"))
	legacyRead := makeRequest(t, b, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "roles/legacy",
		Storage:   config.StorageView,
	}, "")
	require.Equal(t, "RSA2048", legacyRead.Data["key_type"])
	loaded, err := getRole(context.Background(), config.StorageView, "roles/legacy")
	require.NoError(t, err)
	require.Equal(t, "", loaded.KeyType)
	schema := pathCerts(&backend{}).Fields
	legacyKey, err := getCacheKey(loaded, &framework.FieldData{Raw: map[string]interface{}{"role": "lenstra.fr", "common_name": "www.lenstra.fr"}, Schema: schema})
	require.NoError(t, err)
	require.Equal(t, expectedLegacyKey, legacyKey)
	require.NotEqual(t, unsetKey, legacyKey)
}

func TestRoleProfileAndCommonName(t *testing.T) {
	config, b := getTestBackend(t)

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "roles/lenstra.fr",
		Storage:   config.StorageView,
	}
	schema := pathCerts(&backend{}).Fields
	certData := &framework.FieldData{
		Raw:    map[string]interface{}{"role": "lenstra.fr", "common_name": "www.lenstra.fr"},
		Schema: schema,
	}

	keyFor := func(data map[string]interface{}) string {
		t.Helper()
		req.Data = data
		makeRequest(t, b, req, "")
		r, err := getRole(context.Background(), config.StorageView, req.Path)
		require.NoError(t, err)
		require.NotNil(t, r)
		k, err := getCacheKey(r, certData)
		require.NoError(t, err)
		return k
	}

	// Expected cache key when Profile and DisableCommonName are omitted from the
	// encoded role; hashing the literal payload catches dropping either omitempty
	// tag instead of shifting both sides together.
	const expectedPayload = `{"Account":"lenstra","AllowedDomains":[],"AllowBareDomains":false,"AllowSubdomains":false,"DisableCache":false,"CacheForRatio":70,"KeyType":"EC384"}` +
		`{"alternative_names":[],"common_name":"www.lenstra.fr","role":"lenstra.fr"}`
	expectedCacheKey := fmt.Sprintf("%s%x", cachePrefix, sha256.Sum256([]byte(expectedPayload)))

	// Explicit defaults hash the same as omitting both fields.
	unset := keyFor(map[string]interface{}{"account": "lenstra"})
	require.Equal(t, expectedCacheKey, unset)
	require.Equal(t, expectedCacheKey, keyFor(map[string]interface{}{"account": "lenstra", "profile": "", "enable_common_name": true}))

	// A stored entry lacking Profile, DisableCommonName, and KeyType reads back
	// with the defaults and omits all three from the cache key.
	const legacyPayload = `{"Account":"lenstra","AllowedDomains":[],"AllowBareDomains":false,"AllowSubdomains":false,"DisableCache":false,"CacheForRatio":70}` +
		`{"alternative_names":[],"common_name":"www.lenstra.fr","role":"lenstra.fr"}`
	expectedLegacyKey := fmt.Sprintf("%s%x", cachePrefix, sha256.Sum256([]byte(legacyPayload)))

	entry, err := logical.StorageEntryJSON("roles/legacy", map[string]interface{}{
		"Account":        "lenstra",
		"AllowedDomains": []string{},
		"CacheForRatio":  70,
	})
	require.NoError(t, err)
	require.NoError(t, config.StorageView.Put(context.Background(), entry))
	legacyRead := makeRequest(t, b, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "roles/legacy",
		Storage:   config.StorageView,
	}, "")
	require.Equal(t, "", legacyRead.Data["profile"])
	require.Equal(t, true, legacyRead.Data["enable_common_name"])
	loaded, err := getRole(context.Background(), config.StorageView, "roles/legacy")
	require.NoError(t, err)
	legacyKey, err := getCacheKey(loaded, certData)
	require.NoError(t, err)
	require.Equal(t, expectedLegacyKey, legacyKey)

	// Setting a profile or disabling the Common Name produces a distinct cache key.
	withProfile := keyFor(map[string]interface{}{"account": "lenstra", "profile": "shortlived"})
	withoutCN := keyFor(map[string]interface{}{"account": "lenstra", "enable_common_name": false})
	both := keyFor(map[string]interface{}{"account": "lenstra", "profile": "shortlived", "enable_common_name": false})
	require.NotEqual(t, unset, withProfile)
	require.NotEqual(t, unset, withoutCN)
	require.NotEqual(t, withProfile, withoutCN)
	require.NotEqual(t, withProfile, both)
	require.NotEqual(t, withoutCN, both)
}
