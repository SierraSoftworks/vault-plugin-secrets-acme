# Vault ACME
[![Run tests](https://github.com/SierraSoftworks/vault-plugin-secrets-acme/actions/workflows/test.yml/badge.svg)](https://github.com/SierraSoftworks/vault-plugin-secrets-acme/actions/workflows/test.yml)

Vault ACME is a [Vault](https://www.vaultproject.io/) secret engine that allows
users and applications to retrieve TLS certificates validated by an [ACME provider](https://tools.ietf.org/html/rfc8555)
like [Let's Encrypt](https://letsencrypt.org/) without having to give each
application permission to modify DNS and using Vault's audit and policy systems.

Certificates are consumed with consul-template's `pkiCert` function, and so
from Vault Agent templates, without re-issuing on every agent restart — see
[Use with consul-template and Vault Agent](docs/index.md#use-with-consul-template-and-vault-agent).

Discussion: https://github.com/hashicorp/vault/issues/4950

## About this fork
This is a fork of [stevapple/vault-plugin-secrets-acme][stevapple] by YR Chen,
which is itself a fork of [Boostport/vault-plugin-secrets-acme][boostport] and,
before that, [remilapeyre/vault-acme][remilapeyre] by Rémi Lapeyre, where the
engine was written. Nearly all of the code here is theirs.

Like its upstreams it is distributed under the Mozilla Public License 2.0, a
copy of which is in [LICENSE](LICENSE). MPL copyleft applies per file, so every
file inherited from an upstream remains under that licence, as does every
modification made to one here.

[stevapple]: https://github.com/stevapple/vault-plugin-secrets-acme
[boostport]: https://github.com/Boostport/vault-plugin-secrets-acme
[remilapeyre]: https://github.com/remilapeyre/vault-acme

## Download Vault ACME
Binary releases can be downloaded at https://github.com/SierraSoftworks/vault-plugin-secrets-acme/releases.

## Verify Binaries
The checksum for the binaries are signed with cosign. To verify the binaries, download the following files (where
`${VERSION}` is the version of the release):
- `vault-plugin-secrets-acme_${VERSION}_checksums.txt`
- `vault-plugin-secrets-acme_${VERSION}_checksums.txt.sigstore.json`

Then download the release binaries you need. Here, we just download the linux amd64 binary:
-  `vault-plugin-secrets-acme_${VERSION}_linux_amd64`

The release binaries carry the version and platform in their name. Once verified,
rename the one you use to `vault-plugin-secrets-acme` before placing it in Vault's
plugin directory, as the instructions below assume that name.

Then run the following commands to verify the checksums and signature:
```sh
# Verify checksum signature
$ cosign verify-blob --bundle vault-plugin-secrets-acme_${VERSION}_checksums.txt.sigstore.json vault-plugin-secrets-acme_${VERSION}_checksums.txt --certificate-identity "https://github.com/SierraSoftworks/vault-plugin-secrets-acme/.github/workflows/release.yml@refs/tags/v${VERSION}" --certificate-oidc-issuer "https://token.actions.githubusercontent.com"

# Verify checksum with binaries
$ sha256sum -c vault-plugin-secrets-acme_${VERSION}_checksums.txt
```

## Documentation
The documentation lives in [`docs/`](docs/):

- [`docs/index.md`](docs/index.md) — what the engine does and how to set it up
- [`docs/api.md`](docs/api.md) — every endpoint and parameter
- [`docs/dns-providers.md`](docs/dns-providers.md) — configuring a DNS-01 provider
- [`docs/sidecar.md`](docs/sidecar.md) — the sidecar, for HTTP-01 and TLS-ALPN-01

## How to Use
Using this plugin in Docker requires manually setting the `mlock` file capability
to both Vault and the acme plugin:

```sh
$ sudo setcap cap_ipc_lock=+ep $(readlink -f $(which vault))
$ sudo setcap cap_ipc_lock=+ep /vault/plugins/vault-plugin-secrets-acme
```

After setting [`plugin_directory`](https://www.vaultproject.io/docs/configuration/#plugin_directory)
and setting the correct shasum in Vault (`vault write sys/plugins/catalog/secret/acme sha_256=$(sha256sum vault-plugin-secrets-acme | cut -d" " -f1) command=vault-plugin-secrets-acme`)
you can mount the plugin like any other: `vault secrets enable -path acme -plugin-name acme plugin`.


## Tests
The unit tests will use the `pebble` ACME test server and `pebble-challtestsrv`.
They can be downloaded at https://github.com/letsencrypt/pebble and must be
present in `$PATH`.

The unit tests can be run with:

```bash
$ make test
```

The acceptance tests need Vault in addition to `pebble` and `pebble-challtestsrv`.

When `vault` is present in `$PATH` the acceptance tests can be run with:

```bash
$ make testacc
```
