# Canonical `--sut-config` examples

These files are the portable harness configuration each port CI copies before
running `oauth2-conformance run --sut-config <file>`. They carry no secrets and
no private key material. Unknown keys are rejected by the runner
(`contract/sut-interface.md` §7.7), so copy a whole file rather than extending
it; a port needing different Prometheus family names edits its copy.

| Port CI step | File to copy | Contract surface |
|---|---|---|
| `operations` job, runtime/metrics scenarios (§3.3) | `metrics.yaml` | `metrics` family/label names (`{{metrics.<key>}}`) |
| `operations` job, social-login scenario (§4) | `mock-idp.yaml` | `mockIdp.origin` — runner-owned loopback IdP (§7.10) |
| `hardening` / `sender-constrained` job, RFC 8705 scenarios (§7.6) | `mtls.yaml` | `mtls.baseUrl`, `caFile`, `clients` — client certificates held by the runner |
| one `--sut-config` for all of the above | `canonical.yaml` | all three blocks combined |
| `operations` job, persistence drafts (§7.4–7.5) | `../sut-config.multi-instance.yaml` | `instances`, `restart` plus `mockIdp` (stays where it is) |

`storage-fault` (§7.9) is a **SUT endpoint**, toggled by the
`storage-fault` helper against `POST /conformance/storage-fault`. It has no
`--sut-config` key: do not invent one.

## Generating the mTLS fixtures

`mtls.yaml` and `canonical.yaml` reference PEM files by relative path, resolved
against the directory of the config file. Generate them into that directory
with the documented harness script (requires `python3` and `openssl` 3.0+):

```
python3 examples/mtls/generate.py --out <directory-of-copied-config> --seed examples/seed.yaml
```

`--seed examples/seed.yaml` makes the script verify its regenerated CA against
the public `mtls.client_ca` block advertised by the seed, so a port cannot
silently trust a different anchor. Without it the script still generates the
fixtures but performs no CA check.

The script writes `ca.pem` (server trust anchor), `server.pem` / `server.key.pem`,
and `client-cert-a`, `client-cert-b`, `client-cert-wrong-dn` cert+key pairs.
`client-cert-a` is the certificate for the seeded `client-mtls` client; the
other two are negative controls. It also writes a ready-made `sut-config.yaml`.
All generated private keys are mode 0600; the repository only gitignores its
own `/.mtls-fixtures/` directory, so an arbitrary copied-config directory is
*not* covered — use a throwaway CI workspace directory and never commit the
output. See [`../mtls/README.md`](../mtls/README.md) for the fixture design.

The `mtls.baseUrl` port in these examples (`https://127.0.0.1:8443`) is the
convention; set the SUT's mTLS listener to the same origin, or edit your CI
copy of the config to match the port the SUT actually binds.

## Registered client signing keys (`clientKeys`)

`client-keys.yaml` supplies the runner the private halves of the registered
`private_key_jwt` / JAR clients in `examples/seed.yaml` (contract §7.7). Each
entry maps a `kid` to its private key and an optional `alg`:

```yaml
clientKeys:
  client-assertion:            # must match client-jwt.jwks.keys[0].kid
    keyFile: client-assertion.key.pem
    alg: ES256                 # optional; validated against the key's kty/crv
```

Only `keyFile` and the optional `alg` are allowed; an empty map, an empty `kid`,
an unknown entry key, an unreadable `keyFile`, a public-only key, a weak RSA key
or an `alg`/`kty` mismatch is rejected fail-closed. Relative `keyFile` paths
resolve against the config file's directory. Private key material never leaves
the runner process.

## Generating the client-keys fixtures

```
python3 examples/client-keys/generate.py --out <directory-of-copied-config> --seed examples/seed.yaml
```

writes `client-assertion.key.pem` (deterministic P-256), the two unregistered
negative-control keys, and a ready `sut-config.yaml`, all private keys mode
`0600` (Python 3 stdlib + `openssl` only). See
[`../client-keys/README.md`](../client-keys/README.md).

## Verifying against the seed

Passing `--seed examples/seed.yaml` makes the generator compare the derived
`client-assertion` public `(x, y)` against `examples/seed.yaml`'s `client-jwt`
entry and exit non-zero on any mismatch, so a port cannot silently trust a
different registration than the seed advertises.
