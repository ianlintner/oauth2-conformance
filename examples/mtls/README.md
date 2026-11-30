# RFC 8705 mTLS conformance fixtures

The four `scenarios/sender-constrained/mtls/*` scenarios run against a second,
TLS-terminating SUT listener. This directory supplies the *harness* half: a
public test CA in `examples/seed.yaml` (`mtls.client_ca`) and a reproducible
generator for the client/server certificates the runner presents.

## Generate

```sh
python3 examples/mtls/generate.py \
  --out "$PWD/.mtls-fixtures" \
  --seed examples/seed.yaml
```

Requirements: `python3` and `openssl` 3.0+. The generator writes:

| file | use |
|---|---|
| `ca.pem` | public test CA; same key as the seeded `mtls.client_ca` (checked by `--seed`) |
| `server.pem`, `server.key.pem` | listener certificate with SANs `localhost` and `127.0.0.1` |
| `client-cert-a.pem`, `.key.pem` | registered Subject DN `CN=client-mtls,O=oauth2-conformance` |
| `client-cert-b.pem`, `.key.pem` | CA-trusted but a *different* certificate (resource negative case) |
| `client-cert-wrong-dn.pem`, `.key.pem` | CA-trusted, unregistered Subject DN (auth negative case) |
| `sut-config.yaml` | ready for `oauth2-conformance run --sut-config` |

All private keys are derived from documented synthetic labels and written mode
0600 into `--out`; **no private key is committed**. The output directory is
gitignored — keep it outside any published artifact. The runner only reads the
key files named by `sut-config.yaml`; it never emits them into a report. A port
starts its mTLS listener with `server.pem`/`server.key.pem` and its client trust
anchor from the seed's `mtls.client_ca` (or the equivalent `ca.pem`), then runs:

```sh
pnpm conformance run --base-url http://127.0.0.1:<http-port> \
  --scenarios ../scenarios --requirements ../requirements \
  --profile sender-constrained \
  --sut-config .mtls-fixtures/sut-config.yaml \
  --report reports/sender-constrained.json
```

`--base-url` stays the plain-HTTP listener: the `mtls-request` helper switches
to `mtls.baseUrl` for the four certificate scenarios. A SUT that does not
advertise the `mtls` capability leaves the three helper-dependent scenarios
failing (reported as `deferred` while they are draft), never silently passing.

## Why the CA is reproducible

The CA Ed25519 seed is `SHA-256("oauth2-conformance/mtls/ca/v1")`, a *public*
test label, not a credential. Re-running the generator recreates the same CA
public key, so the committed `mtls.client_ca` always verifies certificates the
harness creates. Certificate validity dates are generated fresh per run; the
trust anchor is keyed by subject and public key, so this does not affect SUT
verification or the runner-computed `x5t#S256` thumbprint.
