# Registered client signing-key fixtures

These PEM private keys and the `sut-config.yaml` are the runner-side halves of
the fixtures whose public halves are registered in `examples/seed.yaml`. No
private key is committed: they are generated into a throwaway directory at run
time and gitignored.

Generate them with (Python 3 stdlib + `openssl` only):

```
python3 examples/client-keys/generate.py --out <throwaway-dir> --seed examples/seed.yaml
```

The script writes three mode-`0600` private keys:

- `client-assertion.key.pem` — deterministic P-256, matching the public
  `(x, y)` of `client-jwt` (`kid: client-assertion`) in `examples/seed.yaml`.
- `client-assertion-unregistered.key.pem` — deterministic P-256 with a
  different label; an intentionally *unregistered* negative control.
- `client-assertion-rsa.key.pem` — ephemeral RSA-2048; an intentionally
  *unregistered* negative control for `alg`/`kty` mismatch tests.

It also writes `sut-config.yaml`, a ready `--sut-config` that maps all three
keys under `clientKeys`. Pass `--seed examples/seed.yaml` to make the script
verify that the derived `client-assertion` public key equals the seed's
registered `(x, y)`; a mismatch exits non-zero so a port cannot silently trust
a different registration.

The committed example is [`../sut-config/client-keys.yaml`](../sut-config/client-keys.yaml);
it references the same filenames, so generate the keys beside a copy of that
config before running `oauth2-conformance run --sut-config`. Private key
material never appears in the config or the seed.
