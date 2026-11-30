#!/usr/bin/env python3
"""Generate the synthetic RFC 8705 mTLS fixtures used by the conformance suite.

Nothing here is a credential. Every private key is derived from a *documented*
synthetic label (SHA-256 -> Ed25519 seed) and exists only in ``--out`` at run
time; no private key is committed to this repository. The public CA half is
committed in ``examples/seed.yaml`` under ``mtls.client_ca`` and is checked
against the regenerated CA here, so a port cannot silently trust a different
anchor than the seed advertises.

Outputs (all in --out):

  ca.pem                  self-signed public test CA (matches seed.mtls.client_ca)
  server.pem/server.key.pem  server certificate for 127.0.0.1 / localhost
  client-cert-a.*         registered Subject DN, bound at issuance
  client-cert-b.*         CA-trusted, *different* certificate (resource negative)
  client-cert-wrong-dn.*  CA-trusted, Subject DN not registered (auth negative)
  sut-config.yaml         ready for `oauth2-conformance run --sut-config`

Requires python3 and openssl (3.0+) on PATH. Generated files are deliberately
gitignored; use a scratch/throwaway output directory.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

# Synthetic, public labels. Deriving keys from these makes the CA reproducible
# without ever storing a private key in git. They are NOT secrets.
CA_LABEL = b"oauth2-conformance/mtls/ca/v1"
CLIENT_LABELS = {
    "client-cert-a": b"oauth2-conformance/mtls/client-a/v1",
    "client-cert-b": b"oauth2-conformance/mtls/client-b/v1",
    "client-cert-wrong-dn": b"oauth2-conformance/mtls/client-wrong-dn/v1",
}
SERVER_LABEL = b"oauth2-conformance/mtls/server/v1"

CA_SUBJECT = "/CN=oauth2-conformance mTLS test CA"
REGISTERED_DN = "CN=client-mtls,O=oauth2-conformance"
CERT_SUBJECTS = {
    "client-cert-a": "/O=oauth2-conformance/CN=client-mtls",
    "client-cert-b": "/O=oauth2-conformance/CN=client-mtls-b",
    "client-cert-wrong-dn": "/O=oauth2-conformance/CN=client-mtls-wrong-dn",
}
VALIDITY_DAYS = 3650

CLIENT_EXT = """basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
"""
SERVER_EXT = """basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
"""

# RFC 8410 Ed25519 PrivateKeyInfo prefix (the trailing 32 bytes are the seed).
PKCS8_ED25519_PREFIX = bytes.fromhex("302e020100300506032b657004220420")


def run(args: list[str]) -> str:
    result = subprocess.run(args, check=True, capture_output=True, text=True)
    return result.stdout


def write_private_key(path: Path, label: bytes) -> None:
    seed = hashlib.sha256(label).digest()
    der_path = path.with_suffix(".der")
    der_path.write_bytes(PKCS8_ED25519_PREFIX + seed)
    try:
        run(["openssl", "pkey", "-inform", "DER", "-in", str(der_path), "-out", str(path)])
    finally:
        der_path.unlink(missing_ok=True)
    path.chmod(0o600)


def seed_ca_pem(seed_file: Path) -> str:
    """Read the public client_ca block from examples/seed.yaml (no YAML lib)."""
    lines = seed_file.read_text(encoding="utf-8").splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line == "mtls:")
    except StopIteration as exc:
        raise SystemExit(f"{seed_file}: missing mtls section") from exc
    if lines[start + 1] != "  client_ca: |":
        raise SystemExit(f"{seed_file}: expected a literal mtls.client_ca block")
    collected: list[str] = []
    for line in lines[start + 2 :]:
        if not line.startswith("    "):
            break
        collected.append(line[4:])
    pem = "\n".join(collected).strip() + "\n"
    if "PRIVATE KEY" in pem or not pem.startswith("-----BEGIN CERTIFICATE-----"):
        raise SystemExit(f"{seed_file}: mtls.client_ca is not a public PEM certificate")
    return pem


def public_key(pem_file: Path, *, certificate: bool) -> str:
    args = ["openssl", "x509", "-in", str(pem_file), "-pubkey", "-noout"] if certificate else [
        "openssl", "pkey", "-in", str(pem_file), "-pubkey", "-noout"
    ]
    return run(args)


def issue(csr: Path, cert: Path, ca_cert: Path, ca_key: Path, serial: int, ext: Path) -> None:
    run([
        "openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_cert),
        "-CAkey", str(ca_key), "-set_serial", str(serial),
        "-days", str(VALIDITY_DAYS), "-out", str(cert), "-extfile", str(ext),
    ])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path(".mtls-fixtures"), help="throwaway output directory")
    parser.add_argument("--seed", type=Path, default=None, help="examples/seed.yaml: verify the regenerated CA against its public mtls.client_ca")
    parser.add_argument("--base-url", default="https://127.0.0.1:18443", help="mTLS listener origin written to sut-config.yaml")
    args = parser.parse_args()

    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    ca_key, ca_cert = out / "ca.key.pem", out / "ca.pem"
    write_private_key(ca_key, CA_LABEL)
    run([
        "openssl", "req", "-new", "-x509", "-key", str(ca_key), "-out", str(ca_cert),
        "-subj", CA_SUBJECT, "-days", str(VALIDITY_DAYS), "-set_serial", "1",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    ])

    if args.seed is not None:
        expected = seed_ca_pem(args.seed)
        seeded = out / "seeded-ca.pem"
        seeded.write_text(expected, encoding="utf-8")
        if public_key(ca_cert, certificate=True) != public_key(seeded, certificate=True):
            raise SystemExit("generated CA public key does not match examples/seed.yaml mtls.client_ca")
        seeded.unlink()

    def leaf(name: str, label: bytes, subject: str, serial: int, ext_text: str) -> None:
        key, cert, csr, ext = out / f"{name}.key.pem", out / f"{name}.pem", out / f"{name}.csr", out / f"{name}.ext"
        ext.write_text(ext_text, encoding="utf-8")
        write_private_key(key, label)
        run(["openssl", "req", "-new", "-key", str(key), "-subj", subject, "-out", str(csr)])
        issue(csr, cert, ca_cert, ca_key, serial, ext)
        for discarded in (csr, ext):
            discarded.unlink()

    for serial, name in enumerate(CLIENT_LABELS, start=10):
        leaf(name, CLIENT_LABELS[name], CERT_SUBJECTS[name], serial, CLIENT_EXT)
        if name == "client-cert-a":
            # Regression guard: SUTs compare the RDN sequence as encoded (RFC 4514 string
            # order is the reverse), so client-cert-a must render as the registered DN.
            line = run(["openssl", "x509", "-in", str(out / f"{name}.pem"), "-noout", "-subject", "-nameopt", "RFC2253"]).strip()
            actual = line.removeprefix("subject=").strip()
            if actual != REGISTERED_DN:
                raise SystemExit(f"client-cert-a subject {actual!r} does not match registered DN {REGISTERED_DN!r}; check RDN order in CERT_SUBJECTS")
    leaf("server", SERVER_LABEL, "/CN=localhost", 2, SERVER_EXT)

    config = [
        "mtls:",
        f"  baseUrl: {args.base_url}",
        "  caFile: ca.pem",
        "  clients:",
    ]
    for name in (*CLIENT_LABELS, "server"):
        config += [
            f"    {name}:",
            f"      certFile: {name}.pem",
            f"      keyFile: {name}.key.pem",
        ]
    (out / "sut-config.yaml").write_text("\n".join(config) + "\n", encoding="utf-8")
    (out / "registered-dn.txt").write_text(REGISTERED_DN + "\n", encoding="utf-8")
    print(f"mTLS fixtures written to {out} (private keys are mode 0600; do not commit them)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
