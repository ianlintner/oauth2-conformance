#!/usr/bin/env python3
"""Generate the registered client signing-key fixtures for the conformance suite.

Nothing here is a credential. The two EC private keys are derived from
*documented* synthetic labels (SHA-256 -> P-256 scalar, RFC 5915) and exist
only in ``--out`` at run time; no private key is committed to this repository.
Their public halves are committed in ``examples/seed.yaml`` under
``client-jwt.jwks.keys`` (kid ``client-assertion``) and are checked against the
derived keys here, so a port cannot silently trust a different registration.

Outputs (all in --out, private keys mode 0600):

  client-assertion.key.pem             deterministic P-256 (registered: client-jwt)
  client-assertion-unregistered.key.pem  deterministic P-256 (negative control, unregistered)
  client-assertion-rsa.key.pem         ephemeral RSA-2048 (negative control, unregistered)
  sut-config.yaml                      ready for `oauth2-conformance run --sut-config`

Requires python3 (stdlib only) and openssl (3.0+) on PATH. Generated files are
deliberately gitignored; use a scratch/throwaway output directory.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import subprocess
import sys
from pathlib import Path

# Synthetic, public labels. Deriving keys from these makes the fixtures
# reproducible without ever storing a private key in git. They are NOT secrets.
CLIENT_JWT_LABEL = b"oauth2-conformance/client-keys/client-jwt/v1"
CLIENT_UNREGISTERED_LABEL = b"oauth2-conformance/client-keys/client-unregistered/v1"

# Order n of the NIST P-256 curve (section 2.7, RFC 9132 / FIPS 186-5).
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

# RFC 5915 ECPrivateKey DER prefix (version 1, privateKey OCTET STRING) and the
# trailing [0] parameters OID (id-ecPublicKey a.k.a. 1.2.840.10045.2.1).
EC_DER_PREFIX = bytes.fromhex("30310201010420")
EC_DER_PARAMS = bytes.fromhex("a00a06082a8648ce3d030107")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def derive_p256_der(label: bytes) -> bytes:
    digest = hashlib.sha256(label).digest()
    d = (int.from_bytes(digest, "big") % (P256_N - 1)) + 1
    return EC_DER_PREFIX + d.to_bytes(32, "big") + EC_DER_PARAMS


def atomic_write(path: Path, data: bytes) -> None:
    """Write a mode-0600 file atomically; never visible half-written or 0644."""
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def public_coords(pem: bytes) -> tuple[str, str]:
    """Extract the P-256 point (x, y) from a private key PEM via openssl."""
    der = subprocess.run(
        ["openssl", "pkey", "-pubout", "-outform", "DER"],
        input=pem, check=True, capture_output=True,
    ).stdout
    if len(der) != 91 or der[-65] != 0x04:
        raise SystemExit("derived key is not a 65-byte uncompressed P-256 public point")
    return b64url(der[-64:-32]), b64url(der[-32:])


def write_ec_key(path: Path, label: bytes) -> tuple[str, str]:
    der = derive_p256_der(label)
    tmp_der = path.with_suffix(path.suffix + ".der.tmp." + str(os.getpid()))
    fd = os.open(tmp_der, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(der)
        pem = subprocess.run(
            ["openssl", "pkey", "-inform", "DER", "-in", str(tmp_der), "-outform", "PEM"],
            check=True, capture_output=True,
        ).stdout
    finally:
        try:
            os.unlink(tmp_der)
        except FileNotFoundError:
            pass
    atomic_write(path, pem)
    x, y = public_coords(pem)
    return x, y


def seed_jwt_coords(seed_file: Path) -> tuple[str, str]:
    """Read client-jwt's kid: client-assertion (x, y) from examples/seed.yaml."""
    text = seed_file.read_text(encoding="utf-8")
    lines = text.splitlines()
    kid_at = [i for i, line in enumerate(lines) if line.strip() == "kid: client-assertion"]
    if not kid_at:
        raise SystemExit(f"{seed_file}: missing client-jwt jwks kid: client-assertion")
    x = y = None
    for line in lines[kid_at[-1]:]:
        stripped = line.strip()
        if stripped.startswith("x: "):
            x = stripped[3:]
        elif stripped.startswith("y: "):
            y = stripped[3:]
        elif stripped and not line.startswith(" "):
            break
    if x is None or y is None:
        raise SystemExit(f"{seed_file}: client-assertion jwks entry missing x/y")
    return x, y


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path(".client-keys-fixtures"),
                        help="throwaway output directory")
    parser.add_argument("--seed", type=Path, default=None,
                        help="examples/seed.yaml: verify client-jwt's (x, y) against the derived key")
    args = parser.parse_args()

    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)

    jwt_x, jwt_y = write_ec_key(out / "client-assertion.key.pem", CLIENT_JWT_LABEL)
    write_ec_key(out / "client-assertion-unregistered.key.pem", CLIENT_UNREGISTERED_LABEL)

    if args.seed is not None:
        expected_x, expected_y = seed_jwt_coords(args.seed)
        if (jwt_x, jwt_y) != (expected_x, expected_y):
            raise SystemExit(
                "derived client-assertion key does not match examples/seed.yaml client-jwt (x, y)"
            )

    rsa_pem = subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
        check=True, capture_output=True,
    ).stdout
    atomic_write(out / "client-assertion-rsa.key.pem", rsa_pem)

    config = (
        "clientKeys:\n"
        "  client-assertion:\n"
        "    keyFile: client-assertion.key.pem\n"
        "    alg: ES256\n"
        "  client-assertion-unregistered:\n"
        "    keyFile: client-assertion-unregistered.key.pem\n"
        "    alg: ES256\n"
        "  client-assertion-rsa:\n"
        "    keyFile: client-assertion-rsa.key.pem\n"
        "    alg: RS256\n"
    )
    atomic_write(out / "sut-config.yaml", config.encode())

    print(f"client signing-key fixtures written to {out} (private keys are mode 0600; do not commit them)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
