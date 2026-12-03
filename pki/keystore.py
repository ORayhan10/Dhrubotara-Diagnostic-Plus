"""Private-key generation and protected storage.

Rules enforced here (CR9 key management):
* every private key is written PKCS#8 *encrypted* (AES-256-CBC + scrypt KDF via
  BestAvailableEncryption) -- a plaintext private key is never written to disk;
* key files are created with owner-only permissions where the OS supports it
  (on Windows the lab additionally restricts the folder with icacls, see docs);
* there is deliberately **no export function**: keys are generated where they
  are used and only CSRs / certificates leave a "machine".
"""
from __future__ import annotations

import os
import stat
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from . import settings


def generate(kind: str):
    if kind == "ec-p256":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "ec-p384":
        return ec.generate_private_key(ec.SECP384R1())
    if kind.startswith("rsa-"):
        return rsa.generate_private_key(public_exponent=65537, key_size=int(kind[4:]))
    raise ValueError(f"unsupported key type {kind}")


def save_key(key, path: Path, passphrase: bytes) -> None:
    if not passphrase:
        raise ValueError("refusing to store a private key without a passphrase")
    path.parent.mkdir(parents=True, exist_ok=True)
    data = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase),
    )
    # create with restrictive mode before writing any bytes
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def load_key(path: Path, passphrase: bytes):
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=passphrase)


def save_cert(cert: x509.Certificate, path: Path, chain: list[x509.Certificate] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pem = cert.public_bytes(serialization.Encoding.PEM)
    for c in chain or []:
        pem += c.public_bytes(serialization.Encoding.PEM)
    path.write_bytes(pem)


def load_cert(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(Path(path).read_bytes())


def load_certs(path: Path) -> list[x509.Certificate]:
    return x509.load_pem_x509_certificates(Path(path).read_bytes())


def make_csr(key, common_name: str, san_type: str = "dns", org_unit: str | None = None) -> x509.CertificateSigningRequest:
    attrs = [
        x509.NameAttribute(NameOID.COUNTRY_NAME, "BD"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Dhrubotara Diagnostics Ltd (fictional lab)"),
    ]
    if org_unit:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, org_unit))
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(attrs))
    if san_type == "dns":
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
    elif san_type == "email":
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.RFC822Name(common_name)]), critical=False)
    algo = hashes.SHA256() if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.key_size < 384 else hashes.SHA384()
    return builder.sign(key, algo)


def new_key_and_csr(host_dir: Path, basename: str, kind: str, common_name: str,
                    san_type: str = "dns", org_unit: str | None = None,
                    passphrase: bytes | None = None) -> Path:
    """Generate a key *on the host that will use it* and write a CSR next to it."""
    passphrase = passphrase or settings.passphrase("KEY")
    key = generate(kind)
    save_key(key, host_dir / f"{basename}.key.pem", passphrase)
    csr = make_csr(key, common_name, san_type, org_unit)
    csr_path = host_dir / f"{basename}.csr.pem"
    csr_path.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    return csr_path


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()
