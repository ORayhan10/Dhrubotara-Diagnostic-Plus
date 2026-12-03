"""Export sanitized certificate details for the report (spec 6.4, WP4 step 8).

Writes evidence/certificates.md: subject, issuer, serial, validity, key type,
key usage, extended key usage, policy, status and SHA-256 fingerprint of every
certificate -- and the *permission/encryption state* of each private key, never
the key itself.

  python -m tools.export_cert_details
"""
from __future__ import annotations

import warnings

warnings.filterwarnings("ignore")

from cryptography import x509  # noqa: E402

from pki import keystore, policy, settings, store  # noqa: E402


def _ku(c):
    try:
        ku = c.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return "-"
    names = ["digital_signature", "content_commitment", "key_encipherment", "key_cert_sign", "crl_sign"]
    return ", ".join(n for n in names if getattr(ku, n))


def _eku(c):
    try:
        return ", ".join(getattr(e, "_name", e.dotted_string) for e in
                         c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    except x509.ExtensionNotFound:
        return "-"


def main():
    lab = settings.lab()
    rows = ["# Certificate details (sanitized -- no private keys)", "",
            "| Subject CN | Issuer CN | Serial | Not before | Not after | Key | Key usage | EKU | Profile | Status "
            "| SHA-256 fingerprint |", "|---|---|---|---|---|---|---|---|---|---|---|"]

    def cn(n):
        a = n.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        return a[0].value if a else n.rfc4514_string()

    certs = [("CA", keystore.load_cert(lab.public / "root.cert.pem"), "root", "valid"),
             ("CA", keystore.load_cert(lab.public / "issuing.cert.pem"), "issuing CA", "valid")]
    for r in store.all_certs():
        certs.append(("EE", x509.load_pem_x509_certificate(r["pem"].encode()), r["profile"], r["status"]))
    for _, c, prof, status in certs:
        rows.append(f"| {cn(c.subject)} | {cn(c.issuer)} | `{format(c.serial_number, 'x')[:16]}...` | "
                    f"{c.not_valid_before_utc:%Y-%m-%d} | {c.not_valid_after_utc:%Y-%m-%d} | "
                    f"{policy.key_type(c.public_key())} | {_ku(c)} | {_eku(c)} | {prof} | {status} | "
                    f"`{keystore.fingerprint(c)[:32]}...` |")
    rows += ["", "## Private-key protection (no key material)", "",
             "| Key file | Format | Size (bytes) |", "|---|---|---|"]
    for k in sorted(lab.root.rglob("*.key.pem")):
        head = k.read_text().splitlines()[0]
        rows.append(f"| {k.relative_to(lab.root).as_posix()} | {head.strip('-')} | {k.stat().st_size} |")
    out = settings.PROJECT_DIR / "evidence" / "certificates.md"
    out.parent.mkdir(exist_ok=True)
    out.write_text("\n".join(rows) + "\n")
    print(f"written {out}")


if __name__ == "__main__":
    main()
