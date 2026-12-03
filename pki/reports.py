"""Signed laboratory reports (CR8).

* Reports are PDFs (synthetic data only) generated with ReportLab.
* Each report is signed by the approving pathologist's *own* document-signing
  key (decision D-04: personal keys -> individual accountability) as a PAdES
  B-T signature: CMS signature + RFC 3161 timestamp from the lab TSA, so the
  signing time is attested by a third party rather than the signer's clock.
* Verification works offline in any PDF reader that trusts the lab root, and
  online via the portal's /verify page / ``tools/verify_report.py``, which also
  check revocation against the published CRLs.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import io
import warnings
from pathlib import Path

warnings.filterwarnings("ignore", message=".*DSA is deprecated.*")

from asn1crypto import keys as asn1_keys  # noqa: E402
from asn1crypto import tsp  # noqa: E402
from asn1crypto import x509 as asn1_x509  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter  # noqa: E402
from pyhanko.pdf_utils.reader import PdfFileReader  # noqa: E402
from pyhanko.sign import fields, signers, timestamps  # noqa: E402
from pyhanko.sign.timestamps.dummy_client import DummyTimeStamper  # noqa: E402
from pyhanko.sign.validation import validate_pdf_signature  # noqa: E402
from pyhanko_certvalidator import ValidationContext  # noqa: E402
from pyhanko_certvalidator.registry import SimpleCertificateStore  # noqa: E402

from . import keystore, logutil, policy, settings  # noqa: E402


def _asn1_cert(cert: x509.Certificate) -> asn1_x509.Certificate:
    return asn1_x509.Certificate.load(cert.public_bytes(serialization.Encoding.DER))


# ------------------------------------------------------------- generation
def generate_report_pdf(report: dict, out_path: Path) -> Path:
    """Create a (synthetic) laboratory report. Uncompressed page streams make
    the tampering demonstration easy to follow in a hex editor."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.pdfgen import canvas

    out_path.parent.mkdir(parents=True, exist_ok=True)
    c = canvas.Canvas(str(out_path), pagesize=A4, pageCompression=0)
    c.setTitle(f"Laboratory report {report['report_id']}")
    w, h = A4
    y = h - 25 * mm
    c.setFont("Helvetica-Bold", 16)
    c.drawString(20 * mm, y, "Dhrubotara Diagnostics Ltd. (fictional - CSE487 lab)")
    y -= 8 * mm
    c.setFont("Helvetica", 10)
    c.drawString(20 * mm, y, "Central Laboratory, Dhaka  |  SYNTHETIC DATA - NOT A REAL MEDICAL REPORT")
    y -= 12 * mm
    c.setFont("Helvetica-Bold", 12)
    c.drawString(20 * mm, y, f"Report ID: {report['report_id']}")
    y -= 7 * mm
    c.setFont("Helvetica", 11)
    for label in ("patient_name", "patient_id", "age_sex", "referred_by", "sample_id", "collected", "reported"):
        c.drawString(20 * mm, y, f"{label.replace('_', ' ').title()}: {report.get(label, '')}")
        y -= 6 * mm
    y -= 6 * mm
    c.setFont("Helvetica-Bold", 11)
    c.drawString(20 * mm, y, "Test")
    c.drawString(90 * mm, y, "Result")
    c.drawString(130 * mm, y, "Reference range")
    y -= 6 * mm
    c.setFont("Helvetica", 11)
    for test, result, ref in report["results"]:
        c.drawString(20 * mm, y, test)
        c.drawString(90 * mm, y, result)
        c.drawString(130 * mm, y, ref)
        y -= 6 * mm
    y -= 6 * mm
    c.setFont("Helvetica-Bold", 11)
    c.drawString(20 * mm, y, f"Conclusion: {report['conclusion']}")
    y -= 14 * mm
    c.setFont("Helvetica", 10)
    c.drawString(20 * mm, y, f"Approved by: {report['pathologist']}")
    y -= 6 * mm
    c.drawString(20 * mm, y, "This report carries a digital signature. To check it is genuine, open")
    y -= 5 * mm
    c.drawString(20 * mm, y, f"https://{settings.PORTAL_HOST}/verify  (see the one-page verification guide).")
    c.showPage()
    c.save()
    return out_path


# ---------------------------------------------------------------- signing
def tsa_stamper() -> DummyTimeStamper:
    """The lab TSA (runs inside the OCSP/CRL service on the issuing machine)."""
    lab = settings.lab()
    key = keystore.load_key(lab.issuing_ca / "tsa.key.pem", settings.passphrase("CA"))
    pki = asn1_keys.PrivateKeyInfo.load(key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    tsa_cert = _asn1_cert(keystore.load_cert(lab.issuing_ca / "tsa.cert.pem"))
    store = SimpleCertificateStore.from_certs([tsa_cert, _asn1_cert(keystore.load_cert(lab.public / "issuing.cert.pem"))])
    return DummyTimeStamper(tsa_cert=tsa_cert, tsa_key=pki, certs_to_embed=store)


def tsa_respond(req_der: bytes, stamper: DummyTimeStamper) -> bytes:
    req = tsp.TimeStampReq.load(req_der)
    resp = asyncio.run(stamper.async_request_tsa_response(req))
    return resp.dump()


def sign_report(in_pdf: Path, out_pdf: Path, signer_dir: Path, *, key_passphrase: bytes | None = None,
                tsa_url: str | None = None, timestamper=None) -> Path:
    lab = settings.lab()
    cert_file = signer_dir / "signing.cert.pem"
    cert = keystore.load_cert(cert_file)
    if policy.profile_of(cert) != "doc-signing":
        raise policy.PolicyError("certificate is not a document-signing certificate")
    # Decrypt the key in memory only (pyHanko cannot read scrypt-protected PKCS#8 itself).
    key = keystore.load_key(signer_dir / "signing.key.pem", key_passphrase or settings.passphrase("KEY"))
    signer = signers.SimpleSigner(
        signing_cert=_asn1_cert(cert),
        signing_key=asn1_keys.PrivateKeyInfo.load(key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())),
        cert_registry=SimpleCertificateStore.from_certs([_asn1_cert(keystore.load_cert(lab.public / "issuing.cert.pem"))]))
    del key
    if timestamper is None:
        url = settings.resolve_lab_url(tsa_url or f"http://{settings.CRL_HOST}:{settings.port('OCSP')}/tsa")
        timestamper = timestamps.HTTPTimeStamper(url, timeout=5)
    cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    meta = signers.PdfSignatureMetadata(
        field_name="PathologistSignature", reason="Results reviewed and approved", location="Dhaka (lab)",
        name=cn, subfilter=fields.SigSeedSubFilter.PADES, md_algorithm="sha256",
        signer_key_usage={"non_repudiation"},
        certify=True, docmdp_permissions=fields.MDPPerm.NO_CHANGES)
    with open(in_pdf, "rb") as inf:
        w = IncrementalPdfFileWriter(inf)
        out = io.BytesIO()
        signers.PdfSigner(meta, signer=signer, timestamper=timestamper).sign_pdf(w, output=out)
    out_pdf.parent.mkdir(parents=True, exist_ok=True)
    out_pdf.write_bytes(out.getvalue())
    logutil.log("reports", "report-signed", file=out_pdf.name, signer=cn, serial=format(cert.serial_number, "x"))
    return out_pdf


# ------------------------------------------------------------ verification
def _validation_context() -> ValidationContext:
    lab = settings.lab()
    crls = []
    for p in (lab.public / "crl" / "issuing.crl", lab.public / "root.crl"):
        if p.exists():
            crls.append(p.read_bytes())
    return ValidationContext(
        trust_roots=[_asn1_cert(keystore.load_cert(lab.public / "root.cert.pem"))],
        other_certs=[_asn1_cert(keystore.load_cert(lab.public / "issuing.cert.pem"))],
        crls=crls, allow_fetching=False, revocation_mode="hard-fail")


def verify_report(pdf_bytes: bytes) -> dict:
    """Return a plain-language verdict plus technical details."""
    result = {"verdict": "NOT SIGNED", "explanation": "", "signatures": []}
    try:
        reader = PdfFileReader(io.BytesIO(pdf_bytes), strict=False)
        sigs = reader.embedded_signatures
    except Exception as e:  # unreadable / truncated file
        result.update(verdict="INVALID", explanation=f"The file is damaged or not a PDF ({type(e).__name__}).")
        return result
    if not sigs:
        result["explanation"] = "This PDF carries no digital signature. Do not rely on it."
        return result
    vc = _validation_context()
    verdicts = []
    for sig in sigs:
        info: dict = {"field": sig.field_name}
        try:
            st = validate_pdf_signature(sig, signer_validation_context=vc, ts_validation_context=_validation_context())
            cert = x509.load_der_x509_certificate(st.signing_cert.dump())
            cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
            ou = cert.subject.get_attributes_for_oid(x509.NameOID.ORGANIZATIONAL_UNIT_NAME)
            info.update(
                signer=(f"{ou[0].value} <{cn[0].value}>" if ou and cn else (cn[0].value if cn else "?")),
                signer_serial=format(cert.serial_number, "x"),
                intact=st.intact, valid=st.valid, trusted=st.trusted, revoked=st.revoked,
                coverage=st.coverage.name if st.coverage else None,
                modification_level=st.modification_level.name if st.modification_level else None,
                docmdp_ok=st.docmdp_ok,
                signing_time=(st.timestamp_validity.timestamp.isoformat() if st.timestamp_validity else
                              (st.signer_reported_dt.isoformat() if st.signer_reported_dt else None)),
                timestamp_trusted=bool(st.timestamp_validity and st.timestamp_validity.trusted),
                profile=policy.profile_of(cert),
                summary=st.summary(),
            )
            if not st.intact or not st.valid:
                v = "MODIFIED"
            elif st.revoked:
                v = "REVOKED"
            elif not st.trusted:
                v = "UNTRUSTED"
            elif info["coverage"] != "ENTIRE_FILE" or st.docmdp_ok is False:
                v = "MODIFIED"
            elif info["profile"] != "doc-signing":
                v = "UNTRUSTED"
            else:
                v = "GENUINE"
        except Exception as e:
            info["error"] = f"{type(e).__name__}: {e}"
            v = "MODIFIED" if "digest" in str(e).lower() else "INVALID"
        info["verdict"] = v
        verdicts.append(v)
        result["signatures"].append(info)
    order = ["INVALID", "MODIFIED", "REVOKED", "UNTRUSTED", "GENUINE"]
    worst = min(verdicts, key=order.index)
    result["verdict"] = worst
    s0 = result["signatures"][0]
    result["explanation"] = {
        "GENUINE": f"Genuine. Signed by {s0.get('signer')} at {s0.get('signing_time')} and not changed since.",
        "MODIFIED": "WARNING: this document has been changed after it was signed. Do not rely on it; "
                    "ask Dhrubotara for the original.",
        "REVOKED": "WARNING: the signer's certificate has been revoked. Ask Dhrubotara to re-confirm this report.",
        "UNTRUSTED": "WARNING: the signature is not from a Dhrubotara signing certificate.",
        "INVALID": "WARNING: the signature could not be checked. Do not rely on this document.",
    }[worst]
    return result


def tamper_bytes(pdf_bytes: bytes, old: bytes, new: bytes) -> bytes:
    """Test helper: same-length in-place edit (simulates a forger with a hex/PDF editor)."""
    assert len(old) == len(new)
    assert old in pdf_bytes, "text to tamper not found"
    return pdf_bytes.replace(old, new, 1)


def synthetic_report(report_id: str, pathologist: str, conclusion: str = "NORMAL") -> dict:
    today = dt.date.today().isoformat()
    return {
        "report_id": report_id, "patient_name": "Synthetic Patient 0042", "patient_id": "SYN-0042",
        "age_sex": "34 / F", "referred_by": "Dr. Synthetic Referrer (lab)", "sample_id": "S-" + report_id,
        "collected": today, "reported": today, "pathologist": pathologist, "conclusion": conclusion,
        "results": [("Haemoglobin", "13.1 g/dL", "12.0-15.5"), ("HBsAg", "Negative", "Negative"),
                    ("Fasting glucose", "5.1 mmol/L", "3.9-5.5")],
    }
