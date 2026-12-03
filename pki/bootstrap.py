"""Build the complete lab PKI from scratch, the same way an operator would.

Every end-entity certificate goes through the normal RA workflow
(key + CSR generated on the host -> request -> independent approval with
out-of-band reference -> execution by a CA operator). Negative-test fixtures
that *cannot* be produced inside the policy (an expired certificate, a
nearly-expired one) are created through the audited break-glass path and then
explicitly acknowledged in the transparency monitor.
"""
from __future__ import annotations

import datetime as dt
import json
import shutil

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

from . import ca, keystore, ra, reports, settings, translog

BRANCHES = {
    "branch-01": "Mirpur collection centre",
    "branch-02": "Uttara collection centre",
    "branch-03": "Old Dhaka collection centre (legacy instrument PC, TLS 1.2)",
}
PATHOLOGISTS = {
    "dr-a": ("pathologist.a@dhrubotara.test", "Dr. Ayesha Karim, Head of Pathology"),
    "dr-b": ("pathologist.b@dhrubotara.test", "Dr. Tanvir Hossain, Consultant Pathologist"),
}

UTC = dt.timezone.utc


def _issue_via_ra(host_dir, basename, kind, cn, profile, *, san_type="dns", org_unit=None,
                  requester="it-officer-1", approvers=("lab-manager",), operator="it-officer-2"):
    csr_path = keystore.new_key_and_csr(host_dir, basename, kind, cn, san_type=san_type, org_unit=org_unit)
    rid = ra.submit_issue(requester, profile, csr_path.read_bytes(), channel="ticket",
                          reason=f"lab bootstrap: {cn}")
    for a in approvers:
        ra.approve(rid, a, oob_ref=f"call-back to {a} on registered extension, ticket LAB-{rid:04d}")
    cert = ra.execute(rid, operator)
    keystore.save_cert(cert, host_dir / f"{basename}.cert.pem", chain=[ca.issuing_cert()])
    csr_path.unlink()
    return cert


def _break_glass_fixture(host_dir, basename, cn, profile, *, validity_days, not_before, why):
    kind = "ec-p256" if profile != "doc-signing" else "rsa-3072"
    csr_path = keystore.new_key_and_csr(host_dir, basename, kind, cn)
    csr = x509.load_pem_x509_csr(csr_path.read_bytes())
    cert = ca.sign(csr, profile, requester="it-officer-1", break_glass=True, validity_days=validity_days,
                   not_before=not_before, approvals=[{"by": "it-officer-2", "oob_ref": why}])
    keystore.save_cert(cert, host_dir / f"{basename}.cert.pem", chain=[ca.issuing_cert()])
    csr_path.unlink()
    translog.acknowledge(format(cert.serial_number, "x"), f"lab test fixture: {why}", "it-officer-2")
    return cert


def _rogue_ca(lab):
    """An attacker's CA that the lab does NOT trust (for 'untrusted' tests)."""
    d = lab.root / "fixtures" / "rogue"
    pw = settings.passphrase("KEY")
    key = keystore.generate("ec-p256")
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Rogue Test CA (untrusted)")])
    now = dt.datetime.now(UTC)
    root = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .sign(key, hashes.SHA256()))
    keystore.save_cert(root, d / "rogue-ca.cert.pem")

    def leaf(basename, cn, eku):
        k = keystore.generate("ec-p256")
        keystore.save_key(k, d / f"{basename}.key.pem", pw)
        c = (x509.CertificateBuilder()
             .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])).issuer_name(name)
             .public_key(k.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=90))
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
             .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
             .add_extension(x509.ExtendedKeyUsage([eku]), False)
             .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), False)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False)
             .sign(key, hashes.SHA256()))
        keystore.save_cert(c, d / f"{basename}.cert.pem", chain=[root])

    from cryptography.x509.oid import ExtendedKeyUsageOID
    leaf("rogue-client", "branch-01.dhrubotara.test", ExtendedKeyUsageOID.CLIENT_AUTH)
    leaf("rogue-portal", settings.PORTAL_HOST, ExtendedKeyUsageOID.SERVER_AUTH)


def bootstrap(force: bool = False, with_reports: bool = True) -> dict:
    lab = settings.lab()
    if lab.root.exists() and any(lab.root.iterdir()):
        if not force:
            raise FileExistsError(f"{lab.root} is not empty (use --force to wipe the lab)")
        secrets = lab.root / ".lab-secrets.json"
        keep = secrets.read_bytes() if secrets.exists() else None
        shutil.rmtree(lab.root)
        if keep:
            lab.root.mkdir(parents=True)
            secrets.write_bytes(keep)
    settings.new_lab_secrets()
    lab.ensure()
    ra.operators()

    # 1. CA hierarchy
    root = ca.init_root()
    issuing = ca.init_issuing()
    ca.issue_infra("ocsp-responder", settings.OCSP_HOST)
    ca.issue_infra("tsa", f"tsa.{settings.DOMAIN}")
    ca.generate_crl()

    # 2. head-office servers
    ho = lab.head_office
    _issue_via_ra(ho, "portal", "ec-p256", settings.PORTAL_HOST, "tls-server")
    _issue_via_ra(ho, "upload", "ec-p256", settings.UPLOAD_HOST, "tls-server")

    # 3. branch client PCs (one certificate per device)
    registry = {}
    for b, desc in BRANCHES.items():
        cert = _issue_via_ra(lab.branch(b), "client", "ec-p256", f"{b}.{settings.DOMAIN}", "branch-client",
                             org_unit=desc)
        registry[f"{b}.{settings.DOMAIN}"] = {"branch_id": b.upper(), "name": desc,
                                              "serial": format(cert.serial_number, "x")}

    # 4. pathologists' signing certificates (dual approval)
    for d, (email, cn) in PATHOLOGISTS.items():
        _issue_via_ra(lab.signer(d), "signing", "rsa-3072", email, "doc-signing", san_type="email",
                      org_unit=cn, approvers=("lab-manager", "managing-director"))

    # 5. negative-test fixtures
    fx = lab.root / "fixtures"
    # revoked branch device (legitimately issued, then revoked through the RA)
    rev = _issue_via_ra(fx / "branch-08-revoked", "client", "ec-p256", f"branch-08.{settings.DOMAIN}",
                        "branch-client", org_unit="decommissioned PC (stolen)")
    registry[f"branch-08.{settings.DOMAIN}"] = {"branch_id": "BRANCH-08", "name": "stolen PC",
                                                "serial": format(rev.serial_number, "x")}
    rid = ra.submit_revoke("it-officer-1", format(rev.serial_number, "x"), "key_compromise")
    ra.approve(rid, "lab-manager", oob_ref="in-person confirmation, ticket LAB-REV-1")
    ra.execute(rid, "it-officer-2")
    # wrong profile: a TLS *server* certificate carrying a branch name, used as a client cert
    _issue_via_ra(fx / "branch-07-wrong-profile", "client", "ec-p256", f"branch-07.{settings.DOMAIN}",
                  "tls-server")
    registry[f"branch-07.{settings.DOMAIN}"] = {"branch_id": "BRANCH-07", "name": "wrong-profile fixture"}
    now = dt.datetime.now(UTC)
    _break_glass_fixture(fx / "branch-09-expired", "client", f"branch-09.{settings.DOMAIN}", "branch-client",
                         validity_days=30, not_before=now - dt.timedelta(days=60),
                         why="expired client certificate for test TC-08")
    registry[f"branch-09.{settings.DOMAIN}"] = {"branch_id": "BRANCH-09", "name": "expired fixture"}
    _break_glass_fixture(lab.branch("branch-04"), "client", f"branch-04.{settings.DOMAIN}", "branch-client",
                         validity_days=10, not_before=now - dt.timedelta(minutes=5),
                         why="nearly-expired branch certificate for expiry-warning test TC-10")
    registry[f"branch-04.{settings.DOMAIN}"] = {"branch_id": "BRANCH-04", "name": "Gazipur pop-up camp (cert expiring)"}
    _rogue_ca(lab)
    (ho / "branches.json").write_text(json.dumps(registry, indent=2))

    # 6. synthetic patients + signed reports
    if with_reports:
        make_reports()
    translog.monitor(raise_alerts=False)
    return {"root": format(root.serial_number, "x"), "issuing": format(issuing.serial_number, "x"),
            "lab": str(lab.root)}


def make_reports() -> None:
    lab = settings.lab()
    ho = lab.head_office
    stamper = reports.tsa_stamper()
    people = {  # fictional, synthetic patients
        "01700000000": ("Synthetic Patient Rahima", "SYN-0042", "34 / F"),
        "01700000001": ("Synthetic Patient Karim", "SYN-0043", "52 / M"),
        "01700000002": ("Synthetic Patient Sadia", "SYN-0044", "27 / F"),
    }
    plan = [  # (report id, signer, conclusion, panel, phone, days ago)
        ("R-1001", "dr-a", "NORMAL", "General Health Screen", "01700000000", 0),
        ("R-1002", "dr-b", "NORMAL", "Complete Blood Count", "01700000001", 1),
        ("R-1003", "dr-a", "FIT FOR EMPLOYMENT", "Pre-Employment Medical", "01700000002", 0),
        ("R-1004", "dr-b", "WITHIN REFERENCE LIMITS", "Lipid Profile", "01700000000", 21),
        ("R-1005", "dr-a", "EUTHYROID", "Thyroid Profile", "01700000002", 45),
    ]
    patients = {}
    for rid, dr, concl, panel, phone, ago in plan:
        name, pid, age = people[phone]
        rep = reports.synthetic_report(rid, PATHOLOGISTS[dr][1], concl, panel=panel, patient_name=name,
                                       patient_id=pid, age_sex=age, days_ago=ago)
        raw = reports.generate_report_pdf(rep, ho / "reports" / "unsigned" / f"{rid}.pdf")
        signed = reports.sign_report(raw, ho / "reports" / f"{rid}.pdf", lab.signer(dr), timestamper=stamper)
        reports.register(rep, signed, PATHOLOGISTS[dr][1])
        raw.unlink()
        p = patients.setdefault(phone, {"patient_id": pid, "name": name, "reports": [], "details": {}})
        p["reports"].append(rid)
        p["details"][rid] = {"panel": panel, "date": rep["reported"], "pathologist": PATHOLOGISTS[dr][1],
                             "conclusion": concl}
    (ho / "reports" / "unsigned").rmdir()
    (ho / "patients.json").write_text(json.dumps(patients, indent=2))
