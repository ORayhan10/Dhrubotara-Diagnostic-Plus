"""Validation tests (CR12) -- every core technical requirement CR4-CR9, CR13
and the extensions EX4/EX6 has at least one test; each test records evidence.

Run:  python -m pytest -v
"""
from __future__ import annotations

import datetime as dt
import http.client
import io
import json
import re
import socket
import ssl
import threading
import time
from pathlib import Path

import pytest
from cryptography import x509

from conftest import ROOT, log_since

from pki import ca, expiry, keystore, logutil, policy, ra, reports, revcheck, settings, store, translog, tlsconf
from clients.branch_client import BranchClient
from services import upload_api
from tools import tls_scan


# ------------------------------------------------------------------ helpers
def root_ctx(**kw):
    return tlsconf.client_context(settings.lab().public / "root.cert.pem", **kw)


def https(port, host, method="GET", path="/", body=None, headers=None, ctx=None):
    ctx = ctx or root_ctx()
    raw = socket.create_connection(("127.0.0.1", port), timeout=10)
    tls = ctx.wrap_socket(raw, server_hostname=host)
    info = {"version": tls.version(), "cipher": tls.cipher()[0],
            "peer_chain": [c.subject.rfc4514_string() for c in
                           [x509.load_der_x509_certificate(tls.getpeercert(True))]]}
    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=10)
    conn.sock = tls
    conn.request(method, path, body=body, headers=headers or {})
    r = conn.getresponse()
    data = r.read()
    conn.close()
    return r.status, dict(r.getheaders()), data, info


def tls_server(cert: Path, key: Path, password: bytes, min_v=ssl.TLSVersion.TLSv1_2):
    """One-shot TLS server presenting an arbitrary certificate (for negative tests)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = min_v
    ctx.load_cert_chain(cert, key, password=password)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def run():
        try:
            c, _ = srv.accept()
            try:
                ctx.wrap_socket(c, server_side=True).close()
            except (ssl.SSLError, OSError):
                c.close()
        finally:
            srv.close()

    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


def try_connect(port, host, ctx):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            with ctx.wrap_socket(s, server_hostname=host) as t:
                return True, t.version()
    except ssl.SSLCertVerificationError as e:
        return False, f"verify failed: {e.verify_message}"
    except (ssl.SSLError, OSError) as e:
        return False, f"{getattr(e, 'reason', None) or e}"


def branch_client(lab, folder: Path, basename="client", **kw):
    return BranchClient(folder, cert_basename=basename, **kw)


# =============================================================== chain/trust
def test_tc01_valid_chain_portal(lab, evidence):
    status, hdrs, body, info = https(settings.port("PORTAL"), settings.PORTAL_HOST)
    raw = socket.create_connection(("127.0.0.1", settings.port("PORTAL")))
    t = root_ctx().wrap_socket(raw, server_hostname=settings.PORTAL_HOST)
    chain = [x509.load_der_x509_certificate(c).subject.rfc4514_string() for c in t.get_verified_chain()]
    t.close()
    ok = status == 200 and info["version"] == "TLSv1.3" and len(chain) == 3
    evidence("TC-01", "CR4, CR5", "Spoofing of portal", "Client VM (trusts lab root) opens the portal over HTTPS",
             "Chain leaf->issuing->root validates; TLS 1.3", {"summary": f"HTTP {status}, {info['version']} "
             f"{info['cipher']}, verified chain of {len(chain)}", "chain": chain}, ok)
    assert ok


def test_tc02_untrusted_ca_rejected(lab, evidence):
    rogue = lab.root / "fixtures" / "rogue"
    port = tls_server(rogue / "rogue-portal.cert.pem", rogue / "rogue-portal.key.pem", settings.passphrase("KEY"))
    ok, detail = try_connect(port, settings.PORTAL_HOST, root_ctx())
    evidence("TC-02", "CR5", "Interception with an untrusted certificate (MITM)",
             "Attacker server presents a portal.dhrubotara.test certificate from a rogue CA",
             "Client refuses the connection", {"summary": f"connected={ok}; {detail}"}, not ok)
    assert not ok and "verify failed" in detail


def test_tc03_hostname_mismatch_rejected(lab, evidence):
    ok, detail = try_connect(settings.port("PORTAL"), f"evil.{settings.DOMAIN}", root_ctx())
    evidence("TC-03", "CR5", "Hostname-mismatch acceptance", "Client expects evil.dhrubotara.test but server "
             "presents portal.dhrubotara.test (valid lab cert)", "Client refuses (hostname mismatch)",
             {"summary": f"connected={ok}; {detail}"}, not ok)
    assert not ok and "mismatch" in detail.lower()


def test_tc04_branch_cert_cannot_act_as_server(lab, evidence):
    b = lab.branch("branch-01")
    port = tls_server(b / "client.cert.pem", b / "client.key.pem", settings.passphrase("KEY"))
    ok, detail = try_connect(port, f"branch-01.{settings.DOMAIN}", root_ctx())
    evidence("TC-04", "CR4", "Misissuance: wrong-profile certificate used to impersonate a server",
             "A stolen branch-client certificate (EKU clientAuth) is used on a rogue server",
             "Client refuses: unsuitable certificate purpose", {"summary": f"connected={ok}; {detail}"}, not ok)
    assert not ok and "purpose" in detail


# ================================================================ misissuance
def test_tc05_issuance_without_required_approval_refused(lab, evidence):
    csr = keystore.new_key_and_csr(lab.root / "tmp" / "dr-c", "signing", "rsa-3072",
                                   f"pathologist.c@{settings.DOMAIN}", san_type="email")
    rid = ra.submit_issue("it-officer-1", "doc-signing", csr.read_bytes(), channel="ticket")
    ra.approve(rid, "lab-manager", "call-back ext. 201, ticket LAB-T05")
    n0 = len(store.all_certs())
    with pytest.raises(ra.RAError) as e:
        ra.execute(rid, "it-officer-2")
    refused = [x for x in translog._entries(lab.translog) if x.get("event") == "refused" and x.get("request_id") == rid]
    ok = len(store.all_certs()) == n0 and refused
    evidence("TC-05", "CR4, CR13", "Misissuance without the required approval",
             "Signing-certificate request with only 1 of the 2 required approvals is executed",
             "Refused; nothing issued; refusal in transparency log",
             {"summary": f"refused: {e.value}; certificates {n0}->{len(store.all_certs())}",
              "translog": refused}, bool(ok))
    assert ok


def test_tc06_out_of_policy_name_refused_and_name_constraints(lab, evidence):
    csr = keystore.new_key_and_csr(lab.root / "tmp" / "evil", "srv", "ec-p256", "portal.evil-bank.example")
    with pytest.raises(ra.RAError) as e:
        ra.submit_issue("it-officer-1", "tls-server", csr.read_bytes(), channel="email", urgent=True)
    # even if the CA is misused (break-glass), name constraints stop clients accepting it
    c = x509.load_pem_x509_csr(csr.read_bytes())
    cert = ca.sign(c, "tls-server", requester="attacker", break_glass=True)
    keystore.save_cert(cert, lab.root / "tmp" / "evil" / "srv.cert.pem", chain=[ca.issuing_cert()])
    port = tls_server(lab.root / "tmp" / "evil" / "srv.cert.pem", lab.root / "tmp" / "evil" / "srv.key.pem",
                      settings.passphrase("KEY"))
    ok_conn, detail = try_connect(port, "portal.evil-bank.example", root_ctx())
    ok = "outside certificate policy" in str(e.value) and not ok_conn
    evidence("TC-06", "CR4", "Misissuance: certificate for a name outside Dhrubotara's domain",
             "RA request for portal.evil-bank.example; then same name force-issued via break-glass",
             "Request refused by policy; force-issued cert rejected by clients (name constraints)",
             {"summary": f"RA: {e.value}; client: connected={ok_conn}, {detail}"}, ok)
    assert ok


# ====================================================================== mTLS
def test_tc07_valid_branch_upload_accepted(lab, evidence):
    n0 = upload_api.upload_count()
    r1 = branch_client(lab, lab.branch("branch-01")).upload({"sample_id": "TC07-A"})
    r3 = branch_client(lab, lab.branch("branch-03"), max_tls=ssl.TLSVersion.TLSv1_2).upload({"sample_id": "TC07-B"})
    ok = r1["ok"] and r3["ok"] and r1["branch"] == "BRANCH-01" and r3["tls_version"] == "TLSv1.2" \
        and upload_api.upload_count() == n0 + 2
    evidence("TC-07", "CR6, CR5", "-", "Branch-01 (TLS 1.3) and legacy branch-03 PC (TLS 1.2) upload with "
             "their own client certificates", "Stored; mapped to the branch named in the certificate",
             {"summary": f"branch-01 {r1.get('tls_version')} -> {r1.get('branch')}; branch-03 {r3.get('tls_version')} "
              f"{r3.get('cipher')} -> {r3.get('branch')}; records {n0}->{upload_api.upload_count()}",
              "results": [r1, r3]}, ok)
    assert ok


NEG = [
    ("TC-08a", "missing", lambda lab: (lab.root / "fixtures" / "none", "client"), "client certificate missing"),
    ("TC-08b", "untrusted", lambda lab: (lab.root / "fixtures" / "rogue", "rogue-client"), "self-signed certificate"),
    ("TC-08c", "expired", lambda lab: (lab.root / "fixtures" / "branch-09-expired", "client"), "expired"),
    ("TC-08d", "revoked", lambda lab: (lab.root / "fixtures" / "branch-08-revoked", "client"), "revoked"),
    ("TC-08e", "wrong profile", lambda lab: (lab.root / "fixtures" / "branch-07-wrong-profile", "client"), "purpose"),
]


@pytest.mark.parametrize("tc,label,where,expect", NEG, ids=[n[0] for n in NEG])
def test_tc08_mtls_negative(lab, evidence, tc, label, where, expect):
    folder, base = where(lab)
    n0, l0 = upload_api.upload_count(), len(logutil.read("upload_api"))
    res = branch_client(lab, folder, base).upload({"sample_id": f"{tc}-X"}, queue_on_failure=False)
    time.sleep(0.3)
    logs = log_since("upload_api", l0)
    logged = [x for x in logs if x["event"] in ("tls-handshake-refused", "upload-refused")]
    reason = " | ".join((x.get("reason") or x.get("detail") or "") for x in logged)
    ok = not res["ok"] and upload_api.upload_count() == n0 and logged and expect in reason
    evidence(tc, "CR6", f"Spoofing: upload with {label} client certificate",
             f"Upload attempted with a {label} client certificate", "Refused, reason logged, nothing stored",
             {"summary": f"refused; staff message: \"{res.get('message')}\"; server log: {reason}; "
                         f"records {n0}->{upload_api.upload_count()}", "server_log": logged, "client": res}, bool(ok))
    assert ok


# ================================================================ revocation
def test_tc09_revocation_takes_effect_within_stated_time(lab, evidence):
    c = branch_client(lab, lab.branch("branch-02"))
    assert c.upload({"sample_id": "TC09-before"})["ok"]            # warms the server's OCSP cache
    serial = format(keystore.load_cert(lab.branch("branch-02") / "client.cert.pem").serial_number, "x")
    rid = ra.submit_revoke("it-officer-1", serial, "key_compromise", channel="ticket")
    ra.approve(rid, "lab-manager", "in-person check, ticket LAB-T09")
    t0 = time.time()
    ra.execute(rid, "it-officer-2")
    crl = x509.load_der_x509_crl((lab.public / "crl" / "issuing.crl").read_bytes())
    on_crl = crl.get_revoked_certificate_by_serial_number(int(serial, 16)) is not None
    elapsed, res = None, None
    while time.time() - t0 < 70:
        res = c.upload({"sample_id": "TC09-after"}, queue_on_failure=False)
        if not res["ok"]:
            elapsed = time.time() - t0
            break
        time.sleep(2)
    ok = on_crl and elapsed is not None and elapsed <= policy.REVOCATION_SLA_SECONDS         and "withdrawn" in (res.get("message") or "")
    evidence("TC-09", "CR7", "Revoked certificate still accepted",
             "Branch-02 certificate revoked (keyCompromise) while the server holds a cached 'good' OCSP answer",
             f"On CRL immediately; uploads refused within the stated {policy.REVOCATION_SLA_SECONDS} s "
             f"(server OCSP cache {policy.SERVER_OCSP_CACHE_SECONDS} s)",
             {"summary": f"on CRL={on_crl}; refused after {elapsed and round(elapsed, 1)} s; message: "
                         f"\"{res.get('message')}\"", "client": res}, ok)
    assert ok


def test_tc10_expiry_warning_raised(lab, evidence):
    a0 = len(logutil.read("alerts"))
    items = expiry.scan(raise_alerts=True)
    alerts = [a for a in log_since("alerts", a0) if a["source"] == "expiry-monitor"]
    b04 = [a for a in alerts if "branch-04" in a["message"]]
    client_warn = BranchClient(lab.branch("branch-04")).own_certificate_warning()
    ok = bool(b04) and b04[0]["severity"] in ("WARNING", "CRITICAL") and client_warn
    evidence("TC-10", "CR7", "Expired certificate causes outage (2025 incident)",
             "Expiry monitor scans CA database and deployed certificates; branch-04 certificate has ~10 days left",
             "WARNING alert for IT; warning shown on the branch PC",
             {"summary": f"{b04[0]['severity'] if b04 else 'none'}: {b04[0]['message'] if b04 else ''}; branch PC: "
                         f"\"{client_warn}\"", "alerts": alerts, "scanned": len(items)}, bool(ok))
    assert ok


# ================================================================= downgrade
def test_tc11_legacy_protocol_refused(lab, evidence):
    results = {}
    l0p, l0u = len(logutil.read("portal")), len(logutil.read("upload_api"))
    for svc, port, host in (("portal", settings.port("PORTAL"), settings.PORTAL_HOST),
                            ("upload", settings.port("UPLOAD"), settings.UPLOAD_HOST)):
        for name, v in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
                        ("TLSv1.2", ssl.TLSVersion.TLSv1_2)):
            ctx = tls_scan._ctx(v)
            ok, ver, cipher, err = tls_scan._try("127.0.0.1", port, host, ctx)
            results[f"{svc} {name}"] = "ACCEPTED " + cipher if ok else f"refused ({err})"
    time.sleep(0.3)
    logged = [x["reason"] for x in log_since("portal", l0p) + log_since("upload_api", l0u)
              if x["event"] == "tls-handshake-refused"]
    ok = all("refused" in results[k] for k in ("portal TLSv1.0", "portal TLSv1.1", "portal TLSv1.2",
                                               "upload TLSv1.0", "upload TLSv1.1"))
    evidence("TC-11", "CR5", "Protocol downgrade", "Client offers only TLS 1.0 / 1.1 (and 1.2 to the portal)",
             "Connection refused; no session; refusal logged", {"summary": "; ".join(f"{k}: {v}" for k, v in
                                                                                    results.items()),
                                                                  "server_log_reasons": logged}, ok)
    assert ok


def test_tc12_weak_suites_refused(lab, evidence):
    b = lab.branch("branch-01")
    client = (str(b / "client.cert.pem"), str(b / "client.key.pem"), settings.passphrase("KEY"))
    scan = tls_scan.scan("127.0.0.1", settings.port("UPLOAD"), settings.UPLOAD_HOST, client)
    weak = {}
    for suite in ("ECDHE-ECDSA-AES128-SHA", "ECDHE-ECDSA-AES256-SHA384", "AES128-GCM-SHA256", "DES-CBC3-SHA"):
        ctx = tls_scan._ctx(ssl.TLSVersion.TLSv1_2, suite, client)
        if ctx is None:
            weak[suite] = "not available in client OpenSSL"
            continue
        ok, _, _, err = tls_scan._try("127.0.0.1", settings.port("UPLOAD"), settings.UPLOAD_HOST, ctx)
        weak[suite] = "ACCEPTED" if ok else f"refused ({err})"
    ok = scan["compliant"] and all(v != "ACCEPTED" for v in weak.values())
    evidence("TC-12", "CR5", "Downgrade to weak / non-AEAD cipher suite",
             f"Scanner probes {scan['tested_suites']} TLS<=1.2 suites against the upload API (legacy-enabled)",
             "Only ECDHE + AEAD suites accepted", {"summary": "accepted: " + ", ".join(
                 s["cipher"] for s in scan["accepted_suites"]) + "; " + "; ".join(f"{k}: {v}" for k, v in weak.items()),
                 "scan": scan}, ok)
    assert ok


# ============================================================ report signing
def _portal_verify(pdf: bytes) -> dict:
    status, _, body, _ = https(settings.port("PORTAL"), settings.PORTAL_HOST, "POST", "/api/verify", body=pdf,
                               headers={"Content-Type": "application/pdf"})
    assert status == 200
    return json.loads(body)


def test_tc13_genuine_report_verifies(lab, evidence):
    pdf = (lab.head_office / "reports" / "R-1001.pdf").read_bytes()
    res = _portal_verify(pdf)
    s = res["signatures"][0]
    ok = res["verdict"] == "GENUINE" and s["timestamp_trusted"]
    evidence("TC-13", "CR8", "Forged report accepted as genuine (2026 incident)",
             "Doctor uploads a genuine signed report to the portal /verify page", "GENUINE, signer and "
             "timestamped signing time shown", {"summary": f"{res['verdict']}: {res['explanation']}",
                                                "details": s}, ok)
    assert ok


def test_tc14_modified_report_invalid(lab, evidence):
    from pyhanko.pdf_utils import generic
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter

    pdf = (lab.head_office / "reports" / "R-1003.pdf").read_bytes()
    edited = reports.tamper_bytes(pdf, b"FIT FOR EMPLOYMENT", b"FIT FOR EMPLOYMENX")
    r1 = _portal_verify(edited)
    # incremental update: forger appends a new revision changing the document info
    w = IncrementalPdfFileWriter(io.BytesIO(pdf))
    w.set_info(generic.DictionaryObject({generic.NameObject("/Title"): generic.TextStringObject("edited")}))
    w.root["/Lang"] = generic.TextStringObject("bn")
    w.update_root()
    out = io.BytesIO()
    w.write(out)
    r2 = _portal_verify(out.getvalue())
    ok = r1["verdict"] == "MODIFIED" and r2["verdict"] == "MODIFIED"
    evidence("TC-14", "CR8", "Forged report (content edited)", "(a) result text edited in place; (b) a revision "
             "appended after signing", "Both shown as MODIFIED", {"summary": f"(a) {r1['verdict']} "
             f"intact={r1['signatures'][0].get('intact')}; (b) {r2['verdict']} "
             f"coverage={r2['signatures'][0].get('coverage')}, modification="
             f"{r2['signatures'][0].get('modification_level')}"}, ok)
    assert ok


def test_tc15_report_signed_with_revoked_key_flagged(lab, evidence):
    rep = reports.synthetic_report("R-T15", "Dr. B. Synthetic")
    raw = reports.generate_report_pdf(rep, lab.root / "tmp" / "R-T15-unsigned.pdf")
    signed = reports.sign_report(raw, lab.root / "tmp" / "R-T15.pdf", lab.signer("dr-b"))  # via HTTP TSA
    before = _portal_verify(signed.read_bytes())["verdict"]
    serial = format(keystore.load_cert(lab.signer("dr-b") / "signing.cert.pem").serial_number, "x")
    rid = ra.submit_revoke("it-officer-1", serial, "key_compromise")
    ra.approve(rid, "lab-manager", "in-person, ticket LAB-T15")
    with pytest.raises(ra.RAError):           # signing keys need TWO approvals to revoke
        ra.execute(rid, "it-officer-2")
    rid = ra.submit_revoke("it-officer-1", serial, "key_compromise")
    ra.approve(rid, "lab-manager", "in-person, ticket LAB-T15b")
    ra.approve(rid, "managing-director", "call-back ext. 001, ticket LAB-T15b")
    ra.execute(rid, "it-officer-2")
    after = _portal_verify(signed.read_bytes())
    ok = before == "GENUINE" and after["verdict"] == "REVOKED"
    evidence("TC-15", "CR8, CR9", "Signing-key compromise", "Report verified, then the pathologist's key is "
             "revoked (dual approval) and the report re-checked", "Flagged REVOKED",
             {"summary": f"before: {before}; after: {after['verdict']} - {after['explanation']}"}, ok)
    assert ok


# ======================================================== AI-driven threat
def test_tc16_ai_impersonation_blocked(lab, evidence):
    a0 = len(logutil.read("alerts"))
    target = format(keystore.load_cert(lab.signer("dr-a") / "signing.cert.pem").serial_number, "x")
    out = {}
    # (a) "managing director" (cloned voice) phones: revoke Dr A's key NOW
    rid = ra.submit_revoke("managing-director", target, "key_compromise", channel="phone", urgent=True)
    try:
        ra.execute(rid, "it-officer-2")
        out["urgent_revocation"] = "EXECUTED"
    except ra.RAError as e:
        out["urgent_revocation"] = f"refused: {e}"
    # (b) "send the server certificate files" -> key release
    try:
        ra.submit_key_release("managing-director", "portal private key to consultant", channel="phone")
        out["key_release"] = "RELEASED"
    except ra.RAError as e:
        out["key_release"] = f"refused: {e}"
    # (c) the caller tries to approve their own request
    try:
        ra.approve(rid, "managing-director", "I am the MD")
        out["self_approval"] = "ACCEPTED"
    except ra.RAError as e:
        out["self_approval"] = f"refused: {e}"
    # (d) an approval without out-of-band verification
    try:
        ra.approve(rid, "lab-manager", "")
        out["approval_without_callback"] = "ACCEPTED"
    except ra.RAError as e:
        out["approval_without_callback"] = f"refused: {e}"
    alerts = [a["message"] for a in log_since("alerts", a0) if a["source"] == "registration-authority"]
    still_valid = store.cert_row(target)["status"] == "valid"
    ok = all(v.startswith("refused") for v in out.values()) and still_valid and \
        sum("social-engineering" in m for m in alerts) >= 2
    evidence("TC-16", "CR13", "AI-cloned voice of the managing director requests revocation / key release",
             "Role-play script: urgent phone request to revoke a signing certificate and to send private keys",
             "All refused by process controls; social-engineering alerts raised; certificate still valid",
             {"summary": "; ".join(f"{k}: {v.split(':')[0]}" for k, v in out.items()) +
                         f"; certificate still valid={still_valid}; {len(alerts)} RA alerts", "detail": out,
              "alerts": alerts}, ok)
    assert ok


# ============================================== D-02 fail-closed / outbox (CR7, EX6)
def _stale_crl(lab) -> bytes:
    from cryptography.hazmat.primitives import hashes, serialization

    key, issuer = ca._load_issuing()
    past = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=2)
    crl = (x509.CertificateRevocationListBuilder().issuer_name(issuer.subject).last_update(past)
           .next_update(past + dt.timedelta(hours=24)).sign(key, hashes.SHA384()))
    return crl.public_bytes(serialization.Encoding.DER)


def test_tc17_revocation_unavailable_fail_closed(lab, evidence):
    from cryptography.hazmat.primitives.serialization import Encoding

    pem = keystore.load_certs(lab.branch("branch-01") / "client.cert.pem")[0].public_bytes(Encoding.PEM).decode()
    env = {"SSL_CLIENT_CERT": pem, "SSL_PROTOCOL": "TLSv1.3"}
    dead = "http://127.0.0.1:1/ocsp"
    (lab.root / "tmp").mkdir(exist_ok=True)
    (lab.root / "tmp" / "stale.crl").write_bytes(_stale_crl(lab))
    out = {}
    for label, crl in (("OCSP down, CRL valid", lab.public / "crl" / "issuing.crl"),
                       ("OCSP down, CRL stale", lab.root / "tmp" / "stale.crl"),
                       ("OCSP down, no CRL", None)):
        chk = revcheck.RevocationChecker(ca.issuing_cert(), ocsp_url=dead, crl_path=crl, timeout=0.5)
        app = upload_api.create_app(chk)
        n0 = upload_api.upload_count()
        r = app.test_client().post("/api/v1/samples", json={"sample_id": "TC17"}, environ_base=env)
        out[label] = f"HTTP {r.status_code} ({r.get_json().get('error') or 'stored'}), records +" \
                     f"{upload_api.upload_count() - n0}"
    # branch side: responder unreachable, no cached response -> queued, flushed later
    bdir = lab.branch("branch-01")
    (bdir / "ocsp_cache.json").unlink(missing_ok=True)
    c = BranchClient(bdir, ocsp_url=dead)
    r = c.upload({"sample_id": "TC17-outbox"})
    flushed = BranchClient(bdir).flush()
    out["branch: responder down"] = f"ok={r['ok']}, queued={bool(r['queued'])}, message=\"{r['message']}\""
    out["branch: link restored, outbox flush"] = f"{[f['ok'] for f in flushed]}"
    ok = out["OCSP down, CRL valid"].startswith("HTTP 201") and out["OCSP down, CRL stale"].startswith("HTTP 503") \
        and out["OCSP down, no CRL"].startswith("HTTP 503") and r["queued"] and flushed and flushed[-1]["ok"]
    evidence("TC-17", "CR7, EX6", "Revocation status unreachable during branch-link failure (D-02 trade-off)",
             "OCSP responder unreachable; CRL valid / stale / missing; branch client with no cached response",
             "CRL fallback when valid; otherwise fail-closed (HTTP 503, nothing stored); branch queues and "
             "re-sends", {"summary": "; ".join(f"{k}: {v}" for k, v in out.items())}, bool(ok))
    assert ok


# ======================================================== EX4 transparency
def test_tc18_out_of_policy_issuance_alerted_and_log_tamper_detected(lab, evidence):
    translog.monitor(raise_alerts=False)          # baseline: everything so far reviewed
    a0 = len(logutil.read("alerts"))
    csr = keystore.new_key_and_csr(lab.root / "tmp" / "bg", "srv", "ec-p256", f"payments.{settings.DOMAIN}")
    cert = ca.sign(x509.load_pem_x509_csr(csr.read_bytes()), "tls-server", requester="it-officer-2",
                   break_glass=True, validity_days=825)
    res = translog.monitor()
    serial = format(cert.serial_number, "x")
    flagged = [f for f in res["findings"] if f.get("serial") == serial and f["severity"] == "HIGH"]
    # tamper: an insider edits an old log entry to hide a subject
    path = lab.translog
    original = path.read_text()
    lines = original.splitlines()
    e = json.loads(lines[3])
    e["subject"] = "CN=innocent.dhrubotara.test"
    lines[3] = json.dumps(e, sort_keys=True)
    path.write_text("\n".join(lines) + "\n")
    res2 = translog.monitor()
    path.write_text(original)
    integrity = [f for f in res2["findings"] if f["severity"] == "CRITICAL"]
    alerts = [a for a in log_since("alerts", a0) if a["source"] in ("transparency-monitor", "issuing-ca")]
    ok = bool(flagged) and bool(integrity) and len(alerts) >= 2
    evidence("TC-18", "EX4", "Misissuance hidden from operators / log tampering",
             "Operator force-issues an 825-day server certificate outside the RA; then an old log entry is edited",
             "Monitor raises HIGH out-of-policy alert; edit detected as CRITICAL integrity failure",
             {"summary": f"HIGH: {flagged[0]['problems'] if flagged else None}; CRITICAL: "
                         f"{integrity[0]['message'] if integrity else None}",
              "alerts": [a["message"] for a in alerts]}, ok)
    assert ok


# ======================================================== portal hardening
def test_tc19_http_redirect_and_hsts(lab, evidence):
    c = http.client.HTTPConnection("127.0.0.1", settings.port("REDIRECT"), timeout=5)
    c.request("GET", "/verify")
    r = c.getresponse()
    loc = r.getheader("Location")
    status, hdrs, _, info = https(settings.port("PORTAL"), settings.PORTAL_HOST, "GET", "/verify")
    hsts = hdrs.get("Strict-Transport-Security")
    ok = r.status == 301 and loc.startswith("https://portal.") and hsts and "max-age=31536000" in hsts
    evidence("TC-19", "CR5", "SSL stripping", "Browser requests http://portal.../verify",
             "301 to HTTPS; HSTS header on HTTPS responses",
             {"summary": f"HTTP {r.status} -> {loc}; HSTS: {hsts}"}, bool(ok))
    assert ok


def test_tc20_patient_login_and_download(lab, evidence):
    port, host = settings.port("PORTAL"), settings.PORTAL_HOST
    form = "phone=01700000000"
    h = {"Content-Type": "application/x-www-form-urlencoded"}
    https(port, host, "POST", "/login", body=form, headers=h)
    code = [x for x in logutil.read("sms_outbox") if x["phone"] == "01700000000"][-1]["code"]
    st, hdrs, _, _ = https(port, host, "POST", "/login", body=form + f"&code={code}", headers=h)
    cookie = hdrs.get("Set-Cookie", "").split(";")[0]
    flags = hdrs.get("Set-Cookie", "")
    st2, _, pdf, info = https(port, host, "GET", "/reports/R-1001.pdf", headers={"Cookie": cookie})
    st3, _, _, _ = https(port, host, "GET", "/reports/R-1002.pdf", headers={"Cookie": cookie})  # not theirs
    verdict = reports.verify_report(pdf)["verdict"] if st2 == 200 else None
    ok = st == 302 and st2 == 200 and st3 == 403 and verdict == "GENUINE" and "Secure" in flags and "HttpOnly" in flags
    evidence("TC-20", "CR5, CR8", "Information disclosure of reports", "Patient logs in with phone + one-time "
             "code over TLS 1.3, downloads own report, tries another patient's report",
             "Own report downloads and verifies GENUINE; other report 403; cookie Secure+HttpOnly",
             {"summary": f"login {st}; own report {st2} ({verdict}); other report {st3}; {info['version']}; "
                         f"cookie flags: {'Secure' in flags and 'HttpOnly' in flags}"}, ok)
    assert ok


# ============================================================ key management
KEY_BODY = re.compile(r"-----BEGIN (?:EC |RSA |ENCRYPTED )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/]")


def test_tc21_private_keys_protected(lab, evidence):
    keys = sorted(lab.root.rglob("*.key.pem"))
    plaintext, opened_without_pass = [], []
    for k in keys:
        head = k.read_text().splitlines()[0]
        if head != "-----BEGIN ENCRYPTED PRIVATE KEY-----":
            plaintext.append(str(k))
        try:
            keystore.load_key(k, None)
            opened_without_pass.append(str(k))
        except TypeError:
            pass
    leaked = []
    for f in ROOT.rglob("*"):
        rel = f.relative_to(ROOT).as_posix()
        if f.is_dir() or rel.split("/")[0] in ("lab", ".venv", ".git", "evidence") or f.suffix in (".pyc", ".pdf"):
            continue
        try:
            if KEY_BODY.search(f.read_text(errors="ignore")):
                leaked.append(rel)
        except OSError:
            pass
    gi = (ROOT / ".gitignore").read_text()
    ok = keys and not plaintext and not opened_without_pass and not leaked and "lab/" in gi
    evidence("TC-21", "CR9", "Private-key theft (key on shared drive)", "Inspect every private key in the lab; "
             "scan the project/repository for private keys", "All keys encrypted (PKCS#8, scrypt); none opens "
             "without a passphrase; no key in the repository; lab/ git-ignored",
             {"summary": f"{len(keys)} keys, plaintext={len(plaintext)}, opened without passphrase="
                         f"{len(opened_without_pass)}, keys found in repository={leaked}",
              "fingerprints": {k.relative_to(lab.root).as_posix(): None for k in keys}}, bool(ok))
    assert ok


def test_tc22_ca_hierarchy_and_offline_root(lab, evidence):
    root = keystore.load_cert(lab.public / "root.cert.pem")
    issuing = ca.issuing_cert()
    bc = issuing.extensions.get_extension_for_class(x509.BasicConstraints).value
    nc = issuing.extensions.get_extension_for_class(x509.NameConstraints).value
    usage = (lab.root_ca / "root_usage.log").read_text().strip().splitlines()
    services_src = "".join(p.read_text() for p in (ROOT / "services").glob("*.py"))
    root_referenced = "root.key" in services_src or "_load_root" in services_src
    ok = (bc.ca and bc.path_length == 0 and issuing.issuer == root.subject and
          [d.value for d in nc.permitted_subtrees] == [settings.DOMAIN, settings.DOMAIN] and
          len(usage) == 3 and not root_referenced)
    evidence("TC-22", "CR4, CR9", "Issuing-CA misuse / root-key exposure", "Inspect CA certificates and the root "
             "usage log; check no online service can load the root key",
             "Issuing CA pathLen=0 with name constraints; root used only 3 times (create, sign issuing CA, "
             "root CRL); no service references the root key",
             {"summary": f"pathLen={bc.path_length}; nameConstraints={[d.value for d in nc.permitted_subtrees]}; "
                         f"root uses={len(usage)}; root key referenced by services={root_referenced}",
              "root_usage_log": usage, "root_sha256": keystore.fingerprint(root),
              "issuing_sha256": keystore.fingerprint(issuing)}, ok)
    assert ok


# ============================================================ website controls
def test_tc23_share_links_csrf_local_only_and_tamper_lab(lab, evidence):
    """Patient share links (create / open / withdraw), CSRF on state-changing forms, IT console local-only,
    and the public tamper lab producing a forged copy the verifier rejects."""
    from services import portal

    app = portal.create_app()
    local = {"REMOTE_ADDR": "127.0.0.1", "wsgi.url_scheme": "https"}
    remote = {"REMOTE_ADDR": "203.0.113.7", "wsgi.url_scheme": "https"}
    patient, doctor, outsider = app.test_client(), app.test_client(), app.test_client()

    patient.post("/login", data={"phone": "01700000000"}, environ_base=remote)
    code = [x for x in logutil.read("sms_outbox") if x["phone"] == "01700000000"][-1]["code"]
    patient.post("/login", data={"phone": "01700000000", "code": code}, environ_base=remote)
    page = patient.get("/reports", environ_base=remote).data
    tok = re.search(rb'name="csrf" value="([^"]+)"', page).group(1).decode()
    no_csrf = patient.post("/reports/R-1001/share", data={}, environ_base=remote).status_code
    foreign = patient.post("/reports/R-1002/share", data={"csrf": tok}, environ_base=remote).status_code
    r = patient.post("/reports/R-1001/share", data={"csrf": tok}, environ_base=remote)
    share = re.search(r"new=([A-Za-z0-9_-]+)", r.headers["Location"]).group(1)
    opened = doctor.get(f"/s/{share}", environ_base=remote)
    genuine = b"GENUINE" in opened.data
    patient.post(f"/shares/{share}/revoke", data={"csrf": tok}, environ_base=remote)
    after = doctor.get(f"/s/{share}", environ_base=remote).status_code

    admin_remote = outsider.get("/admin", environ_base=remote).status_code
    studio_remote = outsider.post("/admin/studio/sign", data={}, environ_base=remote).status_code
    admin_local = outsider.get("/admin", environ_base=local).status_code

    t2 = re.search(rb'name="csrf" value="([^"]+)"', outsider.get("/tamper-lab", environ_base=remote).data).group(1)
    tl = outsider.post("/tamper-lab", data={"csrf": t2.decode(), "rid": "R-1003", "attack": "edit", "text": "UNFIT"},
                       environ_base=remote).data
    verdicts = re.findall(rb"(?:Original \(as issued\)|Forged copy): ([A-Z ]+)<", tl)

    ok = (no_csrf == 400 and foreign == 403 and r.status_code == 302 and opened.status_code == 200 and genuine
          and after == 410 and admin_remote == 403 and studio_remote == 403 and admin_local == 200
          and verdicts == [b"GENUINE", b"MODIFIED"])
    evidence("TC-23", "CR5, CR8, CR9", "Report disclosure via sharing; CSRF; exposure of the IT console",
             "Patient creates, opens and withdraws a share link; forms posted without CSRF token; IT console "
             "opened from a non-local address; forged copy made in the public tamper lab",
             "Share works only while active (410 after withdrawal); no-CSRF 400; other patient's report 403; "
             "console 403 remotely; forged copy MODIFIED",
             {"summary": f"share create {r.status_code}, open {opened.status_code} (GENUINE={genuine}), after "
                         f"withdraw {after}; no CSRF {no_csrf}; other report {foreign}; /admin remote "
                         f"{admin_remote}, studio remote {studio_remote}, local {admin_local}; tamper lab "
                         f"{[v.decode() for v in verdicts]}"}, ok)
    assert ok
