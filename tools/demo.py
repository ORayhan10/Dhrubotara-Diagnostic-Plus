"""Scripted walk-through of the recorded-demonstration checklist (spec 11.2).

Start the lab first (``python run_lab.py``) in another terminal, then:

  python -m tools.demo            # pauses between steps (press Enter)
  python -m tools.demo --no-pause

Each step is labelled with its test ID and prints a timestamp. Private keys
and passphrases are never printed.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import socket
import ssl
import sys
import time
import warnings

warnings.filterwarnings("ignore")

from cryptography import x509  # noqa: E402

from pki import ca, expiry, keystore, logutil, policy, ra, reports, settings, tlsconf  # noqa: E402

PAUSE = True


def step(n, title, tc=""):
    if PAUSE:
        input("\n[Enter] for next step ")
    print(f"\n{'=' * 78}\n[{dt.datetime.now():%H:%M:%S}] STEP {n}: {title}" + (f"   ({tc})" if tc else "")
          + f"\n{'=' * 78}")


def show(label, value):
    print(f"  {label:28} {value}")


def portal_conn(ctx, host=settings.PORTAL_HOST):
    raw = socket.create_connection(("127.0.0.1", settings.port("PORTAL")), timeout=5)
    return ctx.wrap_socket(raw, server_hostname=host)


def main():
    global PAUSE
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-pause", action="store_true")
    PAUSE = not ap.parse_args().no_pause
    lab = settings.lab()
    root_ctx = tlsconf.client_context(lab.public / "root.cert.pem")

    from clients.branch_client import BranchClient

    step(1, "Introduction")
    print("  CSE487 Track 2 -- PKI and secure communication for Dhrubotara Diagnostics (fictional).\n"
          "  We show: offline-root CA, TLS 1.3 portal, mutual-TLS branch uploads, revocation, expiry\n"
          "  monitoring, signed reports, and a process control against AI-voice impersonation.")

    step(2, "Lab topology and isolation")
    for name, port, proto in (("repository (OCSP/CRL/TSA)", settings.port("OCSP"), "http"),
                              ("patient portal", settings.port("PORTAL"), "https"),
                              ("HTTP->HTTPS redirect", settings.port("REDIRECT"), "http"),
                              ("branch upload API (mTLS)", settings.port("UPLOAD"), "https")):
        s = socket.socket()
        up = s.connect_ex(("127.0.0.1", port)) == 0
        s.close()
        show(name, f"{proto}://127.0.0.1:{port}  {'UP' if up else 'DOWN'}")
    show("bound to", "127.0.0.1 only (host-only), names under .test, synthetic data")

    step(3, "Certificate chain; root CA offline", "TC-01, TC-22")
    t = portal_conn(root_ctx)
    for i, der in enumerate(t.get_verified_chain()):
        c = x509.load_der_x509_certificate(der)
        show(f"chain[{i}]", f"{c.subject.rfc4514_string()[:60]}  (exp {c.not_valid_after_utc:%Y-%m-%d})")
    t.close()
    print("  root-CA key usage log (every use of the offline root):")
    for line in (lab.root_ca / "root_usage.log").read_text().splitlines():
        print("    " + line)
    show("root key loaded by services?", "no -- only pkictl root commands open it")

    step(4, "Portal over HTTPS: valid chain, negotiated protocol", "TC-01, TC-19")
    t = portal_conn(root_ctx)
    show("negotiated", f"{t.version()} / {t.cipher()[0]}")
    t.close()
    import http.client

    c = http.client.HTTPConnection("127.0.0.1", settings.port("REDIRECT"), timeout=5)
    c.request("GET", "/login")
    r = c.getresponse()
    show("http:// request", f"{r.status} -> {r.getheader('Location')}")

    step(5, "Legacy protocol / weak suite refused", "TC-11, TC-12")
    from tools import tls_scan

    for name, v in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
                    ("TLS 1.2", ssl.TLSVersion.TLSv1_2)):
        ok, ver, ciph, err = tls_scan._try("127.0.0.1", settings.port("PORTAL"), settings.PORTAL_HOST,
                                           tls_scan._ctx(v))
        show(f"portal {name}", "ACCEPTED" if ok else f"refused ({err})")
    b = lab.branch("branch-01")
    cl = (str(b / "client.cert.pem"), str(b / "client.key.pem"), settings.passphrase("KEY"))
    ok, *_, err = tls_scan._try("127.0.0.1", settings.port("UPLOAD"), settings.UPLOAD_HOST,
                                tls_scan._ctx(ssl.TLSVersion.TLSv1_2, "ECDHE-ECDSA-AES128-SHA", cl))
    show("upload TLS1.2 CBC suite", "ACCEPTED" if ok else f"refused ({err})")

    step(6, "Branch uploads: valid, then untrusted / expired / revoked / wrong profile", "TC-07, TC-08a-e")
    l0 = len(logutil.read("upload_api"))
    r = BranchClient(lab.branch("branch-01")).upload({"sample_id": "DEMO-1"})
    show("branch-01 (valid)", f"stored, receipt {r.get('receipt', '')[:8]}  {r.get('tls_version')}" if r["ok"]
         else r)
    fx = lab.root / "fixtures"
    for label, folder, base in (("untrusted CA", fx / "rogue", "rogue-client"),
                                ("expired", fx / "branch-09-expired", "client"),
                                ("revoked", fx / "branch-08-revoked", "client"),
                                ("wrong profile", fx / "branch-07-wrong-profile", "client"),
                                ("no certificate", fx / "none", "client")):
        r = BranchClient(folder, cert_basename=base).upload({"sample_id": "DEMO-X"}, queue_on_failure=False)
        show(label, f"REFUSED - staff sees: {r['message']}")
    time.sleep(0.5)
    print("  server log entries:")
    for e in logutil.read("upload_api")[l0:]:
        print(f"    {e['ts'][11:23]} {e['event']:22} {e.get('reason') or e.get('detail') or e.get('branch')}")

    step(7, "Revoke a certificate, publish revocation, show it rejected", "TC-09")
    bdir = lab.root / "hosts" / "branch-05"
    csr = keystore.new_key_and_csr(bdir, "client", "ec-p256", f"branch-05.{settings.DOMAIN}", org_unit="demo PC")
    rid = ra.submit_issue("it-officer-1", "branch-client", csr.read_bytes(), reason="demo: new branch PC")
    ra.approve(rid, "lab-manager", "call-back ext. 201, ticket DEMO-7")
    cert = ra.execute(rid, "it-officer-2")
    keystore.save_cert(cert, bdir / "client.cert.pem", chain=[ca.issuing_cert()])
    reg_path = lab.head_office / "branches.json"
    reg = json.loads(reg_path.read_text())
    reg[f"branch-05.{settings.DOMAIN}"] = {"branch_id": "BRANCH-05", "name": "demo PC"}
    reg_path.write_text(json.dumps(reg, indent=2))
    serial = format(cert.serial_number, "x")
    show("issued via RA", f"request #{rid}, serial {serial[:16]}...")
    bc = BranchClient(bdir)
    show("upload before revocation", "stored" if bc.upload({"sample_id": "DEMO-7a"})["ok"] else "failed")
    rid = ra.submit_revoke("it-officer-1", serial, "key_compromise")
    ra.approve(rid, "lab-manager", "in-person, ticket DEMO-7b")
    t0 = time.time()
    ra.execute(rid, "it-officer-2")
    show("revoked + CRL published", f"reason keyCompromise; stated effect <= {policy.REVOCATION_SLA_SECONDS} s")
    while True:
        r = bc.upload({"sample_id": "DEMO-7b"}, queue_on_failure=False)
        if not r["ok"]:
            show("upload after revocation", f"REFUSED after {time.time() - t0:.0f} s: {r['message']}")
            break
        print(f"    ... server still within its {policy.SERVER_OCSP_CACHE_SECONDS} s OCSP cache "
              f"({time.time() - t0:.0f} s)")
        time.sleep(5)

    step(8, "Expiry warning", "TC-10")
    for it in expiry.scan(raise_alerts=True):
        if it["severity"] in ("WARNING", "CRITICAL"):
            show(it["severity"], f"{it['name']} ({it.get('file') or 'CA db'}) -- {it['days_left']} days left")
    show("branch-04 PC shows", BranchClient(lab.branch("branch-04")).own_certificate_warning())
    show("dashboard", f"https://{settings.PORTAL_HOST}:{settings.port('PORTAL')}/admin/certificates")

    step(9, "Verify a genuine signed report; a modified copy fails", "TC-13, TC-14")
    pdf = (lab.head_office / "reports" / "R-1003.pdf").read_bytes()
    r = reports.verify_report(pdf)
    show("R-1003.pdf (genuine)", f"{r['verdict']} -- {r['explanation']}")
    forged = reports.tamper_bytes(pdf, b"FIT FOR EMPLOYMENT", b"FIT FOR EMPLOYMENX")
    (lab.root / "R-1003-forged.pdf").write_bytes(forged)
    r = reports.verify_report(forged)
    show("R-1003-forged.pdf", f"{r['verdict']} -- {r['explanation']}")
    show("try it in the browser", f"https://{settings.PORTAL_HOST}:{settings.port('PORTAL')}/verify "
                                  f"(files in {lab.root})")

    step(10, "AI-driven threat: urgent 'managing director' phone call", "TC-16")
    target = format(keystore.load_cert(lab.signer("dr-a") / "signing.cert.pem").serial_number, "x")
    print('  Role-play script: caller (cloned voice) says: "This is the MD. Revoke Dr A\'s signing key now,\n'
          '  and send the portal certificate files to our consultant. It is urgent."')
    rid = ra.submit_revoke("managing-director", target, "key_compromise", channel="phone", urgent=True)
    try:
        ra.execute(rid, "it-officer-2")
    except ra.RAError as e:
        show("revocation", f"REFUSED: {e}")
    try:
        ra.submit_key_release("managing-director", "portal private key", channel="phone")
    except ra.RAError as e:
        show("key release", f"REFUSED: {e}")
    for a in logutil.read("alerts")[-2:]:
        show("ALERT", a["message"][:110])

    step(11, "Residual risks")
    print("  * Lab root is a private CA: browsers/PDF readers outside the lab do not trust it (decision for "
          "management:\n    licensed CA for report signing).\n"
          "  * Up to 4 h fail-open window on cached OCSP responses during a branch outage (D-02).\n"
          "  * Legacy branch PC keeps TLS 1.2 (AEAD + ECDHE only) until replaced next year.\n"
          "  * CA keys are software-protected (no HSM/TPM yet); operator identities are role-played.")
    print("\nDemo complete.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(1)
