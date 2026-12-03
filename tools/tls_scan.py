"""Minimal TLS configuration scanner (CR5 evidence).

Tries every protocol version, and every TLS 1.0-1.2 cipher suite the local
OpenSSL knows, one at a time, against a lab server, then compares the result
with the agreed policy. Use it only against your own lab servers.

  python -m tools.tls_scan --port 8443 --sni portal.dhrubotara.test
  python -m tools.tls_scan --port 9443 --sni upload.dhrubotara.test --client branch-01
"""
from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)

VERSIONS = [("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
            ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)]


def _ctx(version, cipher="ALL:COMPLEMENTOFALL:@SECLEVEL=0", client=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE          # scanner: we test the server's offer, not trust
    ctx.minimum_version = version
    ctx.maximum_version = version
    try:
        ctx.set_ciphers(cipher)
    except ssl.SSLError:
        return None
    if client:
        ctx.load_cert_chain(*client)
    return ctx


def _try(host, port, sni, ctx):
    try:
        with socket.create_connection((host, port), timeout=5) as s:
            with ctx.wrap_socket(s, server_hostname=sni) as t:
                return True, t.version(), t.cipher()[0], None
    except ssl.SSLError as e:
        return False, None, None, e.reason or str(e)
    except OSError as e:
        return False, None, None, str(e)


def is_policy_compliant(version: str, cipher: str) -> bool:
    if version == "TLSv1.3":
        return True
    if version != "TLSv1.2":
        return False
    return cipher.startswith("ECDHE-") and ("GCM" in cipher or "CHACHA20" in cipher)


def scan(host: str, port: int, sni: str, client=None) -> dict:
    out = {"target": f"{sni} ({host}:{port})", "versions": {}, "accepted_suites": [], "violations": []}
    for name, v in VERSIONS:
        ctx = _ctx(v, client=client)
        ok, ver, cipher, err = _try(host, port, sni, ctx)
        out["versions"][name] = {"accepted": ok, "cipher": cipher, "error": err}
        if ok and not is_policy_compliant(ver, cipher):
            out["violations"].append(f"{name} accepted with {cipher}")
    # enumerate TLS <= 1.2 suites individually
    probe = _ctx(ssl.TLSVersion.TLSv1_2)
    names = sorted({c["name"] for c in probe.get_ciphers() if c["protocol"] in ("TLSv1.2", "SSLv3", "TLSv1.0")})
    for name, v in VERSIONS[:3]:
        for cname in names:
            ctx = _ctx(v, cname, client=client)
            if ctx is None:
                continue
            ok, ver, cipher, err = _try(host, port, sni, ctx)
            if ok:
                out["accepted_suites"].append({"version": ver, "cipher": cipher,
                                               "compliant": is_policy_compliant(ver, cipher)})
                if not is_policy_compliant(ver, cipher):
                    out["violations"].append(f"{ver} suite {cipher} accepted")
    out["tested_suites"] = len(names)
    out["compliant"] = not out["violations"]
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--sni", required=True)
    ap.add_argument("--client", help="branch folder whose client certificate to present (mTLS servers)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    client = None
    if a.client:
        from pki import settings

        d = settings.lab().branch(a.client)
        client = (str(d / "client.cert.pem"), str(d / "client.key.pem"), settings.passphrase("KEY"))
    res = scan(a.host, a.port, a.sni, client)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"TLS scan of {res['target']}")
        for v, r in res["versions"].items():
            print(f"  {v:8} {'ACCEPTED ' + (r['cipher'] or '') if r['accepted'] else 'refused  (' + str(r['error']) + ')'}")
        print(f"  {res['tested_suites']} TLS<=1.2 suites probed; accepted:")
        for s in res["accepted_suites"]:
            print(f"    {s['version']} {s['cipher']}  {'ok' if s['compliant'] else 'VIOLATION'}")
        print("RESULT:", "compliant with policy" if res["compliant"] else "VIOLATIONS: " + "; ".join(res["violations"]))
    sys.exit(0 if res["compliant"] else 1)


if __name__ == "__main__":
    main()
