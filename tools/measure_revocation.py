"""EX6 -- Revocation under branch conditions: measurements.

Compares two ways a branch PC learns that the head-office server certificate
is still good, under simulated branch-link conditions:

  A. client-fetched OCSP  -- the branch client queries the OCSP responder over
     the branch link after the TLS handshake (our Python client, decision D-02:
     cache signed responses <= 4 h, then fail closed + outbox);
  B. OCSP stapling        -- the server attaches its own, pre-fetched OCSP
     response to the handshake (RFC 6066 status_request). Python's ssl module
     cannot staple, so an OpenSSL ``s_server`` stands in for the production
     front-end (nginx/HAProxy would do the same) and ``s_client -status``
     is the branch client.

Link conditions (tools/linksim.py in front of both the TLS port and the OCSP
responder): normal, degraded (+150 ms each way per chunk), responder
unreachable (OCSP path black-holed, TLS path normal).

  python -m tools.measure_revocation [--runs 5]
Writes evidence/EX6_measurements.json and evidence/EX6_measurements.md.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import statistics
import subprocess
import tempfile
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")

import requests  # noqa: E402

from pki import ca, keystore, logutil, revcheck, settings  # noqa: E402
from tools import labservers  # noqa: E402
from tools.linksim import LinkSim  # noqa: E402

CONDITIONS = [
    ("normal", dict(tls_latency=0, ocsp_latency=0, ocsp_mode="up")),
    ("degraded (+150 ms/hop)", dict(tls_latency=150, ocsp_latency=150, ocsp_mode="up")),
    ("responder unreachable", dict(tls_latency=0, ocsp_latency=0, ocsp_mode="blackhole")),
]


def find_openssl() -> str | None:
    cands = [shutil.which("openssl"), r"C:\Program Files\Git\mingw64\bin\openssl.exe",
             r"C:\Program Files\Git\usr\bin\openssl.exe"]
    return next((c for c in cands if c and Path(c).exists()), None)


def _stats(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return None
    return {"median_ms": round(statistics.median(xs), 1), "min_ms": round(min(xs), 1), "max_ms": round(max(xs), 1)}


def measure_client_ocsp(runs: int, tls_link: LinkSim, ocsp_link: LinkSim, warm: bool) -> dict:
    from clients.branch_client import BranchClient, UploadError

    lab = settings.lab()
    times, outcomes = [], []
    tmp = Path(tempfile.mkdtemp())
    for f in ("client.cert.pem", "client.key.pem"):
        shutil.copy(lab.branch("branch-01") / f, tmp / f)
    if warm:  # obtain a signed response while the link is still good
        mode = ocsp_link.mode
        ocsp_link.set(mode="up")
        c = BranchClient(tmp, port=tls_link.port, ocsp_url=f"http://127.0.0.1:{ocsp_link.port}/ocsp")
        c.checker.max_cache_age = 0
        c._connect().close()
        ocsp_link.set(mode=mode)
    for _ in range(runs):
        if not warm:
            (tmp / "ocsp_cache.json").unlink(missing_ok=True)
        c = BranchClient(tmp, port=tls_link.port, ocsp_url=f"http://127.0.0.1:{ocsp_link.port}/ocsp")
        c.checker.max_cache_age = 0      # force a live query each run (worst case)
        t0 = time.perf_counter()
        try:
            c._connect().close()
            outcome = f"connected ({c.last_server_revocation.source})"
        except UploadError as e:
            outcome = "FAIL-CLOSED -> queued to outbox" if e.retryable else f"refused: {e.technical}"
        times.append((time.perf_counter() - t0) * 1000)
        outcomes.append(outcome)
    shutil.rmtree(tmp, ignore_errors=True)
    return {"timing": _stats(times), "outcomes": sorted(set(outcomes))}


def measure_stapling(openssl: str, runs: int, tls_link: LinkSim, staple: bool) -> dict:
    lab = settings.lab()
    times, outcomes = [], []
    for _ in range(runs):
        cmd = [openssl, "s_client", "-connect", f"127.0.0.1:{tls_link.port}", "-servername", settings.UPLOAD_HOST,
               "-CAfile", str(lab.public / "root.cert.pem"), "-verify_return_error"]
        if staple:
            cmd.append("-status")
        t0 = time.perf_counter()
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        times.append((time.perf_counter() - t0) * 1000)
        out = p.stdout + p.stderr
        verified = "Verify return code: 0" in out
        if staple:
            good = "OCSP Response Status: successful" in out and "Cert Status: good" in out
            outcomes.append(f"verified={verified}, stapled OCSP good={good}")
        else:
            outcomes.append(f"verified={verified} (no revocation info)")
    return {"timing": _stats(times), "outcomes": sorted(set(outcomes))}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=5)
    a = ap.parse_args(argv)
    lab = settings.lab()
    openssl = find_openssl()

    # services on free ports so this can run next to run_lab.py
    os.environ["DHRU_PORT_OCSP"] = str(labservers.free_port())
    os.environ["DHRU_PORT_UPLOAD"] = str(labservers.free_port())
    srv = labservers.start(repository=True, portal=False, upload=True)
    tls_link = LinkSim(0, "127.0.0.1", settings.port("UPLOAD")).start()
    ocsp_link = LinkSim(0, "127.0.0.1", settings.port("OCSP")).start()

    # stapling server: pre-fetch the upload certificate's OCSP response (head-office side)
    stapler = None
    staple_link = None
    tmp = Path(tempfile.mkdtemp())
    if openssl:
        certs = keystore.load_certs(lab.head_office / "upload.cert.pem")
        der = revcheck.RevocationChecker(ca.issuing_cert(), max_cache_age=0).fetch_ocsp(certs[0])
        (tmp / "staple.der").write_bytes(der)
        keystore.save_cert(certs[0], tmp / "leaf.pem")
        keystore.save_cert(ca.issuing_cert(), tmp / "chain.pem")
        sport = labservers.free_port()
        env = dict(os.environ, DHRU_KEY_PASS=settings.passphrase("KEY").decode())
        stapler = subprocess.Popen(
            [openssl, "s_server", "-accept", str(sport), "-cert", str(tmp / "leaf.pem"),
             "-cert_chain", str(tmp / "chain.pem"), "-key", str(lab.head_office / "upload.key.pem"),
             "-pass", "env:DHRU_KEY_PASS", "-status_file", str(tmp / "staple.der"), "-www", "-quiet"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        time.sleep(1.0)
        staple_link = LinkSim(0, "127.0.0.1", sport).start()

    results = []
    try:
        for name, cfg in CONDITIONS:
            tls_link.set(latency_ms=cfg["tls_latency"])
            ocsp_link.set(mode=cfg["ocsp_mode"], latency_ms=cfg["ocsp_latency"])
            row = {"condition": name, **cfg}
            row["A_client_ocsp_cold"] = measure_client_ocsp(a.runs, tls_link, ocsp_link, warm=False)
            row["A_client_ocsp_warm_cache"] = measure_client_ocsp(a.runs, tls_link, ocsp_link, warm=True)
            if staple_link:
                staple_link.set(latency_ms=cfg["tls_latency"])
                row["B_no_status_baseline"] = measure_stapling(openssl, a.runs, staple_link, staple=False)
                row["B_stapled"] = measure_stapling(openssl, a.runs, staple_link, staple=True)
            results.append(row)
            print(f"done: {name}")
    finally:
        for l in (tls_link, ocsp_link, staple_link):
            if l:
                l.stop()
        if stapler:
            stapler.terminate()
        srv.stop()
        shutil.rmtree(tmp, ignore_errors=True)

    ev = settings.PROJECT_DIR / "evidence"
    ev.mkdir(exist_ok=True)
    meta = {"generated": logutil.now_iso(), "runs_per_cell": a.runs, "openssl": openssl,
            "note": "A timings = TCP+TLS handshake + OCSP query (Python client). B timings = whole openssl "
                    "s_client process (includes ~process start-up; compare B_stapled with B_no_status_baseline)."}
    (ev / "EX6_measurements.json").write_text(json.dumps({"meta": meta, "results": results}, indent=2))
    lines = ["# EX6 measurements -- revocation checking under branch-link conditions", "",
             f"Generated {meta['generated']}, {a.runs} runs per cell. {meta['note']}", "",
             "| Condition | Method | median ms (min-max) | Outcome |", "|---|---|---|---|"]
    for r in results:
        for key, label in (("A_client_ocsp_cold", "A: client OCSP, no cache"),
                           ("A_client_ocsp_warm_cache", "A: client OCSP, cached signed response"),
                           ("B_no_status_baseline", "B: openssl s_client, no status request"),
                           ("B_stapled", "B: OCSP stapling (status_request)")):
            if key in r:
                t = r[key]["timing"]
                ts = f"{t['median_ms']} ({t['min_ms']}-{t['max_ms']})" if t else "-"
                lines.append(f"| {r['condition']} | {label} | {ts} | {'; '.join(r[key]['outcomes'])} |")
    (ev / "EX6_measurements.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
