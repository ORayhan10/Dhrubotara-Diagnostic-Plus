"""Start the whole lab: each "machine" runs as its own process.

  repository  (issuing-CA machine)  http://ocsp.dhrubotara.test:8888   OCSP / CRL / TSA
  portal      (head-office server)  https://portal.dhrubotara.test:8443 (+ HTTP redirect :8080)
  upload API  (head-office server)  https://upload.dhrubotara.test:9443 (mutual TLS)
  scheduler   (IT operations)       CRL re-publication every 6 h, expiry + transparency
                                    monitoring every 5 min

The root CA is *not* started: it is offline by design.
Stop everything with Ctrl+C.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = [
    ("repository", [sys.executable, "-m", "services.repository"]),
    ("portal", [sys.executable, "-m", "services.portal"]),
    ("upload-api", [sys.executable, "-m", "services.upload_api"]),
    ("scheduler", [sys.executable, "-m", "tools.scheduler"]),
]


def main():
    from pki import settings

    lab = settings.lab()
    if not (lab.public / "root.cert.pem").exists():
        sys.exit("Lab not built yet: run  python pkictl.py bootstrap")
    procs = []
    env = dict(os.environ, PYTHONUNBUFFERED="1")
    for name, cmd in SERVICES:
        p = subprocess.Popen(cmd, cwd=HERE, env=env)
        procs.append((name, p))
        print(f"started {name:11} pid {p.pid}")
        time.sleep(0.8)
    print("\nLab running. Root CA is offline (not started). Press Ctrl+C to stop.\n")
    try:
        while True:
            for name, p in procs:
                if p.poll() is not None:
                    print(f"!! {name} exited with code {p.returncode}")
                    raise KeyboardInterrupt
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for name, p in procs:
            if p.poll() is None:
                p.terminate()
        for name, p in procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        print("lab stopped")


if __name__ == "__main__":
    main()
