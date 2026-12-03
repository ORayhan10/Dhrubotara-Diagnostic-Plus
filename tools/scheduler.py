"""Operations scheduler: what would be cron / Task Scheduler jobs in production.

* every 5 min : expiry scan (alerts at 30/14/7 days) and transparency monitor (EX4)
* every 6 h   : re-publish the issuing-CA CRL (nextUpdate is 24 h, so three
                missed runs are tolerated before relying parties see a stale CRL)
"""
from __future__ import annotations

import os
import time
import warnings

warnings.filterwarnings("ignore", message=".*DSA is deprecated.*")

from pki import ca, expiry, logutil, translog  # noqa: E402

MONITOR_EVERY = int(os.environ.get("DHRU_MONITOR_EVERY", 300))
CRL_EVERY = int(os.environ.get("DHRU_CRL_EVERY", 6 * 3600))


def main():
    last_crl = 0.0
    while True:
        now = time.time()
        try:
            if now - last_crl >= CRL_EVERY:
                ca.generate_crl()
                last_crl = now
            items = expiry.scan(raise_alerts=True)
            res = translog.monitor(raise_alerts=True)
            logutil.log("scheduler", "run", expiry_items=len(items), translog_entries=res["entries"],
                        findings=len(res["findings"]))
        except Exception as e:  # keep running; tell the operators
            logutil.alert("scheduler", "HIGH", f"scheduled job failed: {type(e).__name__}: {e}")
        time.sleep(MONITOR_EVERY)


if __name__ == "__main__":
    main()
