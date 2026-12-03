"""Verify a signed laboratory report from the command line.

  python -m tools.verify_report lab/hosts/head-office/reports/R-1001.pdf
"""
from __future__ import annotations

import json
import sys
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")

from pki import reports  # noqa: E402


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: python -m tools.verify_report <report.pdf> [--json]")
    res = reports.verify_report(Path(sys.argv[1]).read_bytes())
    if "--json" in sys.argv:
        print(json.dumps({k: v for k, v in res.items()}, indent=2, default=str))
    else:
        print(f"{res['verdict']}: {res['explanation']}")
        for s in res["signatures"]:
            for k in ("signer", "signing_time", "intact", "trusted", "revoked", "coverage", "error"):
                if s.get(k) is not None:
                    print(f"   {k:14} {s[k]}")
    sys.exit(0 if res["verdict"] == "GENUINE" else 2)


if __name__ == "__main__":
    main()
