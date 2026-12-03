"""Expiry monitoring (CR7): the 2025 Friday-outage must not happen again.

Two sources are scanned:
* the CA database (everything ever issued and not revoked), and
* the certificate files actually *deployed* on lab hosts (what servers and
  branch PCs really present -- a renewed-but-not-installed certificate is the
  classic cause of outages).

Thresholds: 30 days = INFO/plan renewal, 14 days = WARNING, 7 days = CRITICAL,
expired = CRITICAL. Warnings go to logs/alerts.jsonl (the IT officers' pager)
and are shown on the portal's /admin/certificates page.
"""
from __future__ import annotations

import datetime as dt

from cryptography import x509

from . import logutil, settings, store

UTC = dt.timezone.utc
THRESHOLDS = [(0, "CRITICAL", "EXPIRED"), (7, "CRITICAL", "expires within 7 days"),
              (14, "WARNING", "expires within 14 days"), (30, "INFO", "expires within 30 days")]


def classify(not_after: dt.datetime, now: dt.datetime | None = None) -> tuple[str, str, float]:
    now = now or dt.datetime.now(UTC)
    days = (not_after - now).total_seconds() / 86400
    for limit, sev, text in THRESHOLDS:
        if days <= limit:
            return sev, text, days
    return "OK", "valid", days


def scan(raise_alerts: bool = True, now: dt.datetime | None = None) -> list[dict]:
    lab = settings.lab()
    items = []
    for row in store.all_certs():
        if row["status"] != "valid":
            continue
        sev, text, days = classify(dt.datetime.fromisoformat(row["not_after"]), now)
        if days <= 0:  # already expired in the DB: history, not an outage risk unless deployed
            sev, text = "INFO", "expired (CA record)"
        items.append({"source": "ca-db", "name": row["name"], "profile": row["profile"], "serial": row["serial"],
                      "not_after": row["not_after"], "days_left": round(days, 1), "severity": sev, "status": text})
    hosts = lab.root / "hosts"
    for path in sorted(hosts.rglob("*.cert.pem")) if hosts.exists() else []:
        try:
            cert = x509.load_pem_x509_certificates(path.read_bytes())[0]
        except ValueError:
            continue
        sev, text, days = classify(cert.not_valid_after_utc, now)
        cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        items.append({"source": "deployed", "name": cn[0].value if cn else "?",
                      "file": str(path.relative_to(lab.root)), "serial": format(cert.serial_number, "x"),
                      "not_after": cert.not_valid_after_utc.isoformat(), "days_left": round(days, 1),
                      "severity": sev, "status": text})
    if raise_alerts:
        for it in items:
            if it["severity"] in ("WARNING", "CRITICAL"):
                where = it.get("file") or "CA database"
                logutil.alert("expiry-monitor", it["severity"],
                              f"certificate {it['name']} ({where}) {it['status']} -- notAfter {it['not_after']}",
                              serial=it["serial"], days_left=it["days_left"])
    return items
