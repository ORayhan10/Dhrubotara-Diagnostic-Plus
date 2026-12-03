"""EX4 -- Issuance transparency log, modelled on Certificate Transparency.

* Every certificate the issuing CA signs, every revocation and every refused
  request is appended to ``issuing-ca/transparency.jsonl`` **before** the
  certificate is handed out (cf. CT pre-certificates).
* Entries are hash-chained: ``entry_hash = SHA-256(prev_hash || canonical JSON)``
  so that deleting, re-ordering or editing any entry breaks the chain.
* A separate *monitor* (``pkictl monitor``) keeps its own record of the last
  verified head (``logs/monitor_state.json`` -- conceptually on another
  machine). It re-checks the chain, detects truncation/rewrites, and checks every
  new issuance against the certificate policy and the approval records. Anything
  out of policy raises an alert.

Limitations (documented for the report): a single-operator lab log is not
publicly witnessed like real CT; an attacker holding the CA key *and* write
access to both the log and the monitor state could hide an issuance. Splitting
the monitor onto another machine/owner is the mitigation.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from cryptography import x509

from . import logutil, policy, settings, store

GENESIS = "0" * 64


def _canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _entries(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def append(event: str, **fields) -> dict:
    path = settings.lab().translog
    path.parent.mkdir(parents=True, exist_ok=True)
    entries = _entries(path)
    prev = entries[-1]["entry_hash"] if entries else GENESIS
    body = {"seq": len(entries), "ts": logutil.now_iso(), "event": event, "prev_hash": prev, **fields}
    body["entry_hash"] = hashlib.sha256(prev.encode() + _canonical(body)).hexdigest()
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(body, sort_keys=True) + "\n")
    return body


def log_issuance(cert: x509.Certificate, profile: str, request_id: int | None, approvals: list,
                 requester: str | None, break_glass: bool) -> dict:
    from cryptography.hazmat.primitives import serialization

    der = cert.public_bytes(serialization.Encoding.DER)
    return append(
        "issued",
        serial=format(cert.serial_number, "x"),
        subject=cert.subject.rfc4514_string(),
        profile=profile,
        not_before=cert.not_valid_before_utc.isoformat(),
        not_after=cert.not_valid_after_utc.isoformat(),
        request_id=request_id,
        requester=requester,
        approvals=approvals,
        break_glass=break_glass,
        cert_sha256=hashlib.sha256(der).hexdigest(),
        cert_der_b64=base64.b64encode(der).decode(),
    )


def verify_chain(entries: list[dict]) -> list[str]:
    problems = []
    prev = GENESIS
    for i, e in enumerate(entries):
        body = {k: v for k, v in e.items() if k != "entry_hash"}
        if e.get("seq") != i:
            problems.append(f"entry {i}: sequence number {e.get('seq')} out of order")
        if e.get("prev_hash") != prev:
            problems.append(f"entry {i}: prev_hash mismatch (log edited or entries removed)")
        expect = hashlib.sha256(prev.encode() + _canonical(body)).hexdigest()
        if expect != e.get("entry_hash"):
            problems.append(f"entry {i}: entry_hash mismatch (entry content altered)")
        prev = e.get("entry_hash", "")
    return problems


def _state_path() -> Path:
    return settings.lab().logs / "monitor_state.json"


def acknowledgements() -> dict:
    """Serials an operator has reviewed and acknowledged (e.g. lab test fixtures)."""
    p = settings.lab().logs / "monitor_ack.json"
    return json.loads(p.read_text()) if p.exists() else {}


def acknowledge(serial_hex: str, justification: str, by: str) -> None:
    p = settings.lab().logs / "monitor_ack.json"
    acks = acknowledgements()
    acks[serial_hex.lower()] = f"{justification} (acknowledged by {by} at {logutil.now_iso()})"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(acks, indent=2))
    logutil.log("ca_audit", "monitor-ack", serial=serial_hex, by=by, justification=justification)


def monitor(raise_alerts: bool = True) -> dict:
    """Run one monitoring pass. Returns a summary dict (also used by tests)."""
    path = settings.lab().translog
    entries = _entries(path)
    state = json.loads(_state_path().read_text()) if _state_path().exists() else {"verified_size": 0, "head": GENESIS}
    findings: list[dict] = []

    def flag(severity, message, **kw):
        findings.append({"severity": severity, "message": message, **kw})
        if raise_alerts:
            logutil.alert("transparency-monitor", severity, message, **kw)

    # 1. integrity of the whole chain
    for p in verify_chain(entries):
        flag("CRITICAL", f"transparency log integrity failure: {p}")

    # 2. append-only: the head we verified last time must still be there
    vs = state["verified_size"]
    if len(entries) < vs:
        flag("CRITICAL", f"transparency log truncated: {len(entries)} entries < {vs} previously verified")
    elif vs and entries[vs - 1]["entry_hash"] != state["head"]:
        flag("CRITICAL", "transparency log history rewritten (previously verified head changed)")

    # 3. policy check of every *new* issuance
    logged_serials = set()
    for e in entries:
        if e.get("event") == "issued":
            logged_serials.add(e["serial"])
    for e in entries[vs:]:
        if e.get("event") != "issued":
            continue
        cert = x509.load_der_x509_certificate(base64.b64decode(e["cert_der_b64"]))
        problems = policy.check_certificate(cert)
        prof = policy.PROFILES.get(e.get("profile"))
        approvers = {a["by"] for a in e.get("approvals") or []}
        if prof and prof.requestable:
            if e.get("request_id") is None:
                problems.append("issued without an RA request")
            if len(approvers - {e.get('requester')}) < prof.approvals_required:
                problems.append(f"only {len(approvers - {e.get('requester')})} independent approval(s), "
                                f"{prof.approvals_required} required")
        if e.get("break_glass"):
            problems.append("break-glass issuance (policy checks bypassed)")
        if problems:
            ack = acknowledgements().get(e["serial"])
            if ack:
                findings.append({"severity": "INFO", "message": f"acknowledged out-of-policy issuance {e['serial']}: "
                                 f"{ack}", "serial": e["serial"], "problems": problems})
            else:
                flag("HIGH", f"out-of-policy issuance serial {e['serial']} ({e['subject']})",
                     serial=e["serial"], problems=problems, seq=e["seq"])

    # 4. every certificate in the CA database must appear in the log
    for row in store.all_certs():
        if row["serial"] not in logged_serials:
            flag("CRITICAL", f"certificate {row['serial']} in CA database but missing from transparency log",
                 serial=row["serial"])

    if not any(f["severity"] == "CRITICAL" for f in findings):
        state = {"verified_size": len(entries), "head": entries[-1]["entry_hash"] if entries else GENESIS}
        _state_path().parent.mkdir(parents=True, exist_ok=True)
        _state_path().write_text(json.dumps(state))
    return {"entries": len(entries), "new_checked": max(0, len(entries) - vs), "findings": findings}
