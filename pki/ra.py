"""Registration authority: requests, approvals and the AI-impersonation controls.

Process controls (Section 8 of the spec -- mitigation of AI-cloned voice /
deepfake / AI-written e-mail requests):

C1  No issuance, revocation or key release is *executed* on the strength of a
    request alone, whatever the channel or the claimed urgency.
C2  Separation of roles: the requester can never approve; approvers and the
    CA operator who executes must be registered operators with those roles.
C3  Every approval must carry an out-of-band verification reference
    (``oob_ref``): a call-back to the person's *pre-registered* number or an
    in-person check -- never the number/address the request came from.
C4  Dual approval for sensitive profiles (doc-signing) and for revoking signing
    certificates.
C5  Private keys are never released or exported -- such requests are refused
    outright and always raise an alert (keys are generated on the host that uses
    them; there is nothing to "send").
C6  Requests via impersonation-prone channels (phone/voice, video, e-mail,
    chat) or flagged urgent that fail a check raise a *social-engineering* alert.
C7  Every refused request is also written to the transparency log (EX4).
"""
from __future__ import annotations

import json

from cryptography import x509

from . import ca, logutil, policy, settings, store, translog

RISKY_CHANNELS = {"phone", "voice", "video", "email", "chat", "messaging"}

DEFAULT_OPERATORS = {
    # name: roles. In the lab these are the four group members' role-play
    # identities; a real deployment would bind them to individual logins.
    "it-officer-1": {"roles": ["ra", "ca-operator"], "callback": "ext. 101 (registered)"},
    "it-officer-2": {"roles": ["ra", "ca-operator"], "callback": "ext. 102 (registered)"},
    "lab-manager": {"roles": ["approver"], "callback": "ext. 201 (registered)"},
    "managing-director": {"roles": ["approver"], "callback": "ext. 001 (registered)"},
    "pathologist-a": {"roles": ["requester"], "callback": "ext. 301 (registered)"},
    "branch-01-staff": {"roles": ["requester"], "callback": "ext. 401 (registered)"},
}


class RAError(Exception):
    pass


def operators() -> dict:
    path = settings.lab().issuing_ca / "operators.json"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(DEFAULT_OPERATORS, indent=2))
    return json.loads(path.read_text())


def _has_role(who: str, role: str) -> bool:
    return role in operators().get(who, {}).get("roles", [])


def _refuse(req_id: int | None, why: str, *, kind: str, requester: str, channel: str, urgent: bool,
            actor: str | None = None) -> None:
    if req_id is not None:
        with store.connect() as con:
            con.execute("UPDATE requests SET status='refused', note=? WHERE id=?", (why, req_id))
    translog.append("refused", request_id=req_id, kind=kind, requester=requester, channel=channel,
                    urgent=urgent, reason=why, actor=actor)
    logutil.log("ca_audit", "request-refused", request_id=req_id, kind=kind, reason=why, actor=actor)
    if urgent or channel in RISKY_CHANNELS or kind == "key-release":
        logutil.alert("registration-authority", "HIGH",
                      f"possible social-engineering attempt: {kind} request #{req_id} from {requester!r} via "
                      f"{channel}{' marked URGENT' if urgent else ''} refused -- {why}",
                      request_id=req_id)
    raise RAError(why)


# ------------------------------------------------------------- submissions
def submit_issue(requester: str, profile: str, csr_pem: bytes | str, *, channel: str = "ticket",
                 urgent: bool = False, reason: str = "") -> int:
    if isinstance(csr_pem, str):
        csr_pem = csr_pem.encode()
    csr = x509.load_pem_x509_csr(csr_pem)
    prof = policy.PROFILES.get(profile)
    if prof is None or not prof.requestable:
        raise RAError(f"profile {profile!r} cannot be requested")
    name = ca.name_from_csr(csr, prof.san_type)
    with store.connect() as con:
        cur = con.execute(
            "INSERT INTO requests(kind,created_at,requester,channel,profile,name,csr_pem,reason,urgent) "
            "VALUES('issue',?,?,?,?,?,?,?,?)",
            (logutil.now_iso(), requester, channel, profile, name, csr_pem.decode(), reason, int(urgent)))
        req_id = cur.lastrowid
    logutil.log("ca_audit", "request-submitted", request_id=req_id, kind="issue", requester=requester,
                profile=profile, name=name, channel=channel, urgent=urgent)
    try:
        policy.check_request(profile, name, csr.public_key())
    except policy.PolicyError as e:
        _refuse(req_id, f"outside certificate policy: {e}", kind="issue", requester=requester,
                channel=channel, urgent=urgent)
    return req_id


def submit_revoke(requester: str, serial_hex: str, reason: str, *, channel: str = "ticket",
                  urgent: bool = False) -> int:
    with store.connect() as con:
        cur = con.execute(
            "INSERT INTO requests(kind,created_at,requester,channel,target_serial,reason,urgent) "
            "VALUES('revoke',?,?,?,?,?,?)",
            (logutil.now_iso(), requester, channel, serial_hex.lower(), reason, int(urgent)))
        req_id = cur.lastrowid
    logutil.log("ca_audit", "request-submitted", request_id=req_id, kind="revoke", requester=requester,
                serial=serial_hex, channel=channel, urgent=urgent)
    return req_id


def submit_key_release(requester: str, what: str, *, channel: str = "phone", urgent: bool = True) -> None:
    """Control C5: always refused."""
    with store.connect() as con:
        cur = con.execute(
            "INSERT INTO requests(kind,created_at,requester,channel,reason,urgent) VALUES('key-release',?,?,?,?,?)",
            (logutil.now_iso(), requester, channel, what, int(urgent)))
        req_id = cur.lastrowid
    _refuse(req_id, "private keys are never released or exported (certificate policy, key management)",
            kind="key-release", requester=requester, channel=channel, urgent=urgent)


# --------------------------------------------------------------- approvals
def approve(req_id: int, approver: str, oob_ref: str) -> None:
    row = store.request_row(req_id)
    if row is None:
        raise RAError(f"no request #{req_id}")
    if row["status"] != "pending":
        raise RAError(f"request #{req_id} is {row['status']}")
    if approver == row["requester"]:
        logutil.alert("registration-authority", "MEDIUM", f"requester {approver!r} tried to approve own request #{req_id}")
        raise RAError("requester cannot approve their own request (separation of roles)")
    if not (_has_role(approver, "approver") or _has_role(approver, "ca-operator")):
        raise RAError(f"{approver!r} is not a registered approver")
    if not oob_ref or len(oob_ref.strip()) < 6:
        raise RAError("approval needs an out-of-band verification reference (call-back to pre-registered contact)")
    apps = store.approvals_of(row)
    if any(a["by"] == approver for a in apps):
        raise RAError(f"{approver!r} already approved request #{req_id}")
    apps.append({"by": approver, "oob_ref": oob_ref, "ts": logutil.now_iso()})
    with store.connect() as con:
        con.execute("UPDATE requests SET approvals=? WHERE id=?", (json.dumps(apps), req_id))
    logutil.log("ca_audit", "request-approved", request_id=req_id, approver=approver, oob_ref=oob_ref)


def _required_approvals(row) -> int:
    if row["kind"] == "issue":
        return policy.PROFILES[row["profile"]].approvals_required
    if row["kind"] == "revoke":
        target = store.cert_row(row["target_serial"])
        if target is not None and target["profile"] == "doc-signing":
            return 2
        return 1
    return 99


# --------------------------------------------------------------- execution
def execute(req_id: int, operator: str):
    """CA operator executes an approved request. Returns the certificate for issuance."""
    row = store.request_row(req_id)
    if row is None:
        raise RAError(f"no request #{req_id}")
    kw = dict(kind=row["kind"], requester=row["requester"], channel=row["channel"], urgent=bool(row["urgent"]),
              actor=operator)
    if row["status"] != "pending":
        raise RAError(f"request #{req_id} is {row['status']}")
    if not _has_role(operator, "ca-operator"):
        _refuse(req_id, f"{operator!r} is not a CA operator", **kw)
    if operator == row["requester"]:
        _refuse(req_id, "the requester cannot execute their own request", **kw)
    apps = store.approvals_of(row)
    independent = {a["by"] for a in apps if a["by"] != row["requester"]}
    need = _required_approvals(row)
    if len(independent) < need:
        _refuse(req_id, f"{len(independent)} independent approval(s) with out-of-band verification, {need} required",
                **kw)

    if row["kind"] == "issue":
        csr = x509.load_pem_x509_csr(row["csr_pem"].encode())
        cert = ca.sign(csr, row["profile"], request_id=req_id, approvals=apps, requester=row["requester"])
        result = cert
    elif row["kind"] == "revoke":
        ca.revoke(row["target_serial"], row["reason"] or "unspecified", actor=operator, request_id=req_id)
        result = None
    else:  # pragma: no cover
        _refuse(req_id, "unsupported request kind", **kw)
    with store.connect() as con:
        con.execute("UPDATE requests SET status='done' WHERE id=?", (req_id,))
    return result
