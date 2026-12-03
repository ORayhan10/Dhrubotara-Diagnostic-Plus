"""Branch upload API -- https://upload.dhrubotara.test:9443 (mutual TLS, CR6).

Layered checks on every connection / request:

1. TLS handshake (OpenSSL): client certificate *required*; must chain to the
   lab root via the issuing CA, be within its validity period and carry
   id-kp-clientAuth. Missing / untrusted / expired / wrong-EKU certificates are
   refused here and logged by ``LoggingTLSServer`` (nothing reaches Flask).
2. Application (before every request): certificate policy OID must be the
   branch-client profile; the certificate must not be revoked (OCSP, 30 s
   cache, CRL fallback, fail-closed); the name must map to a registered branch.
3. Only then is the upload stored, tagged with the branch identity taken
   **from the certificate**, never from the request body.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
import warnings

warnings.filterwarnings("ignore", message=".*DSA is deprecated.*")

from cryptography import x509  # noqa: E402
from flask import Flask, g, jsonify, request  # noqa: E402

from pki import ca, logutil, policy, revcheck, settings, tlsconf  # noqa: E402

STAFF_MESSAGES = {
    "wrong-profile": "This computer's security certificate is not a branch certificate. Call IT (ext. 101).",
    "revoked": "This computer's security certificate has been withdrawn. Do not retry; call IT (ext. 101).",
    "unknown-branch": "This computer is not registered as a branch. Call IT (ext. 101).",
    "revocation-unavailable": "The head office cannot confirm this computer's certificate right now. "
                              "Your upload is safe in the outbox and will be re-sent automatically.",
    "bad-request": "The upload was incomplete. Please try again.",
}


def _db(lab):
    con = sqlite3.connect(lab.head_office / "uploads.db", timeout=10)
    con.execute("""CREATE TABLE IF NOT EXISTS uploads (
        id TEXT PRIMARY KEY, received_at TEXT, branch_id TEXT, cert_serial TEXT, sample_id TEXT,
        payload TEXT, file_name TEXT, file_sha256 TEXT, tls_version TEXT, cipher TEXT)""")
    return con


def upload_count() -> int:
    con = _db(settings.lab())
    try:
        return con.execute("SELECT COUNT(*) FROM uploads").fetchone()[0]
    finally:
        con.close()


def create_app(checker: revcheck.RevocationChecker | None = None) -> Flask:
    app = Flask(__name__)
    lab = settings.lab()
    app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
    checker = checker or revcheck.RevocationChecker(
        ca.issuing_cert(), crl_path=lab.public / "crl" / "issuing.crl",
        max_cache_age=policy.SERVER_OCSP_CACHE_SECONDS, timeout=2)
    app.config["CHECKER"] = checker

    def refuse(code: str, http: int, cert: x509.Certificate | None, detail: str):
        ref = uuid.uuid4().hex[:8]
        logutil.log("upload_api", "upload-refused", code=code, detail=detail, ref=ref, peer=request.remote_addr,
                    subject=cert.subject.rfc4514_string() if cert else None,
                    serial=format(cert.serial_number, "x") if cert else None,
                    tls=request.environ.get("SSL_PROTOCOL"))
        return jsonify(error=code, message=STAFF_MESSAGES.get(code, "Upload refused."), reference=ref,
                       detail=detail), http

    @app.before_request
    def authenticate_branch():
        pem = request.environ.get("SSL_CLIENT_CERT")
        if not pem:  # cannot normally happen: the handshake requires a certificate
            return refuse("wrong-profile", 403, None, "no client certificate in TLS session")
        cert = x509.load_pem_x509_certificate(pem.encode())
        prof = policy.profile_of(cert)
        if prof != "branch-client":
            return refuse("wrong-profile", 403, cert, f"certificate profile is {prof!r}, branch-client required")
        rev = app.config["CHECKER"].check(cert)
        if rev.status == "revoked":
            return refuse("revoked", 403, cert, f"revoked at {rev.revoked_at} ({rev.reason}) via {rev.source}")
        if rev.status != "good":
            return refuse("revocation-unavailable", 503, cert, f"fail-closed: {rev.status} / {rev.detail}")
        cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        registry = json.loads((lab.head_office / "branches.json").read_text())  # re-read: new devices
        branch = registry.get(cn)
        if branch is None:
            return refuse("unknown-branch", 403, cert, f"{cn} not in branch registry")
        g.cert, g.branch, g.rev = cert, branch, rev

    @app.get("/api/v1/whoami")
    def whoami():
        return jsonify(branch=g.branch, serial=format(g.cert.serial_number, "x"),
                       tls=request.environ.get("SSL_PROTOCOL"), cipher=request.environ.get("SSL_CIPHER"),
                       revocation=g.rev.to_dict())

    @app.post("/api/v1/samples")
    def upload_sample():
        if request.files.get("requisition"):
            f = request.files["requisition"]
            data = f.read()
            payload = json.loads(request.form.get("meta", "{}"))
            fname, fhash = f.filename, hashlib.sha256(data).hexdigest()
        else:
            payload = request.get_json(silent=True)
            fname = fhash = None
        if not payload or "sample_id" not in payload:
            return refuse("bad-request", 400, g.cert, "missing sample_id")
        rid = uuid.uuid4().hex
        con = _db(lab)
        with con:
            con.execute("INSERT INTO uploads VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (rid, logutil.now_iso(), g.branch["branch_id"], format(g.cert.serial_number, "x"),
                         str(payload["sample_id"]), json.dumps(payload), fname, fhash,
                         request.environ.get("SSL_PROTOCOL"), request.environ.get("SSL_CIPHER")))
        con.close()
        logutil.log("upload_api", "upload-accepted", id=rid, branch=g.branch["branch_id"],
                    sample_id=payload["sample_id"], tls=request.environ.get("SSL_PROTOCOL"))
        return jsonify(receipt=rid, branch=g.branch["branch_id"], status="stored"), 201

    return app


def build_server(host="127.0.0.1", port=None, checker=None):
    lab = settings.lab()
    ho = lab.head_office
    ctx = tlsconf.upload_context(ho / "upload.cert.pem", ho / "upload.key.pem", settings.passphrase("KEY"),
                                 trust_roots=[lab.public / "root.cert.pem", lab.public / "issuing.cert.pem"])
    return tlsconf.serve(create_app(checker), host, port or settings.port("UPLOAD"), ctx, "upload_api", "upload-api")


if __name__ == "__main__":
    s = build_server()
    print(f"upload API (mutual TLS) on https://{settings.UPLOAD_HOST}:{settings.port('UPLOAD')}")
    s.serve_forever()
