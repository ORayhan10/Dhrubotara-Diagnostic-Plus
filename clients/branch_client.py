"""Branch collection-PC client (mutual TLS uploads to the head office).

Front-desk requirement: uploads "just work" with clear messages. So:
* the client warns *before* its own certificate expires (14 days);
* it checks the head-office server certificate's revocation status (OCSP via the
  branch link, signed responses cached on disk -> decision D-02);
* any failure that is not the user's fault puts the upload in a local outbox
  that is re-sent automatically (store-and-forward for flaky branch links);
* TLS errors are translated into plain-language messages for staff.

Usage:
  python -m clients.branch_client --branch branch-01 upload --sample-id S-1 [--file scan.pdf]
  python -m clients.branch_client --branch branch-01 whoami
  python -m clients.branch_client --branch branch-01 flush
"""
from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import socket
import ssl
import sys
import uuid
import warnings
from pathlib import Path

warnings.filterwarnings("ignore", message=".*DSA is deprecated.*")

from cryptography import x509  # noqa: E402

from pki import ca, keystore, revcheck, settings, tlsconf  # noqa: E402

UTC = dt.timezone.utc

ALERT_MESSAGES = {
    "CERTIFICATE_VERIFY_FAILED": "The head-office server could not prove its identity. Do NOT continue; call IT (ext. 101).",
    "TLSV1_ALERT_UNKNOWN_CA": "Head office did not recognise this computer's certificate. Call IT (ext. 101).",
    "SSLV3_ALERT_CERTIFICATE_EXPIRED": "This computer's certificate has expired. Call IT (ext. 101); uploads are kept in the outbox.",
    "SSLV3_ALERT_UNSUPPORTED_CERTIFICATE": "This computer has the wrong type of certificate. Call IT (ext. 101).",
    "TLSV13_ALERT_CERTIFICATE_REQUIRED": "This computer has no branch certificate installed. Call IT (ext. 101).",
    "SSLV3_ALERT_HANDSHAKE_FAILURE": "Head office refused the secure connection. Call IT (ext. 101).",
    "SSLV3_ALERT_BAD_CERTIFICATE": "Head office rejected this computer's certificate. Call IT (ext. 101).",
    "TLSV1_ALERT_PROTOCOL_VERSION": "This computer uses an outdated security protocol. Call IT (ext. 101).",
}


class UploadError(Exception):
    def __init__(self, message: str, technical: str, retryable: bool):
        super().__init__(message)
        self.message, self.technical, self.retryable = message, technical, retryable


class BranchClient:
    def __init__(self, branch_dir: Path, *, host: str = settings.LAB_IP, port: int | None = None,
                 ocsp_url: str | None = None, check_server_revocation: bool = True,
                 cert_basename: str = "client", max_tls: ssl.TLSVersion | None = None,
                 server_hostname: str = settings.UPLOAD_HOST, timeout: float = 10.0):
        lab = settings.lab()
        self.dir = Path(branch_dir)
        self.host, self.port = host, port or settings.port("UPLOAD")
        self.server_hostname = server_hostname
        self.timeout = timeout
        self.cert_path = self.dir / f"{cert_basename}.cert.pem"
        self.key_path = self.dir / f"{cert_basename}.key.pem"
        self.ctx = tlsconf.client_context(lab.public / "root.cert.pem",
                                          client_cert=self.cert_path if self.cert_path.exists() else None,
                                          client_key=self.key_path if self.key_path.exists() else None,
                                          password=settings.passphrase("KEY"))
        if max_tls:
            self.ctx.maximum_version = max_tls
        self.check_server_revocation = check_server_revocation
        self.checker = revcheck.RevocationChecker(
            ca.issuing_cert(), ocsp_url=ocsp_url, max_cache_age=300, timeout=2.0,
            cache_file=self.dir / "ocsp_cache.json")
        self.outbox = self.dir / "outbox"
        self.last_server_revocation: revcheck.RevResult | None = None

    # ------------------------------------------------------------ helpers
    def own_certificate_warning(self, days: int = 14) -> str | None:
        if not self.cert_path.exists():
            return "No branch certificate installed. Call IT (ext. 101)."
        cert = keystore.load_cert(self.cert_path)
        left = (cert.not_valid_after_utc - dt.datetime.now(UTC)).total_seconds() / 86400
        if left <= 0:
            return "This computer's certificate has EXPIRED. Call IT (ext. 101)."
        if left <= days:
            return f"This computer's certificate expires in {left:.0f} day(s). Please tell IT (ext. 101)."
        return None

    def diagnose_own_certificate(self) -> str | None:
        """Explain locally why head office may have refused us (TLS 1.3 reports
        client-certificate rejection only after the handshake, and the alert is
        often lost when the server closes the connection)."""
        from cryptography.x509.oid import ExtendedKeyUsageOID

        if not self.cert_path.exists():
            return ALERT_MESSAGES["TLSV13_ALERT_CERTIFICATE_REQUIRED"]
        cert = keystore.load_cert(self.cert_path)
        now = dt.datetime.now(UTC)
        if cert.not_valid_after_utc < now:
            return ALERT_MESSAGES["SSLV3_ALERT_CERTIFICATE_EXPIRED"]
        try:
            issuing = ca.issuing_cert()
            cert.verify_directly_issued_by(issuing)
        except Exception:
            return ALERT_MESSAGES["TLSV1_ALERT_UNKNOWN_CA"]
        try:
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except x509.ExtensionNotFound:
            eku = []
        if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
            return ALERT_MESSAGES["SSLV3_ALERT_UNSUPPORTED_CERTIFICATE"]
        return None

    def _connect(self) -> ssl.SSLSocket:
        try:
            raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except OSError as e:
            raise UploadError("Head office cannot be reached (branch link down?). Your upload is saved and will "
                              "be re-sent automatically.", f"connect: {e}", True) from e
        try:
            tls = self.ctx.wrap_socket(raw, server_hostname=self.server_hostname)
        except ssl.SSLError as e:
            raw.close()
            raise self._translate(e) from e
        except OSError as e:
            raw.close()
            raise UploadError("The connection to head office dropped. Your upload is saved and will be re-sent.",
                              f"handshake: {e}", True) from e
        if self.check_server_revocation:
            server_cert = x509.load_der_x509_certificate(tls.getpeercert(binary_form=True))
            res = self.checker.check(server_cert)
            self.last_server_revocation = res
            if res.status == "revoked":
                tls.close()
                raise UploadError("The head-office server's certificate has been WITHDRAWN. Do NOT continue; "
                                  "call IT (ext. 101).", f"server certificate revoked: {res.detail}", False)
            if res.status != "good":
                tls.close()
                raise UploadError("Head office's certificate cannot be checked right now. Your upload is saved "
                                  "and will be re-sent automatically.",
                                  f"fail-closed, server revocation status {res.status}: {res.detail}", True)
        return tls

    def _translate(self, e: ssl.SSLError) -> UploadError:
        reason = getattr(e, "reason", "") or ""
        msg = ALERT_MESSAGES.get(reason, "A secure connection to head office could not be made. Call IT (ext. 101).")
        retry = reason not in ("CERTIFICATE_VERIFY_FAILED",)
        return UploadError(msg, f"{reason}: {tlsconf.describe_ssl_error(e)}", retry)

    def request(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict, dict]:
        tls = self._connect()
        conn = http.client.HTTPSConnection(self.server_hostname, self.port, context=self.ctx, timeout=self.timeout)
        conn.sock = tls
        info = {"tls_version": tls.version(), "cipher": tls.cipher()[0]}
        try:
            data = json.dumps(body).encode() if body is not None else None
            conn.request(method, path, body=data, headers={"Content-Type": "application/json"} if data else {})
            resp = conn.getresponse()
            payload = json.loads(resp.read() or b"{}")
            return resp.status, payload, info
        except ssl.SSLError as e:  # TLS 1.3: client-certificate rejection arrives after the handshake
            raise self._translate(e) from e
        except (ConnectionError, OSError) as e:
            own = self.diagnose_own_certificate()
            if own:
                raise UploadError(own, f"connection closed by head office after handshake ({e}); "
                                       f"local diagnosis: {own}", True) from e
            raise UploadError("The connection to head office dropped. Your upload is saved and will be re-sent.",
                              f"{type(e).__name__}: {e}", True) from e
        finally:
            conn.close()

    # -------------------------------------------------------------- actions
    def whoami(self):
        return self.request("GET", "/api/v1/whoami")

    def upload(self, sample: dict, queue_on_failure: bool = True) -> dict:
        try:
            status, payload, info = self.request("POST", "/api/v1/samples", sample)
        except UploadError as e:
            queued = None
            if queue_on_failure and e.retryable:
                queued = self._queue(sample)
            return {"ok": False, "message": e.message, "technical": e.technical, "queued": queued}
        if status == 201:
            return {"ok": True, "receipt": payload["receipt"], "branch": payload["branch"], **info}
        queued = self._queue(sample) if queue_on_failure and status == 503 else None
        return {"ok": False, "status": status, "message": payload.get("message"), "technical": payload.get("detail"),
                "reference": payload.get("reference"), "queued": queued}

    def _queue(self, sample: dict) -> str:
        self.outbox.mkdir(parents=True, exist_ok=True)
        p = self.outbox / f"{dt.datetime.now(UTC).strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:6]}.json"
        p.write_text(json.dumps(sample))
        return p.name

    def flush(self) -> list[dict]:
        results = []
        for p in sorted(self.outbox.glob("*.json")) if self.outbox.exists() else []:
            r = self.upload(json.loads(p.read_text()), queue_on_failure=False)
            results.append({"file": p.name, **r})
            if r["ok"]:
                p.unlink()
            else:
                break
        return results


def main(argv=None):
    ap = argparse.ArgumentParser(description="Dhrubotara branch upload client")
    ap.add_argument("--branch", required=True, help="branch folder name, e.g. branch-01")
    ap.add_argument("--dir", help="override branch directory")
    ap.add_argument("--ocsp-url", help="OCSP URL to use (e.g. through the link simulator)")
    ap.add_argument("--port", type=int)
    ap.add_argument("--legacy-tls12", action="store_true", help="behave like the legacy PC (max TLS 1.2)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    u = sub.add_parser("upload")
    u.add_argument("--sample-id", required=True)
    u.add_argument("--patient-ref", default="SYN-0001")
    u.add_argument("--tests", default="CBC")
    sub.add_parser("whoami")
    sub.add_parser("flush")
    a = ap.parse_args(argv)
    bdir = Path(a.dir) if a.dir else settings.lab().branch(a.branch)
    c = BranchClient(bdir, port=a.port, ocsp_url=a.ocsp_url,
                     max_tls=ssl.TLSVersion.TLSv1_2 if a.legacy_tls12 else None)
    warn = c.own_certificate_warning()
    if warn:
        print(f"WARNING: {warn}")
    if a.cmd == "upload":
        r = c.upload({"sample_id": a.sample_id, "patient_ref": a.patient_ref, "tests": a.tests.split(","),
                      "collected_at": dt.datetime.now(UTC).isoformat()})
        print(json.dumps(r, indent=2))
        sys.exit(0 if r["ok"] else 1)
    if a.cmd == "whoami":
        try:
            print(json.dumps(c.whoami(), indent=2))
        except UploadError as e:
            sys.exit(f"{e.message}\n  ({e.technical})")
    if a.cmd == "flush":
        print(json.dumps(c.flush(), indent=2))


if __name__ == "__main__":
    main()
