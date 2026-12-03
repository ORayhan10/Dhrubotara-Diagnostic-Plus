"""TLS configuration (CR5, CR6) and a TLS server that logs refused handshakes.

Agreed TLS policy (see design decision D-01):

* Patient portal: **TLS 1.3 only** (no legacy clients need it).
* Upload API: TLS 1.3, plus TLS 1.2 **only** with ECDHE + AEAD suites
  (forward secrecy + authenticated encryption) for the legacy instrument PC.
  TLS 1.0/1.1, CBC, RSA key exchange, 3DES/RC4/NULL are refused.
* Mutual TLS on the upload API: a client certificate chaining to the lab root,
  with id-kp-clientAuth, is *required* (OpenSSL enforces chain, validity and
  purpose during the handshake; revocation and branch mapping are checked by
  the application right after it).
* Compression and renegotiation disabled; full chain served.
"""
from __future__ import annotations

import socket
import ssl
from pathlib import Path

from werkzeug.serving import ThreadedWSGIServer, WSGIRequestHandler

from . import logutil

TLS12_AEAD_SUITES = ":".join([
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-ECDSA-AES128-GCM-SHA256",
])


def _harden(ctx: ssl.SSLContext) -> None:
    ctx.options |= ssl.OP_NO_COMPRESSION | ssl.OP_CIPHER_SERVER_PREFERENCE | getattr(ssl, "OP_NO_RENEGOTIATION", 0)
    ctx.options |= ssl.OP_SINGLE_ECDH_USE


def portal_context(fullchain: Path, key: Path, password: bytes) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    _harden(ctx)
    ctx.load_cert_chain(fullchain, key, password=password)
    return ctx


def upload_context(fullchain: Path, key: Path, password: bytes, trust_roots: list[Path]) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_ciphers(TLS12_AEAD_SUITES)   # affects TLS 1.2 only; TLS 1.3 suites are all AEAD
    _harden(ctx)
    ctx.load_cert_chain(fullchain, key, password=password)
    ctx.verify_mode = ssl.CERT_REQUIRED
    for p in trust_roots:
        ctx.load_verify_locations(cafile=str(p))
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    return ctx


def client_context(cafile: Path, *, client_cert: Path | None = None, client_key: Path | None = None,
                   password: bytes | None = None, min_version=ssl.TLSVersion.TLSv1_2) -> ssl.SSLContext:
    """Context for lab clients (branch PCs, the simulated patient device)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # hostname check + CERT_REQUIRED by default
    ctx.minimum_version = min_version
    ctx.load_verify_locations(cafile=str(cafile))
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    if client_cert:
        ctx.load_cert_chain(client_cert, client_key, password=password)
    return ctx


def describe_ssl_error(e: Exception) -> str:
    if isinstance(e, ssl.SSLCertVerificationError):
        return f"certificate verify failed: {e.verify_message}"
    reason = getattr(e, "reason", None)
    lib_msg = str(e)
    if reason:
        mapping = {
            "PEER_DID_NOT_RETURN_A_CERTIFICATE": "client certificate missing",
            "UNSUPPORTED_PROTOCOL": "protocol version below policy (downgrade attempt refused)",
            "WRONG_VERSION_NUMBER": "unsupported protocol version / not TLS",
            "NO_SHARED_CIPHER": "no shared cipher suite (weak suite refused)",
            "NO_CIPHERS_AVAILABLE": "no shared cipher suite (weak suite refused)",
            "NO_SUITABLE_SIGNATURE_ALGORITHM": "no suitable signature algorithm",
            "TLSV1_ALERT_PROTOCOL_VERSION": "protocol version refused",
            "VERSION_TOO_LOW": "protocol version below policy (downgrade attempt refused)",
        }
        if reason == "CERTIFICATE_VERIFY_FAILED":
            vm = getattr(e, "verify_message", None)
            return f"client certificate verify failed: {vm or lib_msg}"
        return mapping.get(reason, f"{reason}: {lib_msg}")
    return lib_msg


class TLSRequestHandler(WSGIRequestHandler):
    def make_environ(self):
        env = super().make_environ()
        try:
            env["SSL_PROTOCOL"] = self.connection.version()
            env["SSL_CIPHER"] = self.connection.cipher()[0]
        except (AttributeError, ValueError):
            pass
        return env

    def log_request(self, *a, **kw):  # keep console readable
        pass


class LoggingTLSServer(ThreadedWSGIServer):
    """Threaded WSGI server that performs the TLS handshake itself so that every
    refused handshake (missing/untrusted/expired/wrong-profile certificate,
    downgrade attempt, weak suite) is logged with its reason."""

    def __init__(self, host, port, app, ctx: ssl.SSLContext, log_stream: str, service: str):
        super().__init__(host, port, app, handler=TLSRequestHandler)
        self.ssl_context = ctx          # tells werkzeug the scheme is https
        self.tls_ctx = ctx
        self.log_stream = log_stream
        self.service = service

    def process_request_thread(self, request, client_address):
        request.settimeout(10)
        try:
            tls = self.tls_ctx.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError) as e:
            logutil.log(self.log_stream, "tls-handshake-refused", service=self.service,
                        peer=f"{client_address[0]}:{client_address[1]}", reason=describe_ssl_error(e),
                        ssl_reason=getattr(e, "reason", None))
            # Graceful close: let the TLS alert reach the client instead of an RST
            # (Windows resets connections closed with unread data, losing the alert).
            try:
                request.shutdown(socket.SHUT_WR)
                request.settimeout(1)
                while request.recv(4096):
                    pass
            except OSError:
                pass
            try:
                request.close()
            except OSError:
                pass
            return
        tls.settimeout(30)
        super().process_request_thread(tls, client_address)

    def shutdown_request(self, request):
        try:
            request.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        request.close()


def serve(app, host: str, port: int, ctx: ssl.SSLContext, log_stream: str, service: str) -> LoggingTLSServer:
    return LoggingTLSServer(host, port, app, ctx, log_stream, service)
