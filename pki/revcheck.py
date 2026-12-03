"""Revocation checking (CR7): OCSP with response caching and CRL fallback.

Decision D-02 (fail-open vs fail-closed) is implemented here and is the same
for every relying party, only the cache times differ:

1. A fresh OCSP answer (live, or cached for at most ``max_cache_age`` seconds)
   is authoritative: ``revoked`` is always rejected.
2. If the responder cannot be reached, a previously obtained *signed* OCSP
   response is still accepted until its own ``nextUpdate`` (at most
   ``policy.OCSP_RESPONSE_VALIDITY_HOURS`` = 4 h). This is the bounded
   "fail-open" window: a certificate revoked during an outage may be accepted
   for at most 4 h.
3. Otherwise a CRL that is signed by the issuing CA and not past its
   ``nextUpdate`` is used.
4. If nothing valid is available the result is ``unavailable`` and callers
   **fail closed** (the branch client queues the upload and retries; nothing is
   lost, it is only delayed).
"""
from __future__ import annotations

import datetime as dt
import json
import threading
from dataclasses import asdict, dataclass
from pathlib import Path

import requests
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID

from . import settings

UTC = dt.timezone.utc
CLOCK_SKEW = dt.timedelta(minutes=5)


@dataclass
class RevResult:
    status: str          # good | revoked | unknown | unavailable
    source: str          # ocsp | ocsp-cache | ocsp-stale-cache | crl | none
    detail: str = ""
    next_update: str | None = None
    revoked_at: str | None = None
    reason: str | None = None

    def to_dict(self):
        return asdict(self)


def _now():
    return dt.datetime.now(UTC)


def build_request(cert: x509.Certificate, issuer: x509.Certificate) -> bytes:
    return (ocsp.OCSPRequestBuilder().add_certificate(cert, issuer, hashes.SHA256())
            .build().public_bytes(serialization.Encoding.DER))


def _verify_sig(signer: x509.Certificate, signature: bytes, data: bytes, algo) -> None:
    pub = signer.public_key()
    if isinstance(pub, ec.EllipticCurvePublicKey):
        pub.verify(signature, data, ec.ECDSA(algo))
    elif isinstance(pub, rsa.RSAPublicKey):
        pub.verify(signature, data, padding.PKCS1v15(), algo)
    else:
        raise InvalidSignature("unsupported key")


def parse_ocsp_response(data: bytes, cert: x509.Certificate, issuer: x509.Certificate) -> RevResult:
    """Validate a DER OCSP response for ``cert``; raise ValueError if untrustworthy."""
    resp = ocsp.load_der_ocsp_response(data)
    if resp.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        raise ValueError(f"OCSP responder status {resp.response_status.name}")
    issuer_key_hash = x509.SubjectKeyIdentifier.from_public_key(issuer.public_key()).digest
    if resp.responder_key_hash == issuer_key_hash or resp.responder_name == issuer.subject:
        signer = issuer
    else:
        signer = None
        for c in resp.certificates:
            kh = x509.SubjectKeyIdentifier.from_public_key(c.public_key()).digest
            if kh == resp.responder_key_hash or c.subject == resp.responder_name:
                signer = c
        if signer is None:
            raise ValueError("OCSP responder certificate not included")
        signer.verify_directly_issued_by(issuer)  # raises if not signed by our issuing CA
        eku = signer.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.OCSP_SIGNING not in eku:
            raise ValueError("OCSP responder certificate lacks id-kp-OCSPSigning")
        if not (signer.not_valid_before_utc <= _now() <= signer.not_valid_after_utc):
            raise ValueError("OCSP responder certificate expired")
    try:
        _verify_sig(signer, resp.signature, resp.tbs_response_bytes, resp.signature_hash_algorithm)
    except InvalidSignature as e:
        raise ValueError("OCSP response signature invalid") from e
    for single in resp.responses:
        if single.serial_number != cert.serial_number:
            continue
        now = _now()
        if single.this_update_utc > now + CLOCK_SKEW:
            raise ValueError("OCSP response thisUpdate in the future")
        nu = single.next_update_utc
        st = single.certificate_status
        if st == ocsp.OCSPCertStatus.REVOKED:
            return RevResult("revoked", "ocsp", "certificate revoked (OCSP)",
                             nu.isoformat() if nu else None, single.revocation_time_utc.isoformat(),
                             single.revocation_reason.name if single.revocation_reason else "unspecified")
        status = "good" if st == ocsp.OCSPCertStatus.GOOD else "unknown"
        return RevResult(status, "ocsp", f"OCSP status {status}", nu.isoformat() if nu else None)
    raise ValueError("OCSP response does not cover this certificate")


def check_crl(cert: x509.Certificate, issuer: x509.Certificate, crl_der: bytes) -> RevResult:
    try:
        crl = x509.load_der_x509_crl(crl_der)
    except ValueError:
        crl = x509.load_pem_x509_crl(crl_der)
    if crl.issuer != issuer.subject or not crl.is_signature_valid(issuer.public_key()):
        return RevResult("unavailable", "crl", "CRL signature/issuer invalid")
    if crl.next_update_utc is None or crl.next_update_utc < _now():
        return RevResult("unavailable", "crl", f"CRL stale (nextUpdate {crl.next_update_utc})")
    r = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
    if r is not None:
        reason = None
        try:
            reason = r.extensions.get_extension_for_class(x509.CRLReason).value.reason.name
        except x509.ExtensionNotFound:
            reason = "unspecified"
        return RevResult("revoked", "crl", "certificate revoked (CRL)", crl.next_update_utc.isoformat(),
                         r.revocation_date_utc.isoformat(), reason)
    return RevResult("good", "crl", "not on CRL", crl.next_update_utc.isoformat())


class RevocationChecker:
    """Thread-safe checker used by the upload API (server) and the branch client."""

    def __init__(self, issuer: x509.Certificate, *, ocsp_url: str | None = None,
                 crl_path: Path | None = None, crl_url: str | None = None,
                 max_cache_age: float = 60.0, timeout: float = 2.0, cache_file: Path | None = None):
        self.issuer = issuer
        self.ocsp_url = ocsp_url or settings.ocsp_url()
        self.crl_path = crl_path
        self.crl_url = crl_url
        self.max_cache_age = max_cache_age
        self.timeout = timeout
        self.cache_file = cache_file
        self._cache: dict[str, tuple[float, bytes]] = {}   # serial -> (fetched_at, der)
        self._lock = threading.Lock()
        if cache_file and cache_file.exists():
            raw = json.loads(cache_file.read_text())
            self._cache = {k: (v[0], bytes.fromhex(v[1])) for k, v in raw.items()}

    def _save(self):
        if self.cache_file:
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            self.cache_file.write_text(json.dumps({k: [v[0], v[1].hex()] for k, v in self._cache.items()}))

    def fetch_ocsp(self, cert: x509.Certificate) -> bytes:
        url = settings.resolve_lab_url(self.ocsp_url)
        r = requests.post(url, data=build_request(cert, self.issuer),
                          headers={"Content-Type": "application/ocsp-request"}, timeout=self.timeout)
        r.raise_for_status()
        return r.content

    def check(self, cert: x509.Certificate) -> RevResult:
        key = format(cert.serial_number, "x")
        now = _now().timestamp()
        with self._lock:
            cached = self._cache.get(key)
        if cached and now - cached[0] <= self.max_cache_age:
            try:
                res = parse_ocsp_response(cached[1], cert, self.issuer)
                res.source = "ocsp-cache"
                return res
            except ValueError:
                pass
        try:
            der = self.fetch_ocsp(cert)
            res = parse_ocsp_response(der, cert, self.issuer)
            with self._lock:
                self._cache[key] = (now, der)
                self._save()
            return res
        except (requests.RequestException, ValueError) as e:
            ocsp_error = f"{type(e).__name__}: {e}"
        # responder unavailable -> bounded fail-open on a still-valid signed response
        if cached:
            try:
                res = parse_ocsp_response(cached[1], cert, self.issuer)
                if res.next_update and dt.datetime.fromisoformat(res.next_update) > _now():
                    res.source = "ocsp-stale-cache"
                    res.detail = f"responder unreachable ({ocsp_error}); using signed response valid until {res.next_update}"
                    return res
            except ValueError:
                pass
        crl_der = None
        if self.crl_path and Path(self.crl_path).exists():
            crl_der = Path(self.crl_path).read_bytes()
        elif self.crl_url:
            try:
                crl_der = requests.get(settings.resolve_lab_url(self.crl_url), timeout=self.timeout).content
            except requests.RequestException:
                crl_der = None
        if crl_der:
            res = check_crl(cert, self.issuer, crl_der)
            if res.status != "unavailable":
                res.detail += f" (OCSP unavailable: {ocsp_error})"
                return res
            ocsp_error += f"; {res.detail}"
        return RevResult("unavailable", "none", f"no valid revocation information: {ocsp_error}")
