"""Two-tier certificate authority: offline root + online issuing CA.

The *root* key lives only in ``lab/root-ca`` (the "switched-off VM"). It is
used for exactly three operations -- create the root, sign the issuing CA,
sign the root CRL -- and every use is appended to ``root-ca/root_usage.log``.

The *issuing* CA signs end-entity certificates, CRLs and the OCSP responder
certificate. It never signs anything the certificate policy (``policy.py``)
does not allow unless an operator invokes the audited break-glass path, which
the EX4 transparency monitor then flags.
"""
from __future__ import annotations

import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

from . import keystore, logutil, policy, settings, store, translog

UTC = dt.timezone.utc


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def _ca_name(cn: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "BD"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Dhrubotara Diagnostics Ltd (fictional lab)"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def _root_used(action: str) -> None:
    lab = settings.lab()
    with open(lab.root_ca / "root_usage.log", "a", encoding="utf-8") as fh:
        fh.write(f"{logutil.now_iso()}\t{action}\n")
    logutil.log("ca_audit", "root-key-used", action=action)


# --------------------------------------------------------------------- root
def init_root() -> x509.Certificate:
    lab = settings.lab().ensure()
    if (lab.root_ca / "root.cert.pem").exists():
        raise FileExistsError("root CA already exists")
    key = keystore.generate("ec-p384")
    keystore.save_key(key, lab.root_ca / "root.key.pem", settings.passphrase("ROOT"))
    name = _ca_name("Dhrubotara Lab Root CA R1")
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=policy.ROOT_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(ski, critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), critical=False)
        .sign(key, hashes.SHA384())
    )
    keystore.save_cert(cert, lab.root_ca / "root.cert.pem")
    keystore.save_cert(cert, lab.public / "root.cert.pem")
    _root_used("create root CA " + format(cert.serial_number, "x"))
    return cert


def _load_root():
    lab = settings.lab()
    return (keystore.load_key(lab.root_ca / "root.key.pem", settings.passphrase("ROOT")),
            keystore.load_cert(lab.root_ca / "root.cert.pem"))


def root_cert() -> x509.Certificate:
    return keystore.load_cert(settings.lab().public / "root.cert.pem")


def sign_root_crl() -> x509.CertificateRevocationList:
    """Root CRL (revokes the issuing CA if it is ever compromised)."""
    lab = settings.lab()
    key, cert = _load_root()
    revoked = []
    rev_file = lab.root_ca / "revoked_cas.txt"
    if rev_file.exists():
        for line in rev_file.read_text().split():
            revoked.append(
                x509.RevokedCertificateBuilder().serial_number(int(line, 16))
                .revocation_date(_now()).add_extension(x509.CRLReason(x509.ReasonFlags.ca_compromise), False).build())
    number = store.next_counter("root_crl_number")
    b = (x509.CertificateRevocationListBuilder().issuer_name(cert.subject)
         .last_update(_now()).next_update(_now() + dt.timedelta(days=policy.ROOT_CRL_VALIDITY_DAYS))
         .add_extension(x509.CRLNumber(number), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False))
    for r in revoked:
        b = b.add_revoked_certificate(r)
    crl = b.sign(key, hashes.SHA384())
    (lab.public / "root.crl").write_bytes(crl.public_bytes(serialization.Encoding.DER))
    _root_used(f"sign root CRL #{number}")
    return crl


# ------------------------------------------------------------------ issuing
def init_issuing() -> x509.Certificate:
    """Create the issuing-CA key on the issuing machine, then have the root sign it."""
    lab = settings.lab().ensure()
    if (lab.issuing_ca / "issuing.cert.pem").exists():
        raise FileExistsError("issuing CA already exists")
    key = keystore.generate("ec-p384")
    keystore.save_key(key, lab.issuing_ca / "issuing.key.pem", settings.passphrase("CA"))
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(_ca_name("Dhrubotara Lab Issuing CA 1"))
           .sign(key, hashes.SHA384()))
    (lab.issuing_ca / "issuing.csr.pem").write_bytes(csr.public_bytes(serialization.Encoding.PEM))

    # ---- the following runs on the offline root machine ----
    root_key, root = _load_root()
    now = _now()
    port = settings.port("OCSP")
    cert = (
        x509.CertificateBuilder()
        .subject_name(csr.subject).issuer_name(root.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=policy.ISSUING_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
        # Name constraints: even a compromised/misused issuing CA cannot mint a
        # certificate for a name outside the lab domain that clients accept.
        .add_extension(x509.NameConstraints(
            permitted_subtrees=[x509.DNSName(settings.DOMAIN), x509.RFC822Name(settings.DOMAIN)],
            excluded_subtrees=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
            [x509.UniformResourceIdentifier(f"http://{settings.CRL_HOST}:{port}/crl/root.crl")], None, None, None)]),
            critical=False)
        .add_extension(x509.CertificatePolicies([
            x509.PolicyInformation(policy.OID_CP_TLS_SERVER, None),
            x509.PolicyInformation(policy.OID_CP_BRANCH_CLIENT, None),
            x509.PolicyInformation(policy.OID_CP_DOC_SIGNING, None),
            x509.PolicyInformation(policy.OID_CP_INFRA, None)]), critical=False)
        .sign(root_key, hashes.SHA384())
    )
    _root_used("sign issuing CA " + format(cert.serial_number, "x"))
    # ---- back on the issuing machine ----
    keystore.save_cert(cert, lab.issuing_ca / "issuing.cert.pem")
    keystore.save_cert(cert, lab.public / "issuing.cert.pem")
    keystore.save_cert(cert, lab.public / "chain.pem", chain=[root])
    sign_root_crl()
    return cert


def issuing_cert() -> x509.Certificate:
    return keystore.load_cert(settings.lab().issuing_ca / "issuing.cert.pem")


def _load_issuing():
    lab = settings.lab()
    return (keystore.load_key(lab.issuing_ca / "issuing.key.pem", settings.passphrase("CA")), issuing_cert())


# ------------------------------------------------------------------ signing
def name_from_csr(csr: x509.CertificateSigningRequest, san_type: str) -> str:
    if san_type == "email":
        try:
            san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            vals = san.get_values_for_type(x509.RFC822Name)
            if vals:
                return vals[0]
        except x509.ExtensionNotFound:
            pass
    cn = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return cn[0].value if cn else ""


def sign(csr: x509.CertificateSigningRequest, profile_name: str, *, request_id: int | None = None,
         approvals: list | None = None, requester: str | None = None, break_glass: bool = False,
         validity_days: int | None = None, not_before: dt.datetime | None = None) -> x509.Certificate:
    """Issue a certificate. Callers other than ``ra.execute`` must use break_glass=True."""
    if not csr.is_signature_valid:
        raise policy.PolicyError("CSR signature invalid (proof of possession failed)")
    prof = policy.PROFILES.get(profile_name)
    if prof is None:
        raise policy.PolicyError(f"unknown profile {profile_name!r}")
    name = name_from_csr(csr, prof.san_type)
    if not break_glass:
        policy.check_request(profile_name, name, csr.public_key())
        if validity_days is not None or not_before is not None:
            raise policy.PolicyError("validity overrides are only possible via break-glass")
    key, issuer = _load_issuing()
    nb = not_before or (_now() - dt.timedelta(minutes=5))
    na = nb + dt.timedelta(days=validity_days if validity_days is not None else prof.validity_days)
    port = settings.port("OCSP")
    eku_critical = profile_name == "tsa"
    b = (
        x509.CertificateBuilder()
        .subject_name(csr.subject).issuer_name(issuer.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb).not_valid_after(na)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=prof.digital_signature, content_commitment=prof.content_commitment,
            key_encipherment=prof.key_encipherment, data_encipherment=False, key_agreement=False,
            key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage(list(prof.eku)), critical=eku_critical)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
        .add_extension(x509.CertificatePolicies([x509.PolicyInformation(prof.policy_oid, None)]), critical=False)
    )
    if prof.san_type == "dns":
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
    elif prof.san_type == "email":
        b = b.add_extension(x509.SubjectAlternativeName([x509.RFC822Name(name)]), critical=False)
    if prof.ocsp_nocheck:
        b = b.add_extension(x509.OCSPNoCheck(), critical=False)
    else:
        b = b.add_extension(x509.AuthorityInformationAccess([
            x509.AccessDescription(AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(settings.ocsp_url())),
            x509.AccessDescription(AuthorityInformationAccessOID.CA_ISSUERS,
                                   x509.UniformResourceIdentifier(settings.ca_issuers_url()))]), critical=False)
        b = b.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
            [x509.UniformResourceIdentifier(f"http://{settings.CRL_HOST}:{port}/crl/issuing.crl")],
            None, None, None)]), critical=False)
    cert = b.sign(key, hashes.SHA256())

    # Log first (CT-style), then record, then release.
    translog.log_issuance(cert, profile_name, request_id, approvals or [], requester, break_glass)
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    with store.connect() as con:
        con.execute(
            "INSERT INTO certificates(serial,subject,name,profile,not_before,not_after,request_id,fingerprint,pem,"
            "issued_at,break_glass) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (format(cert.serial_number, "x"), cert.subject.rfc4514_string(), name, profile_name,
             cert.not_valid_before_utc.isoformat(), cert.not_valid_after_utc.isoformat(), request_id,
             keystore.fingerprint(cert), pem, logutil.now_iso(), int(break_glass)))
    logutil.log("ca_audit", "issued", serial=format(cert.serial_number, "x"), profile=profile_name, name=name,
                request_id=request_id, break_glass=break_glass)
    if break_glass:
        logutil.alert("issuing-ca", "HIGH", f"break-glass issuance for {name!r} ({profile_name})",
                      serial=format(cert.serial_number, "x"))
    return cert


REASONS = {r.name: r for r in x509.ReasonFlags}


def revoke(serial_hex: str, reason: str = "unspecified", *, actor: str = "?", request_id: int | None = None) -> None:
    serial_hex = serial_hex.lower()
    row = store.cert_row(serial_hex)
    if row is None:
        raise KeyError(f"unknown serial {serial_hex}")
    if row["status"] == "revoked":
        return
    if reason not in REASONS:
        raise ValueError(f"reason must be one of {sorted(REASONS)}")
    when = logutil.now_iso()
    with store.connect() as con:
        con.execute("UPDATE certificates SET status='revoked', revoked_at=?, revocation_reason=? WHERE serial=?",
                    (when, reason, serial_hex))
    translog.append("revoked", serial=serial_hex, reason=reason, actor=actor, request_id=request_id)
    logutil.log("ca_audit", "revoked", serial=serial_hex, reason=reason, actor=actor, request_id=request_id)
    generate_crl()


def generate_crl() -> x509.CertificateRevocationList:
    lab = settings.lab()
    key, issuer = _load_issuing()
    number = store.next_counter("crl_number")
    now = _now()
    b = (x509.CertificateRevocationListBuilder().issuer_name(issuer.subject)
         .last_update(now).next_update(now + dt.timedelta(hours=policy.ISSUING_CRL_VALIDITY_HOURS))
         .add_extension(x509.CRLNumber(number), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False))
    for row in store.all_certs():
        if row["status"] != "revoked":
            continue
        rb = (x509.RevokedCertificateBuilder().serial_number(int(row["serial"], 16))
              .revocation_date(dt.datetime.fromisoformat(row["revoked_at"])))
        if row["revocation_reason"] not in (None, "unspecified"):
            rb = rb.add_extension(x509.CRLReason(REASONS[row["revocation_reason"]]), False)
        b = b.add_revoked_certificate(rb.build())
    crl = b.sign(key, hashes.SHA384())
    (lab.public / "crl").mkdir(parents=True, exist_ok=True)
    (lab.public / "crl" / "issuing.crl").write_bytes(crl.public_bytes(serialization.Encoding.DER))
    (lab.public / "crl" / "issuing.crl.pem").write_bytes(crl.public_bytes(serialization.Encoding.PEM))
    logutil.log("ca_audit", "crl-published", number=number, next_update=crl.next_update_utc.isoformat())
    return crl


# --------------------------------------------------------- infrastructure
def issue_infra(profile_name: str, common_name: str) -> x509.Certificate:
    """Issue an OCSP-responder or TSA certificate on the issuing machine."""
    lab = settings.lab()
    prof = policy.PROFILES[profile_name]
    assert not prof.requestable
    key = keystore.generate(prof.key_types[0])
    keystore.save_key(key, lab.issuing_ca / f"{profile_name}.key.pem", settings.passphrase("CA"))
    csr = keystore.make_csr(key, common_name, san_type="none")
    policy.check_request(profile_name, common_name, key.public_key())
    # Infrastructure certificates are issued by the CA operator under the
    # policy's infrastructure clause (no RA request) and are still logged.
    cert = sign(csr, profile_name, requester="ca-system", approvals=[{"by": "ca-system"}])
    keystore.save_cert(cert, lab.issuing_ca / f"{profile_name}.cert.pem")
    return cert


# --------------------------------------------------------------------- OCSP
_RESPONDER_CACHE: dict = {}


def _responder_material():
    """Unlock the responder key once per process (scrypt is deliberately slow)."""
    lab = settings.lab()
    cert_path = lab.issuing_ca / "ocsp-responder.cert.pem"
    k = (str(cert_path), cert_path.stat().st_mtime)
    if _RESPONDER_CACHE.get("k") != k:
        _RESPONDER_CACHE.update(k=k, v=(issuing_cert(), keystore.load_cert(cert_path),
                                        keystore.load_key(lab.issuing_ca / "ocsp-responder.key.pem",
                                                          settings.passphrase("CA"))))
    return _RESPONDER_CACHE["v"]


def ocsp_respond(request_der: bytes) -> bytes:
    """Build a signed OCSP response from the live CA database."""
    try:
        req = ocsp.load_der_ocsp_request(request_der)
    except Exception:
        return ocsp.OCSPResponseBuilder.build_unsuccessful(ocsp.OCSPResponseStatus.MALFORMED_REQUEST).public_bytes(
            serialization.Encoding.DER)
    issuer, responder_cert, responder_key = _responder_material()
    # Only answer for our own issuing CA (hash of the issuer key BIT STRING, RFC 6960 4.1.1)
    pub = issuer.public_key()
    key_bits = (pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
                if isinstance(pub, ec.EllipticCurvePublicKey)
                else pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1))
    h = hashes.Hash(req.hash_algorithm)
    h.update(key_bits)
    if req.issuer_key_hash != h.finalize():
        return ocsp.OCSPResponseBuilder.build_unsuccessful(ocsp.OCSPResponseStatus.UNAUTHORIZED).public_bytes(
            serialization.Encoding.DER)
    row = store.cert_row(format(req.serial_number, "x"))
    now = _now()
    if row is None:
        status, rev_time, rev_reason = ocsp.OCSPCertStatus.UNKNOWN, None, None
        cert_for_builder = None
    else:
        cert_for_builder = x509.load_pem_x509_certificate(row["pem"].encode())
        if row["status"] == "revoked":
            status = ocsp.OCSPCertStatus.REVOKED
            rev_time = dt.datetime.fromisoformat(row["revoked_at"])
            rr = row["revocation_reason"]
            rev_reason = REASONS[rr] if rr and rr != "unspecified" else None
        else:
            status, rev_time, rev_reason = ocsp.OCSPCertStatus.GOOD, None, None
    builder = ocsp.OCSPResponseBuilder()
    if cert_for_builder is not None:
        builder = builder.add_response(
            cert=cert_for_builder, issuer=issuer, algorithm=hashes.SHA1() if isinstance(req.hash_algorithm, hashes.SHA1) else hashes.SHA256(),
            cert_status=status, this_update=now - dt.timedelta(minutes=1),
            next_update=now + dt.timedelta(hours=policy.OCSP_RESPONSE_VALIDITY_HOURS),
            revocation_time=rev_time, revocation_reason=rev_reason)
    else:
        builder = builder.add_response_by_hash(
            issuer_name_hash=req.issuer_name_hash, issuer_key_hash=req.issuer_key_hash,
            serial_number=req.serial_number, algorithm=req.hash_algorithm, cert_status=status,
            this_update=now - dt.timedelta(minutes=1),
            next_update=now + dt.timedelta(hours=policy.OCSP_RESPONSE_VALIDITY_HOURS),
            revocation_time=None, revocation_reason=None)
    builder = builder.responder_id(ocsp.OCSPResponderEncoding.HASH, responder_cert).certificates([responder_cert])
    for ext in req.extensions:
        if isinstance(ext.value, x509.OCSPNonce):
            builder = builder.add_extension(ext.value, critical=False)
    algo = hashes.SHA256() if isinstance(responder_key, ec.EllipticCurvePrivateKey) else hashes.SHA256()
    return builder.sign(responder_key, algo).public_bytes(serialization.Encoding.DER)
