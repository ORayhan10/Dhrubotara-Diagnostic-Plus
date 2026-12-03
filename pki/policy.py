"""Certificate policy as code.

The written certificate policy (docs/certificate_policy.md, to be drafted) and
this module must agree: the CA refuses anything this module does not allow.

Three end-entity profiles are defined by the policy (TLS server, branch client,
document signing). Two further *infrastructure* profiles (OCSP responder and the
lab time-stamping authority) are used only by the CA itself and are never
issued on request.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, ObjectIdentifier

from . import settings

# Private OID arc derived from a random UUID (ITU-T X.667, "2.25.<uuid>"): no
# registration needed and no collision with any real organisation's arc.
POLICY_ARC = "2.25.108878721444605542168467999522016372481"
OID_CP_TLS_SERVER = ObjectIdentifier(POLICY_ARC + ".1.1")
OID_CP_BRANCH_CLIENT = ObjectIdentifier(POLICY_ARC + ".1.2")
OID_CP_DOC_SIGNING = ObjectIdentifier(POLICY_ARC + ".1.3")
OID_CP_INFRA = ObjectIdentifier(POLICY_ARC + ".1.9")

# RFC 9336 id-kp-documentSigning
OID_EKU_DOCUMENT_SIGNING = ObjectIdentifier("1.3.6.1.5.5.7.3.36")

# --- CA certificates --------------------------------------------------------
ROOT_VALIDITY_DAYS = 3650          # 10 years, offline, P-384
ISSUING_VALIDITY_DAYS = 1825       # 5 years, online, P-384
ROOT_CRL_VALIDITY_DAYS = 180       # root is powered on twice a year to re-sign
ISSUING_CRL_VALIDITY_HOURS = 24    # CRL re-published at least daily
OCSP_RESPONSE_VALIDITY_HOURS = 4   # bounds the fail-open window (decision D-02)
SERVER_OCSP_CACHE_SECONDS = 30     # upload API re-checks a client certificate at least this often
REVOCATION_SLA_SECONDS = 60        # stated: a revoked branch certificate is refused within 60 s


@dataclass(frozen=True)
class Profile:
    name: str
    description: str
    validity_days: int
    key_types: tuple[str, ...]           # allowed CSR key types
    eku: tuple[ObjectIdentifier, ...]
    digital_signature: bool = True
    content_commitment: bool = False     # a.k.a. non-repudiation
    key_encipherment: bool = False
    policy_oid: ObjectIdentifier = OID_CP_INFRA
    name_pattern: str = r"^$"            # regex for CN / SAN dNSName
    san_type: str = "dns"                # dns | email | none
    approvals_required: int = 1          # distinct approvers, none = requester
    requestable: bool = True             # False => CA-internal only
    ocsp_nocheck: bool = False
    extra: dict = field(default_factory=dict)


D = re.escape(settings.DOMAIN)

PROFILES: dict[str, Profile] = {
    "tls-server": Profile(
        name="tls-server",
        description="Head-office web services (portal, upload API).",
        validity_days=90,
        key_types=("ec-p256", "ec-p384"),
        eku=(ExtendedKeyUsageOID.SERVER_AUTH,),
        policy_oid=OID_CP_TLS_SERVER,
        name_pattern=rf"^[a-z0-9-]+\.{D}$",
        san_type="dns",
        approvals_required=1,
    ),
    "branch-client": Profile(
        name="branch-client",
        description="One certificate per branch collection PC (mutual TLS).",
        validity_days=180,
        key_types=("ec-p256",),
        eku=(ExtendedKeyUsageOID.CLIENT_AUTH,),
        policy_oid=OID_CP_BRANCH_CLIENT,
        name_pattern=rf"^branch-[0-9]{{2}}\.{D}$",
        san_type="dns",
        approvals_required=1,
    ),
    "doc-signing": Profile(
        name="doc-signing",
        description="Per-pathologist report-signing certificate.",
        validity_days=365,
        key_types=("rsa-3072", "rsa-4096"),
        eku=(OID_EKU_DOCUMENT_SIGNING,),
        digital_signature=True,
        content_commitment=True,
        policy_oid=OID_CP_DOC_SIGNING,
        name_pattern=rf"^[a-z0-9.-]+@{D}$",
        san_type="email",
        approvals_required=2,  # dual control: lab manager + IT
    ),
    # --- infrastructure (CA-internal) ------------------------------------
    "ocsp-responder": Profile(
        name="ocsp-responder",
        description="Delegated OCSP response signer.",
        validity_days=30,
        key_types=("ec-p256",),
        eku=(ExtendedKeyUsageOID.OCSP_SIGNING,),
        name_pattern=rf"^ocsp\.{D}$",
        san_type="none",
        approvals_required=0,
        requestable=False,
        ocsp_nocheck=True,
    ),
    "tsa": Profile(
        name="tsa",
        description="Lab RFC 3161 time-stamping authority (pyHanko's lab TSA is RSA-only).",
        validity_days=365,
        key_types=("rsa-3072",),
        eku=(ExtendedKeyUsageOID.TIME_STAMPING,),
        name_pattern=rf"^tsa\.{D}$",
        san_type="none",
        approvals_required=0,
        requestable=False,
    ),
}


class PolicyError(Exception):
    """Raised when a request or certificate is outside the certificate policy."""


def key_type(public_key) -> str:
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return {"secp256r1": "ec-p256", "secp384r1": "ec-p384"}.get(public_key.curve.name, "ec-other")
    if isinstance(public_key, rsa.RSAPublicKey):
        return f"rsa-{public_key.key_size}"
    return type(public_key).__name__


def check_request(profile_name: str, name: str, public_key) -> Profile:
    """Validate (profile, name, key) against the policy; return the profile."""
    prof = PROFILES.get(profile_name)
    if prof is None:
        raise PolicyError(f"unknown profile {profile_name!r}")
    if not re.fullmatch(prof.name_pattern, name or ""):
        raise PolicyError(f"name {name!r} not allowed for profile {profile_name} (pattern {prof.name_pattern})")
    kt = key_type(public_key)
    if kt not in prof.key_types:
        raise PolicyError(f"key type {kt} not allowed for profile {profile_name} (allowed {prof.key_types})")
    return prof


def check_certificate(cert: x509.Certificate) -> list[str]:
    """Return policy violations for an already-issued certificate (EX4 monitor)."""
    problems: list[str] = []
    try:
        pols = cert.extensions.get_extension_for_class(x509.CertificatePolicies).value
        oids = {p.policy_identifier for p in pols}
    except x509.ExtensionNotFound:
        return ["no certificate-policies extension"]
    prof = next((p for p in PROFILES.values() if p.policy_oid in oids and p.policy_oid != OID_CP_INFRA), None)
    if prof is None:
        try:
            eku = set(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
        except x509.ExtensionNotFound:
            eku = set()
        prof = next((p for p in PROFILES.values() if not p.requestable and set(p.eku) == eku), None)
    if prof is None:
        return ["policy OID does not match any profile"]
    cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    name = cn[0].value if cn else ""
    if prof.san_type == "email":
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            name = (san.get_values_for_type(x509.RFC822Name) or [""])[0]
        except x509.ExtensionNotFound:
            name = ""
    if not re.fullmatch(prof.name_pattern, name or ""):
        problems.append(f"name {name!r} outside policy for {prof.name}")
    if prof.san_type == "dns":
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            for dns in san.get_values_for_type(x509.DNSName):
                if not re.fullmatch(prof.name_pattern, dns):
                    problems.append(f"SAN {dns!r} outside policy for {prof.name}")
        except x509.ExtensionNotFound:
            problems.append("missing subjectAltName")
    life = (cert.not_valid_after_utc - cert.not_valid_before_utc).days
    if life > prof.validity_days + 1:
        problems.append(f"validity {life} d exceeds {prof.validity_days} d for {prof.name}")
    if cert.not_valid_after_utc <= cert.not_valid_before_utc:
        problems.append("notAfter <= notBefore")
    try:
        eku = tuple(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
        if set(eku) != set(prof.eku):
            problems.append(f"EKU {[e.dotted_string for e in eku]} does not match profile {prof.name}")
    except x509.ExtensionNotFound:
        problems.append("missing extendedKeyUsage")
    if key_type(cert.public_key()) not in prof.key_types:
        problems.append(f"key type {key_type(cert.public_key())} not allowed for {prof.name}")
    return problems


def profile_of(cert: x509.Certificate) -> str | None:
    try:
        pols = cert.extensions.get_extension_for_class(x509.CertificatePolicies).value
    except x509.ExtensionNotFound:
        return None
    oids = {p.policy_identifier for p in pols}
    for p in PROFILES.values():
        if p.policy_oid in oids and p.policy_oid != OID_CP_INFRA:
            return p.name
    return None
