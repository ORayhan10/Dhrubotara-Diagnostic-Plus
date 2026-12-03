"""Lab-wide settings: directory layout, host names, ports and passphrase sources.

Everything is computed at call time from environment variables so that the test
suite (and a second lab copy) can point the whole system at another directory or
other ports without code changes.

Environment variables
---------------------
DHRU_LAB_DIR        lab data directory (default: <project>/lab)
DHRU_ROOT_PASS      passphrase protecting the offline root-CA key
DHRU_CA_PASS        passphrase protecting the online issuing-CA key
DHRU_KEY_PASS       passphrase protecting host keys (servers, branches, signers)
DHRU_PORT_*         port overrides (PORTAL, REDIRECT, UPLOAD, OCSP)
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent

DOMAIN = "dhrubotara.test"
PORTAL_HOST = f"portal.{DOMAIN}"
UPLOAD_HOST = f"upload.{DOMAIN}"
OCSP_HOST = f"ocsp.{DOMAIN}"
CRL_HOST = f"crl.{DOMAIN}"
LAB_IP = "127.0.0.1"

DEFAULT_PORTS = {"PORTAL": 8443, "REDIRECT": 8080, "UPLOAD": 9443, "OCSP": 8888}


def port(name: str) -> int:
    return int(os.environ.get(f"DHRU_PORT_{name}", DEFAULT_PORTS[name]))


def passphrase(kind: str) -> bytes:
    """Return a passphrase from the environment. kind: ROOT | CA | KEY."""
    var = f"DHRU_{kind}_PASS"
    val = os.environ.get(var)
    if not val:
        secrets_file = lab().root / ".lab-secrets.json"
        if secrets_file.exists():
            import json

            val = json.loads(secrets_file.read_text()).get(var)
    if not val:
        import getpass

        val = getpass.getpass(f"{var} (passphrase for {kind.lower()} key): ")
    if len(val) < 12:
        raise ValueError(f"{var} must be at least 12 characters")
    return val.encode()


def new_lab_secrets() -> Path:
    """Create random lab passphrases in <lab>/.lab-secrets.json (git-ignored).

    Lab convenience only: in production each passphrase belongs to a different
    person / a TPM-sealed secret, never to a file next to the keys.
    """
    import json
    import secrets

    path = lab().root / ".lab-secrets.json"
    if path.exists():
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({f"DHRU_{k}_PASS": secrets.token_urlsafe(24) for k in ("ROOT", "CA", "KEY")}, indent=2))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


@dataclass(frozen=True)
class Lab:
    root: Path

    # --- "machines" -------------------------------------------------------
    @property
    def root_ca(self) -> Path:  # offline root CA (kept "switched off")
        return self.root / "root-ca"

    @property
    def issuing_ca(self) -> Path:  # online issuing CA + RA + OCSP
        return self.root / "issuing-ca"

    @property
    def public(self) -> Path:  # published repository: root cert, chain, CRLs
        return self.root / "public"

    @property
    def head_office(self) -> Path:  # portal + upload API server
        return self.root / "hosts" / "head-office"

    def branch(self, name: str) -> Path:  # branch client PCs
        return self.root / "hosts" / name

    def signer(self, name: str) -> Path:  # pathologist signing workstations
        return self.root / "hosts" / "pathologists" / name

    @property
    def logs(self) -> Path:
        return self.root / "logs"

    @property
    def ca_db(self) -> Path:
        return self.issuing_ca / "ca.db"

    @property
    def translog(self) -> Path:
        return self.issuing_ca / "transparency.jsonl"

    def ensure(self) -> "Lab":
        for p in (self.root_ca, self.issuing_ca, self.public, self.head_office, self.logs):
            p.mkdir(parents=True, exist_ok=True)
        return self


def lab() -> Lab:
    return Lab(Path(os.environ.get("DHRU_LAB_DIR", PROJECT_DIR / "lab")).resolve())


def ocsp_url() -> str:
    return f"http://{OCSP_HOST}:{port('OCSP')}/ocsp"


def crl_url() -> str:
    return f"http://{CRL_HOST}:{port('OCSP')}/crl/issuing.crl"


def ca_issuers_url() -> str:
    return f"http://{CRL_HOST}:{port('OCSP')}/certs/issuing.cert.pem"


def resolve_lab_url(url: str) -> str:
    """Map *.dhrubotara.test to the lab IP when no hosts-file entry exists.

    The lab normally relies on hosts-file entries (see scripts/hosts.txt). When
    those are absent (e.g. CI or a fresh machine) we rewrite the host to
    127.0.0.1 so that the same certificate URLs still work.
    """
    import socket
    from urllib.parse import urlsplit, urlunsplit

    parts = urlsplit(url)
    host = parts.hostname or ""
    if host.endswith("." + DOMAIN):
        try:
            socket.gethostbyname(host)
        except OSError:
            netloc = LAB_IP + (f":{parts.port}" if parts.port else "")
            return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    return url
