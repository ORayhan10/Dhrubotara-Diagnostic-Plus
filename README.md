# Dhrubotara Diagnostics — Lab PKI & Secure Communication (CSE487 Track 2)

A complete, working replica of a small **two-tier PKI** and the secure services that depend on it,
for the fictional Dhrubotara Diagnostics Ltd. Everything is free/open-source and runs on one
Windows/Linux/macOS machine with Python only (no Docker or VMs needed).

> Fictional organisation, `.test` names, synthetic data. Lab root certificate must **never** be
> installed in an everyday browser or OS trust store (spec §14.2).

## What is implemented

| Spec item | Where |
|---|---|
| CR4 Two-tier CA (offline root P-384 / online issuing CA, pathLen 0, name constraints), 3 profiles as code | `pki/ca.py`, `pki/policy.py` |
| CR5 TLS: portal TLS 1.3 only + HSTS + HTTP→HTTPS; upload API TLS 1.3 + TLS 1.2 ECDHE-AEAD for the legacy PC | `pki/tlsconf.py`, `services/portal.py` |
| CR6 Mutual TLS, one cert per branch PC, identity mapped from the certificate, refused handshakes logged | `services/upload_api.py`, `clients/branch_client.py` |
| CR7 CRL + OCSP responder, revocation workflow, expiry monitoring (30/14/7 d), fail-closed with bounded cache (D-02), branch outbox | `pki/revcheck.py`, `pki/expiry.py`, `services/repository.py` |
| CR8 PAdES-signed PDF reports (per-pathologist keys, RFC 3161 timestamp), web + CLI verification, 1-page guide | `pki/reports.py`, portal `/verify`, `/verify/guide` |
| CR9 Keys generated on the host that uses them, PKCS#8 + scrypt encryption, no export path, root-use log | `pki/keystore.py`, `root-ca/root_usage.log` |
| CR13 AI-impersonation controls: no action on request alone, separation of roles, out-of-band call-back, dual approval, key release impossible, alerts | `pki/ra.py` |
| **EX4** Issuance transparency log (hash-chained, append-only) + policy monitor with alerts | `pki/translog.py`, `pkictl monitor` |
| **EX6** Revocation under branch conditions: link simulator, client-OCSP vs OCSP-stapling measurements | `tools/linksim.py`, `tools/measure_revocation.py` |
| CR12 27 automated tests (TC-01 … TC-23) with evidence files + SHA-256 index | `tests/`, `evidence/` |
| Website (patient portal + public site): monochrome design, self-hosted Inter + Plus Jakarta Sans fonts, live security status bar, report-ID lookup with QR deep links, patient console with live signature status, 7-day share links, booking, contact form, strict CSP + CSRF | `services/portal.py`, `services/templates/`, `services/static/` |
| PKI & SOC page (`/trust`): CA hierarchy, certificate inventory, expiry warnings, mTLS/revocation stats, AI-impersonation audit, test matrix — read live from the lab | portal `/trust` |
| Tamper lab (`/tamper-lab`): three real forgery attacks on signed PDFs checked by the production verifier + in-browser SHA-256 playground | portal `/tamper-lab` |
| Evidence gallery (`/evidence`), doctor batch verifier (`/verify/batch`) | portal |
| IT console (localhost only, `/admin`): overview, certificates, alerts, RA queue, connection log, transparency monitor, bookings & messages, **pathologist signing studio** (sign a new report end to end), security docs CR1/CR2/CR3/CR10/CR11/A6 | portal `/admin`, `services/content.py` |

## Quick start

```powershell
python -m venv .venv
.venv\Scripts\activate            # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

python pkictl.py bootstrap        # builds root, issuing CA, all certificates, fixtures, signed reports
python run_lab.py                 # starts repository, portal, upload API, scheduler (Ctrl+C stops)
```

In a second terminal (same venv):

```powershell
python -m tools.demo                         # the 11-step recorded-demo walkthrough (spec 11.2)
python -m pytest -v                          # full validation suite in an isolated temporary lab
python -m tools.measure_revocation           # EX6 measurements -> evidence/EX6_measurements.md
python -m tools.tls_scan --port 8443 --sni portal.dhrubotara.test
python -m tools.tls_scan --port 9443 --sni upload.dhrubotara.test --client branch-01
python -m clients.branch_client --branch branch-01 upload --sample-id S-100
python -m clients.branch_client --branch branch-03 --legacy-tls12 upload --sample-id S-101
python -m tools.verify_report lab\hosts\head-office\reports\R-1001.pdf
python -m tools.export_cert_details          # sanitized certificate table -> evidence/certificates.md
python pkictl.py -h                          # operator commands (see docs/RUNBOOK.md)
```

### Using a browser (optional)

1. Add the lines from `scripts/hosts.txt` to `C:\Windows\System32\drivers\etc\hosts` (admin).
2. Use a **separate Firefox profile** as the "lab client VM" (`firefox -P` → new profile) and import
   `lab/public/root.cert.pem` into *that profile only* (Settings → Certificates → Authorities).
3. Open `https://portal.dhrubotara.test:8443/`. Test phone numbers: `01700000000`–`01700000002`;
   the one-time code appears in `lab/logs/sms_outbox.jsonl` (or at `/lab/sms` when browsing from this PC).
   Useful pages: `/trust` (PKI & SOC), `/tamper-lab`, `/evidence`, `/verify/batch`, and from this PC only
   `/admin` (IT console) and `/admin/studio` (sign a new report as a pathologist).
4. Delete the profile at the end of the semester.

## Lab map ("machines")

| Folder in `lab/` | Stands for | Contents |
|---|---|---|
| `root-ca/` | Offline root VM (switched off) | encrypted root key, root cert, `root_usage.log` |
| `issuing-ca/` | Issuing CA VM | encrypted issuing key, `ca.db`, `transparency.jsonl`, OCSP + TSA keys, `operators.json` |
| `public/` | Published repository | root/issuing certs, chain, CRLs |
| `hosts/head-office/` | Head-office server | portal + upload keys/certs, `branches.json`, reports, uploads DB |
| `hosts/branch-0N/` | Branch collection PCs | client key/cert, OCSP cache, outbox |
| `hosts/pathologists/dr-*` | Pathologist workstations | signing key/cert |
| `fixtures/` | Negative-test material | rogue CA, expired/revoked/wrong-profile certs |
| `logs/` | Log server | `upload_api`, `portal`, `alerts`, `ca_audit`, `repository` (JSON lines) |

| Service | URL |
|---|---|
| Repository: OCSP, CRL, certs, TSA | `http://ocsp.dhrubotara.test:8888` |
| Patient portal | `https://portal.dhrubotara.test:8443` (redirect from `:8080`) |
| Branch upload API (mTLS) | `https://upload.dhrubotara.test:9443` |

Passphrases are random per lab (`lab/.lab-secrets.json`, git-ignored) or taken from
`DHRU_ROOT_PASS` / `DHRU_CA_PASS` / `DHRU_KEY_PASS`. All services bind to 127.0.0.1 only.

## Tools used (all free)

Python 3.13, Flask/Werkzeug (BSD-3), `cryptography` (Apache-2.0/BSD), pyHanko + certvalidator
(MIT), ReportLab (BSD), requests (Apache-2.0), pytest (MIT), OpenSSL CLI from Git for Windows
(Apache-2.0, only for the EX6 stapling measurement).

## Project tracking

* `status.md` — what is done / pending
* `prompt_history.md` — AI-assistance log (input for Form B)
