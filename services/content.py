"""Website content and security documentation as structured data.

Everything here is FICTIONAL (organisation, people, addresses, phone numbers,
prices, statistics). Statistics follow the scenario in the course
specification (section 2.1). The security tables (CR1 asset inventory, CR2
stakeholder register, CR3 risk register, CR10 standards gaps, CR11 design
decisions) are kept as data so the website and the written report use the same
source. MITRE ATT&CK IDs and legal/standard references marked "verify" must be
checked by the team against the official sources before submission.
"""
from __future__ import annotations

ORG = {
    "name": "Dhrubotara Diagnostics",
    "legal": "Dhrubotara Diagnostics Ltd. (fictional)",
    "tagline": "Accurate results. Verifiable reports. Care you can trust.",
    "hotline": "+880 1700-000999",
    "emergency": "+880 1700-000911",
    "email": "care@dhrubotara.test",
    "hours": "Sat–Thu 7:00–22:00 · Emergency lab 24/7",
    "address": "Central Laboratory, House 12, Road 7, Dhanmondi, Dhaka (fictional address)",
    "domain": "dhrubotara.test", "patients": "40,000+", "daily_samples": "1,200", "physicians": "300+",
}

# Home page: security architecture cards (each links to a page that demonstrates it live).
SECURITY_CARDS = [
    {"icon": "building", "title": "Two-tier CA hierarchy",
     "text": "An offline root CA (P-384) signs only the issuing CA, which is limited to dhrubotara.test names "
             "(pathLen 0, name constraints). Certificate profiles are enforced as policy-as-code.",
     "href": "/trust", "link": "View CA hierarchy"},
    {"icon": "lock", "title": "Branch mutual TLS (mTLS)",
     "text": "No shared passwords: every branch PC holds its own client certificate (clientAuth EKU). "
             "Missing, expired, revoked or wrong-profile certificates are refused and logged.",
     "href": "/trust#mtls", "link": "See accepted & refused uploads"},
    {"icon": "pen", "title": "PAdES-signed PDF reports",
     "text": "Pathologists sign with personal document-signing keys plus an RFC 3161 timestamp. "
             "A single changed byte turns the verdict from GENUINE to MODIFIED.",
     "href": "/tamper-lab", "link": "Open the tamper lab"},
    {"icon": "shield", "title": "AI-impersonation defence",
     "text": "Cloned voices and urgent chats cannot revoke certificates or release keys: dual approval, "
             "out-of-band call-backs and no key export, with social-engineering alerts.",
     "href": "/trust#ai", "link": "Incident & approval audit"},
]

# Demo accounts on the home page / login page (synthetic patients from the lab bootstrap).
DEMO_PATIENTS = [("01700000000", "Rahima (patient)"), ("01700000001", "Karim (patient)"),
                 ("01700000002", "Sadia (employee medical)")]

STATS = [
    {"value": "40,000+", "label": "Registered patients"},
    {"value": "1,200", "label": "Samples processed daily"},
    {"value": "300+", "label": "Referring doctors & clinics"},
    {"value": "12", "label": "Consultant pathologists"},
    {"value": "< 1 hr", "label": "Emergency & ICU turnaround"},
    {"value": "100%", "label": "Reports digitally signed"},
]

FEATURES = [
    {"icon": "shield", "title": "Digitally signed reports",
     "text": "Every report carries the approving pathologist's digital signature and a trusted timestamp. "
             "Any change after signing is detected instantly."},
    {"icon": "check", "title": "Verify in seconds",
     "text": "Doctors and employers can check a forwarded report online, or by scanning the QR code "
             "printed on it — no account needed."},
    {"icon": "lock", "title": "Private by design",
     "text": "Reports travel over encrypted connections only. Sharing is in your hands: time-limited links "
             "you can withdraw at any time."},
    {"icon": "clock", "title": "Fast, around the clock",
     "text": "Routine results the same day; emergency and intensive-care referrals reported within one "
             "hour, 24 hours a day."},
]

SERVICES = [
    {"icon": "drop", "name": "Haematology", "text": "Complete blood count, ESR, coagulation profile, blood grouping."},
    {"icon": "flask", "name": "Clinical Biochemistry", "text": "Glucose, lipid, liver, kidney and thyroid profiles, electrolytes."},
    {"icon": "microbe", "name": "Microbiology", "text": "Cultures and sensitivity, rapid antigen tests, TB screening."},
    {"icon": "shield", "name": "Immunology & Serology", "text": "Hepatitis markers, HIV screening, dengue NS1 and antibodies."},
    {"icon": "slide", "name": "Histopathology & Cytology", "text": "Biopsy reporting, FNAC and Pap smear by consultant pathologists."},
    {"icon": "briefcase", "name": "Corporate Health Checks", "text": "Pre-employment, periodic and visa medicals with verifiable reports."},
]

# Fictional catalogue. Prices in BDT are illustrative only.
TESTS = [
    ("Complete Blood Count (CBC)", "Haematology", "Blood (EDTA)", "4 hours", 450, False),
    ("ESR", "Haematology", "Blood (EDTA)", "4 hours", 200, False),
    ("Blood Grouping & Rh Typing", "Haematology", "Blood (EDTA)", "2 hours", 250, False),
    ("Prothrombin Time (PT/INR)", "Haematology", "Blood (citrate)", "4 hours", 700, False),
    ("Fasting Blood Glucose", "Clinical Biochemistry", "Blood (fluoride)", "3 hours", 200, True),
    ("HbA1c", "Clinical Biochemistry", "Blood (EDTA)", "6 hours", 1100, False),
    ("Lipid Profile", "Clinical Biochemistry", "Serum", "6 hours", 1200, True),
    ("Liver Function Tests (LFT)", "Clinical Biochemistry", "Serum", "6 hours", 1500, False),
    ("Kidney Function (Creatinine, Urea, eGFR)", "Clinical Biochemistry", "Serum", "6 hours", 900, False),
    ("Thyroid Profile (TSH, FT4)", "Clinical Biochemistry", "Serum", "12 hours", 1600, False),
    ("Serum Electrolytes", "Clinical Biochemistry", "Serum", "3 hours", 900, False),
    ("Urine Routine Examination", "Clinical Biochemistry", "Urine", "3 hours", 300, False),
    ("Blood Culture & Sensitivity", "Microbiology", "Blood (culture bottle)", "3–5 days", 1800, False),
    ("Urine Culture & Sensitivity", "Microbiology", "Urine (sterile)", "2–3 days", 1000, False),
    ("Dengue NS1 Antigen", "Immunology & Serology", "Serum", "4 hours", 500, False),
    ("HBsAg (Hepatitis B)", "Immunology & Serology", "Serum", "4 hours", 600, False),
    ("Anti-HCV (Hepatitis C)", "Immunology & Serology", "Serum", "6 hours", 900, False),
    ("HIV 1+2 Screening", "Immunology & Serology", "Serum", "6 hours", 800, False),
    ("C-Reactive Protein (CRP)", "Immunology & Serology", "Serum", "4 hours", 700, False),
    ("Histopathology (small biopsy)", "Histopathology & Cytology", "Tissue", "3–5 days", 2500, False),
    ("FNAC", "Histopathology & Cytology", "Aspirate", "2 days", 2000, False),
    ("Pap Smear", "Histopathology & Cytology", "Cervical smear", "3 days", 1200, False),
]

PACKAGES = [
    {"name": "Essential Check", "price": 2500, "items": ["CBC", "Fasting glucose", "Lipid profile", "Urine routine"]},
    {"name": "Pre-Employment Medical", "price": 3200, "featured": True,
     "items": ["CBC", "Blood group", "HBsAg", "Anti-HCV", "Urine routine", "Chest X-ray referral",
               "Signed, verifiable certificate"]},
    {"name": "Comprehensive Wellness", "price": 6500,
     "items": ["CBC & ESR", "HbA1c", "Lipid profile", "LFT & kidney function", "Thyroid profile", "CRP"]},
]

LOCATIONS = [
    {"name": "Central Laboratory & Head Office", "area": "Dhanmondi", "addr": "House 12, Road 7 (fictional)",
     "hours": "Open 24/7 (emergency lab)", "kind": "Head office"},
    {"name": "Mirpur Collection Centre", "area": "Mirpur", "addr": "Section 10, Block C (fictional)",
     "hours": "Sat–Thu 7:00–21:00", "kind": "Branch 01"},
    {"name": "Uttara Collection Centre", "area": "Uttara", "addr": "Sector 7, Road 15 (fictional)",
     "hours": "Sat–Thu 7:00–21:00", "kind": "Branch 02"},
    {"name": "Old Dhaka Collection Centre", "area": "Old Dhaka", "addr": "Lalbagh Road (fictional)",
     "hours": "Sat–Thu 8:00–20:00", "kind": "Branch 03"},
]

TEAM = [
    {"name": "Dr. Ayesha Karim", "role": "Head of Pathology", "spec": "Histopathology", "initials": "AK",
     "signer": "dr-a"},
    {"name": "Dr. Tanvir Hossain", "role": "Consultant Pathologist", "spec": "Haematology", "initials": "TH",
     "signer": "dr-b"},
    {"name": "Dr. Nusrat Jahan", "role": "Consultant Microbiologist", "spec": "Microbiology", "initials": "NJ"},
    {"name": "Dr. Rafiq Ahmed", "role": "Consultant Biochemist", "spec": "Clinical Biochemistry", "initials": "RA"},
]

FAQ = [
    ("How do I get my report?", "Log in to the patient portal with your phone number and the one-time code we "
     "send you by SMS. Your signed PDF reports are listed there."),
    ("How can my doctor or employer check that a report is genuine?",
     "They can upload the PDF on our Verify page or scan the QR code printed on the report. The page states "
     "plainly whether the report is genuine, modified or withdrawn."),
    ("Can I share my report without sending the file?",
     "Yes. Create a share link in the portal. It expires after 7 days, and you can withdraw it at any time. "
     "You can also see when it was opened."),
    ("Is my data safe?", "All connections use modern encryption (TLS 1.3), reports are digitally signed, and "
     "staff can only reach the systems they need. See our Trust Center."),
]

TIME_SLOTS = ["07:00–09:00", "09:00–11:00", "11:00–13:00", "15:00–17:00", "17:00–19:00"]

# ====================================================================== CR1
# Real system <-> lab replica mapping
COMPONENT_MAP = [
    ("Patient portal (web, ~40,000 patients)", "services/portal.py — https://portal.dhrubotara.test:8443",
     "Internet ↔ DMZ"),
    ("Doctor access to reports", "Portal /verify, share links /s/<token>, QR deep links", "Internet ↔ DMZ"),
    ("Branch upload API", "services/upload_api.py — https://upload.dhrubotara.test:9443 (mutual TLS)",
     "Branch ↔ Internet ↔ DMZ"),
    ("Branch collection PCs (incl. legacy instrument PC)", "clients/branch_client.py, lab/hosts/branch-0N",
     "Branch LAN"),
    ("LIS & report server", "pki/reports.py (generation + signing), lab/hosts/head-office", "Head-office LAN"),
    ("Pathologist workstations", "lab/hosts/pathologists/dr-*", "Head-office LAN"),
    ("Certificate authority (offline root)", "lab/root-ca — used only by pkictl root commands", "Offline"),
    ("Issuing CA, RA, OCSP, CRL, TSA", "pki/ca.py, pki/ra.py, services/repository.py", "CA zone"),
    ("Administrative access (2 IT officers)", "pkictl.py CLI, /admin console (localhost only)", "Admin ↔ servers"),
    ("Monitoring & logs", "tools/scheduler.py, lab/logs/*.jsonl, transparency monitor", "Head-office LAN"),
]

DATA_FLOWS = [
    ("F1", "Branch PC → Upload API", "Sample registrations, scanned requisitions", "mutual TLS 1.3 / 1.2-AEAD"),
    ("F2", "Upload API → LIS", "Validated uploads tagged with branch from certificate", "internal"),
    ("F3", "Pathologist → Report server", "Approval + signature (PAdES, personal key)", "local, key passphrase"),
    ("F4", "Report server → TSA", "Hash of signed data → RFC 3161 timestamp", "HTTP (signed response)"),
    ("F5", "Portal → Patient", "Signed PDF reports after OTP login", "TLS 1.3 + HSTS"),
    ("F6", "Patient → Doctor/Employer", "Forwarded PDF or time-limited share link", "messaging apps / TLS 1.3"),
    ("F7", "Doctor → Verify page", "Report PDF or QR deep link → verdict", "TLS 1.3"),
    ("F8", "Relying parties → Repository", "OCSP queries, CRL downloads", "HTTP (signed objects)"),
    ("F9", "Root CA → Issuing CA", "Issuing-CA certificate, root CRL (offline transfer)", "offline media"),
]

# ====================================================================== A1
ASSETS = [
    ("A-01", "Root-CA private key", "Cryptographic key", "Offline root (lab/root-ca), encrypted file", "CA operator (IT officer 1)", "H/H/L", "P-384, PKCS#8 + scrypt, machine off, every use logged"),
    ("A-02", "Root-CA certificate (trust anchor)", "Certificate", "Public repository, client trust stores", "CA operator", "L/H/H", "SHA-256 fingerprint published; installed only on lab clients"),
    ("A-03", "Issuing-CA private key", "Cryptographic key", "Issuing-CA host, encrypted file", "CA operator (IT officer 2)", "H/H/M", "Passphrase-protected; pathLen 0; name constraints limit damage"),
    ("A-04", "Issuing-CA certificate", "Certificate", "Repository, served in chains", "CA operator", "L/H/H", "Published; revocable by root CRL"),
    ("A-05", "OCSP responder key + certificate", "Cryptographic key", "Issuing-CA host", "CA operator", "M/H/H", "Delegated, 30-day validity, id-pkix-ocsp-nocheck"),
    ("A-06", "TSA key + certificate", "Cryptographic key", "Issuing-CA host", "CA operator", "M/H/M", "Critical EKU timeStamping; encrypted"),
    ("A-07", "Portal & upload-API TLS keys", "Cryptographic key", "Head-office server", "IT officers", "H/H/H", "Generated on host; 90-day certificates; encrypted at rest"),
    ("A-08", "Branch client keys (one per PC)", "Cryptographic key", "Branch PCs", "Branch manager / IT", "H/H/H", "Per-device; revocable; 180-day validity"),
    ("A-09", "Pathologist signing keys", "Cryptographic key", "Pathologist workstations", "Each pathologist", "H/H/M", "RSA-3072; personal passphrase; dual approval to issue/revoke"),
    ("A-10", "CA database (ca.db)", "Data", "Issuing-CA host", "CA operator", "M/H/H", "Source of OCSP answers; backed up; integrity cross-checked by transparency monitor"),
    ("A-11", "Revocation data (CRLs, OCSP state)", "Data", "Public repository", "CA operator", "L/H/H", "Signed; CRL 24 h validity, re-published every 6 h"),
    ("A-12", "Transparency log", "Data / log", "Issuing-CA host + monitor state", "Security officer", "L/H/M", "Hash-chained, append-only; monitor detects edits/truncation"),
    ("A-13", "RA operator register (operators.json)", "Configuration", "Issuing-CA host", "IT manager", "M/H/M", "Defines approvers and call-back numbers; change-controlled"),
    ("A-14", "Patient results & signed PDF reports", "Health data", "Report server, portal", "Lab manager", "H/H/H", "TLS only; signed; per-patient access; share links expire"),
    ("A-15", "Patient identity data (name, phone, NID)", "Personal data", "Portal database", "Data protection lead", "H/M/M", "Minimised; OTP login; never in logs beyond phone number"),
    ("A-16", "Branch uploads database", "Health data", "Head-office server", "Lab manager", "H/H/H", "Accepted only after mTLS + revocation + registry checks"),
    ("A-17", "Branch registry (branches.json)", "Configuration", "Head-office server", "IT officers", "L/H/M", "Maps certificate name → branch; change-controlled"),
    ("A-18", "Security & access logs", "Logs", "Log server (lab/logs)", "Security officer", "M/H/M", "JSON lines; retention per legal analysis; no keys or passphrases logged"),
    ("A-19", "Lab passphrases (.lab-secrets.json)", "Credential", "Lab only (git-ignored)", "IT officers", "H/H/M", "Lab convenience; production: per-person secrets / TPM"),
    ("A-20", "Server configurations (TLS policy)", "Configuration", "Repository (code)", "IT officers", "L/H/M", "Version-controlled; scanned by tools/tls_scan.py"),
]

# ====================================================================== A2
STAKEHOLDERS = [
    ("Patients", "Easy phone access; privacy; confidence results are genuine",
     "Security team (OTP, short sessions)", "OTP login over TLS 1.3; share links instead of re-sending files; plain-language pages"),
    ("Referring doctors & clinics", "Fast reports; simple check that a forwarded report is genuine; no extra logins",
     "Security team (verification effort)", "QR code + one-click verify page; no account or client certificate for doctors"),
    ("Pathologists", "Sign quickly; assurance their signature cannot be misused",
     "Management (one organisational key would be simpler)", "Personal signing keys (D-04), dual approval to issue/revoke, timestamped signatures"),
    ("Front-desk & branch staff", "Uploads that 'just work'; clear error messages",
     "Security team (mTLS, fail-closed)", "Outbox with automatic re-send; plain-language messages; expiry warning 14 days ahead"),
    ("IT officers (2)", "Something they can run and renew at 2 a.m.; not blamed for outages",
     "Management (low cost) & security (strict controls)", "pkictl + runbook; scheduler; expiry alerts; transparency monitor"),
    ("Management & owners", "Low cost; no outages; reputation; regulator satisfied",
     "Pathologists & security (cost of licensed CA / HSM)", "Open-source private PKI now; licensed CA for reports as a costed decision"),
    ("Corporate clients & employers", "Reliable verification of medical reports; contractual assurance",
     "Patients (privacy of results)", "Verification shows only validity, not extra patient data; employer sees what patient shares"),
    ("Regulators & law enforcement", "Compliance with health, data-protection and digital-signature law; evidence",
     "Patients (privacy) & management (cost)", "Audit logs, transparency log, documented procedures; lawful-access process"),
    ("Internet & hosting providers", "Clear division of responsibilities",
     "IT officers (availability during link failures)", "Branch outbox tolerates link failures; OCSP stapling evaluated (EX6)"),
]

CONFLICTS = [
    ("Doctors' convenience vs verification effort", "Doctors want no logins; verification needs trust in a signature",
     "Verification is public and one click (QR); no client certificates for doctors"),
    ("Branch availability vs fail-closed revocation", "Uploads must work during link failures; revoked certs must be refused",
     "Bounded 4-hour fail-open on signed cached OCSP answers + outbox (D-02)"),
    ("Pathologist accountability vs management cost", "Personal keys mean 12 certificates to manage",
     "Personal keys chosen (D-04); renewal automated by runbook; dual approval"),
    ("Management's request to inspect staff traffic vs staff privacy", "Internal CA could be used for TLS interception",
     "Refused in the certificate policy: no interception certificates (ethics analysis, dilemma 1)"),
]

# ====================================================================== A3
RISKS = [
    ("T-01", "Spoofing: attacker obtains a certificate trusted for the portal (misissuance)", "Portal identity", "Misissuance", "T1588.004 / T1587.003 (verify)", 2, 5, "Policy-as-code name rules; RA approval with call-back; name constraints; transparency log + monitor", "TC-05, TC-06, TC-18"),
    ("T-02", "Spoofing: rogue server with certificate from an untrusted CA (MITM)", "Patient sessions", "Interception", "T1557 (verify)", 3, 5, "Strict chain validation to lab root; HSTS", "TC-02, TC-19"),
    ("T-03", "Spoofing: stolen branch-client certificate used as a server", "Upload API identity", "Misissuance (wrong profile)", "T1649 (verify)", 2, 4, "EKU separation (clientAuth vs serverAuth) enforced by clients", "TC-04"),
    ("T-04", "Spoofing: upload with missing/untrusted/expired/revoked/wrong-profile client cert", "Upload data", "Expiry/revocation", "T1078 (verify)", 3, 4, "Mutual TLS, OCSP + CRL, profile and registry checks; refusals logged", "TC-08a–e"),
    ("T-05", "Revoked certificate still accepted", "Upload API", "Expiry/revocation", "—", 3, 4, "OCSP with 30 s server cache; CRL fallback; fail-closed", "TC-09, TC-17"),
    ("T-06", "Expired certificate causes outage (2025 incident)", "Portal availability", "Expiry", "—", 4, 4, "Expiry monitor 30/14/7 d, dashboard, client warnings, runbook renewal", "TC-10"),
    ("T-07", "Tampering: protocol downgrade to TLS 1.0/1.1", "Session confidentiality", "Downgrade", "T1562.010 (verify)", 3, 4, "TLS 1.3 portal; TLS 1.2 AEAD only for legacy PC; old versions refused", "TC-11"),
    ("T-08", "Tampering: negotiation of weak/non-AEAD cipher suite", "Session integrity", "Downgrade", "T1562.010 (verify)", 2, 4, "Cipher allow-list (ECDHE + AEAD); scanner in CI", "TC-12"),
    ("T-09", "Tampering: forged/edited PDF report (2026 incident)", "Report integrity", "Forgery", "T1565 (verify)", 4, 5, "PAdES signatures, timestamps, public verification, issued-report register", "TC-13, TC-14"),
    ("T-10", "Signing-key compromise", "Report trust", "Key theft", "T1552.004 (verify)", 2, 5, "Personal encrypted keys, dual-approval revocation, compromise playbook", "TC-15"),
    ("T-11", "Social engineering via AI-cloned voice/deepfake (issue/revoke/key release)", "CA process", "AI-driven", "T1656 / T1598 (verify)", 3, 5, "No action on request alone; call-back; role separation; dual approval; no key release; alerts", "TC-16"),
    ("T-12", "Information disclosure: private key on shared drive", "All TLS/CA keys", "Key theft", "T1552.004 (verify)", 3, 5, "Keys generated on host, encrypted, no export, lab/ git-ignored, repository scan", "TC-21"),
    ("T-13", "Elevation: issuing-CA misused to mint arbitrary certificates", "Whole PKI", "Misissuance", "T1588.004 (verify)", 2, 5, "pathLen 0, name constraints, transparency log, offline root can revoke issuing CA", "TC-18, TC-22"),
    ("T-14", "Repudiation: operator denies an issuance/revocation", "CA accountability", "Misissuance", "—", 2, 3, "Hash-chained transparency log; audit log with request IDs and approvers", "TC-18"),
    ("T-15", "Denial of service: OCSP responder/branch link unavailable", "Upload availability", "Revocation availability", "T1498 (verify)", 4, 3, "Cached signed responses ≤ 4 h, CRL fallback, outbox, stapling evaluated", "TC-17, EX6"),
    ("T-16", "Information disclosure: report link forwarded beyond intended doctor", "Patient privacy", "Disclosure", "—", 3, 3, "Share links expire in 7 days, revocable, access logged", "TC-23"),
]

# ====================================================================== A5
STANDARDS = [
    ("RFC 5280", "X.509 certificate & CRL profile", "Extensions (BasicConstraints, KeyUsage, EKU, NameConstraints, AKI/SKI, CRL DP, AIA) on every certificate; strict validation on clients",
     "Silent on how long private-CA certificates may live", "Validity chosen from risk and renewal capacity (D-03)"),
    ("RFC 6960", "OCSP", "Delegated responder with OCSPSigning EKU and nocheck; signed responses; nonce echo",
     "Does not say what a client should do when the responder is unreachable", "Bounded fail-open on signed cached responses ≤ 4 h, then fail-closed (D-02)"),
    ("RFC 8446", "TLS 1.3", "Portal TLS 1.3 only; upload API prefers TLS 1.3", "—", "—"),
    ("NIST SP 800-52 Rev. 2", "TLS server configuration", "Cipher allow-list, ECDHE, AEAD, certificate checks",
     "Requires servers to support TLS 1.2 — conflicts with Mozilla 'modern' TLS 1.3-only portal",
     "Portal TLS 1.3-only (no legacy clients, best downgrade resistance); TLS 1.2 kept only where needed (upload API, D-01)"),
    ("NIST SP 800-57 Part 1 Rev. 5", "Key management & cryptoperiods", "Key sizes (P-256/P-384, RSA-3072), cryptoperiods, separation of key purposes",
     "Federal guidance; no HSM budget for FIPS-validated modules", "Software keys with encryption + monitoring now; TPM/HSM as adaptation step"),
    ("CA/Browser Forum Baseline Requirements", "Publicly-trusted TLS certificates", "Benchmark for validity, serial entropy, extensions, CRL/OCSP",
     "Applies to public CAs only; silent on internal client certificates; public max validity is shrinking (verify current ballot)",
     "Server certificates 90 days (already below public maximum); client certs 180 days by renewal workload"),
    ("Mozilla Server-Side TLS", "Practical TLS profiles", "'Modern' profile for portal, 'Intermediate' subset for legacy PC", "—", "—"),
    ("OWASP TLS Cheat Sheet", "Web application TLS", "HSTS, HTTP→HTTPS redirect, secure cookies, full chain", "—", "—"),
    ("ETSI EN 319 142 (PAdES) / RFC 3161 / RFC 9336", "Signed PDF reports, timestamps, document-signing EKU",
     "PAdES B-T signatures with lab TSA; id-kp-documentSigning EKU",
     "Legal recognition requires a licensed CA under the ICT Act (verify); PDF readers may not recognise RFC 9336 EKU",
     "Private CA signature as integrity evidence; licensed CA for reports is a management decision (D-05)"),
    ("RFC 6962 (Certificate Transparency)", "Public issuance logging", "Model for the hash-chained issuance log and monitor (EX4)",
     "Designed for public, multi-party logs; a single-organisation log lacks independent witnesses",
     "Monitor state kept separately; next step: second witness copy held by management"),
]

# ====================================================================== A4
DECISIONS = [
    ("D-01", "TLS for the legacy branch instrument PC", "Keep TLS 1.0 for that PC; TLS 1.2 with AEAD + ECDHE only; isolate PC behind a TLS-terminating proxy",
     "Security, availability, cost until replacement next year", "TLS 1.2 limited to ECDHE-ECDSA AES-GCM/ChaCha20 on the upload API only; portal stays TLS 1.3-only",
     "TLS 1.2 lacks 1.3's downgrade sentinel protections in full; removed when PC is replaced", "TC-07, TC-11, TC-12"),
    ("D-02", "Client behaviour when revocation status cannot be reached", "Fail closed; fail open; bounded fail-open with signed cached responses",
     "Patient safety (emergency reports), security, IT workload", "Accept a signed OCSP answer until its nextUpdate (≤ 4 h), otherwise fail closed and queue uploads in the outbox",
     "A certificate revoked during an outage may be accepted for up to 4 h", "TC-17, EX6"),
    ("D-03", "Certificate validity periods", "1 year everywhere; 90 days servers; 47-day public-style; ACME automation",
     "Compromise exposure vs renewal workload of 2 IT officers", "Root 10 y, issuing 5 y, servers 90 d, branch clients 180 d, signing 1 y",
     "Manual renewal could be forgotten — mitigated by expiry monitor", "TC-10"),
    ("D-04", "Personal vs organisational report-signing keys", "One organisational seal; one key per pathologist",
     "Accountability, misuse risk, management effort", "One key per pathologist (dual approval to issue/revoke)",
     "12 keys to manage; compromise affects one person's reports", "TC-13, TC-15"),
    ("D-05", "Private CA vs licensed CA for report signatures", "Private CA only; licensed CA for signing certs; private CA + organisational licensed seal",
     "Legal effect, cost, verification by third parties", "Private CA in the lab; recommend licensed signing certificates to management",
     "Private-CA signatures may lack statutory legal effect (verify ICT Act)", "TC-13"),
    ("D-06", "Revocation mechanism", "CRL only; OCSP only; both + stapling",
     "Freshness, branch bandwidth, availability", "OCSP + CRL fallback; stapling recommended for production front-end (measured in EX6)",
     "Python services cannot staple; documented limitation", "TC-09, TC-17"),
    ("D-07", "Protection of CA keys", "HSM; TPM; PKCS#11 software token; encrypted files",
     "Cost (no HSM budget), operability", "Encrypted PKCS#8 files on separate hosts, offline root, usage log",
     "A host compromise with passphrase capture exposes the key — TPM next year", "TC-21, TC-22"),
]

INTERACTIONS = [
    ("Mutual TLS for branch uploads", "Front-desk usability", "An expired branch certificate silently blocks uploads",
     "14-day client warning, expiry alerts to IT, clear staff messages, outbox"),
    ("Fail-closed revocation", "24/7 emergency reporting", "Responder outage could stop uploads",
     "Bounded cached-response window + outbox (D-02)"),
    ("Logging of refused connections", "Patient/staff privacy", "Logs could accumulate identifiers",
     "Log certificate serial/subject only; no request bodies; retention period"),
    ("Public verification page", "Patient privacy", "Verification could leak report details",
     "Verify shows signature validity and report ID only; no results data"),
    ("Dual approval for signing certificates", "Urgent revocation in emergencies", "Second approver may be unavailable at night",
     "Two registered approvers per role; call-back list; runbook escalation"),
]
