HEAD
# Project status — CSE487 Track 2 (PKI & Secure Communication)

_Last updated: 2026-12-03_

**Team decisions so far:** 4 students → extensions **EX4** + **EX6**; pure-Python lab (no Docker/VMs);
build and validate the system first, documentation after the team has diagnosed it manually.

## Phase 1 — System build: ✅ done (awaiting team review)

| Req. | Item | Status | Evidence / test |
|---|---|---|---|
| CR4 | Offline root (P-384, 10 y) + online issuing CA (P-384, 5 y, pathLen 0, name constraints `dhrubotara.test`) | ✅ | TC-01, TC-04, TC-06, TC-22 |
| CR4 | Certificate policy as code: tls-server (90 d), branch-client (180 d), doc-signing (365 d, dual approval) | ✅ | `pki/policy.py`; TC-05 |
| CR5 | Portal TLS 1.3 only, HSTS, HTTP→HTTPS redirect, full chain | ✅ | TC-01, TC-11, TC-19 |
| CR5 | Upload API TLS 1.3 + TLS 1.2 ECDHE-AEAD only (legacy PC) | ✅ | TC-07, TC-11, TC-12 |
| CR6 | Mutual TLS; per-branch certificate; identity from cert; refusals logged; nothing stored | ✅ | TC-07, TC-08a–e |
| CR7 | CRL + OCSP responder; revocation workflow; stated effect ≤ 60 s | ✅ | TC-09 (observed ≈ 30 s) |
| CR7 | Expiry monitoring (30/14/7 d) → alerts, dashboard, branch-PC warning | ✅ | TC-10 |
| CR7 | Fail-closed + CRL fallback + bounded 4 h cached-OCSP window; branch outbox (D-02) | ✅ | TC-17 |
| CR8 | Per-pathologist PAdES signatures + RFC 3161 timestamp; web `/verify`, CLI, 1-page guide | ✅ | TC-13, TC-14, TC-15, TC-20 |
| CR9 | Keys generated on host, PKCS#8+scrypt, no export path, root-use log, compromise playbook | ✅ | TC-21, TC-22, `docs/RUNBOOK.md` |
| CR12 | 27 automated tests (≥ 13 required) covering all 7.1 categories; evidence + SHA-256 index | ✅ | `evidence/TEST_RESULTS.md`, `evidence/INDEX.md` |
| — | Website redesign (monochrome clinical design after the team's reference site; Inter + Plus Jakarta Sans, self-hosted) with live security status bar, PKI & SOC page, tamper lab (real forgeries), evidence gallery, doctor batch verifier, patient console, contact form, pathologist signing studio | ✅ | TC-20, TC-23; `services/` |
| CR1/2/3/10/11, A6 | Draft tables as data (`services/content.py`), shown in the IT console `/admin/security/...` | 🟡 draft — team must review/verify (ATT&CK IDs, legal refs) | `/admin/security/*` |
| CR13 | AI-impersonation controls (no action on request alone, call-back, role separation, dual approval, no key release, alerts) | ✅ | TC-16; demo step 10 |
| EX4 | Hash-chained transparency log + policy monitor + alerts; tamper detection | ✅ | TC-05, TC-18 |
| EX6 | Link simulator; client-OCSP vs OCSP-stapling measured under 3 conditions | ✅ | `evidence/EX6_measurements.md`, TC-17 |
| — | Operator CLI (`pkictl`), runbook, scripted demo, TLS scanner, sanitized cert export | ✅ | `docs/RUNBOOK.md`, `tools/` |

### How to check it yourselves (manual diagnosis)
1. `python pkictl.py bootstrap --force` → `python run_lab.py`
2. Second terminal: `python -m tools.demo` (walks through all 11 demo-checklist steps)
3. `python -m pytest -v` (≈ 1 min, uses its own temporary lab)
3a. Browser: `https://portal.dhrubotara.test:8443/` → Home, PKI & SOC, Tamper Lab, Evidence; from this PC also `/admin` and `/admin/studio`
4. Optional browser test: see README → "Using a browser"

### Known limitations (to discuss in the report)
* Python's `ssl` module cannot staple OCSP; the stapling measurement uses OpenSSL `s_server` as a stand-in front-end.
* The lab TSA (pyHanko's test TSA) is RSA-only, so the TSA certificate is RSA-3072.
* Operator identities are role-played names (no individual logins); CA keys are software-protected (no HSM/TPM — EX2 not chosen).
* Werkzeug development server is used for the services (fine for the lab, not for production).
* Downgrade tests cannot try SSLv3 (the local OpenSSL has it compiled out).
* TLS 1.3 client-certificate refusals: Windows sometimes resets the connection before the alert arrives, so the branch client also diagnoses its own certificate to give staff a precise message.

## Phase 2 — Documentation: ⏳ not started (after team review)

| # | Deliverable | Status |
|---|---|---|
| WP1 | System description, architecture + DFD diagrams, A1 asset inventory (≥ 15), A2 stakeholders (≥ 8, ≥ 3 conflicts) | 🟡 draft tables + architecture diagram in the IT console; written text pending |
| WP2 | STRIDE per trust boundary, 2 attack trees, A3 risk register with ATT&CK IDs | ⏳ |
| WP3 | Certificate policy (≤ 3 pages), A4 design decisions (≥ 3: D-01 legacy TLS, D-02 fail mode, D-04 personal keys…), A5 standards (≥ 5, ≥ 3 gaps), A6 interaction matrix | ⏳ |
| WP4 | Build notes, sanitized configs (`evidence/certificates.md` generated) | 🟡 partly (auto-generated) |
| WP5 | A7 test table (generated), residual-risk statement, recorded demo (5–8 min) | 🟡 table generated; video pending |
| WP6 | Legal compliance (Bangladesh: cyber law successor of CSA 2023, data-protection, ICT Act 2006/CCA, Telecom Act; GDPR/HIPAA comparator); authorization statement | ⏳ |
| WP7 | Ethical analysis (dilemma 1 or 2, ACM/SE code + named framework) | ⏳ |
| WP8 | Adaptation plan (PQ, shorter lifetimes/ACME, AI impersonation, legal change), A9 reflection log | ⏳ |
| WP9 | 16-section report, A8 resources register, slides, Forms A/B/C | ⏳ |

## Next steps
1. Team runs the system manually and notes any problems or changes wanted.
2. Agree fixes, then start Phase 2 documentation.
=======
# Project status — CSE487 Track 2 (PKI & Secure Communication)

_Last updated: 2026-12-03_

**Team decisions so far:** 4 students → extensions **EX4** + **EX6**; pure-Python lab (no Docker/VMs);
build and validate the system first, documentation after the team has diagnosed it manually.

## Phase 1 — System build: ✅ done (awaiting team review)

| Req. | Item | Status | Evidence / test |
|---|---|---|---|
| CR4 | Offline root (P-384, 10 y) + online issuing CA (P-384, 5 y, pathLen 0, name constraints `dhrubotara.test`) | ✅ | TC-01, TC-04, TC-06, TC-22 |
| CR4 | Certificate policy as code: tls-server (90 d), branch-client (180 d), doc-signing (365 d, dual approval) | ✅ | `pki/policy.py`; TC-05 |
| CR5 | Portal TLS 1.3 only, HSTS, HTTP→HTTPS redirect, full chain | ✅ | TC-01, TC-11, TC-19 |
| CR5 | Upload API TLS 1.3 + TLS 1.2 ECDHE-AEAD only (legacy PC) | ✅ | TC-07, TC-11, TC-12 |
| CR6 | Mutual TLS; per-branch certificate; identity from cert; refusals logged; nothing stored | ✅ | TC-07, TC-08a–e |
| CR7 | CRL + OCSP responder; revocation workflow; stated effect ≤ 60 s | ✅ | TC-09 (observed ≈ 30 s) |
| CR7 | Expiry monitoring (30/14/7 d) → alerts, dashboard, branch-PC warning | ✅ | TC-10 |
| CR7 | Fail-closed + CRL fallback + bounded 4 h cached-OCSP window; branch outbox (D-02) | ✅ | TC-17 |
| CR8 | Per-pathologist PAdES signatures + RFC 3161 timestamp; web `/verify`, CLI, 1-page guide | ✅ | TC-13, TC-14, TC-15, TC-20 |
| CR9 | Keys generated on host, PKCS#8+scrypt, no export path, root-use log, compromise playbook | ✅ | TC-21, TC-22, `docs/RUNBOOK.md` |
| CR12 | 27 automated tests (≥ 13 required) covering all 7.1 categories; evidence + SHA-256 index | ✅ | `evidence/TEST_RESULTS.md`, `evidence/INDEX.md` |
| — | Website redesign (monochrome clinical design after the team's reference site; Inter + Plus Jakarta Sans, self-hosted) with live security status bar, PKI & SOC page, tamper lab (real forgeries), evidence gallery, doctor batch verifier, patient console, contact form, pathologist signing studio | ✅ | TC-20, TC-23; `services/` |
| CR1/2/3/10/11, A6 | Draft tables as data (`services/content.py`), shown in the IT console `/admin/security/...` | 🟡 draft — team must review/verify (ATT&CK IDs, legal refs) | `/admin/security/*` |
| CR13 | AI-impersonation controls (no action on request alone, call-back, role separation, dual approval, no key release, alerts) | ✅ | TC-16; demo step 10 |
| EX4 | Hash-chained transparency log + policy monitor + alerts; tamper detection | ✅ | TC-05, TC-18 |
| EX6 | Link simulator; client-OCSP vs OCSP-stapling measured under 3 conditions | ✅ | `evidence/EX6_measurements.md`, TC-17 |
| — | Operator CLI (`pkictl`), runbook, scripted demo, TLS scanner, sanitized cert export | ✅ | `docs/RUNBOOK.md`, `tools/` |

### How to check it yourselves (manual diagnosis)
1. `python pkictl.py bootstrap --force` → `python run_lab.py`
2. Second terminal: `python -m tools.demo` (walks through all 11 demo-checklist steps)
3. `python -m pytest -v` (≈ 1 min, uses its own temporary lab)
3a. Browser: `https://portal.dhrubotara.test:8443/` → Home, PKI & SOC, Tamper Lab, Evidence; from this PC also `/admin` and `/admin/studio`
4. Optional browser test: see README → "Using a browser"

### Known limitations (to discuss in the report)
* Python's `ssl` module cannot staple OCSP; the stapling measurement uses OpenSSL `s_server` as a stand-in front-end.
* The lab TSA (pyHanko's test TSA) is RSA-only, so the TSA certificate is RSA-3072.
* Operator identities are role-played names (no individual logins); CA keys are software-protected (no HSM/TPM — EX2 not chosen).
* Werkzeug development server is used for the services (fine for the lab, not for production).
* Downgrade tests cannot try SSLv3 (the local OpenSSL has it compiled out).
* TLS 1.3 client-certificate refusals: Windows sometimes resets the connection before the alert arrives, so the branch client also diagnoses its own certificate to give staff a precise message.

## Phase 2 — Documentation: ⏳ not started (after team review)

| # | Deliverable | Status |
|---|---|---|
| WP1 | System description, architecture + DFD diagrams, A1 asset inventory (≥ 15), A2 stakeholders (≥ 8, ≥ 3 conflicts) | 🟡 draft tables + architecture diagram in the IT console; written text pending |
| WP2 | STRIDE per trust boundary, 2 attack trees, A3 risk register with ATT&CK IDs | ⏳ |
| WP3 | Certificate policy (≤ 3 pages), A4 design decisions (≥ 3: D-01 legacy TLS, D-02 fail mode, D-04 personal keys…), A5 standards (≥ 5, ≥ 3 gaps), A6 interaction matrix | ⏳ |
| WP4 | Build notes, sanitized configs (`evidence/certificates.md` generated) | 🟡 partly (auto-generated) |
| WP5 | A7 test table (generated), residual-risk statement, recorded demo (5–8 min) | 🟡 table generated; video pending |
| WP6 | Legal compliance (Bangladesh: cyber law successor of CSA 2023, data-protection, ICT Act 2006/CCA, Telecom Act; GDPR/HIPAA comparator); authorization statement | ⏳ |
| WP7 | Ethical analysis (dilemma 1 or 2, ACM/SE code + named framework) | ⏳ |
| WP8 | Adaptation plan (PQ, shorter lifetimes/ACME, AI impersonation, legal change), A9 reflection log | ⏳ |
| WP9 | 16-section report, A8 resources register, slides, Forms A/B/C | ⏳ |

## Next steps
1. Team runs the system manually and notes any problems or changes wanted.
2. Agree fixes, then start Phase 2 documentation.
98c5412ad974c118cec7a18fd2f662bc8dccfe0b
