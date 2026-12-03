# Prompt History

A running log of the prompts given to the AI assistant (Claude Code) during this project, with the
decisions that followed. Keep this up to date — it feeds **Form B (Generative-AI Use Declaration)**.

| # | Date | Prompt (summary / verbatim) | Assistant action / decisions |
|---|------|-----------------------------|------------------------------|
| 1 | 2026-12-03 | "Read the project requirements clearly, I want you to build this full project with appropriate tools, which has free access, I don't have any paid tools. Take decision by yourself, which suits the best for an academic mini project. If there any question you should ask me, also. Additionally, create a status.md file, and prompt_history.md file for keeping tracks." | Read the 21-page CSE487 Track 2 (PKI) specification. Checked the machine: Python 3.13, Flask, `cryptography`, OpenSSL available; no Docker/WSL. Asked 3 questions (below). |
| 1a | 2026-12-03 | Answers: **4 students**; **pure-Python lab** (no Docker); **"Build the system first, we will move to the documentation part after manually diagnosing the system."** | Chose extensions **EX4** (issuance transparency log with alerts) and **EX6** (revocation behaviour under branch-link conditions + OCSP stapling measurement). Built the code, tests and build notes only; report/A1–A9 drafting deferred. |
| 1b | 2026-12-03 | (same session, no new prompt) | Built: `pki/` (CA, RA, policy, revocation, transparency log, reports, TLS), `services/` (repository/OCSP/TSA, portal, mTLS upload API), `clients/branch_client.py`, `tools/` (demo, TLS scanner, link simulator, EX6 measurements, cert export, scheduler), `pkictl.py`, `run_lab.py`, 26 pytest tests with evidence, README, RUNBOOK. Verified: all tests pass; full demo run against the multi-process lab; runbook renewal procedure. Problems found and fixed during the build: pyHanko could not read scrypt-encrypted keys (decrypt in memory instead); pyHanko's test TSA is RSA-only (TSA profile → RSA-3072); OCSP issuer-hash used SHA-1 instead of the request's algorithm; Windows TCP resets hid TLS alerts (graceful close + client self-diagnosis). |

## Notes for Form B
* Tool: Claude Code (Anthropic), model Claude Opus 5.5, used as a coding assistant.
* Tasks: reading the specification, architecture choices, writing code/tests/runbook.
* How the output was checked: automated test-suite (26 tests), manual demo run, runbook procedure run. **Each team member must still be able to explain and modify every part (viva).**
* No confidential data, real credentials or real personal data were given to the AI tool; all data are synthetic.
