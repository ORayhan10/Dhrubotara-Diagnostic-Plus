# Operator runbook — the 2 a.m. procedures

For the two IT officers. Every command runs from the project folder with the virtual environment
active. Roles: `it-officer-1/2` = RA + CA operator, `lab-manager` and `managing-director` = approvers.
**Rule zero:** never issue, revoke or send anything because of a phone call, e-mail, chat or video
call alone — however urgent or familiar the voice. Call the person back on their *registered*
extension (`lab/issuing-ca/operators.json`) and record that call as the `--oob` reference.

## 1. Something is wrong — where to look

```powershell
python pkictl.py alerts -n 30        # pager: expiry, transparency monitor, social-engineering alerts
python pkictl.py expiry --quiet      # everything sorted by days left
python pkictl.py list                # all certificates and their status
python pkictl.py requests            # RA queue
```
Portal dashboard: `https://portal.dhrubotara.test:8443/admin/certificates`.

## 2. Renew a server certificate (e.g. the portal), 90-day validity

```powershell
python pkictl.py renew --host-dir lab\hosts\head-office --basename portal
python pkictl.py approve --id <N> --approver lab-manager --oob "call-back ext.201, ticket ..."
python pkictl.py execute --id <N> --operator it-officer-2
python pkictl.py install --host-dir lab\hosts\head-office --basename portal --id <N>
# restart run_lab.py (or the portal service); old cert kept as portal.cert.pem.old
```
Start at the 30-day INFO alert; the 14-day WARNING means do it today.

## 3. Branch PC replaced / new branch PC

```powershell
python pkictl.py keygen --host-dir lab\hosts\branch-05 --basename client --cn branch-05.dhrubotara.test --ou "Savar centre"
python pkictl.py request --requester it-officer-1 --profile branch-client --csr lab\hosts\branch-05\client.csr.pem
python pkictl.py approve --id <N> --approver lab-manager --oob "in person at branch, ticket ..."
python pkictl.py execute --id <N> --operator it-officer-2 --out lab\hosts\branch-05\client.cert.pem
```
Then add `branch-05.dhrubotara.test` to `lab/hosts/head-office/branches.json` (read on every
request, no restart). Revoke the old PC's certificate (section 4).

## 4. Revoke a certificate (stolen PC, leaked key, staff leaves)

```powershell
python pkictl.py revoke-request --requester it-officer-1 --serial <hex> --reason key_compromise
python pkictl.py approve --id <N> --approver lab-manager --oob "..."
# signing (doc-signing) certificates need a SECOND approver:
python pkictl.py approve --id <N> --approver managing-director --oob "..."
python pkictl.py execute --id <N> --operator it-officer-2
```
The CRL is re-published immediately; OCSP answers "revoked" at once; the upload API refuses the
certificate within 60 s (30 s server cache).

## 5. Pathologist signing key compromised (compromise playbook)

1. Revoke (section 4, two approvers). Reason `key_compromise`.
2. Issue a new signing certificate (new key generated on the pathologist's workstation).
3. Re-sign the reports issued since the suspected compromise date; list them from `logs/reports.jsonl`.
4. Notify doctors/employers who received those reports that they must re-verify (see the ethics
   analysis — dilemma 2); record the notification.
5. Preserve logs (`lab/logs`, `transparency.jsonl`, `ca.db`) as evidence.

## 6. Issuing-CA key compromised (worst case)

1. Stop the repository service (OCSP) and the scheduler.
2. Power on the root (only time besides scheduled CRL signing): add the issuing-CA serial to
   `lab/root-ca/revoked_cas.txt`, run `python pkictl.py root-crl`, power off.
3. Build a new issuing CA, re-issue every end-entity certificate, re-sign recent reports.
4. Notify management, affected clients and — where personal data may be affected — follow the
   legal-compliance section (breach duties).

## 7. Transparency monitor alert (EX4)

`python pkictl.py monitor` — exit code 1 means findings.
* **HIGH out-of-policy issuance** — find the serial with `pkictl show <serial>`; if not legitimate,
  revoke it at once (section 4) and investigate who used the CA. If it is a known, reviewed test
  fixture: `pkictl ack --serial <hex> --why "..." --by it-officer-2`.
* **CRITICAL integrity failure** — the log was edited or truncated: treat as a CA compromise
  suspicion (section 6 step 1) and preserve evidence.

## 8. Branch reports "certificate cannot be checked" / uploads queued

The branch link or the OCSP responder is down. Uploads are kept in the branch outbox and are not
lost. When the link is back: `python -m clients.branch_client --branch branch-0N flush`.
Signed OCSP answers cached at the branch remain usable for up to 4 h (decision D-02).

## 9. Daily / scheduled jobs (`tools/scheduler.py`, started by `run_lab.py`)

* every 5 min: expiry scan + transparency monitor
* every 6 h: CRL re-publication (CRL valid 24 h)
* every 6 months: power on root, `pkictl root-crl` (root CRL valid 180 days), power off
