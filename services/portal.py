"""Dhrubotara Diagnostics public website + patient portal (fictional).

https://portal.dhrubotara.test:8443  (TLS 1.3 only, HSTS; HTTP :8080 redirects)

Public site     /, /services, /locations, /about, /book, /contact
Patients        /login (phone + one-time code), /reports (patient console), share links
Doctors         /verify (upload or QR deep link ?id=), /verify/batch, /verify/guide, /s/<token>
PKI & SOC       /trust (live SOC view), /trust/repository, /trust/policy, /trust/transparency  (CR4, CR7, EX4)
Demonstrations  /tamper-lab (real PDF forgery attempts), /evidence (test evidence TC-01..)
IT console      /admin/...  -- localhost only: certificates, alerts, RA queue,
                connection log, bookings & messages, pathologist signing studio,
                security documentation (CR1, CR2, CR3, CR10, CR11, A6)
Lab helpers     /lab/sms -- the simulated SMS inbox (localhost only)
"""
from __future__ import annotations

import base64
import collections
import datetime as dt
import hashlib
import hmac
import io
import json
import re
import secrets
import socket
import sqlite3
import time
import warnings
from pathlib import Path

warnings.filterwarnings("ignore", message=".*DSA is deprecated.*")

from cryptography import x509  # noqa: E402
from flask import (Flask, abort, redirect, render_template, request,  # noqa: E402
                   send_file, session, url_for)

from pki import bootstrap, expiry, keystore, logutil, policy, reports, settings, store, tlsconf, translog  # noqa: E402
from services import content  # noqa: E402

UTC = dt.timezone.utc
LOCAL = ("127.0.0.1", "::1")
SHARE_DAYS = 7
PHONE_RE = re.compile(r"^01[3-9][0-9]{8}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,120}\.[a-z]{2,}$", re.I)
EVIDENCE = Path(__file__).resolve().parents[1] / "evidence"
CONTACT_TOPICS = ["General enquiry", "Report authenticity concern", "Home sample collection",
                  "Corporate health checks", "Security or privacy concern"]
ATTACKS = {
    "edit": "Edit the result text inside the signed PDF (hex/PDF editor)",
    "revision": "Append a hidden revision after signing (incremental update)",
    "rebuild": "Re-create a perfect-looking copy without the signature",
}


# ------------------------------------------------------------------ storage
def _db():
    con = sqlite3.connect(settings.lab().head_office / "portal.db", timeout=10)
    con.row_factory = sqlite3.Row
    con.executescript("""
        CREATE TABLE IF NOT EXISTS shares (token TEXT PRIMARY KEY, report_id TEXT, phone TEXT, created_at TEXT,
            expires_at TEXT, revoked INTEGER DEFAULT 0, views INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS share_access (token TEXT, ts TEXT, ip TEXT, agent TEXT);
        CREATE TABLE IF NOT EXISTS bookings (ref TEXT PRIMARY KEY, created_at TEXT, name TEXT, phone TEXT,
            tests TEXT, location TEXT, date TEXT, slot TEXT, address TEXT, status TEXT DEFAULT 'requested');
        CREATE TABLE IF NOT EXISTS contacts (ref TEXT PRIMARY KEY, created_at TEXT, name TEXT, phone TEXT,
            email TEXT, topic TEXT, message TEXT, status TEXT DEFAULT 'new');
        CREATE TABLE IF NOT EXISTS cases (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT, phone TEXT,
            panel TEXT, conclusion TEXT, age_sex TEXT, status TEXT DEFAULT 'pending', report_id TEXT,
            signer TEXT, signed_at TEXT);
    """)
    return con


def _now():
    return dt.datetime.now(UTC)


def _cn(subject: str) -> str:
    m = re.search(r"CN=([^,]+)", subject or "")
    return m.group(1) if m else subject


def _port_up(port: int) -> bool:
    s = socket.socket()
    s.settimeout(0.3)
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    finally:
        s.close()


def _natural(name: str):
    m = re.match(r"TC-(\d+)([a-z]?)", name)
    return (int(m.group(1)), m.group(2)) if m else (999, name)


def evidence_items() -> list[dict]:
    """Automated-test evidence (evidence/tests/TC-*.json) with SHA-256 and E-numbers from INDEX.md."""
    eids = {}
    idx = EVIDENCE / "INDEX.md"
    if idx.exists():
        for m in re.finditer(r"\|\s*(E-\d+)\s*\|\s*evidence/tests/(TC-[0-9a-z]+)\.json", idx.read_text()):
            eids[m.group(2)] = m.group(1)
    items = []
    for p in sorted((EVIDENCE / "tests").glob("TC-*.json"), key=lambda q: _natural(q.stem)):
        raw = p.read_bytes()
        d = json.loads(raw)
        obs = d.get("observed")
        d["summary"] = obs.get("summary") if isinstance(obs, dict) and "summary" in obs else json.dumps(obs, default=str)
        d.update(sha256=hashlib.sha256(raw).hexdigest(), file=p.name, eid=eids.get(p.stem, ""),
                 modified=dt.datetime.fromtimestamp(p.stat().st_mtime, UTC).strftime("%Y-%m-%d %H:%M UTC"))
        items.append(d)
    return items


def create_app() -> Flask:
    app = Flask(__name__, static_folder="static", template_folder="templates")
    lab = settings.lab()
    app.secret_key = secrets.token_bytes(32)
    app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                      MAX_CONTENT_LENGTH=10 * 1024 * 1024, PERMANENT_SESSION_LIFETIME=900,
                      SEND_FILE_MAX_AGE_DEFAULT=3600)
    otps: dict[str, tuple[str, float, int]] = {}

    def patients() -> dict:
        return json.loads((lab.head_office / "patients.json").read_text())

    status_cache = {"t": 0.0, "v": None}

    def sec_status() -> dict:
        """Live values for the security status bar (cached 10 s)."""
        if status_cache["v"] is None or time.time() - status_cache["t"] > 10:
            now = _now()
            try:
                valid = sum(1 for c in store.all_certs() if c["status"] == "valid"
                            and dt.datetime.fromisoformat(c["not_after"]) > now)
            except Exception:
                valid = 0
            status_cache.update(t=time.time(), v={"issuing": _port_up(settings.port("OCSP")),
                                                  "mtls": _port_up(settings.port("UPLOAD")), "valid": valid})
        return status_cache["v"]

    verify_cache: dict = {}

    def verify_file(path: Path) -> dict:
        """Verify a stored report; cached for 60 s so dashboards stay fast but revocation still shows quickly."""
        st = path.stat()
        key = (str(path), st.st_mtime_ns)
        hit = verify_cache.get(key)
        if hit and time.time() - hit[0] < 60:
            return hit[1]
        res = reports.verify_report(path.read_bytes())
        verify_cache[key] = (time.time(), res)
        return res

    def report_meta(rid: str) -> dict:
        for phone, p in patients().items():
            if rid in p.get("reports", []):
                return {**(p.get("details") or {}).get(rid, {}), "phone": phone, "patient_name": p["name"],
                        "patient_id": p["patient_id"]}
        return {}

    # ------------------------------------------------------------- hooks
    @app.before_request
    def guard_local_only():
        if request.path.startswith(("/admin", "/lab/")) and request.remote_addr not in LOCAL:
            abort(403)

    @app.after_request
    def security_headers(resp):
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; "
                                                   "style-src 'self' 'unsafe-inline'; script-src 'self'; "
                                                   "frame-ancestors 'none'; form-action 'self'")
        return resp

    @app.context_processor
    def globals_():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(24)
        return {"org": content.ORG, "tls_version": request.environ.get("SSL_PROTOCOL"),
                "tls_cipher": request.environ.get("SSL_CIPHER"), "csrf_token": session["csrf"],
                "logged_in": bool(session.get("phone")), "is_local": request.remote_addr in LOCAL,
                "year": _now().year, "path": request.path, "sec": sec_status()}

    def check_csrf():
        tok = request.form.get("csrf", "")
        if not tok or not hmac.compare_digest(tok, session.get("csrf", "")):
            abort(400, "Invalid form token. Please reload the page and try again.")

    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(400)
    @app.errorhandler(410)
    def error_page(e):
        return render_template("error.html", code=e.code, message=getattr(e, "description", "")), e.code

    # ------------------------------------------------------- public pages
    @app.get("/")
    def index():
        return render_template("index.html", stats=content.STATS, features=content.FEATURES,
                               security_cards=content.SECURITY_CARDS, demo=content.DEMO_PATIENTS,
                               sample_ids=sorted(reports.registry())[:3],
                               services=content.SERVICES, team=content.TEAM, locations=content.LOCATIONS,
                               faq=content.FAQ, packages=content.PACKAGES)

    @app.get("/services")
    def services():
        cats = sorted({t[1] for t in content.TESTS})
        return render_template("services.html", tests=content.TESTS, cats=cats, packages=content.PACKAGES,
                               services=content.SERVICES)

    @app.get("/locations")
    def locations():
        return render_template("locations.html", locations=content.LOCATIONS)

    @app.get("/about")
    def about():
        return render_template("about.html", team=content.TEAM, stats=content.STATS, features=content.FEATURES)

    @app.route("/book", methods=["GET", "POST"])
    def book():
        form, errors = {}, []
        if request.method == "POST":
            form = request.form
            name = form.get("name", "").strip()
            phone = form.get("phone", "").strip()
            tests = [t for t in form.getlist("tests") if t in {x[0] for x in content.TESTS} |
                     {p["name"] for p in content.PACKAGES}]
            loc = form.get("location", "")
            date = form.get("date", "")
            slot = form.get("slot", "")
            address = form.get("address", "").strip()[:200]
            if not 2 <= len(name) <= 80:
                errors.append("Please enter your full name.")
            if not PHONE_RE.match(phone):
                errors.append("Please enter an 11-digit Bangladeshi mobile number (01XXXXXXXXX).")
            if not tests:
                errors.append("Please choose at least one test or package.")
            if loc not in [l["name"] for l in content.LOCATIONS] + ["Home sample collection"]:
                errors.append("Please choose where we should collect the sample.")
            if loc == "Home sample collection" and len(address) < 8:
                errors.append("Please give the address for home collection.")
            try:
                d = dt.date.fromisoformat(date)
                if not dt.date.today() <= d <= dt.date.today() + dt.timedelta(days=30):
                    errors.append("Please choose a date within the next 30 days.")
            except ValueError:
                errors.append("Please choose a date.")
            if slot not in content.TIME_SLOTS:
                errors.append("Please choose a time slot.")
            if not errors:
                ref = "BK-" + secrets.token_hex(3).upper()
                con = _db()
                with con:
                    con.execute("INSERT INTO bookings(ref,created_at,name,phone,tests,location,date,slot,address) "
                                "VALUES(?,?,?,?,?,?,?,?,?)", (ref, logutil.now_iso(), name, phone, json.dumps(tests),
                                                             loc, date, slot, address))
                con.close()
                logutil.log("portal", "booking", ref=ref, location=loc, tests=len(tests))
                logutil.log("sms_outbox", "booking-confirmation", phone=phone, code=ref,
                            note=f"Booking {ref} on {date} {slot} at {loc}")
                return redirect(url_for("book_done", ref=ref))
        return render_template("book.html", tests=content.TESTS, packages=content.PACKAGES,
                               locations=content.LOCATIONS, slots=content.TIME_SLOTS, form=form, errors=errors)

    @app.get("/book/<ref>")
    def book_done(ref):
        con = _db()
        row = con.execute("SELECT * FROM bookings WHERE ref=?", (ref,)).fetchone()
        con.close()
        if row is None:
            abort(404)
        return render_template("book_done.html", b=row, tests=json.loads(row["tests"]))

    # --------------------------------------------------------- patients
    @app.route("/login", methods=["GET", "POST"])
    def login():
        msg = None
        if request.method == "POST":
            phone = request.form.get("phone", "").strip()
            code = request.form.get("code", "").strip()
            if not code:
                if phone in patients():
                    otp = f"{secrets.randbelow(10**6):06d}"
                    otps[phone] = (otp, time.time() + 300, 0)
                    logutil.log("sms_outbox", "otp-sent", phone=phone, code=otp, note="lab SMS simulation")
                msg = "If this number is registered, we have sent a 6-digit code by SMS. It is valid for 5 minutes."
                return render_template("login.html", phone=phone, step="code", msg=msg)
            rec = otps.get(phone)
            if rec and rec[1] > time.time() and rec[2] < 5 and hmac.compare_digest(rec[0], code):
                otps.pop(phone, None)
                session.clear()
                session["phone"] = phone
                session["csrf"] = secrets.token_urlsafe(24)
                logutil.log("portal", "login", phone=phone)
                return redirect(url_for("my_reports"))
            if rec:
                otps[phone] = (rec[0], rec[1], rec[2] + 1)
            logutil.log("portal", "login-failed", phone=phone)
            return render_template("login.html", phone=phone, step="code", msg="That code is incorrect or has expired.",
                                   error=True)
        prefill = request.args.get("phone", "")
        return render_template("login.html", step="phone", msg=msg, phone=prefill if PHONE_RE.match(prefill) else "",
                               demo=content.DEMO_PATIENTS)

    @app.get("/logout")
    def logout():
        session.clear()
        return redirect(url_for("index"))

    def _require_patient():
        phone = session.get("phone")
        if not phone or phone not in patients():
            return None
        return phone

    @app.get("/reports")
    def my_reports():
        phone = _require_patient()
        if not phone:
            return redirect(url_for("login"))
        p = patients()[phone]
        con = _db()
        shares = con.execute("SELECT * FROM shares WHERE phone=? ORDER BY created_at DESC", (phone,)).fetchall()
        con.close()
        now = _now().isoformat()
        by_report = collections.defaultdict(list)
        for s in shares:
            state = "revoked" if s["revoked"] else ("expired" if s["expires_at"] < now else "active")
            by_report[s["report_id"]].append({**dict(s), "state": state,
                                              "url": url_for("shared", token=s["token"], _external=True)})
        reg = reports.registry()
        integrity = {}
        for rid in p["reports"]:
            try:
                integrity[rid] = verify_file(lab.head_office / "reports" / f"{rid}.pdf")["verdict"]
            except Exception:
                integrity[rid] = "INVALID"
        active = sum(1 for v in by_report.values() for s in v if s["state"] == "active")
        return render_template("dashboard.html", patient=p, phone=phone, shares=by_report, reg=reg,
                               integrity=integrity, active_shares=active, new_share=request.args.get("new"))

    @app.get("/reports/<rid>.pdf")
    def download(rid):
        phone = _require_patient()
        if not phone or rid not in patients().get(phone, {}).get("reports", []):
            abort(403)
        path = lab.head_office / "reports" / f"{rid}.pdf"
        logutil.log("portal", "report-download", phone=phone, report=rid)
        return send_file(path, mimetype="application/pdf", as_attachment=True, download_name=f"{rid}.pdf")

    @app.post("/reports/<rid>/share")
    def create_share(rid):
        phone = _require_patient()
        if not phone or rid not in patients()[phone]["reports"]:
            abort(403)
        check_csrf()
        token = secrets.token_urlsafe(18)
        con = _db()
        with con:
            con.execute("INSERT INTO shares(token,report_id,phone,created_at,expires_at) VALUES(?,?,?,?,?)",
                        (token, rid, phone, _now().isoformat(), (_now() + dt.timedelta(days=SHARE_DAYS)).isoformat()))
        con.close()
        logutil.log("portal", "share-created", report=rid, phone=phone)
        return redirect(url_for("my_reports", new=token) + f"#{rid}")

    @app.post("/shares/<token>/revoke")
    def revoke_share(token):
        phone = _require_patient()
        if not phone:
            abort(403)
        check_csrf()
        con = _db()
        with con:
            n = con.execute("UPDATE shares SET revoked=1 WHERE token=? AND phone=?", (token, phone)).rowcount
        con.close()
        if not n:
            abort(404)
        logutil.log("portal", "share-revoked", phone=phone)
        return redirect(url_for("my_reports"))

    def _share_or_404(token):
        con = _db()
        s = con.execute("SELECT * FROM shares WHERE token=?", (token,)).fetchone()
        con.close()
        if s is None:
            abort(404)
        state = "revoked" if s["revoked"] else ("expired" if s["expires_at"] < _now().isoformat() else "active")
        return s, state

    @app.get("/s/<token>")
    def shared(token):
        s, state = _share_or_404(token)
        if state != "active":
            return render_template("share.html", state=state, s=s), 410
        con = _db()
        with con:
            con.execute("UPDATE shares SET views=views+1 WHERE token=?", (token,))
            con.execute("INSERT INTO share_access VALUES(?,?,?,?)", (token, logutil.now_iso(), request.remote_addr,
                                                                     (request.user_agent.string or "")[:80]))
        con.close()
        pdf = (lab.head_office / "reports" / f"{s['report_id']}.pdf").read_bytes()
        result = reports.verify_report(pdf)
        logutil.log("portal", "share-opened", report=s["report_id"], verdict=result["verdict"])
        return render_template("share.html", state=state, s=s, result=result, reg=reports.registry().get(s["report_id"]))

    @app.get("/s/<token>/download")
    def shared_download(token):
        s, state = _share_or_404(token)
        if state != "active":
            abort(410)
        return send_file(lab.head_office / "reports" / f"{s['report_id']}.pdf", mimetype="application/pdf",
                         as_attachment=True, download_name=f"{s['report_id']}.pdf")

    # ------------------------------------------------------- verification
    @app.route("/verify", methods=["GET", "POST"])
    def verify():
        result, match, error = None, None, None
        rid = (request.values.get("id") or "").strip()
        claimed = reports.registry().get(rid) if rid else None
        if request.method == "POST":
            f = request.files.get("report")
            if not f or not f.filename:
                error = "Please choose the PDF report you received."
            else:
                data = f.read()
                result = reports.verify_report(data)
                match = reports.lookup_hash(data)
                logutil.log("portal", "report-verified", verdict=result["verdict"], file=f.filename,
                            register_match=bool(match))
        return render_template("verify.html", result=result, match=match, error=error, rid=rid, claimed=claimed)

    @app.post("/api/verify")
    def api_verify():
        data = request.get_data()
        res = reports.verify_report(data)
        res["register_match"] = reports.lookup_hash(data)
        return res

    @app.get("/verify/guide")
    def guide():
        return render_template("guide.html")

    @app.route("/verify/batch", methods=["GET", "POST"])
    def verify_batch():
        rows, error = [], None
        if request.method == "POST":
            files = [f for f in request.files.getlist("reports") if f and f.filename][:10]
            if not files:
                error = "Please choose one or more PDF reports (up to 10)."
            for f in files:
                data = f.read()
                res = reports.verify_report(data)
                s0 = (res.get("signatures") or [{}])[0]
                rows.append({"name": f.filename[:80], "sha256": hashlib.sha256(data).hexdigest(),
                             "verdict": res["verdict"], "explanation": res["explanation"],
                             "signer": s0.get("signer"), "time": s0.get("signing_time"),
                             "match": reports.lookup_hash(data)})
            if rows:
                logutil.log("portal", "batch-verified", files=len(rows),
                            verdicts=collections.Counter(r["verdict"] for r in rows))
        return render_template("verify_batch.html", rows=rows, error=error)

    # --------------------------------------------------------- tamper lab
    tamper_dir = lab.head_office / "tamper"

    def _forge(attack: str, rid: str, meta: dict, text: str) -> tuple[bytes, str]:
        original = (lab.head_office / "reports" / f"{rid}.pdf").read_bytes()
        concl = meta.get("conclusion", "")
        if attack == "edit":
            old = concl.encode("latin-1", "replace")
            new = (text.upper().encode("latin-1", "replace") + b" " * len(old))[:len(old)]
            if not old or old not in original:
                raise ValueError("the conclusion text was not found in the PDF")
            return original.replace(old, new, 1), (f"Replaced the bytes '{concl}' with '{new.decode('latin-1')}' "
                                                   "in place (same length, so the PDF still opens normally).")
        if attack == "revision":
            from pyhanko.pdf_utils import generic
            from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
            w = IncrementalPdfFileWriter(io.BytesIO(original))
            w.set_info(generic.DictionaryObject({generic.NameObject("/Title"): generic.TextStringObject(
                f"Laboratory report {rid} - {text.upper()}")}))
            w.update_root()
            out = io.BytesIO()
            w.write(out)
            return out.getvalue(), ("Appended a new PDF revision after the signature (the signed bytes are untouched, "
                                    "but the document a viewer shows is no longer the one that was signed).")
        if attack == "rebuild":
            days = 0
            try:
                days = (dt.date.today() - dt.date.fromisoformat(meta.get("date", ""))).days
            except ValueError:
                pass
            rep_ = reports.synthetic_report(rid, meta.get("pathologist", ""), text.upper()[:40] or "NORMAL",
                                            panel=meta.get("panel", "General Health Screen"),
                                            patient_name=meta.get("patient_name", ""),
                                            patient_id=meta.get("patient_id", ""), age_sex="--", days_ago=max(days, 0))
            tmp = tamper_dir / f"build-{secrets.token_hex(6)}.pdf"
            reports.generate_report_pdf(rep_, tmp)
            data = tmp.read_bytes()
            tmp.unlink()
            return data, ("Generated a new PDF with the same layout, QR code and pathologist name, but with "
                          "the forged result. Without the pathologist's private key it cannot carry a valid signature.")
        raise ValueError("unknown attack")

    @app.route("/tamper-lab", methods=["GET", "POST"])
    def tamper_lab():
        reg = reports.registry()
        ids = sorted(reg)
        rid = request.values.get("rid") or (ids[0] if ids else "")
        attack = request.values.get("attack", "edit")
        text = (request.values.get("text") or "POSITIVE")[:40]
        out, error = None, None
        if request.method == "POST":
            check_csrf()
            if rid not in reg or attack not in ATTACKS:
                abort(400, "Unknown report or attack.")
            tamper_dir.mkdir(parents=True, exist_ok=True)
            for old in tamper_dir.glob("*.pdf"):  # forged files are kept for one hour only
                if time.time() - old.stat().st_mtime > 3600:
                    old.unlink(missing_ok=True)
            meta = report_meta(rid)
            try:
                forged, how = _forge(attack, rid, meta, text)
            except Exception as e:
                error = f"The forgery could not be produced: {e}"
            else:
                token = secrets.token_urlsafe(12)
                (tamper_dir / f"{token}.pdf").write_bytes(forged)
                orig_path = lab.head_office / "reports" / f"{rid}.pdf"
                original = orig_path.read_bytes()
                out = {"how": how, "token": token,
                       "original": {"sha256": hashlib.sha256(original).hexdigest(), "res": verify_file(orig_path),
                                    "match": reports.lookup_hash(original), "size": len(original)},
                       "forged": {"sha256": hashlib.sha256(forged).hexdigest(), "res": reports.verify_report(forged),
                                  "match": reports.lookup_hash(forged), "size": len(forged)}}
                logutil.log("portal", "tamper-lab", report=rid, attack=attack, verdict=out["forged"]["res"]["verdict"])
        meta = report_meta(rid) if rid else {}
        return render_template("tamper_lab.html", ids=ids, rid=rid, attack=attack, text=text, attacks=ATTACKS,
                               out=out, error=error, meta=meta, reg=reg)

    @app.get("/tamper-lab/<token>.pdf")
    def tamper_download(token):
        if not re.fullmatch(r"[A-Za-z0-9_-]{8,40}", token):
            abort(404)
        path = tamper_dir / f"{token}.pdf"
        if not path.exists():
            abort(410, "This forged sample has expired. Create a new one in the tamper lab.")
        return send_file(path, mimetype="application/pdf", as_attachment=True, download_name="forged-report.pdf")

    # ---------------------------------------------------------- evidence
    EV_FILES = ("TEST_RESULTS.md", "INDEX.md", "EX6_measurements.md", "certificates.md")

    @app.get("/evidence")
    def evidence():
        items = evidence_items()
        reqs = sorted({r.strip() for i in items for r in str(i.get("requirement", "")).split(",") if r.strip()},
                      key=lambda r: (r[:2], int(re.sub(r"\D", "", r) or 0)))
        ex6 = None
        p = EVIDENCE / "EX6_measurements.json"
        if p.exists():
            ex6 = json.loads(p.read_text())
        return render_template("evidence.html", items=items, reqs=reqs, ex6=ex6,
                               files=[f for f in EV_FILES if (EVIDENCE / f).exists()],
                               passed=sum(1 for i in items if i.get("passed")))

    @app.get("/evidence/<name>")
    def evidence_file(name):
        if name in EV_FILES:
            path = EVIDENCE / name
        elif re.fullmatch(r"TC-\d{2}[a-z]?\.json", name):
            path = EVIDENCE / "tests" / name
        else:
            abort(404)
        if not path.exists():
            abort(404)
        return send_file(path, mimetype="application/json" if name.endswith(".json") else "text/plain")

    # ----------------------------------------------------------- contact
    @app.route("/contact", methods=["GET", "POST"])
    def contact():
        form, errors, done = {}, [], None
        if request.method == "POST":
            check_csrf()
            form = request.form
            name, phone = form.get("name", "").strip(), form.get("phone", "").strip()
            email, topic = form.get("email", "").strip(), form.get("topic", "")
            message = form.get("message", "").strip()
            if not 2 <= len(name) <= 80:
                errors.append("Please enter your name.")
            if phone and not PHONE_RE.match(phone):
                errors.append("Please enter an 11-digit Bangladeshi mobile number (01XXXXXXXXX) or leave it empty.")
            if email and not EMAIL_RE.match(email):
                errors.append("Please enter a valid e-mail address or leave it empty.")
            if not phone and not email:
                errors.append("Please give a phone number or an e-mail address so we can reply.")
            if topic not in CONTACT_TOPICS:
                errors.append("Please choose a topic.")
            if not 10 <= len(message) <= 2000:
                errors.append("Please write a message (10 to 2,000 characters).")
            if not errors:
                done = "MSG-" + secrets.token_hex(3).upper()
                con = _db()
                with con:
                    con.execute("INSERT INTO contacts(ref,created_at,name,phone,email,topic,message) VALUES(?,?,?,?,?,?,?)",
                                (done, logutil.now_iso(), name, phone, email, topic, message))
                con.close()
                logutil.log("portal", "contact-message", ref=done, topic=topic)
                if topic in ("Report authenticity concern", "Security or privacy concern"):
                    logutil.alert("portal", "MEDIUM", f"public report: {topic} ({done})", ref=done)
                form = {}
        return render_template("contact.html", form=form, errors=errors, done=done, topics=CONTACT_TOPICS,
                               locations=content.LOCATIONS)

    # -------------------------------------------------------- trust center
    def _fp(path):
        c = keystore.load_cert(path)
        return {"subject": c.subject.rfc4514_string(), "sha256": keystore.fingerprint(c),
                "serial": format(c.serial_number, "x"), "not_before": c.not_valid_before_utc.date(),
                "not_after": c.not_valid_after_utc.date(), "key": policy.key_type(c.public_key())}

    def _crl_info():
        p = lab.public / "crl" / "issuing.crl"
        crl = x509.load_der_x509_crl(p.read_bytes())
        num = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        return {"number": num, "this_update": crl.last_update_utc, "next_update": crl.next_update_utc,
                "revoked": len(list(crl)), "fresh": crl.next_update_utc > _now()}

    @app.get("/trust")
    def trust():
        certs = store.all_certs()
        now = _now()
        inventory = [{"name": c["name"], "profile": c["profile"], "serial": c["serial"], "status": c["status"],
                      "reason": c["revocation_reason"], "not_after": c["not_after"][:10],
                      "expired": dt.datetime.fromisoformat(c["not_after"]) <= now} for c in certs]
        deployed = sorted((i for i in expiry.scan(raise_alerts=False) if i["source"] == "deployed"),
                          key=lambda i: i["days_left"])
        up = logutil.read("upload_api")
        refused = [x for x in up if x["event"] in ("tls-handshake-refused", "upload-refused")]
        accepted = [x for x in up if x["event"] == "upload-accepted"]
        reasons = collections.Counter((x.get("reason") or x.get("code") or "?")[:90] for x in refused).most_common(6)
        with store.connect() as con:
            ra_refused = [dict(r) for r in con.execute(
                "SELECT id, kind, created_at, requester, channel, urgent, note FROM requests "
                "WHERE status='refused' ORDER BY id DESC LIMIT 25")]
            ra_done = con.execute("SELECT COUNT(*) FROM requests WHERE status='done'").fetchone()[0]
        se_alerts = [a for a in logutil.read("alerts") if a["source"] == "registration-authority"]
        entries = translog._entries(lab.translog)
        tests = evidence_items()
        return render_template("trust/index.html", crl=_crl_info(), root=_fp(lab.public / "root.cert.pem"),
                               issuing=_fp(lab.public / "issuing.cert.pem"), inventory=inventory, deployed=deployed,
                               accepted=len(accepted), refused=len(refused), reasons=reasons,
                               recent=[x for x in reversed(up)][:8], ra_refused=ra_refused, ra_done=ra_done,
                               se_alerts=len(se_alerts), log_len=len(entries),
                               log_ok=not translog.verify_chain(entries), tests=tests,
                               tests_passed=sum(1 for t in tests if t.get("passed")),
                               ocsp=settings.ocsp_url(), P=policy)

    @app.get("/trust/repository")
    def trust_repository():
        return render_template("trust/repository.html", root=_fp(lab.public / "root.cert.pem"),
                               issuing=_fp(lab.public / "issuing.cert.pem"), crl=_crl_info(),
                               ocsp=settings.ocsp_url(), crl_url=settings.crl_url())

    @app.get("/trust/policy")
    def trust_policy():
        profiles = [p for p in policy.PROFILES.values()]
        return render_template("trust/policy.html", profiles=profiles, P=policy)

    def _translog_public():
        entries = translog._entries(lab.translog)
        rows = []
        for e in entries:
            if e["event"] == "issued":
                rows.append({"seq": e["seq"], "ts": e["ts"], "event": "issued", "name": _cn(e["subject"]),
                             "profile": e["profile"], "serial": e["serial"], "not_after": e["not_after"][:10],
                             "approvals": len(e.get("approvals") or []), "break_glass": e.get("break_glass"),
                             "hash": e["entry_hash"]})
            elif e["event"] == "revoked":
                rows.append({"seq": e["seq"], "ts": e["ts"], "event": "revoked", "name": "", "profile": "",
                             "serial": e["serial"], "reason": e.get("reason"), "hash": e["entry_hash"]})
        return entries, rows

    @app.get("/trust/transparency")
    def trust_transparency():
        entries, rows = _translog_public()
        problems = translog.verify_chain(entries)
        return render_template("trust/transparency.html", rows=list(reversed(rows)), problems=problems,
                               total=len(entries), head=entries[-1]["entry_hash"] if entries else translog.GENESIS)

    @app.get("/pki/<name>")
    def pki_file(name):
        files = {"root.cert.pem": (lab.public / "root.cert.pem", "application/x-pem-file"),
                 "issuing.cert.pem": (lab.public / "issuing.cert.pem", "application/x-pem-file"),
                 "chain.pem": (lab.public / "chain.pem", "application/x-pem-file"),
                 "issuing.crl": (lab.public / "crl" / "issuing.crl", "application/pkix-crl"),
                 "root.crl": (lab.public / "root.crl", "application/pkix-crl")}
        if name not in files:
            abort(404)
        path, mime = files[name]
        return send_file(path, mimetype=mime, as_attachment=True, download_name=name)

    @app.get("/root.cert.pem")
    def root_cert():
        return send_file(lab.public / "root.cert.pem", mimetype="application/x-pem-file")

    # ------------------------------------------------------- lab helpers
    @app.get("/lab/sms")
    def lab_sms():
        msgs = list(reversed(logutil.read("sms_outbox")))[:15]
        return render_template("lab_sms.html", msgs=msgs)

    # ========================================================= IT console
    def _admin(template, **kw):
        return render_template(f"admin/{template}", **kw)

    @app.get("/admin")
    @app.get("/admin/")
    def admin_overview():
        certs = store.all_certs()
        exp = expiry.scan(raise_alerts=False)
        soon = [i for i in exp if i["severity"] in ("WARNING", "CRITICAL") and i["source"] == "deployed"]
        alerts = logutil.read("alerts")
        day_ago = (_now() - dt.timedelta(days=1)).isoformat()
        recent_alerts = [a for a in alerts if a["ts"] >= day_ago]
        up = logutil.read("upload_api")
        refused = [x for x in up if x["event"] in ("tls-handshake-refused", "upload-refused")]
        accepted = [x for x in up if x["event"] == "upload-accepted"]
        reasons = collections.Counter((x.get("reason") or x.get("code") or "?") for x in refused).most_common(6)
        entries = translog._entries(lab.translog)
        con = _db()
        bookings = con.execute("SELECT COUNT(*) FROM bookings").fetchone()[0]
        active_shares = con.execute("SELECT COUNT(*) FROM shares WHERE revoked=0 AND expires_at>?",
                                    (_now().isoformat(),)).fetchone()[0]
        con.close()
        services = [("Repository (OCSP/CRL/TSA)", settings.port("OCSP")), ("Patient portal", settings.port("PORTAL")),
                    ("Branch upload API (mTLS)", settings.port("UPLOAD")), ("HTTP redirect", settings.port("REDIRECT"))]
        return _admin("overview.html",
                      kpi={"valid": sum(c["status"] == "valid" for c in certs),
                           "revoked": sum(c["status"] == "revoked" for c in certs), "soon": len(soon),
                           "alerts": len(recent_alerts), "accepted": len(accepted), "refused": len(refused),
                           "bookings": bookings, "shares": active_shares, "log": len(entries),
                           "log_ok": not translog.verify_chain(entries)},
                      reasons=reasons, alerts=list(reversed(alerts))[:8], soon=soon, crl=_crl_info(),
                      services=[(n, p, _port_up(p)) for n, p in services])

    @app.get("/admin/certificates")
    def admin_certs():
        items = sorted(expiry.scan(raise_alerts=False), key=lambda i: i["days_left"])
        rows = store.all_certs()
        return _admin("certificates.html", items=items, rows=rows)

    @app.get("/admin/alerts")
    def admin_alerts():
        return _admin("alerts.html", alerts=list(reversed(logutil.read("alerts")))[:200])

    @app.get("/admin/requests")
    def admin_requests():
        with store.connect() as con:
            rows = [dict(r) | {"approvals": store.approvals_of(r)} for r in
                    con.execute("SELECT * FROM requests ORDER BY id DESC")]
        return _admin("requests.html", rows=rows)

    @app.get("/admin/connections")
    def admin_connections():
        up = list(reversed(logutil.read("upload_api")))[:200]
        portal_tls = [x for x in reversed(logutil.read("portal")) if x["event"] == "tls-handshake-refused"][:50]
        return _admin("connections.html", rows=up, portal_tls=portal_tls)

    @app.get("/admin/transparency")
    def admin_transparency():
        entries = translog._entries(lab.translog)
        acks = translog.acknowledgements()
        rows = []
        for e in reversed(entries):
            flags = []
            if e["event"] == "issued":
                cert = x509.load_der_x509_certificate(base64.b64decode(e["cert_der_b64"]))
                flags = policy.check_certificate(cert)
                if e.get("break_glass"):
                    flags.append("break-glass")
            rows.append({**e, "flags": flags, "ack": acks.get(e.get("serial", ""))})
        return _admin("transparency.html", rows=rows, problems=translog.verify_chain(entries))

    @app.get("/admin/bookings")
    def admin_bookings():
        con = _db()
        b = con.execute("SELECT * FROM bookings ORDER BY created_at DESC").fetchall()
        s = con.execute("SELECT * FROM shares ORDER BY created_at DESC").fetchall()
        m = con.execute("SELECT * FROM contacts ORDER BY created_at DESC").fetchall()
        con.close()
        return _admin("bookings.html", bookings=b, shares=s, messages=m, now=_now().isoformat())

    # ---- pathologist signing studio (local only): create a case, review, sign with the personal key
    def _signers():
        out = []
        for key, (email, title) in bootstrap.PATHOLOGISTS.items():
            path = lab.signer(key) / "signing.cert.pem"
            if not path.exists():
                continue
            c = keystore.load_cert(path)
            row = store.cert_row(format(c.serial_number, "x"))
            out.append({"key": key, "email": email, "title": title, "serial": format(c.serial_number, "x"),
                        "not_after": c.not_valid_after_utc.date(), "key_type": policy.key_type(c.public_key()),
                        "status": row["status"] if row else "unknown", "subject": c.subject.rfc4514_string()})
        return out

    def _seed_cases(con):
        if con.execute("SELECT COUNT(*) FROM cases").fetchone()[0]:
            return
        seed = [("01700000001", "Lipid Profile", "WITHIN REFERENCE LIMITS", "52 / M"),
                ("01700000000", "Thyroid Profile", "EUTHYROID", "34 / F"),
                ("01700000002", "Complete Blood Count", "NORMAL", "27 / F")]
        with con:
            for ph, panel, concl, age in seed:
                con.execute("INSERT INTO cases(created_at,phone,panel,conclusion,age_sex) VALUES(?,?,?,?,?)",
                            (logutil.now_iso(), ph, panel, concl, age))

    @app.get("/admin/studio")
    def admin_studio():
        con = _db()
        _seed_cases(con)
        cases = con.execute("SELECT * FROM cases ORDER BY status='signed', id DESC").fetchall()
        con.close()
        pts = patients()
        log = [x for x in logutil.read("reports") if x["event"] == "report-signed"][-6:]
        return _admin("studio.html", signers=_signers(), cases=cases, pts=pts, panels=list(reports.PANELS),
                      log=list(reversed(log)), msg=request.args.get("msg"), err=request.args.get("err"))

    @app.post("/admin/studio/case")
    def admin_studio_case():
        check_csrf()
        f = request.form
        if f.get("phone") not in patients() or f.get("panel") not in reports.PANELS:
            abort(400, "Unknown patient or test panel.")
        concl = re.sub(r"[^A-Za-z0-9 ,./()-]", "", f.get("conclusion", "")).strip().upper()[:40] or "NORMAL"
        age = re.sub(r"[^0-9A-Za-z /]", "", f.get("age_sex", ""))[:10] or "--"
        con = _db()
        with con:
            con.execute("INSERT INTO cases(created_at,phone,panel,conclusion,age_sex) VALUES(?,?,?,?,?)",
                        (logutil.now_iso(), f["phone"], f["panel"], concl, age))
        con.close()
        return redirect(url_for("admin_studio", msg="Case added to the queue."))

    @app.post("/admin/studio/sign")
    def admin_studio_sign():
        check_csrf()
        signer = request.form.get("signer", "")
        if signer not in bootstrap.PATHOLOGISTS:
            abort(400, "Unknown pathologist.")
        if not request.form.get("reviewed"):
            return redirect(url_for("admin_studio", err="Tick the review confirmation before signing."))
        con = _db()
        case = con.execute("SELECT * FROM cases WHERE id=?", (request.form.get("case", type=int),)).fetchone()
        if case is None or case["status"] != "pending":
            con.close()
            abort(400, "This case is not waiting for sign-off.")
        pts = patients()
        p = pts[case["phone"]]
        nums = [int(r[2:]) for r in reports.registry() if re.fullmatch(r"R-\d+", r)]
        rid = f"R-{max(nums + [1000]) + 1}"
        title = bootstrap.PATHOLOGISTS[signer][1]
        rep_ = reports.synthetic_report(rid, title, case["conclusion"], panel=case["panel"], patient_name=p["name"],
                                        patient_id=p["patient_id"], age_sex=case["age_sex"])
        unsigned = lab.head_office / "reports" / "unsigned" / f"{rid}.pdf"
        try:
            reports.generate_report_pdf(rep_, unsigned)
            signed = reports.sign_report(unsigned, lab.head_office / "reports" / f"{rid}.pdf", lab.signer(signer))
        except Exception as e:
            con.close()
            logutil.log("portal", "studio-sign-failed", case=case["id"], error=f"{type(e).__name__}: {e}"[:200])
            return redirect(url_for("admin_studio", err=f"Signing failed ({type(e).__name__}). Is the repository "
                                    "(timestamp service) running? Nothing was issued."))
        finally:
            unsigned.unlink(missing_ok=True)
        reports.register(rep_, signed, title)
        p["reports"].append(rid)
        p.setdefault("details", {})[rid] = {"panel": case["panel"], "date": rep_["reported"], "pathologist": title,
                                            "conclusion": case["conclusion"]}
        (lab.head_office / "patients.json").write_text(json.dumps(pts, indent=2))
        with con:
            con.execute("UPDATE cases SET status='signed', report_id=?, signer=?, signed_at=? WHERE id=?",
                        (rid, signer, logutil.now_iso(), case["id"]))
        con.close()
        logutil.log("portal", "studio-signed", report=rid, signer=signer, case=case["id"])
        logutil.log("sms_outbox", "report-ready", phone=case["phone"], code=rid,
                    note=f"Your {case['panel']} report {rid} is ready in the patient portal")
        return redirect(url_for("admin_studio", msg=f"{rid} signed by {title}, timestamped and registered. "
                                "The patient can now download it."))

    # ---- security documentation (CR1, CR2, CR3, CR10, CR11, A6)
    def _risk_cell(l, i):
        r = l * i
        cls = "risk h" if r >= 15 else ("risk m" if r >= 8 else "risk l")
        return (f"{r} {'High' if r >= 15 else ('Medium' if r >= 8 else 'Low')}", cls)

    DOCS = {
        "assets": ("Asset inventory (A1)", "CR1 — every key, certificate, database and log treated as an asset. "
                   "Sensitivity is Confidentiality / Integrity / Availability.",
                   ["ID", "Asset", "Type", "Location", "Owner", "C/I/A", "Protection"], lambda: content.ASSETS),
        "stakeholders": ("Stakeholder register (A2)", "CR2 — stakeholder needs, conflicts and how the design "
                         "addresses them.", ["Stakeholder", "Needs", "Conflicts with", "How the design addresses it"],
                         lambda: content.STAKEHOLDERS),
        "threats": ("Threat model & risk register (A3)", "CR3 — STRIDE threats per trust boundary, covering the "
                    "three track classes (misissuance, expiry/revocation, downgrade) plus key theft, forgery and the "
                    "AI-driven threat. Likelihood (L) and impact (I) on a 1–5 scale. ATT&CK IDs must be verified.",
                    ["ID", "Threat (STRIDE)", "Asset", "Class", "ATT&CK", "L", "I", "Risk", "Control(s)", "Test"],
                    lambda: [r[:7] + (_risk_cell(r[5], r[6]),) + r[7:] for r in content.RISKS]),
        "standards": ("Standards mapping & gap analysis (A5)", "CR10 — standards applied, where they are silent or "
                      "conflict, and the principles-based resolution.",
                      ["Standard", "Scope", "How applied", "Gap or conflict", "Resolution"],
                      lambda: content.STANDARDS),
        "decisions": ("Design decision record (A4)", "CR11 — trade-offs with alternatives, criteria, choice, "
                      "residual risk and the test that checks it.",
                      ["ID", "Decision", "Alternatives", "Criteria", "Choice & justification", "Residual risk", "Test"],
                      lambda: content.DECISIONS),
        "interactions": ("Interaction matrix (A6)", "Where two requirements interact or conflict, and how it was "
                         "resolved.", ["Requirement A", "Requirement B", "Interaction / conflict", "Resolution"],
                         lambda: content.INTERACTIONS),
    }

    @app.get("/admin/security/architecture")
    def admin_architecture():
        return _admin("architecture.html", components=content.COMPONENT_MAP, flows=content.DATA_FLOWS)

    @app.get("/admin/security/<doc>")
    def admin_doc(doc):
        if doc not in DOCS:
            abort(404)
        title, intro, cols, rows = DOCS[doc]
        extra = content.CONFLICTS if doc == "stakeholders" else None
        return _admin("doc.html", title=title, intro=intro, cols=cols, rows=rows(), doc=doc, conflicts=extra)

    return app


def redirect_app() -> Flask:
    app = Flask("redirect")

    @app.route("/", defaults={"path": ""})
    @app.route("/<path:path>")
    def to_https(path):
        target = f"https://{settings.PORTAL_HOST}:{settings.port('PORTAL')}/{path}"
        if request.query_string:
            target += "?" + request.query_string.decode()
        return redirect(target, code=301)

    return app


def build_servers(host="127.0.0.1"):
    from werkzeug.serving import make_server

    lab = settings.lab()
    ho = lab.head_office
    ctx = tlsconf.portal_context(ho / "portal.cert.pem", ho / "portal.key.pem", settings.passphrase("KEY"))
    https = tlsconf.serve(create_app(), host, settings.port("PORTAL"), ctx, "portal", "portal")
    http = make_server(host, settings.port("REDIRECT"), redirect_app(), threaded=True,
                       request_handler=tlsconf.TLSRequestHandler)
    return https, http


if __name__ == "__main__":
    import threading

    s, r = build_servers()
    threading.Thread(target=r.serve_forever, daemon=True).start()
    print(f"portal on https://{settings.PORTAL_HOST}:{settings.port('PORTAL')} (HTTP redirect on :{settings.port('REDIRECT')})")
    s.serve_forever()
