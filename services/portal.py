"""Patient portal replica -- https://portal.dhrubotara.test:8443 (CR5, CR8).

Minimal placeholder portal (the spec puts a full portal out of scope):
* TLS 1.3 only, full chain served, HSTS, HTTP -> HTTPS redirect (port 8080);
* patient log-in with phone number + one-time code (the "SMS" is written to
  logs/sms_outbox.jsonl in the lab);
* download of the patient's *signed* PDF reports;
* public /verify page + one-page guide so a doctor or employer can check a
  forwarded report without an account (stakeholder need: "no extra logins");
* /admin/certificates: expiry dashboard for the IT officers (lab: localhost).
"""
from __future__ import annotations

import hmac
import json
import secrets
import time
import warnings

warnings.filterwarnings("ignore", message=".*DSA is deprecated.*")

from flask import Flask, abort, redirect, render_template, request, send_file, session, url_for  # noqa: E402

from pki import expiry, logutil, reports, settings, tlsconf  # noqa: E402


def create_app() -> Flask:
    app = Flask(__name__)
    lab = settings.lab()
    app.secret_key = secrets.token_bytes(32)
    app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                      MAX_CONTENT_LENGTH=10 * 1024 * 1024, PERMANENT_SESSION_LIFETIME=900)
    otps: dict[str, tuple[str, float, int]] = {}

    def patients():
        return json.loads((lab.head_office / "patients.json").read_text())

    @app.after_request
    def security_headers(resp):
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'"
        return resp

    @app.context_processor
    def tls_info():
        return {"tls_version": request.environ.get("SSL_PROTOCOL"), "tls_cipher": request.environ.get("SSL_CIPHER")}

    @app.get("/")
    def index():
        return render_template("index.html")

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
                msg = "If this number is registered, a 6-digit code has been sent by SMS (lab: logs/sms_outbox.jsonl)."
                return render_template("login.html", phone=phone, step="code", msg=msg)
            rec = otps.get(phone)
            if rec and rec[1] > time.time() and rec[2] < 5 and hmac.compare_digest(rec[0], code):
                otps.pop(phone, None)
                session.clear()
                session["phone"] = phone
                logutil.log("portal", "login", phone=phone)
                return redirect(url_for("my_reports"))
            if rec:
                otps[phone] = (rec[0], rec[1], rec[2] + 1)
            logutil.log("portal", "login-failed", phone=phone)
            return render_template("login.html", phone=phone, step="code", msg="Code incorrect or expired.")
        return render_template("login.html", step="phone", msg=msg)

    @app.get("/logout")
    def logout():
        session.clear()
        return redirect(url_for("index"))

    @app.get("/reports")
    def my_reports():
        phone = session.get("phone")
        if not phone:
            return redirect(url_for("login"))
        p = patients()[phone]
        return render_template("reports.html", patient=p)

    @app.get("/reports/<rid>.pdf")
    def download(rid):
        phone = session.get("phone")
        if not phone or rid not in patients().get(phone, {}).get("reports", []):
            abort(403)
        path = lab.head_office / "reports" / f"{rid}.pdf"
        logutil.log("portal", "report-download", phone=phone, report=rid)
        return send_file(path, mimetype="application/pdf", as_attachment=True, download_name=f"{rid}.pdf")

    @app.route("/verify", methods=["GET", "POST"])
    def verify():
        result = None
        if request.method == "POST":
            f = request.files.get("report")
            if not f:
                return render_template("verify.html", result=None, error="Please choose a PDF file.")
            result = reports.verify_report(f.read())
            logutil.log("portal", "report-verified", verdict=result["verdict"], file=f.filename)
        return render_template("verify.html", result=result, error=None)

    @app.post("/api/verify")
    def api_verify():
        return reports.verify_report(request.get_data())

    @app.get("/verify/guide")
    def guide():
        return render_template("guide.html")

    @app.get("/admin/certificates")
    def admin_certs():
        if request.remote_addr not in ("127.0.0.1", "::1"):
            abort(403)
        items = sorted(expiry.scan(raise_alerts=False), key=lambda i: i["days_left"])
        alerts = list(reversed(logutil.read("alerts")))[:15]
        return render_template("admin.html", items=items, alerts=alerts)

    @app.get("/root.cert.pem")
    def root_cert():
        return send_file(lab.public / "root.cert.pem", mimetype="application/x-pem-file")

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
