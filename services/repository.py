"""Repository service on the issuing-CA machine (plain HTTP, port 8888).

Serves:  POST /ocsp, GET /ocsp/<b64>  -- OCSP responder (RFC 6960)
         GET  /crl/issuing.crl, /crl/root.crl  -- CRLs (DER)
         GET  /certs/root.cert.pem, /certs/issuing.cert.pem, /certs/chain.pem
         POST /tsa  -- RFC 3161 time-stamping authority (lab)

Plain HTTP is the norm for OCSP/CRL distribution: every object served is itself
signed, and using HTTPS here would create a circular dependency (to check the
server certificate you would need the revocation service).
"""
from __future__ import annotations

import base64
import time
import warnings

warnings.filterwarnings("ignore", message=".*DSA is deprecated.*")

from flask import Flask, Response, abort, request, send_file  # noqa: E402

from pki import ca, logutil, reports, settings  # noqa: E402


def create_app() -> Flask:
    app = Flask(__name__)
    lab = settings.lab()
    state = {"stamper": None}

    def stamper():
        if state["stamper"] is None:
            state["stamper"] = reports.tsa_stamper()
        return state["stamper"]

    def _ocsp(der: bytes) -> Response:
        t0 = time.perf_counter()
        out = ca.ocsp_respond(der)
        logutil.log("repository", "ocsp", ms=round((time.perf_counter() - t0) * 1000, 1),
                    peer=request.remote_addr)
        return Response(out, mimetype="application/ocsp-response")

    @app.post("/ocsp")
    def ocsp_post():
        return _ocsp(request.get_data())

    @app.get("/ocsp/<path:b64>")
    def ocsp_get(b64):
        try:
            return _ocsp(base64.b64decode(b64))
        except ValueError:
            abort(400)

    @app.get("/crl/<name>")
    def crl(name):
        path = {"issuing.crl": lab.public / "crl" / "issuing.crl", "root.crl": lab.public / "root.crl"}.get(name)
        if path is None or not path.exists():
            abort(404)
        return send_file(path, mimetype="application/pkix-crl", max_age=60)

    @app.get("/certs/<name>")
    def certs(name):
        if name not in ("root.cert.pem", "issuing.cert.pem", "chain.pem"):
            abort(404)
        return send_file(lab.public / name, mimetype="application/x-pem-file")

    @app.post("/tsa")
    def tsa():
        if request.mimetype != "application/timestamp-query":
            abort(415)
        return Response(reports.tsa_respond(request.get_data(), stamper()), mimetype="application/timestamp-reply")

    @app.get("/")
    def index():
        return {"service": "dhrubotara lab repository", "ocsp": "/ocsp", "crl": "/crl/issuing.crl",
                "tsa": "/tsa"}

    return app


def serve(host="127.0.0.1", port=None):
    from werkzeug.serving import make_server

    from werkzeug.serving import WSGIRequestHandler

    class QuietHandler(WSGIRequestHandler):
        def log_request(self, *a, **kw):
            pass

    srv = make_server(host, port or settings.port("OCSP"), create_app(), threaded=True, request_handler=QuietHandler)
    return srv


if __name__ == "__main__":
    s = serve()
    print(f"repository (OCSP/CRL/TSA) on http://{settings.OCSP_HOST}:{settings.port('OCSP')}")
    s.serve_forever()
