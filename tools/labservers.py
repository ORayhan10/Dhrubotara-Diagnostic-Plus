"""Start lab services in-process (threads) -- used by the test-suite, the EX6
measurements and the scripted demo. ``run_lab.py`` is the multi-process way."""
from __future__ import annotations

import socket
import threading
import time
import warnings

warnings.filterwarnings("ignore", message=".*DSA is deprecated.*")

from pki import settings  # noqa: E402


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Running:
    def __init__(self):
        self.servers = {}

    def add(self, name, srv):
        self.servers[name] = srv
        threading.Thread(target=srv.serve_forever, daemon=True, name=name).start()

    def stop(self, name=None):
        for n in ([name] if name else list(self.servers)):
            srv = self.servers.pop(n, None)
            if srv:
                srv.shutdown()
                srv.server_close()


def start(repository=True, portal=True, upload=True, upload_checker=None) -> Running:
    from services import portal as portal_mod
    from services import repository as repo_mod
    from services import upload_api

    r = Running()
    if repository:
        r.add("repository", repo_mod.serve(port=settings.port("OCSP")))
    if portal:
        https, http = portal_mod.build_servers()
        r.add("portal", https)
        r.add("redirect", http)
    if upload:
        r.add("upload", upload_api.build_server(checker=upload_checker))
    time.sleep(0.3)
    return r
