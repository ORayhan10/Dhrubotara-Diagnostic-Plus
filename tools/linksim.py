"""Branch-link simulator: a TCP proxy that adds latency or drops the link.

Modes
  up         forward traffic, adding ``latency_ms`` one-way to every chunk
  blackhole  accept connections but never forward (packets lost, client times out)
  refuse     close every connection immediately (link down / RST)

  python -m tools.linksim --listen 19443 --target 127.0.0.1:9443 --latency 300
"""
from __future__ import annotations

import argparse
import socket
import threading
import time


class LinkSim:
    def __init__(self, listen_port: int, target_host: str, target_port: int, latency_ms: float = 0,
                 mode: str = "up"):
        self.target = (target_host, target_port)
        self.latency_ms = latency_ms
        self.mode = mode
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", listen_port))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(64)
        self._stop = threading.Event()
        self._held: list[socket.socket] = []

    def set(self, mode: str | None = None, latency_ms: float | None = None):
        if mode is not None:
            self.mode = mode
        if latency_ms is not None:
            self.latency_ms = latency_ms

    def start(self) -> "LinkSim":
        threading.Thread(target=self._accept_loop, daemon=True).start()
        return self

    def stop(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        for s in self._held:
            try:
                s.close()
            except OSError:
                pass

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            if self.mode == "refuse":
                c.close()
            elif self.mode == "blackhole":
                self._held.append(c)
            else:
                threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c: socket.socket):
        try:
            u = socket.create_connection(self.target, timeout=10)
        except OSError:
            c.close()
            return
        threading.Thread(target=self._pump, args=(c, u), daemon=True).start()
        threading.Thread(target=self._pump, args=(u, c), daemon=True).start()

    def _pump(self, src: socket.socket, dst: socket.socket):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                if self.mode != "up":
                    break
                if self.latency_ms:
                    time.sleep(self.latency_ms / 1000)
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--latency", type=float, default=0)
    ap.add_argument("--mode", default="up", choices=["up", "blackhole", "refuse"])
    a = ap.parse_args()
    h, p = a.target.rsplit(":", 1)
    LinkSim(a.listen, h, int(p), a.latency, a.mode).start()
    print(f"link {a.listen} -> {a.target} mode={a.mode} latency={a.latency} ms (Ctrl+C to stop)")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
