"""Out-of-band (OOB) interaction collaborator.

Some of the highest-impact bugs are *blind*: the server is coerced into making a
request (SSRF), reading an entity (XXE), or running a command (RCE), but nothing
comes back in the HTTP response. The only proof is that *our* server received a
callback.

This is a tiny self-hosted collaborator: a threaded HTTP listener that records
which unique tokens were hit. Each probe embeds ``http://<host>:<port>/<token>``
in its payload; if that token later shows up here, the callback happened and the
vulnerability is confirmed.

Note: the target must be able to reach ``oob_host`` over the network. On the
public internet set ``--oob-host`` to a reachable IP/DNS name; for local testing
the machine's LAN address usually works.
"""

from __future__ import annotations

import secrets
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _local_ip() -> str:
    """Best-effort primary LAN IP (no traffic actually sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


class _Handler(BaseHTTPRequestHandler):
    def _record(self):
        token = self.path.strip("/").split("/")[0].split("?")[0]
        if token:
            self.server.hits.add(token)  # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = _record
    do_POST = _record

    def log_message(self, *args):  # silence default stderr logging
        return


class OOBCollaborator:
    def __init__(self, host: str = "", port: int = 8899) -> None:
        self.host = host or _local_ip()
        self.port = port
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.hits: set[str] = set()

    def start(self) -> bool:
        try:
            self._server = ThreadingHTTPServer(("0.0.0.0", self.port), _Handler)
        except OSError:
            return False
        self._server.hits = self.hits  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return True

    def new_token(self) -> str:
        return "oob" + secrets.token_hex(6)

    def payload_url(self, token: str) -> str:
        return f"http://{self.host}:{self.port}/{token}"

    def was_hit(self, token: str) -> bool:
        return token in self.hits

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
