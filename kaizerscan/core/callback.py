"""Local out-of-band callback listener (interactsh-style, self-hosted).

Blind SSRF, blind XXE and Log4Shell are confirmed only when the target actually
connects back.  Each probe gets a unique token; hits are recorded with headers
and remote address, and can be awaited synchronously.
"""

from __future__ import annotations

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import parse_qsl, urlsplit

from .. import util


class _Handler(BaseHTTPRequestHandler):
    server_version = "KZR/1.0"

    def _handle(self) -> None:
        parsed = urlsplit(self.path)
        token = ""
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) >= 2 and parts[0] == "t":
            token = parts[1]
        if not token:
            token = dict(parse_qsl(parsed.query)).get("token", "")
        owner: CallbackServer = self.server.owner  # type: ignore[attr-defined]
        owner.hit(
            token=token,
            remote=self.client_address[0] if self.client_address else "",
            path=self.path,
            headers={k: v for k, v in self.headers.items()},
        )
        body = b"kzr"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    do_GET = _handle
    do_POST = _handle
    do_HEAD = _handle
    do_PUT = _handle

    def log_message(self, fmt: str, *args: Any) -> None:  # silence
        return


class CallbackServer:
    def __init__(self, bus: Any, store: Any = None, port: int = 8899, host: str = ""):
        self.bus = bus
        self.store = store
        self.port = int(port or 8899)
        self.bind_host = "0.0.0.0"
        self.advertise_host = host or _lan_ip()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._tokens: dict[str, dict] = {}
        self._events: dict[str, threading.Event] = {}
        self._running = False
        self._raw_sock: socket.socket | None = None
        self._raw_thread: threading.Thread | None = None
        self.raw_port = 0

    # ------------------------------------------------------------------ #
    @property
    def url_base(self) -> str:
        return f"http://{self.advertise_host}:{self.port}"

    @property
    def running(self) -> bool:
        return self._running

    def start(self) -> bool:
        if self._running:
            return True
        try:
            httpd = ThreadingHTTPServer((self.bind_host, self.port), _Handler)
            httpd.daemon_threads = True
            httpd.owner = self  # type: ignore[attr-defined]
        except OSError as exc:
            self.bus.warn(f"callback listener could not bind :{self.port} ({exc}); blind tests disabled")
            return False
        self._httpd = httpd
        self._thread = threading.Thread(target=httpd.serve_forever, name="kzr-callback", daemon=True)
        self._thread.start()
        self._running = True
        self.bus.log("callback", f"callback listener on {self.bind_host}:{self.port}  (advertised {self.url_base})")
        return True

    def start_raw(self, port: int = 1389) -> bool:
        """Raw TCP listener used to catch JNDI/LDAP lookups (Log4Shell)."""
        if self._raw_sock is not None:
            return True
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", port))
            sock.listen(16)
            sock.settimeout(1.0)
        except OSError as exc:
            self.bus.warn(f"raw callback listener could not bind :{port} ({exc})")
            return False
        self._raw_sock = sock
        self.raw_port = port
        self._raw_thread = threading.Thread(target=self._raw_loop, name="kzr-raw", daemon=True)
        self._raw_thread.start()
        self.bus.log("callback", f"raw TCP callback listener on 0.0.0.0:{port} (JNDI/LDAP probes)")
        return True

    def _raw_loop(self) -> None:
        while self._raw_sock is not None:
            try:
                conn, addr = self._raw_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(1.0)
                data = conn.recv(4096)
                text = data.decode("latin-1", "replace")
                token = ""
                match = __import__("re").search(r"/t/([A-Za-z0-9]+)", text)
                if match:
                    token = match.group(1)
                self.hit(token, addr[0], "raw:" + text[:80], {"raw": text[:200]})
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

    def ldap_url(self, token: str) -> str:
        port = self.raw_port or 1389
        return f"ldap://{self.advertise_host}:{port}/t/{token}"

    def stop(self) -> None:
        self._running = False
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
        self._httpd = None
        if self._raw_sock is not None:
            try:
                self._raw_sock.close()
            except Exception:
                pass
        self._raw_sock = None

    # ------------------------------------------------------------------ #
    def register(self, token: str, source: str = "") -> str:
        with self._lock:
            self._tokens[token] = {"token": token, "source": source, "hits": 0, "first": None}
            self._events.setdefault(token, threading.Event())
        return f"{self.url_base}/t/{token}"

    def make(self, source: str = "") -> tuple[str, str]:
        token = util.random_token(10)
        url = self.register(token, source)
        return token, url

    def hit(self, token: str, remote: str, path: str, headers: dict) -> None:
        with self._lock:
            entry = self._tokens.setdefault(token, {"token": token, "source": "unknown", "hits": 0, "first": None})
            entry["hits"] += 1
            entry["first"] = entry["first"] or time.time()
            event = self._events.setdefault(token, threading.Event())
            remote_s = remote
        event.set()
        ua = headers.get("User-Agent", "") or headers.get("user-agent", "")
        self.bus.log(
            "callback",
            f"HIT token={token or '?'} from {remote_s}  {path}  ua={util.truncate(ua, 60)}",
            token=token, remote=remote_s, path=path, headers=headers,
        )
        if self.store is not None:
            try:
                self.store.add_callback(token, entry.get("source", ""), remote_s, path, headers)
            except Exception:
                pass

    def got(self, token: str) -> bool:
        with self._lock:
            event = self._events.get(token)
        return bool(event and event.is_set())

    def wait(self, token: str, timeout: float = 6.0) -> bool:
        with self._lock:
            event = self._events.get(token)
        if event is None:
            return False
        return event.wait(timeout)

    def hits(self) -> list[dict]:
        with self._lock:
            return [dict(v) for v in self._tokens.values() if v.get("hits")]


def _lan_ip() -> str:
    """Best-effort local address used in callback URLs."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"
    finally:
        try:
            sock.close()
        except Exception:
            pass
