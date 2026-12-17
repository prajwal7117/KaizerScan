"""HTTP engine with scope guard, rate limiting, budget and full evidence capture.

Every request produces a :class:`Txn`.  The terminal gets a one-line summary
plus a response preview; the Traffic view can open the full raw exchange.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Mapping

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .. import util
from .events import Bus
from .scope import Scope, ScopeError


class BudgetExceeded(Exception):
    pass


@dataclass
class Txn:
    ts: float = 0.0
    method: str = "GET"
    url: str = ""
    status: int | None = None
    length: int = 0
    elapsed_ms: float = 0.0
    label: str = ""
    tag: str = ""
    req_headers: dict[str, str] = field(default_factory=dict)
    req_body: str = ""
    resp_headers: dict[str, str] = field(default_factory=dict)
    resp_body: str = ""
    error: str = ""
    redirects: list[str] = field(default_factory=list)
    id: int = 0

    @property
    def elapsed(self) -> float:
        return self.elapsed_ms / 1000.0

    @property
    def content_type(self) -> str:
        return self.resp_headers.get("Content-Type", "") or self.resp_headers.get("content-type", "")

    def text(self) -> str:
        return self.resp_body or ""

    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 400

    def preview(self, limit: int = 220) -> str:
        body = util.oneline(self.resp_body, limit)
        return body


class HttpClient:
    def __init__(self, bus: Bus, scope: Scope, cfg: dict, store: Any = None):
        self.bus = bus
        self.scope = scope
        self.cfg = cfg
        self.store = store
        self._local = threading.local()
        self._lock = threading.Lock()
        self._host_next: dict[str, float] = {}
        self._sent = 0
        self._errors = 0
        self._blocked = 0
        self._bytes = 0
        self._budget_warned = False
        self._rate = max(1.0, float(cfg.get("rate", 25) or 25))
        self.timeout = float(cfg.get("timeout", 8) or 8)
        self.max_body = int(cfg.get("max_body", 200_000) or 200_000)
        self.max_requests = int(cfg.get("max_requests", 4000) or 4000)
        self.verbose = bool(cfg.get("verbose_http", True))
        self.verify = bool(cfg.get("verify_tls", False))
        self.proxy = (cfg.get("proxy") or "").strip()
        self.extra_headers = dict(cfg.get("extra_headers") or {})

    # ------------------------------------------------------------------ #
    # sessions
    # ------------------------------------------------------------------ #
    def _session(self) -> requests.Session:
        sess = getattr(self._local, "session", None)
        if sess is not None:
            return sess
        sess = requests.Session()
        retry = Retry(
            total=1,
            connect=1,
            read=0,
            backoff_factor=0.25,
            status_forcelist=(502, 503, 504),
            allowed_methods=frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT"}),
        )
        adapter = HTTPAdapter(max_retries=retry, pool_connections=32, pool_maxsize=32)
        sess.mount("http://", adapter)
        sess.mount("https://", adapter)
        sess.headers.update({
            "User-Agent": self.cfg.get("user_agent") or util.USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection": "close",
        })
        sess.headers.update({str(k): str(v) for k, v in self.extra_headers.items()})
        if self.proxy:
            sess.proxies = {"http": self.proxy, "https": self.proxy}
        sess.verify = self.verify
        self._local.session = sess
        return sess

    def reset_cookies(self) -> None:
        sess = getattr(self._local, "session", None)
        if sess is not None:
            sess.cookies.clear()

    # ------------------------------------------------------------------ #
    # stats
    # ------------------------------------------------------------------ #
    @property
    def sent(self) -> int:
        with self._lock:
            return self._sent

    @property
    def errors(self) -> int:
        with self._lock:
            return self._errors

    @property
    def blocked(self) -> int:
        with self._lock:
            return self._blocked

    @property
    def bytes(self) -> int:
        with self._lock:
            return self._bytes

    @property
    def exhausted(self) -> bool:
        return self.sent >= self.max_requests

    def stats(self) -> dict[str, int]:
        return {"requests": self.sent, "errors": self.errors, "blocked": self.blocked, "bytes": self.bytes}

    # ------------------------------------------------------------------ #
    # rate limiting
    # ------------------------------------------------------------------ #
    def _throttle(self, host: str) -> None:
        interval = 1.0 / self._rate
        while True:
            with self._lock:
                now = time.monotonic()
                nxt = self._host_next.get(host, 0.0)
                if now >= nxt:
                    self._host_next[host] = now + interval
                    return
                wait = nxt - now
            time.sleep(min(wait, 1.0))

    def _spend(self) -> None:
        with self._lock:
            if self._sent >= self.max_requests:
                raise BudgetExceeded("request budget exhausted")
            self._sent += 1

    # ------------------------------------------------------------------ #
    # core request
    # ------------------------------------------------------------------ #
    def request(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        data: Any = None,
        json_body: Any = None,
        headers: Mapping[str, str] | None = None,
        files: Any = None,
        auth: Any = None,
        allow_redirects: bool | None = None,
        timeout: float | None = None,
        label: str = "",
        tag: str = "",
        detail: bool | None = None,
        allow_out_of_scope: bool = False,
    ) -> Txn | None:
        method = (method or "GET").upper()
        url = util.defrag(url)
        if not allow_out_of_scope:
            try:
                self.scope.guard(url)
            except ScopeError as exc:
                with self._lock:
                    self._blocked += 1
                self.bus.warn(str(exc), scope="block")
                return None
        if self.exhausted:
            if not self._budget_warned:
                self._budget_warned = True
                self.bus.warn(f"request budget reached ({self.max_requests}); probes stop here")
            return None

        self._spend()
        host = util.host_of(url)
        self._throttle(host)

        merged = dict(headers or {})
        merged.setdefault("User-Agent", self.cfg.get("user_agent") or util.USER_AGENT)
        redirects = self.cfg.get("follow_redirects", True) if allow_redirects is None else allow_redirects
        req_body = ""
        if isinstance(data, (dict, list)):
            req_body = util.truncate(str(data), 4000)
        elif isinstance(data, str):
            req_body = data[:4000]
        elif json_body is not None:
            req_body = json.dumps(json_body)[:4000]

        started = time.perf_counter()
        txn = Txn(ts=time.time(), method=method, url=url, label=label, tag=tag)
        txn.req_headers = {k: v for k, v in merged.items()}
        txn.req_body = req_body
        try:
            sess = self._session()
            resp = sess.request(
                method,
                url,
                params=params,
                data=data,
                json=json_body,
                headers=merged,
                files=files,
                auth=auth,
                timeout=timeout or self.timeout,
                allow_redirects=bool(redirects),
                verify=self.verify,
            )
            txn.elapsed_ms = (time.perf_counter() - started) * 1000.0
            txn.status = resp.status_code
            txn.resp_headers = {k: v for k, v in resp.headers.items()}
            txn.redirects = [h.url for h in resp.history] + [resp.url]
            raw = resp.content or b""
            txn.length = len(raw)
            with self._lock:
                self._bytes += len(raw)
            txn.resp_body = _decode(raw[: self.max_body], resp.encoding)
            # record
            if self.store is not None:
                try:
                    txn.id = self.store.add_txn(txn)
                except Exception:
                    pass
            self._emit(txn, detail)
            return txn
        except BudgetExceeded:
            raise
        except requests.RequestException as exc:
            txn.elapsed_ms = (time.perf_counter() - started) * 1000.0
            txn.error = _short_error(exc)
            with self._lock:
                self._errors += 1
            if self.store is not None:
                try:
                    txn.id = self.store.add_txn(txn)
                except Exception:
                    pass
            self.bus.log(
                "error",
                f"{method} {util.truncate(url, 140)}  !! {txn.error}",
                url=url, error=txn.error, txn=txn.id,
            )
            return txn
        except Exception as exc:  # noqa: BLE001 - engine must not die on one probe
            txn.elapsed_ms = (time.perf_counter() - started) * 1000.0
            txn.error = f"{type(exc).__name__}: {exc}"
            with self._lock:
                self._errors += 1
            self.bus.log("error", f"{method} {util.truncate(url, 140)}  !! {txn.error}")
            return txn

    def _emit(self, txn: Txn, detail: bool | None) -> None:
        status = txn.status if txn.status is not None else "---"
        label = f"  [{txn.label}]" if txn.label else ""
        line = (
            f"{txn.method:<4} {status}  {util.human_bytes(txn.length):>8}  "
            f"{util.human_ms(txn.elapsed_ms):>7}  {util.truncate(txn.url, 170)}{label}"
        )
        self.bus.log("http", line.lstrip(), url=txn.url, status=txn.status, txn=txn.id,
                     label=txn.label, tag=txn.tag)
        show = self.verbose if detail is None else detail
        if show and txn.resp_body:
            ctype = txn.content_type.split(";")[0] or "?"
            snippet = util.oneline(txn.resp_body, 200)
            self.bus.log(
                "resp",
                f"     <- {ctype}  {snippet}",
                txn=txn.id, url=txn.url, status=txn.status, tag=txn.tag,
            )

    # ------------------------------------------------------------------ #
    # helpers
    # ------------------------------------------------------------------ #
    def get(self, url: str, **kw: Any) -> Txn | None:
        return self.request("GET", url, **kw)

    def head(self, url: str, **kw: Any) -> Txn | None:
        return self.request("HEAD", url, **kw)

    def post(self, url: str, **kw: Any) -> Txn | None:
        return self.request("POST", url, **kw)

    def put(self, url: str, **kw: Any) -> Txn | None:
        return self.request("PUT", url, **kw)

    def options(self, url: str, **kw: Any) -> Txn | None:
        return self.request("OPTIONS", url, **kw)

    def delete(self, url: str, **kw: Any) -> Txn | None:
        return self.request("DELETE", url, **kw)

    def fetch(self, url: str, label: str = "", detail: bool | None = None) -> Txn | None:
        return self.request("GET", url, label=label, detail=detail)

    def replay(self, txn: dict, overrides: dict | None = None) -> Txn | None:
        headers = txn.get("req_headers") or {}
        data = txn.get("req_body") or None
        return self.request(
            txn.get("method", "GET"), txn.get("url", ""),
            headers=headers, data=data if data else None,
            label="replay", detail=True, **(overrides or {}),
        )

    def curl(self, txn: Txn | dict) -> str:
        if isinstance(txn, Txn):
            return util.curl_cmd(txn.method, txn.url, txn.req_headers, txn.req_body or None)
        return util.curl_cmd(
            txn.get("method", "GET"), txn.get("url", ""),
            txn.get("req_headers") or {}, txn.get("req_body") or None,
        )

    # ------------------------------------------------------------------ #
    def wait_for_budget(self) -> None:
        while self.exhausted:
            time.sleep(0.1)


def _decode(raw: bytes, encoding: str | None) -> str:
    if not raw:
        return ""
    if raw[:1] == b"\x00" or raw[:2] == b"\xff\xfe":
        return raw[:400].hex()
    enc = encoding or "utf-8"
    try:
        text = raw.decode(enc, errors="replace")
    except (LookupError, UnicodeDecodeError):
        text = raw.decode("utf-8", errors="replace")
    return text


def _short_error(exc: Exception) -> str:
    text = str(exc)
    text = text.split("\n")[0]
    for prefix in ("HTTPConnectionPool", "HTTPSConnectionPool", "Max retries exceeded"):
        if text.startswith(prefix):
            return prefix
    return util.truncate(text, 120)
