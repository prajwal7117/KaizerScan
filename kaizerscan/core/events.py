"""Thread-safe event bus and terminal record model.

Everything the engine does is published here first.  The GUI pumps the same
records the headless console prints, so the terminal can never drift from the
engine's real behaviour.
"""

from __future__ import annotations

import collections
import queue
import threading
import time
from dataclasses import dataclass, field
from typing import Any


# terminal kinds; the GUI maps each to a colour / filter group
KINDS = (
    "system", "phase", "info", "ok", "warn", "error", "http", "req", "resp",
    "vuln", "tech", "crawl", "port", "dns", "cmd", "msf", "callback",
    "progress", "finding", "sub", "asset", "coverage",
)

FILTER_GROUPS = {
    "all": None,
    "http": {"http", "req", "resp"},
    "findings": {"vuln", "finding"},
    "recon": {"tech", "crawl", "port", "dns", "sub", "asset"},
    "engine": {"phase", "progress", "system", "coverage"},
    "msf": {"msf"},
    "problems": {"warn", "error"},
}


@dataclass
class Rec:
    kind: str
    text: str
    ts: float = field(default_factory=time.time)
    sev: str = ""
    data: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "text": self.text, "ts": self.ts, "sev": self.sev, "data": self.data}

    def line(self) -> str:
        return f"[{time.strftime('%H:%M:%S', time.localtime(self.ts))}] {self.text}"


class Bus:
    """Fan-out bus with bounded replay history.

    Subscribers get their own queue, so a slow terminal never blocks scanning.
    """

    def __init__(self, history: int = 8000):
        self._history: collections.deque[Rec] = collections.deque(maxlen=history)
        self._subs: list[queue.Queue] = []
        self._lock = threading.Lock()
        self.counts: collections.Counter = collections.Counter()
        self.requests = 0
        self.errors = 0
        self.findings = 0
        self.started = time.time()

    # ------------------------------------------------------------------ #
    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=20000)
        with self._lock:
            self._subs.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subs:
                self._subs.remove(q)

    def emit(self, rec: Rec) -> None:
        with self._lock:
            self._history.append(rec)
            self.counts[rec.kind] += 1
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait(rec)
            except queue.Full:
                pass

    # convenience wrappers ------------------------------------------------
    def log(self, kind: str, text: str, sev: str = "", **data: Any) -> None:
        self.emit(Rec(kind=kind, text=text, sev=sev, data=data))

    def phase(self, text: str, **data: Any) -> None:
        self.log("phase", text, **data)

    def info(self, text: str, **data: Any) -> None:
        self.log("info", text, **data)

    def ok(self, text: str, **data: Any) -> None:
        self.log("ok", text, **data)

    def warn(self, text: str, **data: Any) -> None:
        self.log("warn", text, **data)

    def error(self, text: str, **data: Any) -> None:
        self.log("error", text, **data)

    def http(self, text: str, **data: Any) -> None:
        self.requests += 1
        self.log("http", text, **data)

    def vuln(self, text: str, sev: str = "medium", **data: Any) -> None:
        self.findings += 1
        self.log("vuln", text, sev=sev, **data)

    # ------------------------------------------------------------------ #
    def drain(self, q: queue.Queue, limit: int = 400) -> list[Rec]:
        out: list[Rec] = []
        for _ in range(limit):
            try:
                out.append(q.get_nowait())
            except queue.Empty:
                break
        return out

    def history(self, limit: int = 2000, kinds: set[str] | None = None) -> list[Rec]:
        with self._lock:
            recs = list(self._history)
        if kinds:
            recs = [r for r in recs if r.kind in kinds]
        return recs[-limit:]

    def clear(self) -> None:
        with self._lock:
            self._history.clear()
            self.counts.clear()
        self.requests = 0
        self.errors = 0
        self.findings = 0

    @property
    def uptime(self) -> float:
        return time.time() - self.started
