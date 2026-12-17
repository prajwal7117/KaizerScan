"""KaizerScan main window.

A thin shell around :class:`kaizerscan.core.autopilot.Scan`: a branded
navigation bar, one always-visible target bar, a live phase strip, the eight
work surfaces and a status bar.  Background threads only publish events; every
widget is touched from the Tk pump on the main thread.
"""

from __future__ import annotations

import ctypes
import os
import queue
import tkinter as tk
from tkinter import messagebox
from typing import Any

from .. import APP_NAME, APP_TAGLINE, APP_SUBTITLE, AUTHOR, __version__, util
from ..core import registry
from ..core.autopilot import Scan
from ..core.events import Bus
from ..core.scope import ScopeError, parse_target
from ..core.store import Store
from . import branding, theme
from . import widgets as w
from .views import VIEWS
from .views.base import fmt_count, severity_counts

PUMP_MS = 120
CHROME_MS = 500
VIEW_POLL_MS = 900


def _dpi_awareness() -> None:
    if os.name != "nt":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


class KaizerScanApp(tk.Tk):
    def __init__(self, target: str = ""):
        _dpi_awareness()
        super().__init__()
        self.withdraw()
        self.title(f"{APP_NAME}  ·  {APP_TAGLINE}")
        self.configure(bg=theme.BG)
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        width = min(1740, max(1200, sw - 80))
        height = min(1050, max(730, sh - 110))
        self.geometry(f"{width}x{height}+{max(0, (sw - width) // 2)}+"
                      f"{max(0, (sh - height) // 2 - 20)}")
        self.minsize(1200, 730)
        theme.apply(self)
        branding.apply_branding(self)

        # -- state --------------------------------------------------------- #
        self.bus = Bus()
        self.scan: Scan | None = None
        self._queue: queue.Queue | None = None
        self._store: Store | None = None
        self._current = ""
        self._closing = False
        self._finished = False
        self._percent = 0.0
        self._phase_text = "idle - waiting for a target"
        self._errors = 0
        self._findings_seen = 0
        self._finished_done = False
        self._pump_job: str | None = None
        self._chrome_job: str | None = None
        self._poll_job: str | None = None
        self._nav_compact: bool | None = None
        self._nav_full_need = 0.0

        # -- shared variables (views bind to these) ------------------------ #
        self.target_var = tk.StringVar(value=target or "")
        self.profile_var = tk.StringVar(value=str(util.load_config().get("profile", "full")))
        self.authorized_var = tk.BooleanVar(value=False)
        self.nuclei_var = tk.BooleanVar(value=False)
        self.ports_var = tk.BooleanVar(value=True)
        self.auto_report_var = tk.BooleanVar(value=True)
        cfg = util.load_config()
        self.rate_var = tk.StringVar(value=str(cfg.get("rate", 25)))
        self.timeout_var = tk.StringVar(value=str(cfg.get("timeout", 8)))
        self.max_pages_var = tk.StringVar(value=str(cfg.get("max_pages", 60)))
        self.port_range_var = tk.StringVar(value=str(cfg.get("port_range", "top100")))

        self.brand = branding.Brand(self)
        self.views: dict[str, Any] = {}

        self._build_nav()
        self._build_target_bar()
        self._build_phase_strip()
        self._build_status()
        self._build_content()
        self.toasts = w.ToastStack(self)
        self.toasts.lift()

        self.protocol("WM_DELETE_WINDOW", self.shutdown)
        self.bind("<Control-l>", lambda e: self._focus_target())
        self.bind("<Control-f>", lambda e: self._focus_search())
        self.bind("<Control-Return>", lambda e: self.start_scan())
        self.bind("<F5>", lambda e: self._refresh_current())

        self.show_view("dashboard")
        self.after(60, self._reveal)
        self.after(260, self._greet)
        self._schedule()

    # ------------------------------------------------------------------ #
    # chrome
    # ------------------------------------------------------------------ #
    def _reveal(self) -> None:
        self.deiconify()
        try:
            self.lift()
        except Exception:
            pass
        if not self.target_var.get().strip():
            self.target_entry.focus_set()

    def _greet(self) -> None:
        tools = []
        try:
            from ..core import toolbox
            state = toolbox.summary()
            tools = [name for name, ok in state.items() if ok]
        except Exception:
            pass
        hook = f"  ·  external: {', '.join(tools)}" if tools else "  ·  external tools: built-in fallbacks"
        self.toast(f"{APP_NAME} ready - paste a URL above and press Enter{hook}",
                   "good", 5200)

    def _build_nav(self) -> None:
        nav = tk.Frame(self, bg=theme.NAV)
        nav.pack(side="top", fill="x")

        lockup = self.brand.build(nav)
        lockup.pack(side="left", padx=(12, 12), pady=6)

        right = tk.Frame(nav, bg=theme.NAV)
        right.pack(side="right", padx=(0, 12))

        items = tk.Frame(nav, bg=theme.NAV)
        items.pack(side="left", fill="y")
        self._nav_buttons: dict[str, w.NavButton] = {}
        for cls in VIEWS:
            button = w.NavButton(items, cls.key, cls.nav_label, cls.nav_icon,
                                 self.show_view, bg=theme.NAV)
            button.pack(side="left", fill="y")
            self._nav_buttons[cls.key] = button

        self._nav_brand = lockup
        self._nav_right = right
        self._nav_items = items

        w.IconButton(right, "info", self._about, size=17, bg=theme.NAV,
                     color=theme.TEXT_DIM, tooltip="About").pack(side="right", padx=2)
        w.IconButton(right, "settings", lambda: self.show_view("settings"), size=17,
                     bg=theme.NAV, color=theme.TEXT_DIM,
                     tooltip="Settings").pack(side="right", padx=2)
        w.IconButton(right, "target", self._focus_target, size=17, bg=theme.NAV,
                     color=theme.GREEN,
                     tooltip="Target bar (Ctrl+L)").pack(side="right", padx=2)
        self.nav_state = w.Pill(right, "IDLE", theme.MUTED, bg=theme.NAV)
        self.nav_state.pack(side="right", padx=(0, 10))
        nav.bind("<Configure>", self._on_nav_configure)

    def _on_nav_configure(self, event: Any) -> None:
        if not self._nav_full_need:
            self.update_idletasks()
            self._nav_full_need = (
                self._nav_brand.winfo_reqwidth()
                + self._nav_items.winfo_reqwidth()
                + self._nav_right.winfo_reqwidth() + 36)
        compact = event.width < self._nav_full_need
        if compact == self._nav_compact:
            return
        self._nav_compact = compact
        for button in self._nav_buttons.values():
            button.set_compact(compact)

    # ------------------------------------------------------------------ #
    def _build_target_bar(self) -> None:
        bar = tk.Frame(self, bg=theme.PANEL_ALT)
        bar.pack(side="top", fill="x")
        inner = tk.Frame(bar, bg=theme.PANEL_ALT)
        inner.pack(fill="x", padx=14, pady=7)

        # right cluster first, so a narrow window keeps the controls
        self.stop_btn = w.Button(inner, "Stop", self.stop_scan, icon="stop",
                                 kind="danger", bg=theme.PANEL_ALT, padx=9,
                                 pady=4, font=theme.FONT_UI_XS)
        self.stop_btn.pack(side="right", padx=(5, 0))
        self.pause_btn = w.Button(inner, "Pause", self.pause_scan, icon="pause",
                                  kind="default", bg=theme.PANEL_ALT, padx=9,
                                  pady=4, font=theme.FONT_UI_XS)
        self.pause_btn.pack(side="right", padx=(5, 0))
        self.start_btn = w.Button(inner, "Start scan", self.start_scan,
                                  icon="play", kind="accent", bg=theme.PANEL_ALT,
                                  padx=13, pady=4)
        self.start_btn.pack(side="right", padx=(5, 0))

        auth = tk.Frame(inner, bg=theme.PANEL_ALT)
        auth.pack(side="right", padx=(10, 10))
        self.auth_switch = w.Switch(auth, self.authorized_var,
                                    lambda v: self._auth_changed(v),
                                    bg=theme.PANEL_ALT, width=34, height=18)
        self.auth_switch.pack(side="left")
        self.auth_label = tk.Label(auth, text="authorised", bg=theme.PANEL_ALT,
                                   fg=theme.MUTED, font=theme.FONT_UI_XS)
        self.auth_label.pack(side="left", padx=(6, 0))

        tk.Label(inner, text="TARGET URL", bg=theme.PANEL_ALT, fg=theme.GREEN,
                 font=("Segoe UI Semibold", 7)).pack(side="left", padx=(0, 8))
        entry_wrap = tk.Frame(inner, bg=theme.INPUT, highlightthickness=1,
                              highlightbackground=theme.BORDER_SOFT)
        entry_wrap.pack(side="left", fill="x", expand=True)
        self.target_entry = tk.Entry(
            entry_wrap, textvariable=self.target_var, bg=theme.INPUT,
            fg=theme.TEXT, insertbackground=theme.GREEN, relief="flat", bd=0,
            font=theme.mono_font(self, 11))
        self.target_entry.pack(side="left", fill="x", expand=True, padx=(10, 2),
                               ipady=7)
        self.target_entry.bind("<Return>", lambda e: self.start_scan())
        self.target_entry.bind("<FocusIn>", lambda e: entry_wrap.configure(
            highlightbackground=theme.GREEN))
        self.target_entry.bind("<FocusOut>", lambda e: entry_wrap.configure(
            highlightbackground=theme.BORDER_SOFT))
        w.Button(entry_wrap, "scan", self.start_scan, icon="play", kind="flat",
                 bg=theme.INPUT, padx=8, pady=4).pack(side="right", padx=(0, 3))
        tk.Label(inner, text="Enter starts · Ctrl+L focuses", bg=theme.PANEL_ALT,
                 fg=theme.MUTED, font=theme.FONT_UI_XS).pack(side="left",
                                                              padx=(8, 0))

    def _auth_changed(self, value: bool) -> None:
        self.auth_label.configure(fg=theme.GREEN if value else theme.MUTED)
        if value:
            self.toast("authorised mode: public hosts may now be scanned", "warn")

    def _build_phase_strip(self) -> None:
        strip = tk.Frame(self, bg=theme.BG_DEEP)
        strip.pack(side="top", fill="x")
        inner = tk.Frame(strip, bg=theme.BG_DEEP)
        inner.pack(fill="x", padx=14, pady=5)

        self._dot = tk.Canvas(inner, width=12, height=12, bg=theme.BG_DEEP,
                              highlightthickness=0, bd=0)
        self._dot.pack(side="left")
        self._dot_item = self._dot.create_oval(2, 2, 10, 10, fill=theme.MUTED,
                                               outline="")
        self.phase_pill = w.Pill(inner, "IDLE", theme.MUTED, bg=theme.BG_DEEP)
        self.phase_pill.pack(side="left", padx=(8, 10))
        self.phase_label = tk.Label(inner, text=self._phase_text, bg=theme.BG_DEEP,
                                    fg=theme.TEXT_DIM, font=theme.FONT_UI_SM,
                                    anchor="w")
        self.phase_label.pack(side="left", fill="x", expand=True)

        self.phase_counts = tk.Label(inner, text="0 requests · 0 findings",
                                     bg=theme.BG_DEEP, fg=theme.TEXT_DIM,
                                     font=theme.FONT_UI_XS)
        self.phase_counts.pack(side="right", padx=(10, 0))
        self.strip_meter = w.MeterBar(inner, width=180, height=6,
                                      bg=theme.BG_DEEP)
        self.strip_meter.pack(side="right", padx=(10, 0))
        self.phase_percent = tk.Label(inner, text="0%", bg=theme.BG_DEEP,
                                      fg=theme.GREEN, width=4,
                                      font=theme.FONT_BADGE)
        self.phase_percent.pack(side="right")

    def _build_status(self) -> None:
        bar = tk.Frame(self, bg=theme.NAV)
        bar.pack(side="bottom", fill="x")
        self.status_target = tk.Label(bar, text="no target", bg=theme.NAV,
                                      fg=theme.TEXT_DIM, font=theme.FONT_UI_XS,
                                      anchor="w")
        self.status_target.pack(side="left", padx=12)
        self.status_version = tk.Label(
            bar, text=f"{APP_NAME} {__version__}  ·  by {AUTHOR}",
            bg=theme.NAV, fg=theme.MUTED, font=theme.FONT_UI_XS)
        self.status_version.pack(side="right", padx=12)
        self.status_elapsed = tk.Label(bar, text="0s", bg=theme.NAV,
                                       fg=theme.TEXT_DIM, font=theme.FONT_UI_XS)
        self.status_elapsed.pack(side="right", padx=10)
        self.status_run = tk.Label(bar, text="run: -", bg=theme.NAV,
                                   fg=theme.TEXT_DIM, font=theme.FONT_UI_XS)
        self.status_run.pack(side="right", padx=10)

    def _build_content(self) -> None:
        self.content = tk.Frame(self, bg=theme.BG)
        self.content.pack(side="top", fill="both", expand=True)
        for cls in VIEWS:
            view = cls(self.content, self)
            view.pack(fill="both", expand=True)
            view.pack_forget()
            self.views[cls.key] = view

    # ------------------------------------------------------------------ #
    # view switching
    # ------------------------------------------------------------------ #
    def show_view(self, key: str) -> None:
        view = self.views.get(key)
        if view is None or key == self._current:
            return
        current = self.views.get(self._current)
        if current is not None:
            try:
                current.on_hide()
            except Exception:
                pass
            current.pack_forget()
        self._current = key
        view.pack(fill="both", expand=True)
        for nav_key, button in self._nav_buttons.items():
            button.set_selected(nav_key == key)
        try:
            view.on_show()
        except Exception as exc:
            self.toast(f"{key} view error: {exc}", "error")

    def view(self, key: str) -> Any:
        return self.views.get(key)

    def _focus_target(self) -> None:
        self.target_entry.focus_set()
        self.target_entry.icursor("end")
        self.target_entry.select_range(0, "end")

    def _focus_search(self) -> None:
        view = self.views.get(self._current)
        widget = getattr(view, "search", None)
        if widget is not None and hasattr(widget, "entry"):
            widget.entry.focus_set()
            widget.entry.select_range(0, "end")

    def _refresh_current(self) -> None:
        view = self.views.get(self._current)
        if view is not None:
            try:
                view.poll()
            except Exception:
                pass

    def _global_search(self, text: str) -> None:
        view = self.views.get(self._current)
        if view is None:
            return
        try:
            view.apply_search(text)
        except Exception:
            pass

    # ------------------------------------------------------------------ #
    # scan lifecycle
    # ------------------------------------------------------------------ #
    def _num(self, var: tk.StringVar, default: float) -> float:
        try:
            return float(str(var.get()).strip())
        except Exception:
            return default

    def start_scan(self) -> None:
        if self.scan is not None and self.scan.state in ("running", "paused",
                                                        "stopping"):
            self.toast("a scan is already running", "warn")
            return
        raw = self.target_var.get().strip()
        if not raw:
            self.show_view("scan")
            self._focus_target()
            self.toast("paste a target URL first", "warn")
            return
        try:
            parsed = parse_target(raw)
        except ScopeError as exc:
            self.toast(f"cannot parse target: {exc}", "error")
            return

        if parsed.kind == "web" and not util.is_private_host(parsed.host) \
                and not self.authorized_var.get():
            if not messagebox.askyesno(
                    "Authorisation required",
                    f"{parsed.host} is a public host.\n\n"
                    "Confirm you own it or have explicit written permission to "
                    "test it. KaizerScan will refuse otherwise.",
                    parent=self):
                self.toast("public target blocked - enable the authorised switch",
                           "error")
                return
            self.authorized_var.set(True)
            self._auth_changed(True)

        profile = self.profile_var.get().strip() or "full"
        if self.nuclei_var.get() and profile != "aggressive":
            profile = "aggressive"
            self.profile_var.set(profile)
        cfg: dict[str, Any] = {
            "profile": profile,
            "authorized": bool(self.authorized_var.get()),
            "scan_ports": bool(self.ports_var.get()),
            "port_range": self.port_range_var.get().strip() or "top100",
            "use_nuclei": bool(self.nuclei_var.get()),
            "rate": self._num(self.rate_var, 25.0),
            "timeout": self._num(self.timeout_var, 8.0),
            "max_pages": int(self._num(self.max_pages_var, 60)),
            "auto_report": bool(self.auto_report_var.get()),
            "verbose_http": True,
        }

        # fresh bus per run: the terminal keeps its own history, and a finished
        # scan can never leak events into the next one
        old_queue = self._queue
        if old_queue is not None:
            try:
                self.bus.unsubscribe(old_queue)
            except Exception:
                pass
        if self.scan is not None and self.scan.store is not None:
            try:
                self.scan.store.close()
            except Exception:
                pass
        self.bus = Bus()
        self.scan = Scan(raw, cfg, self.bus)
        self.scan.on_done = self._on_scan_done
        self._queue = self.bus.subscribe()
        self._store = None
        self._percent = 0.0
        self._phase_text = "starting"
        self._errors = 0
        self._findings_seen = 0
        self._finished = False
        self._finished_done = False

        self.show_view("scan")
        term = self.views["scan"].term
        term.append("system", f"{APP_NAME} {__version__} - autorun for {raw}",
                    0.0, "", {"target": raw, "profile": profile})
        self.scan.start(background=True)
        self.toast(f"scan started: {raw}", "good")
        self._refresh_chrome(force=True)

    def pause_scan(self) -> None:
        if self.scan is None:
            return
        if self.scan.state == "paused":
            self.scan.resume()
            self.toast("scan resumed", "info")
        elif self.scan.state == "running":
            self.scan.pause()
            self.toast("scan paused between checks", "warn")

    def stop_scan(self) -> None:
        if self.scan is None or self.scan.state not in ("running", "paused"):
            return
        if messagebox.askyesno("Stop scan",
                               "Stop after the current probe?",
                               parent=self):
            self.scan.stop()
            self.toast("stopping after the current probe", "warn")

    def _on_scan_done(self, scan: Scan) -> None:
        # runs on the scan thread - only set a flag
        self._finished = True

    # ------------------------------------------------------------------ #
    # pump / chrome
    # ------------------------------------------------------------------ #
    def _schedule(self) -> None:
        if self._closing:
            return
        self._pump_job = self.after(PUMP_MS, self._pump)
        self._chrome_job = self.after(CHROME_MS, self._chrome_tick)
        self._poll_job = self.after(VIEW_POLL_MS, self._poll_tick)

    def _pump(self) -> None:
        if self._closing:
            return
        if self._queue is not None:
            try:
                records = self.bus.drain(self._queue, 2000)
            except Exception:
                records = []
            for rec in records:
                try:
                    self._dispatch(rec)
                except Exception:
                    pass
        self._pump_job = self.after(PUMP_MS, self._pump)

    def _dispatch(self, rec: Any) -> None:
        if rec.kind == "progress":
            percent = rec.data.get("percent")
            if isinstance(percent, (int, float)):
                self._percent = float(percent)
            check = rec.data.get("check") or ""
            self._phase_text = (f"{percent}%  {check}" if percent is not None
                                else rec.text)
        elif rec.kind == "phase":
            self._phase_text = rec.text
        elif rec.kind == "vuln":
            self._findings_seen += 1
            if rec.sev in ("critical", "high"):
                self.toast(f"{rec.sev.upper()}: {rec.text}", "error", 5200)
        elif rec.kind == "error":
            self._errors += 1

        for view in self.views.values():
            try:
                view.feed(rec)
            except Exception:
                pass

    def _chrome_tick(self) -> None:
        if self._closing:
            return
        self._refresh_chrome()
        self._chrome_job = self.after(CHROME_MS, self._chrome_tick)

    def _refresh_chrome(self, force: bool = False) -> None:
        scan = self.scan
        state = scan.state if scan is not None else "idle"
        color = theme.PHASE_COLORS.get(state, theme.MUTED)
        try:
            self._dot.itemconfigure(self._dot_item, fill=color)
        except Exception:
            pass
        self.phase_pill.set(state, color, theme.BG_DEEP)
        self.nav_state.set(state.upper(), color, theme.NAV)
        self.phase_label.configure(text=self.phase_text)
        percent = self.progress
        self.phase_percent.configure(text=f"{int(percent)}%")
        self.strip_meter.set(percent / 100.0)

        counts = self.counts()
        total = int(counts.get("total", 0))
        requests = 0
        if scan is not None:
            status = scan.status()
            requests = int(status.get("sent") or 0)
        if scan is None:
            requests = int(self.bus.requests or 0)
        self.phase_counts.configure(
            text=f"{fmt_count(requests)} requests · {fmt_count(total)} findings"
                 + (f" · {self._errors} errors" if self._errors else ""))

        running = state in ("running", "paused", "stopping")
        self.start_btn.set_enabled(not running)
        self.pause_btn.set_enabled(state in ("running", "paused"))
        self.pause_btn.set_text("Resume" if state == "paused" else "Pause")
        self.stop_btn.set_enabled(state in ("running", "paused"))
        self.auth_label.configure(fg=theme.GREEN if self.authorized_var.get()
                                  else theme.MUTED)

        target = scan.status().get("target") if scan is not None else ""
        target = target or self.target_var.get().strip() or "no target"
        self.status_target.configure(text=target)
        self.status_elapsed.configure(text=self.elapsed_text())
        self.status_run.configure(text=f"run: {self.run_id or '-'}")

        self._badge("findings", fmt_count(total) if total else "", theme.RED)
        self._badge("coverage", self._coverage_count(), theme.GREEN)

        if self._finished and scan is not None and not getattr(self, "_finished_done", False):
            self._finished_done = True
            self.after(0, self._finish_scan)

    def _finish_scan(self) -> None:
        scan = self.scan
        if scan is None:
            return
        self._percent = 100.0 if scan.state == "done" else self._percent
        counts = self.counts()
        total = int(counts.get("total", 0))
        if scan.state == "error":
            self.toast(f"scan failed: {scan.error or 'unknown error'}", "error", 8000)
        elif total:
            self.toast(
                f"scan complete · {total} findings "
                f"({counts.get('critical', 0)}C {counts.get('high', 0)}H "
                f"{counts.get('medium', 0)}M {counts.get('low', 0)}L) in "
                f"{self.elapsed_text()}", "good", 8000)
        else:
            self.toast(f"scan complete with no confirmed findings in "
                       f"{self.elapsed_text()}", "info", 6000)
        for view in self.views.values():
            try:
                view.poll()
            except Exception:
                pass
        self._refresh_chrome(force=True)

    def _badge(self, key: str, text: str, color: str = theme.RED) -> None:
        button = self._nav_buttons.get(key)
        if button is not None:
            button.set_badge(text, color)

    @staticmethod
    def _coverage_count() -> str:
        try:
            from ..core import coverage
            return str(coverage.summary().get("automated", 0))
        except Exception:
            return ""

    def _poll_tick(self) -> None:
        if self._closing:
            return
        for key, view in self.views.items():
            try:
                view.poll()
            except Exception:
                pass
        self._poll_job = self.after(VIEW_POLL_MS, self._poll_tick)

    # ------------------------------------------------------------------ #
    # application API used by views
    # ------------------------------------------------------------------ #
    def store(self) -> Store | None:
        if self.scan is not None and self.scan.store is not None:
            return self.scan.store
        return self._store

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in util.SEVERITIES}
        out["total"] = 0
        store = self.store()
        if store is None:
            return out
        try:
            return store.counts()
        except Exception:
            return out

    def finding(self, fid: int) -> dict | None:
        store = self.store()
        if store is None:
            return None
        try:
            return store.finding(int(fid))
        except Exception:
            return None

    def txn(self, tid: int) -> dict | None:
        store = self.store()
        if store is None:
            return None
        try:
            return store.txn(int(tid))
        except Exception:
            return None

    def selectable_checks(self) -> list[Any]:
        cfg = self.scan.cfg if self.scan is not None else util.load_config()
        try:
            return registry.selected(cfg)
        except Exception:
            return []

    @property
    def run_id(self) -> str:
        return self.scan.run_id if self.scan is not None else ""

    @property
    def progress(self) -> float:
        if self.scan is None:
            return 0.0
        if self.scan.state == "done":
            return 100.0
        return max(0.0, min(100.0, self._percent))

    @property
    def phase_text(self) -> str:
        if self.scan is not None and self.scan.state == "done":
            return "scan complete"
        if self.scan is not None and self.scan.state == "error":
            return f"scan aborted: {self.scan.error}"
        return self._phase_text

    def elapsed_text(self) -> str:
        if self.scan is None:
            return "0s"
        return util.human_duration(self.scan.elapsed)

    def show_json(self, title: str, payload: Any) -> None:
        try:
            w.JsonModal(self, title, payload)
        except Exception as exc:
            self.toast(f"could not open JSON: {exc}", "error")

    def toast(self, message: str, level: str = "info", timeout: int = 4200) -> None:
        try:
            self.toasts.show(message, level, timeout)
        except Exception:
            pass

    def _about(self) -> None:
        try:
            branding.AboutWindow(self, self.brand)
        except Exception as exc:
            self.toast(f"About failed: {exc}", "error")

    # ------------------------------------------------------------------ #
    def shutdown(self) -> None:
        if self._closing:
            return
        self._closing = True
        try:
            if self.scan is not None and self.scan.state in ("running", "paused"):
                self.scan.stop()
                self.scan.wait(4)
        except Exception:
            pass
        for job in (self._pump_job, self._chrome_job, self._poll_job):
            if job:
                try:
                    self.after_cancel(job)
                except Exception:
                    pass
        if self._store is not None:
            try:
                self._store.close()
            except Exception:
                pass
        if self.scan is not None and self.scan.store is not None:
            try:
                self.scan.store.close()
            except Exception:
                pass
        try:
            self.destroy()
        except Exception:
            pass


def main(target: str = "") -> int:
    try:
        app = KaizerScanApp(target=target)
        app.mainloop()
        return 0
    except Exception as exc:
        import traceback
        traceback.print_exc()
        try:
            messagebox.showerror(APP_NAME, f"GUI could not start: {exc}")
        except Exception:
            pass
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
