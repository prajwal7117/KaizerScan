"""Scan: target, options and the live terminal."""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import filedialog
from typing import Any

from ...core import registry
from ...core.events import FILTER_GROUPS
from .. import theme
from .. import widgets as w
from .base import View, dim, label, short

PRESETS = (
    ("bundled lab", "http://127.0.0.1:5000"),
    ("localhost", "http://127.0.0.1:8080"),
    ("loopback", "http://127.0.0.1"),
)


class ScanView(View):
    key = "scan"
    nav_label = "Scan"
    nav_icon = "target"
    title = "Scan"
    subtitle = ("Paste a URL and press Enter. The engine fetches, fingerprints, "
                "crawls, runs every check and writes the reports; every request "
                "and response appears in the terminal below.")

    def build(self) -> None:
        app = self.app
        form = w.Card(self.body, "Target & profile",
                      "Private and loopback targets run immediately. Public hosts "
                      "need the authorisation switch, and exploits are never fired "
                      "automatically.")
        form.pack(fill="x", pady=(0, 8))

        url_row = tk.Frame(form.body, bg=theme.PANEL)
        url_row.pack(fill="x")
        tk.Label(url_row, text="TARGET URL", bg=theme.PANEL, fg=theme.MUTED,
                 font=("Segoe UI Semibold", 7)).pack(anchor="w")
        entry_wrap = tk.Frame(url_row, bg=theme.INPUT, highlightthickness=1,
                              highlightbackground=theme.BORDER_SOFT)
        entry_wrap.pack(fill="x", pady=(3, 0))
        self.url_entry = tk.Entry(
            entry_wrap, textvariable=app.target_var, bg=theme.INPUT, fg=theme.TEXT,
            insertbackground=theme.GREEN, relief="flat", bd=0,
            font=theme.mono_font(self, 11))
        self.url_entry.pack(fill="x", padx=10, ipady=7)
        self.url_entry.bind("<Return>", lambda e: app.start_scan())
        self.url_entry.bind("<FocusIn>", lambda e: entry_wrap.configure(
            highlightbackground=theme.GREEN))
        self.url_entry.bind("<FocusOut>", lambda e: entry_wrap.configure(
            highlightbackground=theme.BORDER_SOFT))

        preset = tk.Frame(form.body, bg=theme.PANEL)
        preset.pack(fill="x", pady=(6, 0))
        dim(preset, "quick:").pack(side="left", padx=(0, 6))
        for name, url in PRESETS:
            w.Button(preset, name, lambda u=url: self._preset(u), kind="ghost",
                     bg=theme.PANEL, padx=7, pady=2, font=theme.FONT_UI_XS
                     ).pack(side="left", padx=(0, 4))

        opts = tk.Frame(form.body, bg=theme.PANEL)
        opts.pack(fill="x", pady=(9, 0))
        left = tk.Frame(opts, bg=theme.PANEL)
        left.pack(side="left", fill="x", expand=True)
        tk.Label(left, text="PROFILE", bg=theme.PANEL, fg=theme.MUTED,
                 font=("Segoe UI Semibold", 7)).pack(anchor="w")
        self.profile = w.Segmented(
            left, [(p, p.upper()) for p in ("stealth", "normal", "full", "aggressive")],
            command=lambda v: app.profile_var.set(v), bg=theme.PANEL,
            value=app.profile_var.get())
        self.profile.pack(anchor="w", pady=(2, 0))

        right = tk.Frame(opts, bg=theme.PANEL)
        right.pack(side="right")
        self.authorized = self._check(right, "authorised target", app.authorized_var,
                                      "required for public hosts")
        self.nuclei = self._check(right, "nuclei templates", app.nuclei_var,
                                  "uses the installed nuclei binary")
        self.ports = self._check(right, "port scan", app.ports_var, "top ports")
        self.report = self._check(right, "write reports", app.auto_report_var,
                                  "JSON, HTML, SARIF, CSV, MD")

        tune = tk.Frame(form.body, bg=theme.PANEL)
        tune.pack(fill="x", pady=(8, 0))
        for caption, var, width in (
            ("RATE / S", app.rate_var, 6), ("TIMEOUT / S", app.timeout_var, 5),
            ("MAX PAGES", app.max_pages_var, 6), ("PORTS", app.port_range_var, 12),
        ):
            box = tk.Frame(tune, bg=theme.PANEL)
            box.pack(side="left", padx=(0, 16))
            tk.Label(box, text=caption, bg=theme.PANEL, fg=theme.MUTED,
                     font=("Segoe UI Semibold", 7)).pack(anchor="w")
            ent = tk.Entry(box, textvariable=var, bg=theme.INPUT, fg=theme.TEXT,
                           insertbackground=theme.GREEN, relief="flat", bd=0,
                           highlightthickness=1, highlightbackground=theme.BORDER_SOFT,
                           highlightcolor=theme.GREEN, width=width,
                           font=theme.FONT_UI_SM)
            ent.pack(ipady=3)

        actions = tk.Frame(form.body, bg=theme.PANEL)
        actions.pack(fill="x", pady=(10, 0))
        self.start_btn = w.Button(actions, "Start scan", app.start_scan,
                                  icon="play", kind="accent", bg=theme.PANEL,
                                  padx=12, pady=5)
        self.start_btn.pack(side="left")
        self.pause_btn = w.Button(actions, "Pause", app.pause_scan, icon="pause",
                                  kind="default", bg=theme.PANEL, padx=10, pady=5)
        self.pause_btn.pack(side="left", padx=(6, 0))
        self.stop_btn = w.Button(actions, "Stop", app.stop_scan, icon="stop",
                                 kind="danger", bg=theme.PANEL, padx=10, pady=5)
        self.stop_btn.pack(side="left", padx=(6, 0))
        self.state_pill = w.Pill(actions, "idle", theme.MUTED, bg=theme.PANEL)
        self.state_pill.pack(side="right")

        # -- terminal ----------------------------------------------------- #
        term = w.Card(self.body, "Live terminal",
                      "Every request, response preview, check, finding and "
                      "callback. Click a tag to mute that kind; click a line for "
                      "the JSON payload.")
        term.pack(fill="both", expand=True)

        bar = tk.Frame(term.body, bg=theme.PANEL)
        bar.pack(fill="x", pady=(0, 6))
        self.filters = w.Segmented(
            bar, [("all", "ALL"), ("http", "HTTP"), ("findings", "FINDINGS"),
                  ("recon", "RECON"), ("engine", "ENGINE"), ("msf", "MSF"),
                  ("problems", "PROBLEMS")],
            command=self._set_filter, bg=theme.PANEL)
        self.filters.pack(side="left")
        self.search = w.SearchEntry(bar, "filter terminal ...", width=22,
                                    bg=theme.PANEL, on_change=self._search)
        self.search.pack(side="right", padx=(6, 0))
        self.follow_var = tk.BooleanVar(value=True)
        w.Switch(bar, self.follow_var, self._follow, bg=theme.PANEL,
                 width=34, height=18).pack(side="right", padx=(8, 4))
        dim(bar, "follow").pack(side="right")
        w.Button(bar, "export", self._export, kind="ghost", bg=theme.PANEL,
                 padx=7, pady=3, font=theme.FONT_UI_XS).pack(side="right", padx=(8, 0))
        w.Button(bar, "clear", self._clear, kind="ghost", bg=theme.PANEL,
                 padx=7, pady=3, font=theme.FONT_UI_XS).pack(side="right", padx=(4, 0))

        self.term = w.EventStream(term.body, height=20)
        self.term.pack(fill="both", expand=True)
        self._filter = "all"

    # ------------------------------------------------------------------ #
    def _check(self, parent: tk.Misc, text: str, var: tk.BooleanVar,
               hint: str) -> tk.Checkbutton:
        row = tk.Frame(parent, bg=theme.PANEL)
        row.pack(anchor="e")
        cb = tk.Checkbutton(row, text=text, variable=var, bg=theme.PANEL,
                            fg=theme.TEXT, activebackground=theme.PANEL,
                            activeforeground=theme.TEXT, selectcolor=theme.INPUT,
                            font=theme.FONT_UI_XS, anchor="w", bd=0,
                            highlightthickness=0)
        cb.pack(side="left")
        dim(row, hint).pack(side="left", padx=(6, 0))
        return cb

    def _preset(self, url: str) -> None:
        self.app.target_var.set(url)
        self.url_entry.focus_set()
        self.url_entry.icursor("end")

    def _set_filter(self, value: str) -> None:
        self._filter = value
        self.term.set_kinds(FILTER_GROUPS.get(value))

    def _search(self, text: str) -> None:
        self.term.set_search(text)

    def _follow(self, value: bool) -> None:
        self.term.set_autoscroll(value)

    def _clear(self) -> None:
        self.term.clear()

    def _export(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Export terminal log", defaultextension=".log",
            initialfile=f"kaizerscan-{self.app.run_id or 'terminal'}.log",
            filetypes=[("Log file", "*.log"), ("Text file", "*.txt")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(self.term.export_text())
            self.toast(f"terminal exported to {path}", "good")
        except Exception as exc:
            self.toast(f"export failed: {exc}", "error")

    # ------------------------------------------------------------------ #
    def feed(self, rec: Any) -> None:
        self.term.append(rec.kind, rec.text, rec.ts, rec.sev, rec.data)

    def poll(self) -> None:
        app = self.app
        scan = app.scan
        state = scan.state if scan is not None else "idle"
        self.state_pill.set(state, theme.PHASE_COLORS.get(state, theme.MUTED))
        running = state in ("running", "paused")
        self.start_btn.set_enabled(not running)
        self.pause_btn.set_enabled(running)
        self.stop_btn.set_enabled(running)
        self.pause_btn.set_text("Resume" if state == "paused" else "Pause")
        if scan is None:
            return
        self.profile.set(scan.cfg.get("profile", "full"))

    def on_show(self) -> None:
        super().on_show()
        self.url_entry.focus_set()
