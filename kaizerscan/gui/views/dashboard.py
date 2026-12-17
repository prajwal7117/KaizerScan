"""Dashboard: the mission overview."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Any

from ... import APP_TAGLINE, AUTHOR, __version__
from ...core import coverage
from .. import theme
from .. import widgets as w
from .base import View, dim, fmt_count, label, severity_counts, short, timestamp


class DashboardView(View):
    key = "dashboard"
    nav_label = "Dashboard"
    nav_icon = "radar"
    title = "Dashboard"
    subtitle = ("One screen for the run: target, live phase, request budget, "
                "findings by severity, coverage and the newest evidence.")

    def build(self) -> None:
        # -- hero --------------------------------------------------------- #
        hero = tk.Frame(self.body, bg=theme.PANEL, highlightthickness=1,
                        highlightbackground=theme.BORDER)
        hero.pack(fill="x", pady=(0, 10))
        left = tk.Frame(hero, bg=theme.PANEL)
        left.pack(side="left", fill="both", expand=True, padx=16, pady=12)
        tk.Label(left, text="AUTONOMOUS VULNERABILITY WORKBENCH", bg=theme.PANEL,
                 fg=theme.GREEN, font=("Segoe UI Semibold", 8)).pack(anchor="w")
        tk.Label(left, text="kaizer{scan}", bg=theme.PANEL, fg=theme.TEXT,
                 font=("Segoe UI Semibold", 25)).pack(anchor="w", pady=(0, 0))
        tk.Label(left, text=APP_TAGLINE, bg=theme.PANEL, fg=theme.TEXT_DIM,
                 font=theme.FONT_UI_SM).pack(anchor="w")
        self.hero_target = tk.Label(left, text="no target selected", bg=theme.PANEL,
                                    fg=theme.CYAN, font=theme.mono_font(self, 10),
                                    anchor="w")
        self.hero_target.pack(anchor="w", pady=(8, 0))
        self.hero_note = tk.Label(
            left,
            text="Paste a URL in the bar above and press Enter to begin. "
                 "Local and private targets scan immediately; public hosts "
                 "require the authorisation switch.",
            bg=theme.PANEL, fg=theme.MUTED, font=theme.FONT_UI_XS,
            anchor="w", justify="left", wraplength=620)
        self.hero_note.pack(anchor="w", pady=(4, 0))

        right = tk.Frame(hero, bg=theme.PANEL)
        right.pack(side="right", padx=16, pady=12)
        for text, key, icon, kind in (
            ("New scan", "scan", "target", "accent"),
            ("Findings", "findings", "bug", "default"),
            ("Reports", "reports", "file", "ghost"),
            ("Coverage", "coverage", "shield", "ghost"),
        ):
            w.Button(right, text, lambda k=key: self.app.show_view(k), icon=icon,
                     kind=kind, bg=theme.PANEL, padx=10, pady=5
                     ).pack(fill="x", pady=2)

        # -- stat tiles --------------------------------------------------- #
        tiles = tk.Frame(self.body, bg=theme.BG)
        tiles.pack(fill="x", pady=(0, 10))
        self.tiles: dict[str, tk.Label] = {}
        specs = (("state", "STATE", theme.YELLOW), ("requests", "REQUESTS", theme.TEXT),
                 ("findings", "FINDINGS", theme.ORANGE), ("checks", "CHECKS", theme.TEXT),
                 ("coverage", "AUTOMATED", theme.GREEN), ("elapsed", "ELAPSED", theme.TEXT_DIM))
        for i, (key, caption, color) in enumerate(specs):
            card = tk.Frame(tiles, bg=theme.PANEL, highlightthickness=1,
                            highlightbackground=theme.BORDER)
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 6, 0))
            tiles.columnconfigure(i, weight=1)
            tk.Label(card, text=caption, bg=theme.PANEL, fg=theme.MUTED,
                     font=("Segoe UI Semibold", 7)).pack(anchor="w", padx=10, pady=(8, 0))
            val = tk.Label(card, text="0", bg=theme.PANEL, fg=color,
                           font=("Segoe UI Semibold", 17))
            val.pack(anchor="w", padx=10, pady=(0, 8))
            self.tiles[key] = val

        # -- middle: severity + live ------------------------------------- #
        mid = tk.Frame(self.body, bg=theme.BG)
        mid.pack(fill="both", expand=True)
        mid.columnconfigure(0, weight=3)
        mid.columnconfigure(1, weight=2)
        mid.rowconfigure(0, weight=1)

        sev_card = w.Card(mid, "Findings by severity",
                          "Only proven or strongly evidenced issues are counted.")
        sev_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self.sev_rows: dict[str, tuple[tk.Label, tk.Frame]] = {}
        for sev in ("critical", "high", "medium", "low", "info"):
            row = tk.Frame(sev_card.body, bg=theme.PANEL)
            row.pack(fill="x", pady=2)
            tk.Label(row, text=sev.upper(), bg=theme.PANEL, width=8, anchor="w",
                     fg=theme.sev_color(sev),
                     font=("Segoe UI Semibold", 8)).pack(side="left")
            bar = tk.Frame(row, bg=theme.BG_DEEP, height=9)
            bar.pack(side="left", fill="x", expand=True, padx=(0, 8))
            fill = tk.Frame(bar, bg=theme.sev_color(sev), height=9, width=0)
            fill.place(x=0, y=0, relheight=1.0, relwidth=0.0)
            count = tk.Label(row, text="0", bg=theme.PANEL, fg=theme.TEXT_DIM,
                             width=5, anchor="e", font=theme.FONT_UI_XS)
            count.pack(side="right")
            self.sev_rows[sev] = (count, fill)

        live = w.Card(mid, "Live phase", "The engine's current position and signal.")
        live.grid(row=0, column=1, sticky="nsew")
        self.phase_line = tk.Label(live.body, text="idle", bg=theme.PANEL,
                                   fg=theme.YELLOW, font=theme.FONT_BOLD_SM,
                                   anchor="w")
        self.phase_line.pack(fill="x")
        self.progress = w.MeterBar(live.body, width=260, height=7, bg=theme.PANEL)
        self.progress.pack(fill="x", pady=(6, 8))
        self.live_text = tk.Text(live.body, bg=theme.BG_DEEP, fg=theme.TEXT_DIM,
                                 relief="flat", bd=0, height=8, wrap="none",
                                 font=theme.mono_font(self, 8), padx=8, pady=6,
                                 state="disabled")
        self.live_text.pack(fill="both", expand=True)
        self.live_text.tag_configure("kind", foreground=theme.GREEN,
                                     font=("Segoe UI Semibold", 8))
        self.live_text.tag_configure("msg", foreground=theme.TEXT_DIM)

        # -- bottom: newest findings + technology ------------------------ #
        bottom = tk.Frame(self.body, bg=theme.BG)
        bottom.pack(fill="both", expand=True, pady=(10, 0))
        bottom.columnconfigure(0, weight=3)
        bottom.columnconfigure(1, weight=2)
        bottom.rowconfigure(0, weight=1)

        recent = w.Card(bottom, "Newest findings", "Double-click to inspect.")
        recent.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self.table = w.DataTable(
            recent.body,
            [("sev", "SEV", 70), ("title", "TITLE", 280), ("check", "CHECK", 100),
             ("url", "URL", 260)],
            height=7, tag_colors=dict(theme.SEV_COLORS),
            empty_text="no findings yet - start a scan",
            on_activate=self._open_finding)
        self.table.pack(fill="both", expand=True)

        tech = w.Card(bottom, "Technology and assets",
                      "Fingerprint and discovered surface.")
        tech.grid(row=0, column=1, sticky="nsew")
        self.tech_text = tk.Text(tech.body, bg=theme.BG_DEEP, fg=theme.TEXT_DIM,
                                 relief="flat", bd=0, height=7, wrap="word",
                                 font=theme.mono_font(self, 8), padx=8, pady=6,
                                 state="disabled")
        self.tech_text.pack(fill="both", expand=True)
        self.tech_text.tag_configure("name", foreground=theme.CYAN)
        self.tech_text.tag_configure("ver", foreground=theme.GREEN)

    # ------------------------------------------------------------------ #
    def _open_finding(self, iid: str) -> None:
        w.JsonModal(self, "Finding", self.app.finding(int(iid))
                    if str(iid).isdigit() else {})

    def on_show(self) -> None:
        super().on_show()
        self._refresh()

    def poll(self) -> None:
        if self.visible:
            self._refresh()

    def feed(self, rec: Any) -> None:
        self._add_live(rec)

    def _add_live(self, rec: Any) -> None:
        try:
            self.live_text.configure(state="normal")
            self.live_text.insert("end", rec.kind.upper() + " ", "kind")
            self.live_text.insert("end", short(rec.text, 120) + "\n", "msg")
            lines = int(self.live_text.index("end-1c").split(".")[0])
            if lines > 120:
                self.live_text.delete("1.0", f"{lines - 120}.0")
            self.live_text.see("end")
            self.live_text.configure(state="disabled")
        except Exception:
            pass

    # ------------------------------------------------------------------ #
    def _refresh(self) -> None:
        app = self.app
        scan = app.scan
        status = scan.status() if scan is not None else {}
        counts = app.counts()
        state = str(status.get("state") or "idle")
        self.tiles["state"].configure(text=state.upper(),
                                      fg=theme.PHASE_COLORS.get(state, theme.MUTED))
        self.tiles["requests"].configure(text=fmt_count(status.get("sent", app.bus.requests)))
        self.tiles["findings"].configure(text=fmt_count(counts.get("total", 0)))
        checks = status.get("checks") or 0
        total_checks = len(app.selectable_checks())
        self.tiles["checks"].configure(text=f"{checks}/{total_checks}" if total_checks else "-")
        cov = coverage.summary()
        self.tiles["coverage"].configure(text=str(cov.get("automated", 0)))
        self.tiles["elapsed"].configure(text=app.elapsed_text())

        target = status.get("target") or app.target_var.get().strip() or "no target selected"
        self.hero_target.configure(text=target)
        if scan is None:
            self.phase_line.configure(text="idle - waiting for a target", fg=theme.YELLOW)
        else:
            phase = str(status.get("phase") or "")
            self.phase_line.configure(
                text=f"{state} · {app.phase_text or phase or 'starting'}",
                fg=theme.PHASE_COLORS.get(state, theme.MUTED))
        self.progress.set(app.progress / 100.0)

        top = max(1, counts.get("total", 0))
        for sev, (count_lbl, fill) in self.sev_rows.items():
            n = int(counts.get(sev, 0) or 0)
            count_lbl.configure(text=str(n))
            try:
                fill.place_configure(relwidth=min(1.0, n / top))
            except Exception:
                pass

        self._refresh_findings()
        self._refresh_tech()

    def _refresh_findings(self) -> None:
        store = self.store()
        if store is None:
            self.table.clear()
            return
        try:
            rows = store.findings()[:200]
        except Exception:
            return
        if self.table.row_count() != len(rows):
            self.table.clear()
            for f in rows:
                self.table.add_row(str(f["id"]), (
                    str(f.get("severity", "")).upper(),
                    short(f.get("title", ""), 80),
                    f.get("check_id", ""),
                    short(f.get("url", ""), 90),
                ), tags=(str(f.get("severity", "")),))

    def _refresh_tech(self) -> None:
        store = self.store()
        if store is None:
            return
        try:
            tech = store.tech()
            assets = store.assets()
        except Exception:
            return
        self.tech_text.configure(state="normal")
        self.tech_text.delete("1.0", "end")
        if not tech and not assets:
            self.tech_text.insert("end", "nothing fingerprinted yet")
        for row in tech[:16]:
            name = row.get("name", "?")
            version = row.get("version", "")
            self.tech_text.insert("end", f"{name} ", "name")
            if version:
                self.tech_text.insert("end", version + " ", "ver")
            self.tech_text.insert("end", f"· {row.get('category', '')}\n")
        if assets:
            self.tech_text.insert("end", f"\n{len(assets)} assets discovered\n", "name")
            for row in assets[:10]:
                self.tech_text.insert("end", f"  {row.get('kind', '')}: {short(row.get('value', ''), 56)}\n")
        self.tech_text.configure(state="disabled")
