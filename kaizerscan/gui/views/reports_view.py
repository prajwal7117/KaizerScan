"""Reports: stored runs and the artefacts they produced.

Every run leaves JSON, Markdown, HTML, SARIF and CSV in ``scans/<run-id>/``.
This surface lists the database history, shows which files exist and can rebuild
any report from the stored evidence.
"""

from __future__ import annotations

import json
import os
import time
import tkinter as tk
from typing import Any

from ... import util
from ...core.report import write_all
from ...core.store import Store
from .. import theme
from .. import widgets as w
from .base import View, dim, fmt_count, make_text, set_text, short


class ReportsView(View):
    key = "reports"
    nav_label = "Reports"
    nav_icon = "file"
    title = "Reports"
    subtitle = ("Run history and the evidence pack: JSON, Markdown, a "
                "self-contained HTML report, SARIF for code scanning and CSV.")

    def build(self) -> None:
        self._runs: list[dict] = []
        self._selected = ""

        bar = self.toolbar()
        self.search = w.SearchEntry(bar, "filter runs by id or target ...",
                                    width=34, bg=theme.BG, on_change=self._search)
        self.search.pack(side="left")
        self.count_pill = w.Pill(bar, "0 runs", theme.TEXT_DIM, bg=theme.BG)
        self.count_pill.pack(side="right", padx=(0, 8))
        w.Button(bar, "refresh", self.reload, kind="ghost", bg=theme.BG,
                 icon="refresh", padx=8, pady=3).pack(side="right", padx=(0, 6))
        w.Button(bar, "open scans folder", self._open_root, kind="ghost",
                 bg=theme.BG, icon="file", padx=8, pady=3
                 ).pack(side="right", padx=(0, 6))

        self.table = w.DataTable(
            self.body,
            [("run", "RUN", 190, "w"), ("target", "TARGET", 360),
             ("profile", "PROFILE", 78, "w"), ("started", "STARTED", 130, "w"),
             ("status", "STATUS", 70, "w"), ("findings", "FINDINGS", 74, "e"),
             ("elapsed", "ELAPSED", 68, "e")],
            height=10, empty_text="no stored runs yet",
            tag_colors={"done": theme.GREEN, "error": theme.RED,
                        "running": theme.YELLOW},
            on_select=self._select, on_activate=self._open_html)
        self.table.pack(fill="both", expand=True, pady=(0, 8))

        detail = w.Card(self.body, "Artefacts",
                        "Rebuild any run from the evidence stored in SQLite.")
        detail.pack(fill="both", expand=True)
        head = tk.Frame(detail.body, bg=theme.PANEL)
        head.pack(fill="x", pady=(0, 4))
        self.path_label = tk.Label(head, text="select a run", bg=theme.PANEL,
                                   fg=theme.CYAN, font=theme.mono_font(self, 8),
                                   anchor="w")
        self.path_label.pack(side="left", fill="x", expand=True)
        w.Button(head, "copy path", self._copy_path, kind="ghost", bg=theme.PANEL,
                 icon="copy", padx=7, pady=3,
                 font=theme.FONT_UI_XS).pack(side="right", padx=4)
        w.Button(head, "open folder", self._open_folder, kind="ghost",
                 bg=theme.PANEL, icon="file", padx=7, pady=3,
                 font=theme.FONT_UI_XS).pack(side="right", padx=4)
        w.Button(head, "open HTML", self._open_html, kind="accent",
                 bg=theme.PANEL, icon="web", padx=8, pady=3,
                 font=theme.FONT_UI_XS).pack(side="right", padx=4)
        w.Button(head, "write reports", self._write_reports, kind="default",
                 bg=theme.PANEL, icon="file", padx=8, pady=3,
                 font=theme.FONT_UI_XS).pack(side="right", padx=4)

        wrap, self.text = make_text(detail.body, height=11)
        wrap.pack(fill="both", expand=True)

    # ------------------------------------------------------------------ #
    def _search(self, text: str) -> None:
        self._render((text or "").lower().strip())

    def on_show(self) -> None:
        super().on_show()
        self.reload()

    def poll(self) -> None:
        pass

    # ------------------------------------------------------------------ #
    def reload(self) -> None:
        store = None
        try:
            store = Store(path=util.DB_PATH)
            self._runs = store.runs(80)
        except Exception:
            self._runs = []
        finally:
            if store is not None:
                store.close()
        self._render(self.search.get().lower().strip())
        if self.app.run_id and any(r.get("id") == self.app.run_id for r in self._runs):
            self.table.select(self.app.run_id, focus=False)
            self._select(self.app.run_id)

    def _render(self, needle: str) -> None:
        self.table.clear()
        shown = 0
        for run in self._runs:
            blob = f"{run.get('id', '')} {run.get('target', '')}".lower()
            if needle and needle not in blob:
                continue
            shown += 1
            stats = {}
            try:
                stats = json.loads(run.get("stats") or "{}")
            except Exception:
                stats = {}
            findings = (stats.get("findings") or {}).get("total", 0)
            elapsed = float(stats.get("elapsed") or 0)
            started = ""
            try:
                started = time.strftime("%Y-%m-%d %H:%M",
                                        time.localtime(float(run.get("started") or 0)))
            except Exception:
                started = "-"
            status = str(run.get("status") or "")
            self.table.add_row(str(run.get("id")), (
                short(run.get("id"), 40), short(run.get("target"), 90),
                run.get("profile", ""), started, status,
                fmt_count(findings), util.human_duration(elapsed),
            ), tags=(status,))
        self.count_pill.set(f"{shown} / {len(self._runs)} runs", theme.TEXT_DIM)

    # ------------------------------------------------------------------ #
    def _run(self, run_id: str | None = None) -> dict:
        run_id = run_id or self._selected or self.table.first()
        self._selected = run_id or ""
        return next((r for r in self._runs if r.get("id") == run_id), {})

    def _report_dir(self, run_id: str) -> str:
        return os.path.join(util.OUT_DIR, util.slug(run_id, 80))

    def _select(self, iid: str) -> None:
        self._selected = str(iid)
        run = self._run(str(iid))
        folder = self._report_dir(str(iid))
        self.path_label.configure(text=folder)
        lines: list[str] = []
        add = lines.append
        add(f"RUN        {run.get('id', '-')}")
        add(f"TARGET     {run.get('target', '-')}")
        add(f"PROFILE    {run.get('profile', '-')}   STATUS {run.get('status', '-')}")
        try:
            add("STARTED    " + time.strftime(
                "%Y-%m-%d %H:%M:%S",
                time.localtime(float(run.get("started") or 0))))
            if run.get("finished"):
                add("FINISHED   " + time.strftime(
                    "%Y-%m-%d %H:%M:%S",
                    time.localtime(float(run.get("finished") or 0))))
        except Exception:
            pass
        try:
            stats = json.loads(run.get("stats") or "{}")
        except Exception:
            stats = {}
        if stats:
            counts = stats.get("findings") or {}
            add("FINDINGS   " + "  ".join(
                f"{counts.get(sev, 0)} {sev}" for sev in util.SEVERITIES
            ) + f"   total={counts.get('total', 0)}")
            if stats.get("requests") is not None:
                add(f"TRAFFIC    {stats.get('requests', 0)} requests, "
                    f"{stats.get('errors', 0)} errors, "
                    f"{util.human_bytes(stats.get('bytes', 0))}")
        add("")
        add(f"[FILES]  {folder}")
        if not os.path.isdir(folder):
            add("  no artefacts written for this run yet")
        else:
            for name in ("report.json", "report.md", "report.html",
                         "findings.sarif", "findings.csv"):
                path = os.path.join(folder, name)
                if os.path.exists(path):
                    stat = os.stat(path)
                    add(f"  {name:<14} {util.human_bytes(stat.st_size):>9}   "
                        + time.strftime("%Y-%m-%d %H:%M", time.localtime(stat.st_mtime)))
                else:
                    add(f"  {name:<14} {'missing':>9}")
            extras = sorted(set(os.listdir(folder)) - {
                "report.json", "report.md", "report.html",
                "findings.sarif", "findings.csv"})
            for name in extras[:12]:
                add(f"  {name}")
        set_text(self.text, "\n".join(lines))

    # ------------------------------------------------------------------ #
    def _write_reports(self) -> None:
        run = self._run()
        run_id = str(run.get("id") or "")
        if not run_id:
            self.toast("select a stored run first", "warn")
            return
        store = None
        try:
            store = Store(run_id=run_id)
            paths = write_all(store, util.OUT_DIR, run_id)
            self.toast(f"reports rebuilt: {os.path.dirname(paths['html'])}", "good")
        except Exception as exc:
            self.toast(f"report writer failed: {exc}", "error")
        finally:
            if store is not None:
                store.close()
        self.reload()

    def _open_folder(self) -> None:
        run = self._run()
        if not run:
            return
        folder = self._report_dir(str(run.get("id")))
        if not os.path.isdir(folder):
            os.makedirs(folder, exist_ok=True)
        self._startfile(folder)

    def _open_root(self) -> None:
        os.makedirs(util.OUT_DIR, exist_ok=True)
        self._startfile(util.OUT_DIR)

    def _open_html(self, iid: str | None = None) -> None:
        run = self._run(iid or self.table.first())
        if not run:
            return
        path = os.path.join(self._report_dir(str(run.get("id"))), "report.html")
        if not os.path.exists(path):
            self._write_reports()
        if os.path.exists(path):
            self._startfile(path)
        else:
            self.toast("HTML report is not available", "warn")

    def _copy_path(self) -> None:
        if not self._selected:
            return
        try:
            self.clipboard_clear()
            self.clipboard_append(self._report_dir(self._selected))
            self.toast("report path copied", "good")
        except Exception:
            pass

    @staticmethod
    def _startfile(path: str) -> None:
        try:
            if os.name == "nt":
                os.startfile(path)  # type: ignore[attr-defined]
            elif os.uname().sysname == "Darwin":
                import subprocess
                subprocess.Popen(["open", path])
            else:
                import subprocess
                subprocess.Popen(["xdg-open", path])
        except Exception:
            pass

