"""Traffic: every request and response the engine made."""

from __future__ import annotations

import csv
import tkinter as tk
from tkinter import filedialog
from typing import Any

from ... import util
from .. import theme
from .. import widgets as w
from .base import View, dim, fmt_count, make_text, set_text, short, timestamp


class TrafficView(View):
    key = "traffic"
    nav_label = "Traffic"
    nav_icon = "web"
    title = "Traffic"
    subtitle = ("The raw exchange behind every finding. Select a row to read the "
                "request and the exact response; double-click for the full record.")

    def build(self) -> None:
        bar = self.toolbar()
        self.search = w.SearchEntry(bar, "filter by URL, label or method ...",
                                    width=34, bg=theme.BG, on_change=self._search)
        self.search.pack(side="left")
        self.status_filter = w.Segmented(
            bar, [("all", "ALL"), ("2", "2XX"), ("3", "3XX"), ("4", "4XX"),
                  ("5", "5XX"), ("err", "ERRORS")],
            command=self._filter_status, bg=theme.BG)
        self.status_filter.pack(side="left", padx=(10, 0))
        w.Button(bar, "refresh", self.reload, kind="ghost", bg=theme.BG,
                 icon="refresh", padx=8, pady=3).pack(side="right")
        w.Button(bar, "export CSV", self._export, kind="ghost", bg=theme.BG,
                 icon="download", padx=8, pady=3).pack(side="right", padx=(0, 6))
        self.count_pill = w.Pill(bar, "0 requests", theme.TEXT_DIM, bg=theme.BG)
        self.count_pill.pack(side="right", padx=(0, 10))

        split = tk.Frame(self.body, bg=theme.BG)
        split.pack(fill="both", expand=True)
        split.rowconfigure(0, weight=3)
        split.rowconfigure(1, weight=2)
        split.columnconfigure(0, weight=1)

        table_card = w.Card(split, "", pad=8)
        table_card.grid(row=0, column=0, sticky="nsew", pady=(0, 8))
        self.table = w.DataTable(
            table_card.body,
            [("time", "TIME", 68, "w"), ("method", "METHOD", 62, "w"),
             ("status", "STATUS", 60, "e"), ("size", "SIZE", 64, "e"),
             ("ms", "MS", 58, "e"), ("label", "LABEL", 90), ("url", "URL", 460)],
            height=12, tag_colors={"ok": theme.GREEN, "warn": theme.ORANGE,
                                   "error": theme.RED, "muted": theme.MUTED},
            empty_text="no traffic captured yet", multi=True,
            on_select=self._select, on_activate=self._inspect)
        self.table.pack(fill="both", expand=True)

        detail = w.Card(split, "Request / response",
                        "The exact bytes are stored in SQLite for the report.")
        detail.grid(row=1, column=0, sticky="nsew")
        head = tk.Frame(detail.body, bg=theme.PANEL)
        head.pack(fill="x", pady=(0, 4))
        self.url_label = tk.Label(head, text="select a transaction", bg=theme.PANEL,
                                  fg=theme.CYAN, font=theme.mono_font(self, 8),
                                  anchor="w")
        self.url_label.pack(side="left", fill="x", expand=True)
        w.Button(head, "copy curl", self._copy_curl, kind="ghost", bg=theme.PANEL,
                 icon="copy", padx=7, pady=3, font=theme.FONT_UI_XS).pack(side="right")
        w.Button(head, "raw JSON", self._inspect_selected, kind="ghost", bg=theme.PANEL,
                 icon="code", padx=7, pady=3, font=theme.FONT_UI_XS).pack(side="right", padx=4)

        panes = tk.Frame(detail.body, bg=theme.PANEL)
        panes.pack(fill="both", expand=True)
        panes.columnconfigure(0, weight=1)
        panes.columnconfigure(1, weight=1)
        panes.rowconfigure(1, weight=1)
        tk.Label(panes, text="REQUEST", bg=theme.PANEL, fg=theme.MUTED,
                 font=("Segoe UI Semibold", 7), anchor="w").grid(row=0, column=0, sticky="w")
        tk.Label(panes, text="RESPONSE", bg=theme.PANEL, fg=theme.MUTED,
                 font=("Segoe UI Semibold", 7), anchor="w").grid(row=0, column=1,
                                                                 sticky="w", padx=(8, 0))
        req_wrap, self.req_text = make_text(panes, height=10)
        req_wrap.grid(row=1, column=0, sticky="nsew")
        resp_wrap, self.resp_text = make_text(panes, height=10)
        resp_wrap.grid(row=1, column=1, sticky="nsew", padx=(8, 0))

        self._dirty = False
        self._filter = "all"
        self._search_text = ""
        self._last_id = 0
        self._last_count = -1
        self._rows: list[dict] = []

    # ------------------------------------------------------------------ #
    def _search(self, text: str) -> None:
        self._search_text = (text or "").lower()
        self.reload()

    def _filter_status(self, value: str) -> None:
        self._filter = value
        self.reload()

    def feed(self, rec: Any) -> None:
        if rec.kind in ("http", "req", "resp", "error"):
            self._dirty = True

    def poll(self) -> None:
        if self.visible and self._dirty:
            self.reload()

    # ------------------------------------------------------------------ #
    def reload(self) -> None:
        store = self.store()
        if store is None:
            return
        try:
            rows = store.txns(limit=800)
        except Exception:
            return
        newest = rows[0]["id"] if rows else 0
        if newest == self._last_id and len(rows) == self._last_count and self._dirty is False:
            return
        self._last_id = newest
        self._last_count = len(rows)
        self._dirty = False
        self._rows = rows
        self._render(rows)

    def _matches(self, row: dict) -> bool:
        status = row.get("status")
        if self._filter == "err":
            if not row.get("error"):
                return False
        elif self._filter != "all":
            try:
                if not str(status or "").startswith(self._filter):
                    return False
            except Exception:
                return False
        if self._search_text:
            blob = f"{row.get('url', '')} {row.get('label', '')} {row.get('method', '')}".lower()
            if self._search_text not in blob:
                return False
        return True

    def _render(self, rows: list[dict]) -> None:
        self.table.clear()
        shown = 0
        for row in rows:
            if not self._matches(row):
                continue
            shown += 1
            status = row.get("status")
            tag = "muted"
            if row.get("error"):
                tag = "error"
            elif status:
                if 200 <= int(status) < 300:
                    tag = "ok"
                elif 400 <= int(status) < 600:
                    tag = "error" if int(status) >= 500 else "warn"
                elif 300 <= int(status) < 400:
                    tag = "warn"
            self.table.add_row(str(row["id"]), (
                timestamp(row.get("ts")),
                str(row.get("method") or "").upper(),
                "ERR" if row.get("error") else (status if status is not None else "-"),
                util.human_bytes(row.get("length") or 0),
                f"{float(row.get('elapsed_ms') or 0):.0f}",
                short(row.get("label") or "", 18),
                short(row.get("url") or "", 110),
            ), tags=(tag,), sort={"ms": row.get("elapsed_ms") or 0})
        self.count_pill.set(f"{fmt_count(shown)} / {fmt_count(len(rows))} requests",
                            theme.TEXT_DIM)

    # ------------------------------------------------------------------ #
    def _select(self, iid: str) -> None:
        self._load_txn(iid)

    def _inspect(self, iid: str) -> None:
        self._inspect_selected(iid)

    def _inspect_selected(self, iid: str | None = None) -> None:
        iid = iid or self.table.first()
        if not iid or not str(iid).isdigit():
            return
        self.app.show_json("Transaction", self.app.txn(int(iid)))

    def _load_txn(self, iid: str) -> None:
        store = self.store()
        if store is None or not str(iid).isdigit():
            return
        data = store.txn(int(iid))
        if not data:
            return
        self.url_label.configure(text=f"{data.get('method')} {data.get('url')}")
        req = [f"{data.get('method')} {data.get('url')}"]
        for key, value in (data.get("req_headers") or {}).items():
            req.append(f"{key}: {value}")
        if data.get("req_body"):
            req += ["", str(data["req_body"])[:20000]]
        resp = []
        if data.get("error"):
            resp.append(f"ERROR: {data['error']}")
        resp.append(f"STATUS {data.get('status')}  ·  {util.human_bytes(data.get('length') or 0)}"
                    f"  ·  {float(data.get('elapsed_ms') or 0):.0f} ms")
        for key, value in (data.get("resp_headers") or {}).items():
            resp.append(f"{key}: {value}")
        if data.get("resp_body"):
            resp += ["", str(data["resp_body"])[:20000]]
        set_text(self.req_text, "\n".join(req))
        set_text(self.resp_text, "\n".join(resp))
        self._curl = util.curl_cmd(data.get("method", "GET"), data.get("url", ""),
                                   data.get("req_headers") or {},
                                   data.get("req_body") if isinstance(data.get("req_body"), str) else None)

    def _copy_curl(self) -> None:
        text = getattr(self, "_curl", "")
        if not text:
            return
        try:
            self.clipboard_clear()
            self.clipboard_append(text)
            self.toast("curl command copied", "good")
        except Exception:
            pass

    def _export(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Export traffic", defaultextension=".csv",
            initialfile=f"traffic-{self.app.run_id or 'run'}.csv",
            filetypes=[("CSV", "*.csv")])
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as fh:
                writer = csv.writer(fh)
                writer.writerow(["time", "method", "status", "length", "elapsed_ms",
                                 "label", "url", "error"])
                for row in self._rows:
                    if self._matches(row):
                        writer.writerow([timestamp(row.get("ts")), row.get("method"),
                                         row.get("status"), row.get("length"),
                                         row.get("elapsed_ms"), row.get("label"),
                                         row.get("url"), row.get("error")])
            self.toast(f"traffic exported to {path}", "good")
        except Exception as exc:
            self.toast(f"export failed: {exc}", "error")

    def on_show(self) -> None:
        super().on_show()
        self._dirty = True
        self.reload()
