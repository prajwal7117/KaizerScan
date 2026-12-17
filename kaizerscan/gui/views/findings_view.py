"""Findings: the evidence browser and report card.

Every finding is a stored record with its request, response, evidence, CVSS,
CWE/OWASP mapping, remediation and a copy-ready proof of concept.  This view is
the one an operator reads while deciding what to fix first.
"""

from __future__ import annotations

import csv
import json
import tkinter as tk
import webbrowser
from tkinter import filedialog
from typing import Any

from ... import util
from .. import theme
from .. import widgets as w
from .base import View, dim, fmt_count, make_text, set_text, severity_counts, short

SEVERITIES = ("all", "critical", "high", "medium", "low", "info")


class FindingsView(View):
    key = "findings"
    nav_label = "Findings"
    nav_icon = "bug"
    title = "Findings"
    subtitle = ("Proven issues with the exact request and response that produced "
                "them. Select a row to read the evidence, the fix and a "
                "copy-ready curl proof.")

    def build(self) -> None:
        self._findings: list[dict] = []
        self._shown: list[dict] = []
        self._filter = "all"
        self._search_text = ""
        self._dirty = True
        self._selected_id = 0

        bar = self.toolbar()
        self.search = w.SearchEntry(bar, "filter by title, URL, check, CWE ...",
                                    width=34, bg=theme.BG, on_change=self._search)
        self.search.pack(side="left")
        self.sev_filter = w.Segmented(
            bar, [(s, s.upper()) for s in SEVERITIES],
            command=self._set_filter, bg=theme.BG)
        self.sev_filter.pack(side="left", padx=(10, 0))
        self.count_pill = w.Pill(bar, "0 findings", theme.TEXT_DIM, bg=theme.BG)
        self.count_pill.pack(side="right", padx=(0, 8))
        w.Button(bar, "refresh", self.reload, kind="ghost", bg=theme.BG,
                 icon="refresh", padx=8, pady=3).pack(side="right", padx=(0, 6))
        w.Button(bar, "export CSV", self._export_csv, kind="ghost", bg=theme.BG,
                 icon="download", padx=8, pady=3).pack(side="right", padx=(0, 6))
        w.Button(bar, "export JSON", self._export_json, kind="ghost", bg=theme.BG,
                 icon="code", padx=8, pady=3).pack(side="right", padx=(0, 6))

        split = tk.Frame(self.body, bg=theme.BG)
        split.pack(fill="both", expand=True)
        split.columnconfigure(0, weight=1)
        split.rowconfigure(0, weight=3)
        split.rowconfigure(1, weight=4)

        table_card = w.Card(split, "", pad=8)
        table_card.grid(row=0, column=0, sticky="nsew", pady=(0, 8))
        self.table = w.DataTable(
            table_card.body,
            [("sev", "SEV", 74, "w"), ("title", "TITLE", 330),
             ("check", "CHECK", 96, "w"), ("conf", "CONF", 74, "w"),
             ("cvss", "CVSS", 54, "e"), ("url", "URL", 380)],
            height=9, tag_colors=dict(theme.SEV_COLORS),
            empty_text="no findings yet - run a scan", multi=False,
            on_select=self._select, on_activate=self._inspect)
        self.table.pack(fill="both", expand=True)

        detail = w.Card(split, "Evidence",
                        "Request, response, remediation and proof of concept.")
        detail.grid(row=1, column=0, sticky="nsew")
        head = tk.Frame(detail.body, bg=theme.PANEL)
        head.pack(fill="x", pady=(0, 5))
        self.title_label = tk.Label(head, text="select a finding", bg=theme.PANEL,
                                    fg=theme.TEXT, font=theme.FONT_H1, anchor="w")
        self.title_label.pack(side="left", fill="x", expand=True)
        self.sev_pill = w.Pill(head, "info", theme.TEXT_DIM, bg=theme.PANEL)
        self.sev_pill.pack(side="right", padx=(6, 0))
        w.Button(head, "raw JSON", self._inspect_selected, kind="ghost",
                 bg=theme.PANEL, icon="code", padx=7, pady=3,
                 font=theme.FONT_UI_XS).pack(side="right", padx=4)
        w.Button(head, "copy PoC", self._copy_poc, kind="ghost", bg=theme.PANEL,
                 icon="copy", padx=7, pady=3,
                 font=theme.FONT_UI_XS).pack(side="right", padx=4)
        w.Button(head, "open URL", self._open_url, kind="ghost", bg=theme.PANEL,
                 icon="web", padx=7, pady=3,
                 font=theme.FONT_UI_XS).pack(side="right", padx=4)

        wrap, self.text = make_text(detail.body, height=15)
        wrap.pack(fill="both", expand=True)
        self._poc = ""

    # ------------------------------------------------------------------ #
    def _search(self, text: str) -> None:
        self._search_text = (text or "").lower().strip()
        self.reload()

    def _set_filter(self, value: str) -> None:
        self._filter = value
        self.reload()

    def feed(self, rec: Any) -> None:
        if rec.kind in ("vuln", "finding", "phase", "ok"):
            self._dirty = True

    def poll(self) -> None:
        if self.visible and self._dirty:
            self.reload()

    # ------------------------------------------------------------------ #
    def reload(self) -> None:
        store = self.store()
        if store is None:
            self._findings = []
            self._render()
            return
        try:
            self._findings = store.findings()
        except Exception:
            self._findings = []
        self._dirty = False
        self._render()

    def _matches(self, finding: dict) -> bool:
        sev = str(finding.get("severity") or "").lower()
        if self._filter != "all" and sev != self._filter:
            return False
        if self._search_text:
            blob = " ".join(str(finding.get(k) or "") for k in (
                "title", "url", "check_id", "cwe", "owasp", "param",
                "description", "evidence")).lower()
            if self._search_text not in blob:
                return False
        return True

    def _render(self) -> None:
        rows = [f for f in self._findings if self._matches(f)]
        self._shown = rows
        self.table.clear()
        for finding in rows:
            sev = str(finding.get("severity") or "info").lower()
            self.table.add_row(
                str(finding["id"]),
                (sev.upper(), short(finding.get("title"), 90),
                 finding.get("check_id", ""),
                 str(finding.get("confidence") or "-").upper(),
                 f"{float(finding.get('cvss') or 0):.1f}",
                 short(finding.get("url"), 100)),
                tags=(sev,),
                sort={"sev": util.RANK.get(sev, 0),
                      "cvss": finding.get("cvss") or 0})
        self.count_pill.set(f"{fmt_count(len(rows))} / {fmt_count(len(self._findings))} findings",
                            theme.TEXT_DIM)
        if rows and not self._selected_id:
            self.table.select(str(rows[0]["id"]), focus=False)
        elif self._selected_id and str(self._selected_id) in self.table.ids():
            self.table.select(str(self._selected_id), focus=False)

    # ------------------------------------------------------------------ #
    def _select(self, iid: str) -> None:
        if not str(iid).isdigit():
            return
        self._selected_id = int(iid)
        finding = next((f for f in self._shown if str(f["id"]) == str(iid)), None)
        if finding is None and self.store() is not None:
            finding = self.store().finding(int(iid))
        if finding:
            self._show(finding)

    def _show(self, finding: dict) -> None:
        sev = str(finding.get("severity") or "info").lower()
        self.title_label.configure(
            text=f"[{sev.upper()}] {finding.get('title', '')}",
            fg=theme.sev_color(sev))
        self.sev_pill.set(sev, theme.sev_color(sev), theme.PANEL)
        self._poc = str(finding.get("poc") or "") or self._request_curl(finding)

        lines: list[str] = []
        add = lines.append
        add(f"CHECK      {finding.get('check_id', '')}   "
            f"CATEGORY {finding.get('category', '')}   "
            f"CONFIDENCE {finding.get('confidence', '')}")
        add(f"URL        {finding.get('url', '')}")
        if finding.get("param"):
            add(f"PARAMETER  {finding.get('param')}   METHOD {finding.get('method') or '-'}")
        add(f"CVSS       {float(finding.get('cvss') or 0):.1f}   "
            f"CWE {finding.get('cwe') or '-'}   OWASP {finding.get('owasp') or '-'}")
        add("")
        add("[DESCRIPTION]")
        add(str(finding.get("description") or "-"))
        add("")
        add("[EVIDENCE]")
        add(str(finding.get("evidence") or "-")[:8000])
        add("")
        add("[REQUEST]")
        add(str(finding.get("request") or "-")[:8000])
        add("")
        add("[RESPONSE]")
        add(str(finding.get("response") or "-")[:8000])
        add("")
        add("[REMEDIATION]")
        add(str(finding.get("remediation") or "-"))
        if self._poc:
            add("")
            add("[PROOF OF CONCEPT]")
            add(self._poc[:8000])
        refs = finding.get("refs") or []
        if isinstance(refs, str):
            try:
                refs = json.loads(refs)
            except Exception:
                refs = [refs]
        if refs:
            add("")
            add("[REFERENCES]")
            for ref in refs[:10]:
                add(f"- {ref}")
        set_text(self.text, "\n".join(lines))

    @staticmethod
    def _request_curl(finding: dict) -> str:
        request = str(finding.get("request") or "")
        if request.startswith("curl "):
            return request
        url = str(finding.get("url") or "")
        if not url:
            return ""
        return util.curl_cmd(finding.get("method") or "GET", url)

    def _inspect_selected(self, iid: str | None = None) -> None:
        iid = iid or self.table.first() or str(self._selected_id or "")
        if not str(iid).isdigit():
            return
        store = self.store()
        if store is None:
            return
        payload = store.finding(int(iid))
        if payload:
            self.app.show_json("Finding", payload)

    def _inspect(self, iid: str) -> None:
        self._inspect_selected(iid)

    def _copy_poc(self) -> None:
        if not self._poc:
            self.toast("no proof of concept for this finding", "warn")
            return
        try:
            self.clipboard_clear()
            self.clipboard_append(self._poc)
            self.toast("proof of concept copied", "good")
        except Exception:
            pass

    def _open_url(self) -> None:
        iid = self.table.first()
        if not iid:
            return
        finding = next((f for f in self._shown if str(f["id"]) == str(iid)), {})
        url = str(finding.get("url") or "")
        if url.startswith(("http://", "https://")):
            try:
                webbrowser.open(url)
            except Exception:
                pass

    # ------------------------------------------------------------------ #
    def _export_json(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Export findings", defaultextension=".json",
            initialfile=f"findings-{self.app.run_id or 'run'}.json",
            filetypes=[("JSON", "*.json")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(self._shown, fh, indent=2, default=str)
            self.toast(f"findings exported to {path}", "good")
        except Exception as exc:
            self.toast(f"export failed: {exc}", "error")

    def _export_csv(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Export findings", defaultextension=".csv",
            initialfile=f"findings-{self.app.run_id or 'run'}.csv",
            filetypes=[("CSV", "*.csv")])
        if not path:
            return
        try:
            cols = ["id", "severity", "title", "check_id", "category", "url",
                    "param", "confidence", "cvss", "cwe", "owasp", "remediation"]
            with open(path, "w", newline="", encoding="utf-8") as fh:
                writer = csv.writer(fh)
                writer.writerow(cols)
                for finding in self._shown:
                    writer.writerow([finding.get(c, "") for c in cols])
            self.toast(f"findings exported to {path}", "good")
        except Exception as exc:
            self.toast(f"export failed: {exc}", "error")

    def on_show(self) -> None:
        super().on_show()
        self._dirty = True
        self.reload()
        counts = severity_counts(self._findings)
        self.count_pill.set(
            f"{counts['total']} findings  ·  {counts['critical']}C {counts['high']}H "
            f"{counts['medium']}M {counts['low']}L", theme.TEXT_DIM)
