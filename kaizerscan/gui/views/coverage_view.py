"""Coverage: the honest 100-item matrix.

Nothing is marked automated unless the engine proves it with a request/response
pair.  Heuristic rows produce candidates, manual rows need an operator.  This is
deliberately not a marketing checklist.
"""

from __future__ import annotations

import tkinter as tk
from typing import Any

from ...core import coverage
from .. import theme
from .. import widgets as w
from .base import View, dim, label

FILTERS = (("all", "ALL"), ("automated", "AUTOMATED"), ("heuristic", "HEURISTIC"),
           ("manual", "MANUAL"), ("n/a", "N/A"))


class CoverageView(View):
    key = "coverage"
    nav_label = "Coverage"
    nav_icon = "shield"
    title = "Coverage"
    subtitle = ("All one hundred checks in the matrix, marked by what the engine "
                "can actually prove: automated, heuristic, manual or not "
                "applicable.")

    def build(self) -> None:
        self._filter = "all"
        self._search_text = ""

        stats = tk.Frame(self.body, bg=theme.BG)
        stats.pack(fill="x", pady=(0, 8))
        self.tiles: dict[str, tk.Label] = {}
        for i, (key, caption, color) in enumerate((
                ("automated", "AUTOMATED", theme.GREEN),
                ("heuristic", "HEURISTIC", theme.YELLOW),
                ("manual", "MANUAL", theme.ORANGE),
                ("n/a", "N / A", theme.MUTED),
                ("total", "TOTAL", theme.TEXT))):
            card = tk.Frame(stats, bg=theme.PANEL, highlightthickness=1,
                            highlightbackground=theme.BORDER)
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 6, 0))
            stats.columnconfigure(i, weight=1)
            tk.Label(card, text=caption, bg=theme.PANEL, fg=theme.MUTED,
                     font=("Segoe UI Semibold", 7)).pack(anchor="w", padx=10,
                                                         pady=(7, 0))
            value = tk.Label(card, text="0", bg=theme.PANEL, fg=color,
                             font=("Segoe UI Semibold", 17))
            value.pack(anchor="w", padx=10, pady=(0, 6))
            self.tiles[key] = value

        bar_row = tk.Frame(self.body, bg=theme.BG)
        bar_row.pack(fill="x", pady=(0, 8))
        self.meter = w.MeterBar(bar_row, width=300, height=7, bg=theme.BG)
        self.meter.pack(side="left", fill="x", expand=True)
        self.note = dim(bar_row, "loading matrix")
        self.note.pack(side="left", padx=(12, 0))

        bar = self.toolbar()
        self.search = w.SearchEntry(bar, "filter by check, module or category ...",
                                    width=36, bg=theme.BG, on_change=self._search)
        self.search.pack(side="left")
        self.status_filter = w.Segmented(bar, FILTERS, command=self._set_filter,
                                         bg=theme.BG)
        self.status_filter.pack(side="left", padx=(10, 0))
        w.Button(bar, "export markdown", self._export, kind="ghost", bg=theme.BG,
                 icon="download", padx=8, pady=3).pack(side="right")

        card = w.Card(self.body, "", pad=8)
        card.pack(fill="both", expand=True)
        self.table = w.DataTable(
            card.body,
            [("n", "#", 42, "e"), ("category", "CATEGORY", 66, "w"),
             ("name", "CHECK", 330), ("status", "STATUS", 86, "w"),
             ("module", "MODULE", 210), ("note", "NOTE", 420)],
            height=20, tag_colors=dict(theme.STATUS_COLORS),
            empty_text="no matrix items match", on_activate=self._inspect)
        self.table.pack(fill="both", expand=True)

    # ------------------------------------------------------------------ #
    def _search(self, text: str) -> None:
        self._search_text = (text or "").lower().strip()
        self._render()

    def _set_filter(self, value: str) -> None:
        self._filter = value
        self._render()

    def on_show(self) -> None:
        super().on_show()
        self._render()

    def poll(self) -> None:
        pass

    # ------------------------------------------------------------------ #
    def _render(self) -> None:
        counts = coverage.summary()
        for key, tile in self.tiles.items():
            tile.configure(text=str(counts.get(key, 0)))
        self.meter.set(counts.get("automated", 0) / max(1, counts.get("total", 1)))
        self.note.configure(
            text=f"{counts.get('automated', 0)} of {counts.get('total', 0)} checks "
                 f"are proven automatically; {counts.get('manual', 0)} need a human")

        self.table.clear()
        shown = 0
        for item in coverage.ITEMS:
            if self._filter != "all" and item.status != self._filter:
                continue
            if self._search_text:
                blob = f"{item.n} {item.category} {item.name} {item.status} " \
                       f"{item.module} {item.note}".lower()
                if self._search_text not in blob:
                    continue
            shown += 1
            self.table.add_row(str(item.n), (
                item.n, item.category, item.name,
                coverage.STATUS_LABEL.get(item.status, item.status),
                item.module, item.note,
            ), tags=(item.status,))
        self.note.configure(
            text=f"{shown} shown  ·  {counts.get('automated', 0)} automated  ·  "
                 f"{counts.get('heuristic', 0)} heuristic  ·  "
                 f"{counts.get('manual', 0)} manual")

    def _inspect(self, iid: str) -> None:
        try:
            item = next(i for i in coverage.ITEMS if str(i.n) == str(iid))
        except StopIteration:
            return
        self.app.show_json("Coverage item", {
            "n": item.n, "category": item.category, "check": item.name,
            "status": item.status, "module": item.module, "note": item.note,
        })

    def _export(self) -> None:
        try:
            path = coverage.write_markdown()
            self.toast(f"coverage matrix written to {path}", "good")
        except Exception as exc:
            self.toast(f"export failed: {exc}", "error")
