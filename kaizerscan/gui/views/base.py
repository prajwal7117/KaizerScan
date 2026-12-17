"""Shared scaffolding for the KaizerScan work surfaces.

Each view owns its widgets and is fed by the application pump on the Tk main
thread.  Views never read the event queue and never touch a worker thread; when
they need fresh state they ask the application for a store snapshot.
"""

from __future__ import annotations

import time
import tkinter as tk
from tkinter import ttk
from typing import Any, Callable, Sequence

from ... import util
from .. import theme
from .. import widgets as w


# --------------------------------------------------------------------------- #
# formatting
# --------------------------------------------------------------------------- #
def fmt_ago(seconds: float) -> str:
    seconds = max(0.0, float(seconds or 0.0))
    if seconds < 60:
        return f"{int(seconds)}s"
    if seconds < 3600:
        return f"{int(seconds / 60)}m"
    if seconds < 86400:
        return f"{int(seconds / 3600)}h"
    return f"{int(seconds / 86400)}d"


def fmt_count(n: Any) -> str:
    try:
        n = int(n or 0)
    except (TypeError, ValueError):
        return "0"
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 10_000:
        return f"{n / 1000:.1f}k"
    return str(n)


def short(text: Any, limit: int = 90) -> str:
    s = str(text if text is not None else "").replace("\n", " ").replace("\r", " ")
    return s if len(s) <= limit else s[: limit - 1] + "…"


def label(parent: tk.Misc, text: str, *, fg: str = theme.TEXT,
          font: tuple = theme.FONT_UI_SM, bg: str | None = None,
          **kw: Any) -> tk.Label:
    return tk.Label(parent, text=text, fg=fg, font=font,
                    bg=bg or _parent_bg(parent), **kw)


def dim(parent: tk.Misc, text: str, **kw: Any) -> tk.Label:
    kw.setdefault("font", theme.FONT_UI_XS)
    return label(parent, text, fg=theme.MUTED, **kw)


def _parent_bg(parent: tk.Misc) -> str:
    try:
        return str(parent.cget("bg")) or theme.BG
    except Exception:
        return theme.BG


def field(parent: tk.Misc, caption: str, variable: tk.Variable, *,
          width: int | None = None, hint: str = "",
          bg: str = theme.PANEL, show: str | None = None) -> tk.Entry:
    tk.Label(parent, text=caption, bg=bg, fg=theme.TEXT_DIM,
             font=theme.FONT_UI_XS, anchor="w").pack(fill="x", pady=(7, 2))
    entry = tk.Entry(parent, textvariable=variable, bg=theme.INPUT, fg=theme.TEXT,
                     insertbackground=theme.GREEN, relief="flat", bd=0,
                     highlightthickness=1, highlightbackground=theme.BORDER_SOFT,
                     highlightcolor=theme.GREEN, font=theme.FONT_UI_SM)
    if width:
        entry.configure(width=width)
    if show:
        entry.configure(show=show)
    entry.pack(fill="x", ipady=4)
    if hint:
        tk.Label(parent, text=hint, bg=bg, fg=theme.MUTED, font=theme.FONT_UI_XS,
                 anchor="w", justify="left", wraplength=320).pack(fill="x", pady=(2, 0))
    return entry


def apply_filter(table: w.DataTable,
                 predicate: Callable[[str, tuple], bool]) -> None:
    """Detach rows that no longer match, reattach rows that do."""
    attached = set(table.tree.get_children())
    for iid in table.ids():
        if predicate(iid, table.values(iid)):
            if iid not in attached:
                table.tree.reattach(iid, "", "end")
        elif iid in attached:
            table.tree.detach(iid)


def timestamp(ts: Any) -> str:
    try:
        return time.strftime("%H:%M:%S", time.localtime(float(ts)))
    except Exception:
        return "-"


# --------------------------------------------------------------------------- #
# base view
# --------------------------------------------------------------------------- #
class View(tk.Frame):
    key = ""
    nav_label = ""
    nav_icon = "terminal"
    title = ""
    subtitle = ""

    def __init__(self, parent: tk.Misc, app: Any):
        super().__init__(parent, bg=theme.BG)
        self.app = app
        self._visible = False

        head = tk.Frame(self, bg=theme.BG)
        head.pack(fill="x", padx=18, pady=(14, 10))
        left = tk.Frame(head, bg=theme.BG)
        left.pack(side="left", fill="x", expand=True)
        tk.Label(left, text=self.title, bg=theme.BG, fg=theme.TEXT,
                 font=theme.FONT_TITLE, anchor="w").pack(anchor="w")
        tk.Label(left, text=self.subtitle, bg=theme.BG, fg=theme.MUTED,
                 font=theme.FONT_UI_XS, anchor="w", justify="left",
                 wraplength=820).pack(anchor="w", pady=(1, 0))
        self.header_actions = tk.Frame(head, bg=theme.BG)
        self.header_actions.pack(side="right", anchor="ne")

        self.body = tk.Frame(self, bg=theme.BG)
        self.body.pack(fill="both", expand=True, padx=18, pady=(0, 12))
        self.build()

    # -- construction helpers --------------------------------------------- #
    def build(self) -> None:  # pragma: no cover - overridden
        pass

    def add_action(self, text: str, command: Callable[[], Any], *,
                   icon: str | None = None, kind: str = "ghost") -> w.Button:
        button = w.Button(self.header_actions, text, command, icon=icon, kind=kind,
                          bg=theme.BG, padx=9, pady=4)
        button.pack(side="right", padx=(6, 0))
        return button

    def add_action_widget(self, widget: tk.Widget) -> None:
        widget.pack(in_=self.header_actions, side="right", padx=(6, 0))

    def toast(self, message: str, level: str = "info") -> None:
        self.app.toast(message, level)

    @property
    def scan(self) -> Any:
        return getattr(self.app, "scan", None)

    def store(self) -> Any:
        return self.app.store()

    @property
    def run_id(self) -> str:
        return getattr(self.app, "run_id", "")

    # -- lifecycle --------------------------------------------------------- #
    def on_show(self) -> None:
        self._visible = True
        self.poll()

    def on_hide(self) -> None:
        self._visible = False

    def poll(self) -> None:
        pass

    def feed(self, rec: Any) -> None:
        pass

    def apply_search(self, text: str) -> None:
        pass

    @property
    def visible(self) -> bool:
        return self._visible

    # -- small common widgets --------------------------------------------- #
    def stat_chip(self, parent: tk.Misc, caption: str, value: str = "0",
                  *, color: str = theme.TEXT, bg: str = theme.PANEL) -> tk.Frame:
        box = tk.Frame(parent, bg=bg)
        box.pack(side="left", padx=(0, 18))
        tk.Label(box, text=caption.upper(), bg=bg, fg=theme.MUTED,
                 font=("Segoe UI Semibold", 7)).pack(anchor="w")
        tk.Label(box, text=value, bg=bg, fg=color,
                 font=theme.FONT_BOLD).pack(anchor="w")
        return box

    def toolbar(self, parent: tk.Misc | None = None) -> tk.Frame:
        bar = tk.Frame(parent or self.body, bg=theme.BG)
        bar.pack(fill="x", pady=(0, 8))
        return bar

    def card(self, parent: tk.Misc | None = None, title: str = "",
             subtitle: str = "", *, pad: int = 12) -> w.Card:
        return w.Card(parent or self.body, title, subtitle, pad=pad)


# --------------------------------------------------------------------------- #
# detail helpers
# --------------------------------------------------------------------------- #
def make_text(parent: tk.Misc, *, height: int = 12, bg: str = theme.BG_DEEP) -> tuple[tk.Frame, tk.Text]:
    wrap = tk.Frame(parent, bg=bg)
    text = tk.Text(wrap, bg=bg, fg=theme.TEXT, insertbackground=theme.GREEN,
                   relief="flat", bd=0, wrap="word", height=height,
                   font=theme.mono_font(parent, 9), padx=10, pady=8,
                   selectbackground=theme.SELECT_BG, selectforeground=theme.WHITE,
                   state="disabled")
    vsb = ttk.Scrollbar(wrap, orient="vertical", command=text.yview)
    text.configure(yscrollcommand=vsb.set)
    text.grid(row=0, column=0, sticky="nsew")
    vsb.grid(row=0, column=1, sticky="ns")
    wrap.rowconfigure(0, weight=1)
    wrap.columnconfigure(0, weight=1)
    text.tag_configure("head", foreground=theme.GREEN,
                       font=("Segoe UI Semibold", 9))
    text.tag_configure("key", foreground=theme.CYAN)
    text.tag_configure("dim", foreground=theme.MUTED)
    text.tag_configure("bad", foreground=theme.RED)
    text.tag_configure("warn", foreground=theme.ORANGE)
    return wrap, text


def set_text(widget: tk.Text, content: str) -> None:
    widget.configure(state="normal")
    widget.delete("1.0", "end")
    widget.insert("1.0", content or "")
    widget.configure(state="disabled")


def severity_counts(findings: Sequence[dict]) -> dict[str, int]:
    out = {s: 0 for s in util.SEVERITIES}
    for finding in findings:
        sev = str(finding.get("severity") or "info").lower()
        if sev in out:
            out[sev] += 1
    out["total"] = sum(out.values())
    return out
