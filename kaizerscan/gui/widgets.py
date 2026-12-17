"""Reusable Tk widgets for the KaizerScan interface.

Plain frames, canvases, labels, a Treeview and a Text widget: no web view, no
third-party theme engine.  The control set mirrors KaizerCap (flat hover
buttons, a pill-tagged event stream, striped data tables, toasts) so both tools
feel like one family.
"""

from __future__ import annotations

import json
import time
import tkinter as tk
from tkinter import ttk
from typing import Any, Callable, Iterable, Sequence

from . import theme
from .icons import Icon

__all__ = [
    "Button", "IconButton", "NavButton", "Switch", "Pill", "Card", "SectionHeader",
    "DataTable", "EventStream", "ToastStack", "JsonModal", "SearchEntry",
    "Segmented", "ScrollFrame", "MeterBar", "Divider", "KV", "bind_tree",
]


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _bg(widget: tk.Misc, fallback: str = theme.PANEL) -> str:
    try:
        value = widget.cget("bg")
        return str(value) if value else fallback
    except Exception:
        return fallback


def bind_tree(widget: tk.Misc, sequence: str, func: Callable[[Any], Any]) -> None:
    """Bind an event on a container and every descendant."""
    try:
        widget.bind(sequence, func)
    except tk.TclError:
        pass
    for child in widget.winfo_children():
        bind_tree(child, sequence, func)


def _one_line(text: Any, limit: int = 420) -> str:
    s = str(text if text is not None else "")
    s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    while "  " in s:
        s = s.replace("  ", " ")
    return s if len(s) <= limit else s[: limit - 1] + "…"


# --------------------------------------------------------------------------- #
# buttons
# --------------------------------------------------------------------------- #
class Button(tk.Frame):
    """A flat, hover-aware button built from a Frame so it can hold a vector icon."""

    KINDS = {
        "default": (theme.PANEL_ALT, theme.TEXT, theme.HEADER, theme.BORDER),
        "accent": (theme.GREEN, theme.GREEN_DARK, "#a8e86a", theme.GREEN),
        "danger": (theme.RED_DARK, "#ffd9d6", theme.RED, theme.RED_DARK),
        "warn": (theme.ORANGE_DIM, "#fff2e6", theme.ORANGE, theme.ORANGE_DIM),
        "ghost": (None, theme.TEXT_DIM, theme.HEADER, None),
        "dark": (theme.NAV, theme.TEXT, theme.HEADER, theme.BORDER),
        "flat": (None, theme.GREEN, None, None),
    }

    def __init__(self, parent: tk.Misc, text: str = "",
                 command: Callable[[], Any] | None = None,
                 *, icon: str | None = None, kind: str = "default",
                 bg: str | None = None, fg: str | None = None,
                 hover: str | None = None, font: tuple = theme.FONT_UI_SM,
                 padx: int = 10, pady: int = 5, icon_size: int = 15,
                 anchor: str = "center", tooltip: str = "", width: int | None = None,
                 border: bool = True):
        base_bg, base_fg, base_hover, border_color = self.KINDS.get(
            kind, self.KINDS["default"])
        parent_bg = _bg(parent, theme.PANEL)
        self._bg = bg or base_bg or parent_bg
        self._fg = fg or base_fg
        self._hover = hover or base_hover or theme.mix(self._bg, theme.WHITE, 0.08)
        self._border = border_color if border else self._bg
        super().__init__(parent, bg=self._bg,
                         highlightthickness=1 if border else 0,
                         highlightbackground=self._border,
                         highlightcolor=self._border, bd=0, takefocus=0)
        if width:
            self.configure(width=width, height=(pady * 2 + icon_size + 4))
            self.pack_propagate(False)

        self.command = command
        self._enabled = True
        self._text = text
        self._icon_name = icon
        self._icon: Icon | None = None
        self._label: tk.Label | None = None
        self.tooltip = tooltip

        inner = tk.Frame(self, bg=self._bg)
        inner.pack(fill="both", expand=True, padx=padx, pady=pady)
        if icon:
            self._icon = Icon(inner, icon, icon_size, self._fg, self._bg)
            self._icon.pack(side="left", padx=(0, 6 if text else 0))
        if text:
            self._label = tk.Label(inner, text=text, bg=self._bg, fg=self._fg,
                                   font=font, anchor=anchor)
            self._label.pack(side="left", fill="x", expand=True)

        for widget in (self, inner, self._icon, self._label):
            if widget is None:
                continue
            widget.bind("<Enter>", self._enter, add="+")
            widget.bind("<Leave>", self._leave, add="+")
            widget.bind("<Button-1>", self._press, add="+")
            widget.bind("<ButtonRelease-1>", self._release, add="+")
        self.configure(cursor="hand2")

    # -- appearance ------------------------------------------------------- #
    def _paint(self, bg: str, fg: str, border: str | None = None) -> None:
        try:
            self.configure(bg=bg, highlightbackground=border or self._border)
            for child in self.winfo_children():
                child.configure(bg=bg)
                for sub in child.winfo_children():
                    sub.configure(bg=bg)
            if self._label is not None:
                self._label.configure(bg=bg, fg=fg)
            if self._icon is not None:
                self._icon.configure_icon(color=fg)
        except tk.TclError:
            pass

    def _enter(self, _e: Any = None) -> None:
        if self._enabled:
            self._paint(self._hover, self._fg,
                        theme.mix(self._hover, theme.WHITE, 0.12))

    def _leave(self, _e: Any = None) -> None:
        if self._enabled:
            self._paint(self._bg, self._fg)

    def _press(self, _e: Any = None) -> str:
        if self._enabled:
            self._paint(theme.mix(self._hover, theme.BLACK, 0.15), self._fg)
        return "break"

    def _release(self, _e: Any = None) -> str:
        if self._enabled:
            self._paint(self._hover, self._fg)
            if callable(self.command):
                self.command()
        return "break"

    # -- API -------------------------------------------------------------- #
    def set_text(self, text: str) -> None:
        self._text = text
        if self._label is not None:
            self._label.configure(text=text)

    def set_icon(self, name: str) -> None:
        self._icon_name = name
        if self._icon is not None:
            self._icon.configure_icon(name=name)

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = bool(enabled)
        if self._enabled:
            self._paint(self._bg, self._fg)
            self.configure(cursor="hand2")
        else:
            self._paint(self._bg, theme.MUTED)
            self.configure(cursor="arrow")

    def set_kind(self, kind: str) -> None:
        base_bg, base_fg, base_hover, border = self.KINDS.get(kind, self.KINDS["default"])
        self._bg = base_bg or _bg(self.master, theme.PANEL)
        self._fg = base_fg
        self._hover = base_hover or self._bg
        self._border = border or self._bg
        self._paint(self._bg, self._fg, self._border)

    @property
    def text(self) -> str:
        return self._text


class IconButton(Button):
    def __init__(self, parent: tk.Misc, icon: str,
                 command: Callable[[], Any] | None = None,
                 *, size: int = 18, color: str | None = None, bg: str | None = None,
                 kind: str = "ghost", tooltip: str = "", padx: int = 6, pady: int = 5):
        super().__init__(parent, "", command, icon=icon, kind=kind, bg=bg,
                         fg=color, padx=padx, pady=pady, icon_size=size,
                         tooltip=tooltip, border=False)


class NavButton(tk.Frame):
    """Horizontal icon + label nav item with an overlay count badge."""

    def __init__(self, parent: tk.Misc, key: str, label: str, icon: str,
                 command: Callable[[str], Any], *, bg: str = theme.NAV):
        super().__init__(parent, bg=bg, bd=0, takefocus=0)
        self.key = key
        self.command = command
        self._bg = bg
        self._selected = False
        self._muted = False
        self._badge_text = ""
        self._compact = False

        self._body = tk.Frame(self, bg=bg)
        self._body.pack(fill="both", expand=True, padx=(8, 8), pady=(7, 5))
        self._icon_holder = tk.Frame(self._body, bg=bg, width=22, height=22)
        self._icon_holder.pack(side="left", padx=(0, 5))
        self._icon_holder.pack_propagate(False)
        self.icon = Icon(self._icon_holder, icon, 19, theme.TEXT_DIM, bg)
        self.icon.place(x=0, y=2)
        self.label = tk.Label(self._body, text=label, bg=bg, fg=theme.TEXT_DIM,
                              font=theme.FONT_NAV)
        self.label.pack(side="left")
        self.badge = tk.Label(self._icon_holder, text="", bg=theme.RED,
                              fg=theme.WHITE, font=theme.FONT_BADGE,
                              padx=4, pady=0)
        self._line = tk.Frame(self, bg=bg, height=2)
        self._line.pack(side="bottom", fill="x")

        for widget in (self, self._body, self._icon_holder, self.icon, self.label):
            widget.bind("<Enter>", self._enter, add="+")
            widget.bind("<Leave>", self._leave, add="+")
            widget.bind("<Button-1>", self._click, add="+")
        self.configure(cursor="hand2")
        self.icon.configure(cursor="hand2")
        self.label.configure(cursor="hand2")

    # -- state ------------------------------------------------------------ #
    def _paint(self, bg: str, fg: str) -> None:
        self.configure(bg=bg)
        self._body.configure(bg=bg)
        self._icon_holder.configure(bg=bg)
        self.icon.configure(bg=bg)
        self.icon.configure_icon(color=fg)
        self.label.configure(bg=bg, fg=fg)

    def _enter(self, _e: Any = None) -> None:
        if not self._selected:
            self._paint("#2a3036", theme.TEXT)
            self.badge.configure(bg=theme.RED, fg=theme.WHITE)

    def _leave(self, _e: Any = None) -> None:
        self._apply()

    def _click(self, _e: Any = None) -> str:
        if callable(self.command):
            self.command(self.key)
        return "break"

    def _apply(self) -> None:
        if self._selected:
            self._paint("#2f373f", theme.TEXT)
            self._line.configure(bg=theme.GREEN)
        else:
            self._paint(self._bg, theme.MUTED if self._muted else theme.TEXT_DIM)
            self._line.configure(bg=self._bg)
        self._place_badge()

    def set_selected(self, selected: bool) -> None:
        self._selected = bool(selected)
        self._apply()

    def set_muted(self, muted: bool) -> None:
        self._muted = bool(muted)
        if not self._selected:
            self._apply()

    def set_compact(self, compact: bool) -> None:
        compact = bool(compact)
        if compact == self._compact:
            return
        self._compact = compact
        if compact:
            self.label.pack_forget()
            self._body.pack_configure(padx=(5, 5))
        else:
            self.label.pack(side="left")
            self._body.pack_configure(padx=(8, 8))

    def set_badge(self, text: Any, color: str = theme.RED) -> None:
        text = "" if text in (None, "", 0, "0") else str(text)
        self._badge_text = text
        self.badge.configure(bg=color)
        self._place_badge()

    def _place_badge(self) -> None:
        if not self._badge_text:
            self.badge.place_forget()
            return
        self.badge.configure(text=self._badge_text)
        try:
            self.badge.place(in_=self._icon_holder, relx=1.0, rely=0.0,
                             x=2, y=-6, anchor="ne")
            self.badge.lift()
        except Exception:
            pass

    @property
    def selected(self) -> bool:
        return self._selected


# --------------------------------------------------------------------------- #
# switch / pill
# --------------------------------------------------------------------------- #
class Switch(tk.Canvas):
    """Small iOS-style toggle drawn on a canvas."""

    def __init__(self, parent: tk.Misc, variable: tk.BooleanVar | None = None,
                 command: Callable[[bool], Any] | None = None, *,
                 width: int = 40, height: int = 21, bg: str | None = None,
                 on_color: str = theme.GREEN, off_color: str = "#495057"):
        super().__init__(parent, width=width, height=height, bg=bg or _bg(parent),
                         highlightthickness=0, bd=0, takefocus=0)
        self.variable = variable or tk.BooleanVar(value=False)
        self.command = command
        self._tw = width
        self._h = height
        self._on = on_color
        self._off = off_color
        self.configure(cursor="hand2")
        self.bind("<Button-1>", self._toggle)
        self._draw()

    def _draw(self) -> None:
        self.delete("all")
        w, h = self._tw, self._h
        on = bool(self.variable.get())
        track = self._on if on else self._off
        self.create_oval(0, 1, h - 2, h - 1, fill=track, outline=track)
        self.create_oval(w - h + 2, 1, w - 2, h - 1, fill=track, outline=track)
        self.create_rectangle(h / 2 - 1, 1, w - h / 2 + 1, h - 1,
                              fill=track, outline=track)
        knob = h - 5
        cx = (w - 2 - knob / 2) if on else (2 + knob / 2)
        self.create_oval(cx - knob / 2, (h - knob) / 2, cx + knob / 2,
                         (h + knob) / 2, fill=theme.WHITE, outline=theme.WHITE)

    def _toggle(self, _e: Any = None) -> None:
        value = not bool(self.variable.get())
        self.variable.set(value)
        self._draw()
        if callable(self.command):
            self.command(value)

    def set(self, value: bool) -> None:
        self.variable.set(bool(value))
        self._draw()

    def get(self) -> bool:
        return bool(self.variable.get())


class Pill(tk.Label):
    def __init__(self, parent: tk.Misc, text: str = "", color: str = theme.TEXT_DIM,
                 *, bg: str = theme.PANEL, command: Callable[[], Any] | None = None,
                 font: tuple = theme.FONT_BADGE, padx: int = 6, pady: int = 1):
        self.base = bg
        super().__init__(parent, text=(text or "").upper(), bg=bg, fg=color,
                         font=font, padx=padx, pady=pady)
        self.command = command
        self._color = color
        if command:
            self.configure(cursor="hand2")
            self.bind("<Button-1>", lambda e: (command(), "break")[1])
            self.bind("<Enter>", lambda e: self.configure(bg=theme.mix(bg, theme.WHITE, 0.10)))
            self.bind("<Leave>", lambda e: self.configure(bg=self.base))

    def set(self, text: str | None = None, color: str | None = None,
            bg: str | None = None) -> None:
        if text is not None:
            self.configure(text=text.upper())
        if color is not None:
            self._color = color
            self.configure(fg=color)
        if bg is not None:
            self.base = bg
            self.configure(bg=bg)


# --------------------------------------------------------------------------- #
# cards / headers
# --------------------------------------------------------------------------- #
class Card(tk.Frame):
    def __init__(self, parent: tk.Misc, title: str = "", subtitle: str = "",
                 *, pad: int = 12, bg: str = theme.PANEL, border: str = theme.BORDER):
        super().__init__(parent, bg=bg, highlightthickness=1,
                         highlightbackground=border, bd=0)
        self.bg = bg
        self._pad = pad
        self.head = tk.Frame(self, bg=bg)
        self.title_label: tk.Label | None = None
        self.subtitle_label: tk.Label | None = None
        self.actions = tk.Frame(self.head, bg=bg)

        header_used = bool(title or subtitle)
        if header_used:
            self.head.pack(fill="x", padx=pad, pady=(pad, 0))
            left = tk.Frame(self.head, bg=bg)
            left.pack(side="left", fill="x", expand=True)
            if title:
                self.title_label = tk.Label(left, text=title, bg=bg, fg=theme.TEXT,
                                            font=theme.FONT_H1, anchor="w")
                self.title_label.pack(anchor="w")
            if subtitle:
                self.subtitle_label = tk.Label(left, text=subtitle, bg=bg,
                                               fg=theme.MUTED, font=theme.FONT_UI_XS,
                                               anchor="w", justify="left")
                self.subtitle_label.pack(anchor="w", pady=(1, 0))
            self.actions.pack(side="right")

        self.body = tk.Frame(self, bg=bg)
        self.body.pack(fill="both", expand=True,
                       padx=pad, pady=(8 if header_used else pad, pad))

    def add_action(self, text: str, command: Callable[[], Any],
                   kind: str = "ghost") -> Button:
        btn = Button(self.actions, text, command, kind=kind, bg=self.bg,
                     padx=7, pady=3, font=theme.FONT_UI_XS)
        btn.pack(side="right", padx=(6, 0))
        return btn

    def add_widget(self, widget: tk.Widget) -> None:
        widget.pack(in_=self.actions, side="right", padx=(6, 0))


class SectionHeader(tk.Frame):
    def __init__(self, parent: tk.Misc, text: str, *, bg: str = theme.PANEL,
                 color: str = theme.TEXT_DIM):
        super().__init__(parent, bg=bg)
        tk.Label(self, text=text.upper(), bg=bg, fg=color,
                 font=("Segoe UI Semibold", 8)).pack(side="left")
        tk.Frame(self, bg=theme.BORDER, height=1).pack(
            side="left", fill="x", expand=True, padx=(8, 0), pady=(1, 0))


class Divider(tk.Frame):
    def __init__(self, parent: tk.Misc, *, pady: int = 8, bg: str | None = None):
        super().__init__(parent, bg=bg or theme.BORDER, height=1)
        self.pack(fill="x", pady=pady)


class KV(tk.Frame):
    """Label/value row used by detail dialogs and side panels."""

    def __init__(self, parent: tk.Misc, label: str, value: str = "",
                 *, bg: str = theme.PANEL, mono: bool = False,
                 label_width: int = 16, value_color: str = theme.TEXT):
        super().__init__(parent, bg=bg)
        tk.Label(self, text=label, bg=bg, fg=theme.MUTED, width=label_width,
                 anchor="w", font=theme.FONT_UI_XS).pack(side="left")
        self.value = tk.Label(self, text=value, bg=bg, fg=value_color,
                              anchor="w", justify="left",
                              font=theme.mono_font(self, 8) if mono else theme.FONT_UI_SM)
        self.value.pack(side="left", fill="x", expand=True)

    def set(self, value: Any, color: str | None = None) -> None:
        self.value.configure(text=str(value))
        if color:
            self.value.configure(fg=color)


# --------------------------------------------------------------------------- #
# search / segmented control
# --------------------------------------------------------------------------- #
class SearchEntry(tk.Frame):
    def __init__(self, parent: tk.Misc, placeholder: str = "Search ...",
                 *, width: int = 26, on_change: Callable[[str], Any] | None = None,
                 bg: str = theme.PANEL, on_submit: Callable[[str], Any] | None = None):
        super().__init__(parent, bg=bg, highlightthickness=1,
                         highlightbackground=theme.BORDER_SOFT, bd=0)
        self.on_change = on_change
        self.on_submit = on_submit
        self._placeholder = placeholder
        self._showing = True
        self._bg = bg
        self.icon = Icon(self, "search", 14, theme.MUTED, bg)
        self.icon.pack(side="left", padx=(7, 3))
        self.entry = tk.Entry(self, bg=bg, fg=theme.MUTED, insertbackground=theme.GREEN,
                              relief="flat", bd=0, width=width,
                              font=theme.FONT_UI_SM)
        self.entry.pack(side="left", fill="x", expand=True, padx=(0, 7), pady=4)
        self.entry.insert(0, placeholder)
        self.entry.bind("<FocusIn>", self._focus_in)
        self.entry.bind("<FocusOut>", self._focus_out)
        self.entry.bind("<KeyRelease>", self._changed)
        self.entry.bind("<Return>", self._submit)
        self.entry.bind("<Escape>", lambda e: self.clear())
        self.configure(cursor="xterm")

    def _focus_in(self, _e: Any = None) -> None:
        self.configure(highlightbackground=theme.GREEN)
        if self._showing:
            self.entry.delete(0, "end")
            self.entry.configure(fg=theme.TEXT)
            self._showing = False

    def _focus_out(self, _e: Any = None) -> None:
        self.configure(highlightbackground=theme.BORDER_SOFT)
        if not self.entry.get().strip():
            self._showing = True
            self.entry.delete(0, "end")
            self.entry.insert(0, self._placeholder)
            self.entry.configure(fg=theme.MUTED)

    def _changed(self, _e: Any = None) -> None:
        if not self._showing and callable(self.on_change):
            self.on_change(self.get())

    def _submit(self, _e: Any = None) -> str:
        if callable(self.on_submit):
            self.on_submit(self.get())
        return "break"

    def get(self) -> str:
        return "" if self._showing else self.entry.get().strip()

    def set(self, text: str) -> None:
        self.entry.delete(0, "end")
        if text:
            self._showing = False
            self.entry.insert(0, text)
            self.entry.configure(fg=theme.TEXT)
        else:
            self._showing = True
            self.entry.insert(0, self._placeholder)
            self.entry.configure(fg=theme.MUTED)

    def clear(self) -> None:
        self.entry.delete(0, "end")
        self._showing = True
        self.entry.insert(0, self._placeholder)
        self.entry.configure(fg=theme.MUTED)
        if callable(self.on_change):
            self.on_change("")


class Segmented(tk.Frame):
    """A compact row of mutually exclusive filter buttons."""

    def __init__(self, parent: tk.Misc, options: Sequence[tuple[str, str]],
                 command: Callable[[str], Any] | None = None,
                 *, bg: str = theme.PANEL, value: str = ""):
        super().__init__(parent, bg=bg)
        self.command = command
        self.value = value or (options[0][0] if options else "")
        self._buttons: dict[str, tk.Label] = {}
        for key, label in options:
            lbl = tk.Label(self, text=label, bg=bg, fg=theme.TEXT_DIM,
                           font=theme.FONT_UI_XS, padx=9, pady=3, cursor="hand2")
            lbl.pack(side="left", padx=(0, 2))
            lbl.bind("<Button-1>", lambda e, k=key: self.set(k, notify=True))
            self._buttons[key] = lbl
        self._paint()

    def _paint(self) -> None:
        for key, lbl in self._buttons.items():
            active = key == self.value
            lbl.configure(bg=theme.GREEN if active else theme.PANEL_ALT,
                          fg=theme.GREEN_DARK if active else theme.TEXT_DIM)

    def set(self, value: str, notify: bool = False) -> None:
        self.value = value
        self._paint()
        if notify and callable(self.command):
            self.command(value)

    def get(self) -> str:
        return self.value


# --------------------------------------------------------------------------- #
# table
# --------------------------------------------------------------------------- #
def _sort_key(value: Any):
    if value is None:
        return (3, "")
    s = str(value).strip()
    if not s or s == "-":
        return (3, "")
    try:
        return (0, float(s.replace(",", "")))
    except ValueError:
        pass
    try:
        import ipaddress
        return (1, int(ipaddress.ip_address(s)))
    except Exception:
        pass
    return (2, s.lower())


class DataTable(tk.Frame):
    """Sortable Treeview with stripes, semantic colours and an empty state."""

    def __init__(self, parent: tk.Misc, columns: Sequence[Sequence[Any]],
                 *, height: int = 16, sortable: bool = True,
                 on_select: Callable[[str], Any] | None = None,
                 on_activate: Callable[[str], Any] | None = None,
                 tag_colors: dict[str, str] | None = None,
                 empty_text: str = "empty", max_rows: int = 6000,
                 multi: bool = False, bg: str = theme.PANEL):
        super().__init__(parent, bg=bg)
        self.bg = bg
        self.on_select = on_select
        self.on_activate = on_activate
        self.tag_colors = dict(tag_colors or {})
        self.max_rows = max_rows
        self._rows: dict[str, tuple] = {}
        self._sort_values: dict[str, dict[str, Any]] = {}
        self._cols = [str(c[0]) for c in columns]
        self._headings: dict[str, str] = {}
        self._sort_col = ""
        self._sort_rev = False

        self._columns = []
        try:
            scale = min(1.7, max(1.0, float(self.tk.call("tk", "scaling")) / 1.3334))
        except Exception:
            scale = 1.0
        for col in columns:
            key, title = str(col[0]), str(col[1])
            base = max(30, int(col[2]))
            width = max(30, int(round(base * scale)))
            anchor = str(col[3]) if len(col) > 3 else ("e" if width <= 90 * scale else "w")
            self._columns.append((key, title, width, anchor))
            self._headings[key] = title
        self._table_scale = scale
        self._fit_width = 0

        wrap = tk.Frame(self, bg=bg)
        wrap.pack(fill="both", expand=True)
        keys = [c[0] for c in self._columns]
        self.tree = ttk.Treeview(wrap, columns=keys, show="headings", height=height,
                                 selectmode=("extended" if multi else "browse"))
        for key, title, width, anchor in self._columns:
            self.tree.heading(
                key, text=title,
                command=(lambda k=key: self._sort(k)) if sortable else "",
            )
            self.tree.column(key, width=width, minwidth=34,
                             anchor=anchor, stretch=False)
        self.tree.bind("<Configure>", self._fit_columns, add="+")
        self.after_idle(self._fit_columns)
        self.vsb = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
        self.hsb = ttk.Scrollbar(wrap, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=self.vsb.set, xscrollcommand=self.hsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        self.vsb.grid(row=0, column=1, sticky="ns")
        self.hsb.grid(row=1, column=0, sticky="ew")
        wrap.rowconfigure(0, weight=1)
        wrap.columnconfigure(0, weight=1)

        self.tree.tag_configure("row_even", background=theme.PANEL)
        self.tree.tag_configure("row_odd", background=theme.PANEL_ALT)
        for tag, color in self.tag_colors.items():
            self.tree.tag_configure(tag, foreground=color)
        for tag, color in (("critical", theme.RED), ("high", theme.ORANGE),
                           ("medium", theme.YELLOW), ("low", theme.BLUE),
                           ("info", theme.TEXT_DIM), ("new", theme.GREEN),
                           ("ok", theme.GREEN), ("warn", theme.ORANGE),
                           ("error", theme.RED), ("muted", theme.MUTED),
                           ("accent", theme.GREEN), ("automated", theme.GREEN),
                           ("heuristic", theme.YELLOW), ("manual", theme.ORANGE),
                           ("n/a", theme.MUTED), ("open", theme.GREEN),
                           ("closed", theme.MUTED)):
            if tag not in self.tag_colors:
                self.tree.tag_configure(tag, foreground=color)

        self.tree.bind("<<TreeviewSelect>>", self._selected)
        self.tree.bind("<Double-1>", self._double)
        self.tree.bind("<Return>", self._double)

        self._empty = tk.Label(self.tree, text=empty_text, bg=theme.PANEL,
                               fg=theme.MUTED, font=("Segoe UI", 10, "italic"))
        self._empty_text = empty_text
        self._empty_shown = False
        self._refresh_empty()

    # -- layout ----------------------------------------------------------- #
    _FLEX_KEYS = ("info", "summary", "title", "url", "note", "name", "path",
                  "evidence", "module", "value", "item")

    def _fit_columns(self, _event: Any = None) -> None:
        avail = self.tree.winfo_width()
        if avail <= 60 or avail == self._fit_width:
            return
        self._fit_width = avail
        scale = getattr(self, "_table_scale", 1.0)
        base = [max(30, int(round(width / scale))) for _, _, width, _ in self._columns]
        desired = [max(30, int(round(b * scale))) for b in base]
        total = sum(desired)
        if total < avail:
            extra = avail - total
            flex = [i for i, (k, _, _, _) in enumerate(self._columns)
                    if k in self._FLEX_KEYS]
            if not flex:
                flex = list(range(len(desired)))
            weight = sum(base[i] for i in flex) or 1
            for i in flex:
                desired[i] += int(extra * base[i] / weight)
            desired[flex[-1]] += avail - sum(desired)
        elif total > avail:
            floors = [max(42, int(round(b * 0.5))) for b in base]
            for _ in range(6):
                need = sum(desired) - avail
                slack = [max(0, d - f) for d, f in zip(desired, floors)]
                room = sum(slack)
                if need <= 0 or room <= 0:
                    break
                for i, s in enumerate(slack):
                    if s:
                        desired[i] -= max(1, int(need * s / room))
                desired[-1] = max(floors[-1], desired[-1])
        for (key, _, _, _), width in zip(self._columns, desired):
            self.tree.column(key, width=max(30, width))

    # -- data ------------------------------------------------------------- #
    def add_row(self, iid: str, values: Iterable[Any], tags: Iterable[str] = (),
                sort: dict[str, Any] | None = None) -> None:
        iid = str(iid)
        vals = tuple("" if v is None else str(v) for v in values)
        semantic = [t for t in tags if t]
        if self.tree.exists(iid):
            self.tree.item(iid, values=vals)
        else:
            stripe = "row_odd" if len(self._rows) % 2 else "row_even"
            self.tree.insert("", "end", iid=iid, values=vals,
                             tags=tuple([stripe] + semantic))
            self._rows[iid] = vals
            if self.max_rows and len(self._rows) > self.max_rows:
                self.trim(self.max_rows)
        if semantic:
            existing = list(self.tree.item(iid, "tags") or ())
            stripe = next((t for t in existing if t.startswith("row_")), "row_even")
            self.tree.item(iid, tags=tuple([stripe] + semantic))
        self._rows[iid] = vals
        self._sort_values[iid] = dict(sort or {})
        self._refresh_empty()

    def update_row(self, iid: str, values: Iterable[Any],
                   sort: dict[str, Any] | None = None) -> None:
        iid = str(iid)
        if not self.tree.exists(iid):
            self.add_row(iid, values, sort=sort)
            return
        vals = tuple("" if v is None else str(v) for v in values)
        self.tree.item(iid, values=vals)
        self._rows[iid] = vals
        self._sort_values[iid] = dict(sort or {})
        self._refresh_empty()

    def remove_row(self, iid: str) -> None:
        iid = str(iid)
        if self.tree.exists(iid):
            self.tree.delete(iid)
        self._rows.pop(iid, None)
        self._sort_values.pop(iid, None)
        self._refresh_empty()

    def clear(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self._rows.clear()
        self._sort_values.clear()
        self._refresh_empty()

    def trim(self, max_rows: int) -> None:
        children = self.tree.get_children()
        excess = len(children) - max_rows
        if excess <= 0:
            return
        for iid in children[:excess]:
            self._rows.pop(iid, None)
            self._sort_values.pop(iid, None)
        self.tree.delete(*children[:excess])
        self._refresh_empty()

    def select(self, iid: str, focus: bool = True) -> None:
        iid = str(iid)
        if not self.tree.exists(iid):
            return
        self.tree.selection_set(iid)
        if focus:
            self.tree.focus(iid)
            self.tree.see(iid)

    def selected(self) -> list[str]:
        return list(self.tree.selection())

    def first(self) -> str:
        sel = self.selected()
        return sel[0] if sel else ""

    def row_count(self) -> int:
        return len(self.tree.get_children())

    def values(self, iid: str) -> tuple:
        return self._rows.get(str(iid), ())

    def ids(self) -> list[str]:
        return list(self.tree.get_children())

    def scroll_to_end(self) -> None:
        children = self.tree.get_children()
        if children:
            self.tree.see(children[-1])

    def set_empty_text(self, text: str) -> None:
        self._empty_text = text
        self._empty.configure(text=text)
        self._refresh_empty()

    def _refresh_empty(self) -> None:
        empty = not self.tree.get_children()
        if empty and not self._empty_shown:
            self._empty.place(relx=0.5, rely=0.45, anchor="center")
            self._empty_shown = True
        elif not empty and self._empty_shown:
            self._empty.place_forget()
            self._empty_shown = False
        if self._empty_shown:
            self._empty.lift()

    # -- sorting ---------------------------------------------------------- #
    def _sort(self, col: str) -> None:
        if not self._sort_col == col:
            self._sort_rev = False
        else:
            self._sort_rev = not self._sort_rev
        self._sort_col = col
        try:
            idx = self._cols.index(col)
        except ValueError:
            idx = -1

        def key(iid: str):
            sort_vals = self._sort_values.get(iid, {})
            if col in sort_vals:
                return _sort_key(sort_vals[col])
            vals = self._rows.get(iid, ())
            return _sort_key(vals[idx] if 0 <= idx < len(vals) else "")

        for iid in sorted(self.tree.get_children(), key=key,
                          reverse=self._sort_rev):
            self.tree.move(iid, "", "end")

        for key_, title in self._headings.items():
            arrow = ""
            if key_ == col:
                arrow = " ▼" if self._sort_rev else " ▲"
            self.tree.heading(key_, text=title + arrow)

    # -- events ----------------------------------------------------------- #
    def _selected(self, _e: Any = None) -> None:
        if self.on_select:
            iid = self.first()
            if iid:
                self.on_select(iid)

    def _double(self, event: Any = None) -> None:
        if not self.on_activate:
            return
        iid = ""
        try:
            y = getattr(event, "y", None)
            if isinstance(y, int):
                iid = self.tree.identify_row(y)
        except Exception:
            iid = ""
        iid = iid or self.first()
        if iid:
            self.on_activate(iid)


# --------------------------------------------------------------------------- #
# event stream
# --------------------------------------------------------------------------- #
def _pill_bg(kind: str) -> str:
    return theme.mix(theme.BG_DEEP, theme.term_color(kind), 0.18)


class EventStream(tk.Frame):
    """Terminal-like event log with clickable, mutable tag pills."""

    MAX_EVENTS = 4000

    def __init__(self, parent: tk.Misc, *, height: int = 22,
                 on_mute_change: Callable[[set[str]], Any] | None = None,
                 bg: str = theme.BG_DEEP):
        super().__init__(parent, bg=bg)
        self.on_mute_change = on_mute_change
        self.muted: set[str] = set()
        self._all: list[dict[str, Any]] = []
        self._line_events: dict[int, dict[str, Any]] = {}
        self._autoscroll = True
        self._search = ""
        self._kinds: set[str] | None = None
        self._seq = 0
        self._tagged: set[str] = set()

        self.text = tk.Text(self, bg=bg, fg=theme.TEXT, insertbackground=theme.GREEN,
                            relief="flat", bd=0, wrap="none",
                            font=theme.mono_font(self, 9), padx=10, pady=8,
                            selectbackground=theme.SELECT_BG, selectforeground=theme.WHITE,
                            state="disabled", height=height)
        self.vsb = ttk.Scrollbar(self, orient="vertical", command=self.text.yview)
        self.hsb = ttk.Scrollbar(self, orient="horizontal", command=self.text.xview)
        self.text.configure(yscrollcommand=self.vsb.set, xscrollcommand=self.hsb.set)
        self.text.grid(row=0, column=0, sticky="nsew")
        self.vsb.grid(row=0, column=1, sticky="ns")
        self.hsb.grid(row=1, column=0, sticky="ew")
        self.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)

        self.text.tag_configure("time", foreground=theme.MUTED)
        self.text.tag_configure("msg", foreground=theme.TEXT)
        self.text.tag_configure("search_hit", background=theme.GREEN_DARK)
        self.text.bind("<Button-1>", self._line_click)
        self.text.bind("<MouseWheel>", self._wheel)

    # -- tag pills -------------------------------------------------------- #
    def _ensure_tag(self, kind: str) -> str:
        tag = f"pill_{kind}"
        if tag not in self._tagged:
            color = theme.term_color(kind)
            self.text.tag_configure(tag, background=_pill_bg(kind), foreground=color,
                                    font=("Segoe UI Semibold", 8))
            self.text.tag_bind(tag, "<Button-1>",
                               lambda e, k=kind: self._pill_click(k))
            self._tagged.add(tag)
        return tag

    # -- ingestion -------------------------------------------------------- #
    def append(self, kind: str, message: str, ts: float | None = None,
               sev: str = "", data: Any = None) -> None:
        kind = (kind or "info").lower()
        color = theme.term_color(kind)
        event = {
            "kind": kind,
            "data": data or {},
            "message": _one_line(message),
            "time": time.strftime("%H:%M:%S", time.localtime(ts or time.time())),
            "ts": ts or time.time(),
            "sev": sev,
            "color": color,
            "seq": self._seq,
        }
        self._seq += 1
        self._all.append(event)
        if len(self._all) > self.MAX_EVENTS:
            self._all = self._all[-self.MAX_EVENTS:]
        if self._visible(event):
            self._insert(event)
            if self._autoscroll:
                self.text.see("end")

    def _visible(self, event: dict[str, Any]) -> bool:
        if event["kind"] in self.muted:
            return False
        if self._kinds is not None and event["kind"] not in self._kinds:
            return False
        if self._search:
            blob = f"{event['kind']} {event['message']} {event['sev']}".lower()
            if self._search not in blob:
                return False
        return True

    def _insert(self, event: dict[str, Any]) -> None:
        kind = event["kind"]
        self.text.configure(state="normal")
        line = int(self.text.index("end-1c").split(".")[0])
        if self.text.get("end-2c", "end-1c") not in ("", "\n"):
            line += 1
        self.text.insert("end", event["time"] + " ", "time")
        self.text.insert("end", f" {kind.upper():<9} ", self._ensure_tag(kind))
        self.text.insert("end", " " + event["message"] + "\n", "msg")
        self._line_events[line] = event
        self._trim()
        self.text.configure(state="disabled")

    def _trim(self) -> None:
        lines = int(self.text.index("end-1c").split(".")[0]) - 1
        excess = lines - self.MAX_EVENTS
        if excess <= 0:
            return
        self.text.delete("1.0", f"{excess + 1}.0")
        self._line_events = {ln - excess: ev for ln, ev in self._line_events.items()
                             if ln > excess}

    def rebuild(self) -> None:
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.configure(state="disabled")
        self._line_events.clear()
        visible = [e for e in self._all if self._visible(e)]
        for event in visible[-self.MAX_EVENTS:]:
            self._insert(event)
        if self._autoscroll:
            self.text.see("end")

    # -- interactions ----------------------------------------------------- #
    def _pill_click(self, kind: str) -> str:
        self.toggle_mute(kind)
        return "break"

    def _line_click(self, event: Any) -> None:
        try:
            line = int(self.text.index(f"@{event.x},{event.y}").split(".")[0])
        except Exception:
            return
        payload = self._line_events.get(line)
        if not payload:
            return
        JsonModal(self, f"{payload['kind'].upper()} event",
                  {"time": payload["time"], "type": payload["kind"],
                   "severity": payload.get("sev", ""),
                   "message": payload["message"], "data": payload["data"]})

    def _wheel(self, event: Any) -> None:
        self._autoscroll = False
        self.text.yview_scroll(int(-event.delta / 120), "units")

    # -- API -------------------------------------------------------------- #
    def toggle_mute(self, kind: str) -> None:
        kind = kind.lower()
        if kind in self.muted:
            self.muted.discard(kind)
        else:
            self.muted.add(kind)
        self.rebuild()
        if callable(self.on_mute_change):
            self.on_mute_change(set(self.muted))

    def unmute(self, kind: str) -> None:
        if kind in self.muted:
            self.muted.discard(kind)
            self.rebuild()
            if callable(self.on_mute_change):
                self.on_mute_change(set(self.muted))

    def unmute_all(self) -> None:
        if self.muted:
            self.muted.clear()
            self.rebuild()
            if callable(self.on_mute_change):
                self.on_mute_change(set(self.muted))

    def clear(self) -> None:
        self._all.clear()
        self._line_events.clear()
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.configure(state="disabled")

    def set_search(self, text: str) -> None:
        self._search = (text or "").lower().strip()
        self.rebuild()

    def set_kinds(self, kinds: Iterable[str] | None) -> None:
        self._kinds = set(kinds) if kinds else None
        self.rebuild()

    def set_muted(self, kinds: Iterable[str]) -> None:
        self.muted = set(kinds or ())
        self.rebuild()

    def set_autoscroll(self, value: bool) -> None:
        self._autoscroll = bool(value)
        if self._autoscroll:
            self.text.see("end")

    def count(self) -> int:
        return len(self._all)

    def visible_count(self) -> int:
        return sum(1 for e in self._all if self._visible(e))

    def export_text(self) -> str:
        return "\n".join(
            f"{e['time']} {e['kind'].upper():<9} {e['message']}"
            for e in self._all if self._visible(e)
        )


# --------------------------------------------------------------------------- #
# modals / dialogs
# --------------------------------------------------------------------------- #
class JsonModal(tk.Toplevel):
    def __init__(self, parent: tk.Misc, title: str, payload: Any):
        super().__init__(parent)
        self.title(f"KaizerScan · {title}")
        self.configure(bg=theme.BG)
        try:
            self.transient(parent.winfo_toplevel())
        except Exception:
            pass
        self.geometry("780x560")
        self.minsize(520, 340)
        self._payload = payload

        head = tk.Frame(self, bg=theme.NAV, height=42)
        head.pack(fill="x")
        head.pack_propagate(False)
        tk.Label(head, text=title, bg=theme.NAV, fg=theme.TEXT,
                 font=theme.FONT_H1).pack(side="left", padx=14)
        Button(head, "Close", self.destroy, kind="ghost", bg=theme.NAV,
               padx=10, pady=4).pack(side="right", padx=8)
        Button(head, "Copy", self._copy, kind="ghost", bg=theme.NAV,
               icon="copy", padx=8, pady=4).pack(side="right", padx=4)

        wrap = tk.Frame(self, bg=theme.PANEL)
        wrap.pack(fill="both", expand=True, padx=12, pady=12)
        self.text = tk.Text(wrap, bg=theme.BG_DEEP, fg=theme.TEXT, relief="flat",
                            bd=0, wrap="none", font=theme.mono_font(self, 9),
                            padx=10, pady=8, insertbackground=theme.GREEN)
        vsb = ttk.Scrollbar(wrap, orient="vertical", command=self.text.yview)
        hsb = ttk.Scrollbar(wrap, orient="horizontal", command=self.text.xview)
        self.text.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.text.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        wrap.rowconfigure(0, weight=1)
        wrap.columnconfigure(0, weight=1)
        try:
            rendered = json.dumps(payload, indent=2, default=str, ensure_ascii=False)
        except Exception:
            rendered = str(payload)
        self.text.insert("1.0", rendered)
        self.text.configure(state="disabled")
        self.bind("<Escape>", lambda e: self.destroy())
        self.protocol("WM_DELETE_WINDOW", self.destroy)
        self._center()
        try:
            self.grab_set()
        except Exception:
            pass

    def _copy(self) -> None:
        try:
            self.clipboard_clear()
            self.clipboard_append(json.dumps(self._payload, indent=2,
                                             default=str, ensure_ascii=False))
        except Exception:
            pass

    def _center(self) -> None:
        try:
            self.update_idletasks()
            parent = self.master.winfo_toplevel()
            x = parent.winfo_rootx() + (parent.winfo_width() - self.winfo_width()) // 2
            y = parent.winfo_rooty() + (parent.winfo_height() - self.winfo_height()) // 2
            self.geometry(f"+{max(20, x)}+{max(20, y)}")
        except Exception:
            pass


class ToastStack(tk.Frame):
    """In-window toast stack, anchored above the status bar on the right."""

    KINDS = {
        "info": (theme.BLUE_DIM, theme.TEXT),
        "good": (theme.GREEN_DARK, theme.GREEN),
        "warn": (theme.ORANGE_DIM, "#fff2e6"),
        "error": (theme.RED_DARK, "#ffd9d6"),
    }

    def __init__(self, parent: tk.Misc, width: int = 370):
        super().__init__(parent, bg=theme.BG, bd=0)
        self._width = width
        self._items: list[tk.Frame] = []
        self.place(relx=1.0, rely=1.0, x=-18, y=-44, anchor="se",
                   width=self._width)
        self.lift()

    def show(self, message: str, level: str = "info", timeout: int = 4200) -> None:
        accent, fg = self.KINDS.get(level, self.KINDS["info"])
        frame = tk.Frame(self, bg=theme.mix(theme.NAV, accent, 0.35),
                         highlightthickness=1, highlightbackground=accent, bd=0)
        bar = tk.Frame(frame, bg=accent, width=3)
        bar.pack(side="left", fill="y")
        inner = tk.Frame(frame, bg=frame.cget("bg"))
        inner.pack(side="left", fill="both", expand=True, padx=10, pady=7)
        tk.Label(inner, text=message, bg=inner.cget("bg"), fg=fg,
                 font=theme.FONT_UI_SM, justify="left", anchor="w",
                 wraplength=self._width - 46).pack(fill="x")
        frame.pack(fill="x", pady=(0, 6))
        self._items.append(frame)
        self.place_configure(width=self._width)
        self.lift()
        self.after(timeout, lambda f=frame: self._dismiss(f))
        if len(self._items) > 5:
            self._dismiss(self._items[0])

    def _dismiss(self, frame: tk.Frame) -> None:
        try:
            frame.destroy()
        except Exception:
            pass
        if frame in self._items:
            self._items.remove(frame)
        if not self._items:
            try:
                self.place_configure(width=1, height=1)
            except Exception:
                pass


# --------------------------------------------------------------------------- #
# layout helpers
# --------------------------------------------------------------------------- #
class ScrollFrame(tk.Frame):
    """Vertically scrollable container. Put widgets in ``.inner``."""

    def __init__(self, parent: tk.Misc, *, bg: str = theme.PANEL):
        super().__init__(parent, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, bd=0)
        self.vsb = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self.vsb.set)
        self.canvas.grid(row=0, column=0, sticky="nsew")
        self.vsb.grid(row=0, column=1, sticky="ns")
        self.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)

        self.inner = tk.Frame(self.canvas, bg=bg)
        self._window = self.canvas.create_window((0, 0), window=self.inner,
                                                 anchor="nw")
        self.inner.bind("<Configure>", self._configure)
        self.canvas.bind("<Configure>", self._resize)
        self.canvas.bind("<Enter>", self._bind_wheel)
        self.canvas.bind("<Leave>", self._unbind_wheel)

    def _configure(self, _e: Any = None) -> None:
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _resize(self, event: Any) -> None:
        self.canvas.itemconfigure(self._window, width=event.width)

    def _bind_wheel(self, _e: Any = None) -> None:
        self.canvas.bind_all("<MouseWheel>", self._wheel)

    def _unbind_wheel(self, _e: Any = None) -> None:
        self.canvas.unbind_all("<MouseWheel>")

    def _wheel(self, event: Any) -> None:
        self.canvas.yview_scroll(int(-event.delta / 120), "units")


class MeterBar(tk.Canvas):
    def __init__(self, parent: tk.Misc, *, width: int = 120, height: int = 6,
                 color: str = theme.GREEN, bg: str = theme.PANEL):
        super().__init__(parent, width=width, height=height, bg=bg,
                         highlightthickness=0, bd=0)
        self._bw = width
        self._h = height
        self._color = color
        self._value = 0.0
        self.bind("<Configure>", self._redraw)
        self._redraw()

    def set(self, fraction: float) -> None:
        self._value = max(0.0, min(1.0, float(fraction or 0.0)))
        self._redraw()

    def _redraw(self, _e: Any = None) -> None:
        self.delete("all")
        w = max(1, self.winfo_width() or self._bw)
        h = self.winfo_height() or self._h
        self.create_rectangle(0, 0, w, h, fill=theme.BG_DEEP, outline="")
        self.create_rectangle(0, 0, int(w * self._value), h,
                              fill=self._color, outline="")
