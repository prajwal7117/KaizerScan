"""KaizerScan visual language.

Same palette and spacing as KaizerCap: bettercap's slate body, near-black
navigation, acid-green accent, orange warnings and a red badge, with striped
dark tables.  Tk renders all of it with plain widgets; no web view, no external
theme engine.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

# --------------------------------------------------------------------------- #
# palette (shared with KaizerCap)
# --------------------------------------------------------------------------- #
BG = "#262d35"
BG_DEEP = "#1e242a"
NAV = "#212529"
PANEL = "#2b3138"
PANEL_ALT = "#313539"
HEADER = "#343a40"
BORDER = "#313131"
BORDER_SOFT = "#3d444b"
INPUT = "#333333"
INPUT_FOCUS = "#3b3b3b"

TEXT = "#e9ecef"
TEXT_DIM = "#adb5bd"
MUTED = "#6c757d"

GREEN = "#95d855"
GREEN_DIM = "#6fae3f"
GREEN_DARK = "#1c2a12"
ORANGE = "#fd5f00"
ORANGE_DIM = "#b34300"
RED = "#d2322d"
RED_DARK = "#7a2622"
BLUE = "#4169e1"
BLUE_DIM = "#2f4a8f"
PURPLE = "#b197fc"
YELLOW = "#ffd166"
CYAN = "#5ec8e5"

SELECT_BG = "#3b4a31"
SELECT_FG = "#ffffff"

WHITE = "#ffffff"
BLACK = "#161a1d"

# --------------------------------------------------------------------------- #
# fonts
# --------------------------------------------------------------------------- #
FONT_UI = ("Segoe UI", 10)
FONT_UI_SM = ("Segoe UI", 9)
FONT_UI_XS = ("Segoe UI", 8)
FONT_BOLD = ("Segoe UI Semibold", 10)
FONT_BOLD_SM = ("Segoe UI Semibold", 9)
FONT_TITLE = ("Segoe UI Semibold", 15)
FONT_H1 = ("Segoe UI Semibold", 12)
FONT_NAV = ("Segoe UI Semibold", 9)
FONT_BADGE = ("Segoe UI Semibold", 7)

# --------------------------------------------------------------------------- #
# semantic colours
# --------------------------------------------------------------------------- #
SEV_COLORS = {
    "critical": RED,
    "high": ORANGE,
    "medium": YELLOW,
    "low": BLUE,
    "info": TEXT_DIM,
    "": MUTED,
}

STATUS_COLORS = {
    "automated": GREEN,
    "heuristic": YELLOW,
    "manual": ORANGE,
    "n/a": MUTED,
}

# terminal kinds -> colour, mirroring core.events.KINDS
TERM_COLORS = {
    "system": CYAN,
    "phase": GREEN,
    "info": TEXT_DIM,
    "ok": GREEN,
    "warn": ORANGE,
    "error": RED,
    "http": TEXT,
    "req": TEXT_DIM,
    "resp": MUTED,
    "vuln": RED,
    "tech": CYAN,
    "crawl": BLUE,
    "port": CYAN,
    "dns": PURPLE,
    "sub": PURPLE,
    "asset": BLUE,
    "cmd": GREEN,
    "msf": PURPLE,
    "callback": GREEN,
    "progress": MUTED,
    "finding": ORANGE,
    "coverage": CYAN,
}

PHASE_COLORS = {
    "idle": MUTED,
    "starting": YELLOW,
    "running": GREEN,
    "paused": YELLOW,
    "stopping": ORANGE,
    "done": GREEN,
    "error": RED,
}


def term_color(kind: str, default: str = TEXT_DIM) -> str:
    return TERM_COLORS.get((kind or "").lower(), default)


def sev_color(sev: str) -> str:
    return SEV_COLORS.get((sev or "").lower(), TEXT_DIM)


def status_color(status: str) -> str:
    return STATUS_COLORS.get((status or "").lower(), TEXT_DIM)


def phase_color(name: str) -> str:
    return PHASE_COLORS.get((name or "").lower(), MUTED)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _families(root: tk.Misc) -> set[str]:
    try:
        from tkinter import font as tkfont
        return set(tkfont.families(root))
    except Exception:
        return set()


def mono_font(root: tk.Misc, size: int = 9) -> tuple[str, int]:
    fams = _families(root)
    for fam in ("Cascadia Mono", "Consolas", "JetBrains Mono", "Courier New"):
        if fam in fams:
            return (fam, size)
    return ("Courier New", size)


def mix(a: str, b: str, t: float) -> str:
    try:
        ar, ag, ab = int(a[1:3], 16), int(a[3:5], 16), int(a[5:7], 16)
        br, bg, bb = int(b[1:3], 16), int(b[3:5], 16), int(b[5:7], 16)
        t = max(0.0, min(1.0, t))
        return "#%02x%02x%02x" % (
            int(ar + (br - ar) * t),
            int(ag + (bg - ag) * t),
            int(ab + (bb - ab) * t),
        )
    except Exception:
        return a


def contrast(color: str) -> str:
    try:
        r = int(color[1:3], 16)
        g = int(color[3:5], 16)
        b = int(color[5:7], 16)
        return BLACK if (r * 299 + g * 587 + b * 114) / 1000 > 140 else WHITE
    except Exception:
        return BLACK


# --------------------------------------------------------------------------- #
# ttk setup
# --------------------------------------------------------------------------- #
def apply(root: tk.Tk) -> None:
    root.configure(bg=BG)
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass

    root.option_add("*Font", "{Segoe UI} 10")
    root.option_add("*tearOff", False)
    root.option_add("*Menu.background", PANEL)
    root.option_add("*Menu.foreground", TEXT)
    root.option_add("*Menu.activeBackground", GREEN_DARK)
    root.option_add("*Menu.activeForeground", GREEN)
    root.option_add("*Menu.borderWidth", 0)
    root.option_add("*TCombobox*Listbox.background", INPUT)
    root.option_add("*TCombobox*Listbox.foreground", TEXT)
    root.option_add("*TCombobox*Listbox.selectBackground", GREEN)
    root.option_add("*TCombobox*Listbox.selectForeground", BLACK)

    style.configure(
        ".", background=BG, foreground=TEXT, fieldbackground=INPUT,
        bordercolor=BORDER_SOFT, lightcolor=BORDER, darkcolor=BORDER,
        troughcolor=BG_DEEP, focuscolor=GREEN, font=FONT_UI,
        selectbackground=SELECT_BG, selectforeground=SELECT_FG,
    )

    style.configure("TFrame", background=BG)
    style.configure("Panel.TFrame", background=PANEL)
    style.configure("Nav.TFrame", background=NAV)
    style.configure("Header.TFrame", background=HEADER)
    style.configure("Deep.TFrame", background=BG_DEEP)

    style.configure("TLabel", background=BG, foreground=TEXT)
    style.configure("Panel.TLabel", background=PANEL, foreground=TEXT)
    style.configure("Dim.TLabel", background=BG, foreground=TEXT_DIM)
    style.configure("PanelDim.TLabel", background=PANEL, foreground=TEXT_DIM)
    style.configure("Muted.TLabel", background=PANEL, foreground=MUTED)
    style.configure("Title.TLabel", background=BG, foreground=TEXT, font=FONT_TITLE)
    style.configure("H1.TLabel", background=PANEL, foreground=TEXT, font=FONT_H1)
    style.configure("Accent.TLabel", background=PANEL, foreground=GREEN)
    style.configure("Mono.TLabel", background=PANEL, foreground=TEXT_DIM,
                    font=mono_font(root, 8))

    style.configure("TButton", background=PANEL_ALT, foreground=TEXT,
                    borderwidth=0, focusthickness=0, padding=(10, 5),
                    font=FONT_UI_SM)
    style.map(
        "TButton",
        background=[("pressed", GREEN_DARK), ("active", HEADER), ("disabled", PANEL)],
        foreground=[("disabled", MUTED), ("active", TEXT)],
    )
    style.configure("Accent.TButton", background=GREEN, foreground=GREEN_DARK,
                    font=FONT_BOLD_SM)
    style.map("Accent.TButton",
              background=[("pressed", GREEN_DIM), ("active", "#a8e86a"),
                          ("disabled", "#36402c")],
              foreground=[("disabled", MUTED)])
    style.configure("Danger.TButton", background=RED_DARK, foreground="#ffd9d6",
                    font=FONT_BOLD_SM)
    style.map("Danger.TButton",
              background=[("pressed", "#5a1c19"), ("active", RED), ("disabled", "#2c1d1d")],
              foreground=[("disabled", MUTED)])

    style.configure("TEntry", fieldbackground=INPUT, foreground=TEXT,
                    insertcolor=GREEN, bordercolor=BORDER_SOFT, padding=5,
                    lightcolor=INPUT, darkcolor=INPUT)
    style.map("TEntry",
              bordercolor=[("focus", GREEN)],
              lightcolor=[("focus", GREEN)],
              darkcolor=[("focus", GREEN)],
              fieldbackground=[("disabled", BG_DEEP)],
              foreground=[("disabled", MUTED)])

    style.configure("TCombobox", fieldbackground=INPUT, background=PANEL_ALT,
                    foreground=TEXT, arrowcolor=TEXT_DIM, bordercolor=BORDER_SOFT,
                    padding=3, selectbackground=INPUT, selectforeground=TEXT,
                    lightcolor=INPUT, darkcolor=INPUT)
    style.map(
        "TCombobox",
        fieldbackground=[("readonly", INPUT), ("disabled", BG_DEEP)],
        foreground=[("readonly", TEXT), ("disabled", MUTED)],
        selectbackground=[("readonly", INPUT)],
        selectforeground=[("readonly", TEXT)],
        bordercolor=[("focus", GREEN)],
        arrowcolor=[("active", GREEN)],
    )

    for name, bg in (("TCheckbutton", BG), ("Panel.TCheckbutton", PANEL),
                     ("Nav.TCheckbutton", NAV)):
        style.configure(name, background=bg, foreground=TEXT, focuscolor=bg,
                        font=FONT_UI_SM)
        style.map(name,
                  background=[("active", bg)],
                  foreground=[("active", TEXT)],
                  indicatorcolor=[("selected", GREEN), ("!selected", INPUT)])

    try:
        import tkinter.font as tkfont
        table_font = tkfont.Font(root=root, family="Segoe UI", size=9)
        rowheight = max(23, int(table_font.metrics("linespace")) + 7)
    except Exception:
        table_font = ("Segoe UI", 9)
        rowheight = 23
    style.configure(
        "Treeview", background=PANEL, fieldbackground=PANEL, foreground=TEXT,
        rowheight=rowheight, borderwidth=0, font=table_font,
        lightcolor=PANEL, darkcolor=PANEL,
    )
    style.map("Treeview",
              background=[("selected", SELECT_BG)],
              foreground=[("selected", SELECT_FG)])
    style.configure(
        "Treeview.Heading", background=HEADER, foreground=TEXT_DIM,
        borderwidth=0, relief="flat", padding=(8, 6),
        font=("Segoe UI Semibold", 8), lightcolor=HEADER, darkcolor=HEADER,
    )
    style.map("Treeview.Heading",
              background=[("active", "#3c434a"), ("pressed", "#3c434a")],
              foreground=[("active", TEXT)])
    style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])

    style.configure("TNotebook", background=BG, borderwidth=0,
                    tabmargins=(4, 4, 4, 0))
    style.configure("TNotebook.Tab", background=BG_DEEP, foreground=TEXT_DIM,
                    padding=(14, 7), borderwidth=0, font=FONT_UI_SM)
    style.map("TNotebook.Tab",
              background=[("selected", PANEL), ("active", HEADER)],
              foreground=[("selected", TEXT), ("active", TEXT)])
    style.configure("TPanedwindow", background=BG)
    style.configure("Sash", sashthickness=6, gripcount=0)

    for orient in ("Vertical", "Horizontal"):
        name = f"{orient}.TScrollbar"
        style.configure(name, background=GREEN_DIM, troughcolor=BG_DEEP,
                        bordercolor=BG_DEEP, arrowcolor=TEXT_DIM,
                        lightcolor=GREEN_DIM, darkcolor=GREEN_DIM,
                        gripcount=0, width=10)
        style.map(name,
                  background=[("pressed", GREEN), ("active", GREEN)],
                  arrowcolor=[("active", GREEN)],
                  lightcolor=[("active", GREEN)],
                  darkcolor=[("active", GREEN)])

    style.configure("TSeparator", background=BORDER)
    style.configure("TProgressbar", background=GREEN, troughcolor=BG_DEEP,
                    borderwidth=0, thickness=6)
    style.configure("TSpinbox", fieldbackground=INPUT, foreground=TEXT,
                    arrowcolor=TEXT_DIM, bordercolor=BORDER_SOFT, padding=3)
    style.map("TSpinbox", bordercolor=[("focus", GREEN)])


def style_menu(menu: tk.Menu) -> tk.Menu:
    menu.configure(bg=PANEL, fg=TEXT, activebackground=GREEN_DARK,
                   activeforeground=GREEN, bd=0, relief="flat",
                   activeborderwidth=0, font=FONT_UI_SM)
    return menu
