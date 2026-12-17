"""Branding assets and the About window.

The supplied KaizerScan artwork is used directly.  Build-time conversion (see
``tools/make_assets.py``) produces transparent PNGs: a mascot emblem, a
silver-and-red wordmark for the near-black navigation bar and the full lockup.
Tk loads them with its integer ``zoom``/``subsample`` pair, so the application
never needs Pillow at runtime.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import sys
import tkinter as tk
from typing import Any

from .. import APP_NAME, APP_TAGLINE, AUTHOR, __version__, util
from . import theme
from .widgets import Button


# --------------------------------------------------------------------------- #
# asset discovery
# --------------------------------------------------------------------------- #
def assets_dir() -> str:
    candidates = []
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(os.path.dirname(os.path.dirname(here)), "assets"))
    base = getattr(sys, "_MEIPASS", "")
    if base:
        candidates.append(os.path.join(base, "assets"))
        candidates.append(os.path.join(base, "kaizerscan", "assets"))
    candidates.append(os.path.join(os.getcwd(), "assets"))
    candidates.append(os.path.join(here, "assets"))
    for path in candidates:
        if path and os.path.isdir(path):
            return path
    return candidates[0]


def asset(name: str) -> str:
    path = os.path.join(assets_dir(), name)
    return path if os.path.exists(path) else ""


def _load(name: str, zoom: int = 1, subsample: int = 1) -> tk.PhotoImage | None:
    path = asset(name)
    if not path:
        return None
    try:
        image = tk.PhotoImage(file=path)
        if zoom > 1:
            image = image.zoom(zoom)
        if subsample > 1:
            image = image.subsample(subsample)
        return image
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# window icon
# --------------------------------------------------------------------------- #
def apply_branding(root: tk.Misc) -> None:
    ico = asset("logo.ico")
    if ico:
        try:
            root.iconbitmap(default=ico)
            return
        except Exception:
            pass
    photo = _load("logo-64.png", zoom=1, subsample=1)
    if photo is not None:
        try:
            root.iconphoto(True, photo)
            root._kaizerscan_icon = photo  # type: ignore[attr-defined]
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# navigation lockup
# --------------------------------------------------------------------------- #
class Brand:
    """Holds the scaled images so Tk does not garbage-collect them."""

    def __init__(self, root: tk.Misc):
        self.logo = _load("logo-64.png", zoom=3, subsample=4)        # 48x60
        self.wordmark = _load("wordmark.png", zoom=1, subsample=8)   # 125x43
        self.wordmark_small = _load("wordmark.png", subsample=12)    # 84x29
        self.emblem = _load("logo-256.png", subsample=2)
        self.lockup = _load("lockup-760.png", subsample=2)
        self.full = _load("lockup-760.png", subsample=1)
        self._cache: dict[tuple[str, int, int], tk.PhotoImage] = {}

    def image(self, name: str, zoom: int = 1, subsample: int = 1) -> tk.PhotoImage | None:
        key = (name, zoom, subsample)
        if key not in self._cache:
            self._cache[key] = _load(name, zoom=zoom, subsample=subsample)  # type: ignore[assignment]
        return self._cache[key]

    def build(self, parent: tk.Misc, *, bg: str = theme.NAV,
              small: bool = False) -> tk.Frame:
        frame = tk.Frame(parent, bg=bg)
        if self.logo is not None:
            label = tk.Label(frame, image=self.logo, bg=bg, bd=0,
                             highlightthickness=0)
            label.image = self.logo  # type: ignore[attr-defined]
            label.pack(side="left", padx=(0, 8))
        mark = self.wordmark_small if small else self.wordmark
        if mark is not None:
            label = tk.Label(frame, image=mark, bg=bg, bd=0,
                             highlightthickness=0)
            label.image = mark  # type: ignore[attr-defined]
            label.pack(side="left")
        else:
            text = tk.Frame(frame, bg=bg)
            text.pack(side="left")
            tk.Label(text, text="kaizer", bg=bg, fg=theme.TEXT,
                     font=("Segoe UI Semibold", 17)).pack(side="left")
            tk.Label(text, text="scan", bg=bg, fg=theme.RED,
                     font=("Segoe UI Semibold", 17)).pack(side="left")
        return frame


def fallback_emblem(parent: tk.Misc, size: int = 128,
                    bg: str = theme.BG_DEEP) -> tk.Canvas:
    from .icons import Icon
    return Icon(parent, "shield", size, theme.RED, bg)


# --------------------------------------------------------------------------- #
# about
# --------------------------------------------------------------------------- #
def _installed(module: str) -> bool:
    try:
        return importlib.util.find_spec(module) is not None
    except Exception:
        return False


def _tool(name: str) -> str:
    return shutil.which(name) or ""


def _system_rows() -> list[tuple[str, str, str]]:
    try:
        import platform
        py = platform.python_version()
    except Exception:
        py = sys.version.split()[0]
    msf = _tool("msfconsole")
    nuclei = _tool("nuclei") or os.path.join(
        os.path.expanduser("~"), "go", "bin", "nuclei.exe")
    if not os.path.exists(nuclei):
        nuclei = ""
    return [
        ("python", py, theme.TEXT),
        ("requests", "installed" if _installed("requests") else "missing",
         theme.TEXT if _installed("requests") else theme.RED),
        ("beautifulsoup", "installed" if _installed("bs4") else "missing",
         theme.TEXT if _installed("bs4") else theme.RED),
        ("nuclei", nuclei or "not found", theme.GREEN if nuclei else theme.ORANGE),
        ("metasploit", msf or "not found", theme.GREEN if msf else theme.ORANGE),
        ("platform", sys.platform, theme.TEXT_DIM),
        ("database", util.DB_PATH, theme.TEXT_DIM),
    ]


class AboutWindow(tk.Toplevel):
    def __init__(self, parent: tk.Misc, brand: Brand | None = None):
        super().__init__(parent)
        self.title(f"About {APP_NAME}")
        self.configure(bg=theme.BG)
        self.resizable(False, False)
        try:
            self.transient(parent.winfo_toplevel())
        except Exception:
            pass
        self._brand = brand or Brand(self)

        outer = tk.Frame(self, bg=theme.BG)
        outer.pack(fill="both", expand=True)

        # header --------------------------------------------------------- #
        head = tk.Frame(outer, bg=theme.NAV)
        head.pack(fill="x")
        lock = self._brand.build(head, bg=theme.NAV)
        lock.pack(side="left", padx=18, pady=10)
        tk.Label(head, text=f"v{__version__}", bg=theme.NAV, fg=theme.GREEN,
                 font=theme.FONT_BOLD_SM).pack(side="right", padx=18)

        body = tk.Frame(outer, bg=theme.BG)
        body.pack(fill="both", expand=True, padx=22, pady=18)

        left = tk.Frame(body, bg=theme.BG_DEEP, highlightthickness=1,
                        highlightbackground=theme.BORDER)
        left.pack(side="left", fill="y", padx=(0, 18))
        if self._brand.emblem is not None:
            image = tk.Label(left, image=self._brand.emblem, bg=theme.BG_DEEP,
                             bd=0)
            image.image = self._brand.emblem  # type: ignore[attr-defined]
            image.pack(padx=18, pady=18)
        else:
            fallback_emblem(left, 128).pack(padx=18, pady=18)
        tk.Label(left, text=f"by {AUTHOR}", bg=theme.BG_DEEP, fg=theme.TEXT_DIM,
                 font=theme.FONT_BOLD_SM).pack(padx=16, pady=(0, 16))

        right = tk.Frame(body, bg=theme.BG)
        right.pack(side="left", fill="both", expand=True)
        tk.Label(right, text=APP_NAME, bg=theme.BG, fg=theme.TEXT,
                 font=("Segoe UI Semibold", 24), anchor="w").pack(fill="x")
        tk.Label(right, text=APP_TAGLINE, bg=theme.BG, fg=theme.GREEN,
                 font=theme.FONT_BOLD_SM, anchor="w").pack(fill="x", pady=(0, 2))
        tk.Label(right, text=f"By {AUTHOR}", bg=theme.BG, fg=theme.TEXT_DIM,
                 font=theme.FONT_UI_SM, anchor="w").pack(fill="x")

        text = (
            "A local, autonomous web and API vulnerability workbench. It "
            "fingerprints the target, maps every injection point, proves what "
            "it can with real request/response pairs and writes JSON, SARIF, "
            "CSV, Markdown and a self-contained HTML report.\n\n"
            "Every probe is visible in the live terminal. Metasploit is "
            "integrated through generated resource scripts, never automatic "
            "exploitation. The coverage matrix is deliberately honest: "
            "automated, heuristic or manual for all one hundred items.\n\n"
            "Use only against systems you own or are explicitly authorised to "
            "test."
        )
        tk.Label(right, text=text, bg=theme.BG, fg=theme.TEXT_DIM,
                 font=theme.FONT_UI_SM, justify="left", anchor="w",
                 wraplength=500).pack(fill="x", pady=(12, 10))

        tk.Frame(right, bg=theme.BORDER, height=1).pack(fill="x", pady=(0, 8))
        for name, value, color in _system_rows():
            row = tk.Frame(right, bg=theme.BG)
            row.pack(fill="x", pady=1)
            tk.Label(row, text=name, bg=theme.BG, fg=theme.MUTED, width=13,
                     anchor="w", font=theme.FONT_UI_XS).pack(side="left")
            tk.Label(row, text=value, bg=theme.BG, fg=color,
                     anchor="w", font=theme.FONT_UI_XS).pack(side="left")

        foot = tk.Frame(outer, bg=theme.PANEL)
        foot.pack(fill="x")
        tk.Label(foot, text="KaizerScan · authorised testing only · "
                            "no automatic exploitation",
                 bg=theme.PANEL, fg=theme.MUTED, font=theme.FONT_UI_XS
                 ).pack(side="left", padx=18, pady=10)
        Button(foot, "Close", self.destroy, kind="accent", bg=theme.PANEL
               ).pack(side="right", padx=14, pady=8)
        Button(foot, "Copy version", self._copy, kind="ghost", bg=theme.PANEL
               ).pack(side="right", padx=4, pady=8)

        self.bind("<Escape>", lambda e: self.destroy())
        self.protocol("WM_DELETE_WINDOW", self.destroy)
        self.after(20, self._center)
        try:
            self.grab_set()
        except Exception:
            pass

    def _copy(self) -> None:
        try:
            self.clipboard_clear()
            self.clipboard_append(f"{APP_NAME} {__version__} by {AUTHOR}")
        except Exception:
            pass

    def _center(self) -> None:
        try:
            self.update_idletasks()
            top = self.master.winfo_toplevel()
            x = top.winfo_rootx() + (top.winfo_width() - self.winfo_width()) // 2
            y = top.winfo_rooty() + (top.winfo_height() - self.winfo_height()) // 3
            self.geometry(f"+{max(20, x)}+{max(20, y)}")
        except Exception:
            pass


def show_about(parent: tk.Misc, brand: Brand | None = None) -> None:
    AboutWindow(parent, brand)
