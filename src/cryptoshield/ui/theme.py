"""UI color palette, cross-platform fonts, and ttk styling."""
import platform
from tkinter import ttk

# Deep Navy / Charcoal Surfaces
BG = "#090d16"
SIDEBAR_BG = "#0d1322"
HEADER_BG = "#0f172a"
PANEL = "#11192c"
PANEL2 = "#182238"
PANEL_HOVER = "#1e2a45"
BORDER = "#24324f"

# Blue & Violet Accents
ACCENT = "#4f7cff"
ACCENT_HOVER = "#3d68e8"
VIOLET = "#8b5cf6"
VIOLET_SOFT = "#261c47"

# Typography & Semantic Status
FG = "#f1f5f9"
MUTED = "#94a3b8"
GREEN = "#22c55e"
GREEN_BG = "#0f2e22"
RED = "#f87171"
RED_BG = "#33171d"
WARN = "#fbbf24"
WARN_BG = "#332811"

_SYS = platform.system()
if _SYS == "Windows":
    FONT = "Segoe UI"
    MONO = "Consolas"
elif _SYS == "Darwin":
    FONT = "SF Pro Text"
    MONO = "Menlo"
else:
    FONT = "DejaVu Sans"
    MONO = "DejaVu Sans Mono"


def apply_styles(root) -> None:
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(".", font=(FONT, 10), background=PANEL, foreground=FG)
    style.configure(
        "TButton",
        background=ACCENT,
        foreground="white",
        padding=(14, 8),
        borderwidth=0,
        font=(FONT, 10, "bold"),
    )
    style.map(
        "TButton",
        background=[("active", ACCENT_HOVER), ("disabled", "#2b3854")],
        foreground=[("disabled", "#64748b")],
    )
    style.configure(
        "Secondary.TButton",
        background=PANEL2,
        foreground=FG,
        padding=(13, 8),
        borderwidth=1,
        font=(FONT, 10),
    )
    style.map(
        "Secondary.TButton",
        background=[("active", PANEL_HOVER), ("disabled", "#151d30")],
        foreground=[("disabled", "#64748b")],
    )
    style.configure(
        "Violet.TButton",
        background=VIOLET,
        foreground="white",
        padding=(13, 8),
        borderwidth=0,
        font=(FONT, 10, "bold"),
    )
    style.map("Violet.TButton", background=[("active", "#7c3aed"), ("disabled", "#2e2452")])
    style.configure(
        "Danger.TButton",
        background="#991b1b",
        foreground="white",
        padding=(12, 7),
        borderwidth=0,
        font=(FONT, 9, "bold"),
    )
    style.map("Danger.TButton", background=[("active", "#b91c1c")])
    style.configure(
        "TEntry",
        fieldbackground=PANEL2,
        foreground=FG,
        insertcolor=FG,
        bordercolor=BORDER,
        lightcolor=ACCENT,
        darkcolor=BORDER,
        padding=7,
    )
    style.configure(
        "TSpinbox",
        fieldbackground=PANEL2,
        foreground=FG,
        background=PANEL2,
        arrowcolor=FG,
        bordercolor=BORDER,
    )
    style.configure(
        "Vertical.TScrollbar",
        background=PANEL2,
        troughcolor=BG,
        bordercolor=BG,
        arrowcolor=MUTED,
    )
