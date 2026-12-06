"""Custom ttk theme primitives for the PhishLens desktop interface."""

import tkinter as tk
from tkinter import ttk

COLORS = {
    "background": "#0B1220",
    "sidebar": "#101A2B",
    "surface": "#151F31",
    "surface_alt": "#1B2940",
    "border": "#26364E",
    "text": "#E8EEF7",
    "muted": "#93A4BA",
    "accent": "#41D6C3",
    "accent_dark": "#153E42",
    "low": "#45D6A2",
    "medium": "#F2BD63",
    "high": "#FF7483",
    "input": "#0E1726",
}


def configure_theme(root) -> None:
    """Configure standard ttk widgets with a consistent dark palette."""
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass

    root.configure(background=COLORS["background"])
    style.configure("TFrame", background=COLORS["background"])
    style.configure("Sidebar.TFrame", background=COLORS["sidebar"])
    style.configure("Surface.TFrame", background=COLORS["surface"])
    style.configure("AltSurface.TFrame", background=COLORS["surface_alt"])
    style.configure(
        "TLabel", background=COLORS["background"], foreground=COLORS["text"],
        font=("Segoe UI", 10),
    )
    style.configure(
        "Muted.TLabel", background=COLORS["background"], foreground=COLORS["muted"],
        font=("Segoe UI", 9),
    )
    style.configure(
        "Surface.TLabel", background=COLORS["surface"], foreground=COLORS["text"],
        font=("Segoe UI", 10),
    )
    style.configure(
        "SurfaceMuted.TLabel", background=COLORS["surface"], foreground=COLORS["muted"],
        font=("Segoe UI", 9),
    )
    style.configure(
        "SidebarMuted.TLabel", background=COLORS["sidebar"], foreground=COLORS["muted"],
        font=("Segoe UI", 9),
    )
    style.configure(
        "Title.TLabel", background=COLORS["background"], foreground=COLORS["text"],
        font=("Segoe UI Semibold", 23),
    )
    style.configure(
        "Section.TLabel", background=COLORS["background"], foreground=COLORS["text"],
        font=("Segoe UI Semibold", 14),
    )
    style.configure(
        "SidebarTitle.TLabel", background=COLORS["sidebar"], foreground=COLORS["text"],
        font=("Segoe UI Semibold", 15),
    )
    style.configure(
        "Badge.TLabel", background=COLORS["accent_dark"], foreground=COLORS["accent"],
        font=("Segoe UI Semibold", 9), padding=(10, 5),
    )
    style.configure(
        "TButton", background=COLORS["surface_alt"], foreground=COLORS["text"],
        bordercolor=COLORS["border"], padding=(12, 8), font=("Segoe UI Semibold", 10),
    )
    style.map(
        "TButton",
        background=[("active", COLORS["border"]), ("disabled", COLORS["surface"])],
        foreground=[("disabled", COLORS["muted"])],
    )
    style.configure(
        "Accent.TButton", background=COLORS["accent"], foreground=COLORS["background"],
        bordercolor=COLORS["accent"], padding=(16, 10), font=("Segoe UI Semibold", 10),
    )
    style.map("Accent.TButton", background=[("active", "#67E5D5")])
    style.configure(
        "Nav.TButton", background=COLORS["sidebar"], foreground=COLORS["muted"],
        borderwidth=0, anchor="w", padding=(14, 11),
    )
    style.map(
        "Nav.TButton",
        background=[("active", COLORS["surface_alt"]), ("selected", COLORS["accent_dark"])],
        foreground=[("selected", COLORS["accent"]), ("active", COLORS["text"])],
    )
    style.configure("TCheckbutton", background=COLORS["surface"], foreground=COLORS["text"])
    style.map("TCheckbutton", background=[("active", COLORS["surface"])])
    style.configure(
        "Treeview", background=COLORS["surface"], fieldbackground=COLORS["surface"],
        foreground=COLORS["text"], rowheight=34, bordercolor=COLORS["border"],
        font=("Segoe UI", 9),
    )
    style.configure(
        "Treeview.Heading", background=COLORS["surface_alt"], foreground=COLORS["muted"],
        font=("Segoe UI Semibold", 9), padding=(8, 8),
    )
    style.map("Treeview", background=[("selected", COLORS["accent_dark"])])
    style.configure(
        "Horizontal.TProgressbar", background=COLORS["accent"], troughcolor=COLORS["surface_alt"],
    )

