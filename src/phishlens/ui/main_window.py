"""Main PhishLens window and navigation shell."""

import tkinter as tk
from tkinter import ttk

from phishlens.controller import PhishLensController
from phishlens.ui.analyze_view import AnalyzeView
from phishlens.ui.history_view import HistoryView
from phishlens.ui.theme import COLORS, configure_theme


class MainWindow(tk.Tk):
    """Polished dark desktop interface for offline phishing analysis."""

    def __init__(self, controller: PhishLensController | None = None):
        super().__init__()
        self.title("PhishLens · Offline Analysis")
        self.geometry("1160x790")
        self.minsize(920, 660)
        self._controller = controller or PhishLensController()
        configure_theme(self)
        self._build()

    def _build(self) -> None:
        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)

        sidebar = ttk.Frame(self, style="Sidebar.TFrame", padding=(18, 22))
        sidebar.grid(row=0, column=0, sticky="ns")
        sidebar.configure(width=220)
        sidebar.grid_propagate(False)
        ttk.Label(sidebar, text="◈  PhishLens", style="SidebarTitle.TLabel").pack(
            anchor="w", pady=(0, 3)
        )
        ttk.Label(
            sidebar, text="OFFLINE SECURITY TOOL", style="SidebarMuted.TLabel"
        ).pack(anchor="w", pady=(0, 28))

        self._nav_analyze = ttk.Button(
            sidebar, text="⌕   Analyze", style="Nav.TButton", command=self.show_analyze
        )
        self._nav_analyze.pack(fill="x", pady=3)
        self._nav_history = ttk.Button(
            sidebar, text="▤   Local history", style="Nav.TButton", command=self.show_history
        )
        self._nav_history.pack(fill="x", pady=3)
        spacer = ttk.Frame(sidebar, style="Sidebar.TFrame")
        spacer.pack(fill="both", expand=True)
        ttk.Label(sidebar, text="●  Offline · no uploads", style="Badge.TLabel").pack(
            anchor="w", pady=(0, 10)
        )
        ttk.Label(
            sidebar,
            text="Scores are heuristic signals, not proof of malicious activity.",
            style="SidebarMuted.TLabel",
            wraplength=180,
            justify="left",
        ).pack(anchor="w")

        self._content = ttk.Frame(self, padding=(28, 24))
        self._content.grid(row=0, column=1, sticky="nsew")
        self._content.columnconfigure(0, weight=1)
        self._content.rowconfigure(0, weight=1)
        self._analyze_view = AnalyzeView(self._content, self._controller.analyze)
        self._history_view = HistoryView(self._content, self._controller)
        self.show_analyze()

    def _show(self, view: ttk.Frame, selected: str) -> None:
        self._analyze_view.grid_remove()
        self._history_view.grid_remove()
        view.grid(row=0, column=0, sticky="nsew")
        self._nav_analyze.state(["!selected"])
        self._nav_history.state(["!selected"])
        (self._nav_analyze if selected == "analyze" else self._nav_history).state(["selected"])

    def show_analyze(self) -> None:
        self._show(self._analyze_view, "analyze")

    def show_history(self) -> None:
        self._history_view.refresh()
        self._show(self._history_view, "history")

