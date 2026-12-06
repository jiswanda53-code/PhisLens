"""Analysis input and transparent result presentation."""

import sqlite3
import tkinter as tk
from collections.abc import Callable
from tkinter import messagebox, ttk

from phishlens.analysis.email_analysis import MAX_EMAIL_LENGTH
from phishlens.analysis.models import AnalysisResult, InputLimitError, RiskLevel
from phishlens.analysis.url_analysis import MAX_URL_LENGTH
from phishlens.controller import AnalysisOutcome
from phishlens.ui.theme import COLORS


class AnalyzeView(ttk.Frame):
    """Email and URL analysis screen with an explicit save opt-in."""

    def __init__(self, parent, on_analyze: Callable[[str, str, bool], AnalysisOutcome]):
        super().__init__(parent)
        self._on_analyze = on_analyze
        self._mode = tk.StringVar(value="email")
        self._save_history = tk.BooleanVar(value=False)
        self._buffers = {"email": "", "url": ""}
        self._build()

    def _build(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)

        heading = ttk.Frame(self)
        heading.grid(row=0, column=0, sticky="ew", pady=(0, 18))
        heading.columnconfigure(0, weight=1)
        ttk.Label(heading, text="Analyze a message", style="Title.TLabel").grid(
            row=0, column=0, sticky="w"
        )
        ttk.Label(
            heading,
            text="Review local indicators before deciding what to do next.",
            style="Muted.TLabel",
        ).grid(row=1, column=0, sticky="w", pady=(5, 0))

        input_card = ttk.Frame(self, style="Surface.TFrame", padding=18)
        input_card.grid(row=1, column=0, sticky="ew", pady=(0, 16))
        input_card.columnconfigure(0, weight=1)
        mode_row = ttk.Frame(input_card, style="Surface.TFrame")
        mode_row.grid(row=0, column=0, sticky="ew")
        ttk.Label(mode_row, text="INPUT TYPE", style="SurfaceMuted.TLabel").pack(
            side="left", padx=(0, 12)
        )
        self._email_button = ttk.Button(
            mode_row, text="Email text", command=lambda: self._switch_mode("email")
        )
        self._email_button.pack(side="left", padx=(0, 6))
        self._url_button = ttk.Button(
            mode_row, text="Single URL", command=lambda: self._switch_mode("url")
        )
        self._url_button.pack(side="left")

        ttk.Label(
            input_card,
            text="Paste suspicious content. It stays on this device and is never opened or sent.",
            style="SurfaceMuted.TLabel",
            wraplength=780,
        ).grid(row=1, column=0, sticky="w", pady=(13, 8))
        editor_frame = ttk.Frame(input_card, style="Surface.TFrame")
        editor_frame.grid(row=2, column=0, sticky="ew")
        editor_frame.columnconfigure(0, weight=1)
        self._editor = tk.Text(
            editor_frame,
            height=7,
            wrap="word",
            undo=True,
            background=COLORS["input"],
            foreground=COLORS["text"],
            insertbackground=COLORS["accent"],
            selectbackground=COLORS["accent_dark"],
            relief="flat",
            padx=12,
            pady=12,
            font=("Consolas", 10),
            highlightthickness=1,
            highlightbackground=COLORS["border"],
            highlightcolor=COLORS["accent"],
        )
        self._editor.grid(row=0, column=0, sticky="ew")
        scroll = ttk.Scrollbar(editor_frame, orient="vertical", command=self._editor.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        self._editor.configure(yscrollcommand=scroll.set)

        bottom = ttk.Frame(input_card, style="Surface.TFrame")
        bottom.grid(row=3, column=0, sticky="ew", pady=(10, 0))
        bottom.columnconfigure(1, weight=1)
        self._limit_label = ttk.Label(bottom, style="SurfaceMuted.TLabel")
        self._limit_label.grid(row=0, column=0, sticky="w")
        self._save_check = ttk.Checkbutton(
            bottom,
            text="Save this input and its findings on this device",
            variable=self._save_history,
        )
        self._save_check.grid(row=1, column=0, columnspan=2, sticky="w", pady=(9, 2))
        ttk.Label(
            bottom,
            text=(
                "Saved text is unencrypted local data and may be included in device backups. "
                "It can be removed from the app's history."
            ),
            style="SurfaceMuted.TLabel",
            wraplength=720,
        ).grid(row=2, column=0, columnspan=2, sticky="w")
        actions = ttk.Frame(input_card, style="Surface.TFrame")
        actions.grid(row=0, column=1, rowspan=1, sticky="e")
        ttk.Button(actions, text="Clear", command=self.clear_input).pack(side="left", padx=(0, 8))
        self._analyze_button = ttk.Button(
            actions, text="Analyze locally  →", style="Accent.TButton", command=self.run_analysis
        )
        self._analyze_button.pack(side="left")

        self._status = ttk.Label(self, text="Ready for local analysis", style="Muted.TLabel")
        self._status.grid(row=2, column=0, sticky="nw", pady=(0, 10))
        self._result_card = ttk.Frame(self, style="Surface.TFrame", padding=18)
        self._result_card.grid(row=3, column=0, sticky="nsew")
        self._result_card.columnconfigure(0, weight=1)
        self._result_card.rowconfigure(2, weight=1)
        ttk.Label(
            self._result_card, text="ANALYSIS RESULTS", style="SurfaceMuted.TLabel"
        ).grid(row=0, column=0, sticky="w")
        self._result_heading = ttk.Label(
            self._result_card,
            text="Your findings will appear here",
            style="Surface.TLabel",
            font=("Segoe UI Semibold", 14),
        )
        self._result_heading.grid(row=1, column=0, sticky="w", pady=(8, 12))
        self._result_text = tk.Text(
            self._result_card,
            height=8,
            wrap="word",
            state="disabled",
            background=COLORS["surface"],
            foreground=COLORS["text"],
            relief="flat",
            padx=2,
            pady=2,
            font=("Segoe UI", 10),
            highlightthickness=0,
        )
        self._result_text.grid(row=2, column=0, sticky="nsew")

        self._update_limit()
        self._update_mode_buttons()

    def _switch_mode(self, mode: str) -> None:
        self._buffers[self._mode.get()] = self._editor.get("1.0", "end-1c")
        self._mode.set(mode)
        self._editor.delete("1.0", "end")
        self._editor.insert("1.0", self._buffers[mode])
        self._update_limit()
        self._update_mode_buttons()

    def _update_mode_buttons(self) -> None:
        active = self._mode.get()
        self._email_button.configure(style="Accent.TButton" if active == "email" else "TButton")
        self._url_button.configure(style="Accent.TButton" if active == "url" else "TButton")

    def _update_limit(self) -> None:
        cap = MAX_EMAIL_LENGTH if self._mode.get() == "email" else MAX_URL_LENGTH
        count = len(self._editor.get("1.0", "end-1c"))
        self._limit_label.configure(text=f"{count:,} / {cap:,} characters")

    def clear_input(self) -> None:
        self._buffers[self._mode.get()] = ""
        self._editor.delete("1.0", "end")
        self._update_limit()

    def run_analysis(self) -> None:
        input_text = self._editor.get("1.0", "end-1c")
        mode = self._mode.get()
        if not input_text.strip():
            messagebox.showinfo("Nothing to analyze", "Paste an email or URL first.", parent=self)
            return
        self._analyze_button.configure(state="disabled")
        self._status.configure(text="Analyzing locally…")
        self.update_idletasks()
        try:
            outcome = self._on_analyze(mode, input_text, self._save_history.get())
        except InputLimitError as error:
            messagebox.showwarning("Input is too long", str(error), parent=self)
            self._status.configure(text="Input limit reached")
        except (OSError, ValueError) as error:
            messagebox.showerror("Analysis could not be completed", str(error), parent=self)
            self._status.configure(text="Analysis could not be completed")
        else:
            self._show_result(outcome.result)
            if outcome.saved_entry_id is not None:
                status = "Analysis saved to local history"
            elif outcome.history_save_error:
                status = "Analysis complete · history could not be saved"
                messagebox.showerror(
                    "History was not saved",
                    "The analysis completed, but the local history entry could not be saved.\n\n"
                    + outcome.history_save_error,
                    parent=self,
                )
            else:
                status = "Analysis complete · no history saved"
            self._status.configure(text=status)
        finally:
            self._analyze_button.configure(state="normal")
            self._update_limit()

    def _show_result(self, result: AnalysisResult) -> None:
        color = {
            RiskLevel.LOW: COLORS["low"],
            RiskLevel.MEDIUM: COLORS["medium"],
            RiskLevel.HIGH: COLORS["high"],
        }[result.risk_level]
        self._result_heading.configure(
            text=f"{result.score} points  ·  {result.risk_level.value.upper()} indicator level",
            foreground=color,
        )
        self._result_text.configure(state="normal")
        self._result_text.delete("1.0", "end")
        if not result.findings:
            self._result_text.insert("end", "No indicators were detected by these local checks.\n\n")
        else:
            for finding in result.findings:
                if finding.points == 0:
                    note_type = {
                        "format": "FORMAT NOTE",
                        "coverage": "COVERAGE NOTE",
                        "information": "URL NOTE",
                    }.get(finding.category, "NOTE")
                    summary = f"{note_type}  {finding.description}  [{finding.code}]\n"
                else:
                    summary = (
                        f"+{finding.points}  {finding.description}  [{finding.code}]\n"
                    )
                self._result_text.insert("end", summary)
                if finding.evidence:
                    self._result_text.insert("end", f"     Evidence: {finding.evidence[:180]}\n")
                self._result_text.insert("end", "\n")
        self._result_text.insert("end", result.disclaimer)
        self._result_text.configure(state="disabled")

