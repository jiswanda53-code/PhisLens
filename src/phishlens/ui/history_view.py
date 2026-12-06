"""Local analysis history screen with explicit delete controls."""

import sqlite3
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk

from phishlens.controller import PhishLensController
from phishlens.storage.history import HistoryEntry
from phishlens.ui.theme import COLORS


class HistoryView(ttk.Frame):
    """Browse saved analyses and remove individual or all entries."""

    def __init__(self, parent, controller: PhishLensController):
        super().__init__(parent)
        self._controller = controller
        self._entries: dict[str, HistoryEntry] = {}
        self._build()
        self.refresh()

    def _build(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)
        header = ttk.Frame(self)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 18))
        header.columnconfigure(0, weight=1)
        ttk.Label(header, text="Local history", style="Title.TLabel").grid(
            row=0, column=0, sticky="w"
        )
        ttk.Label(
            header,
            text="Only analyses you chose to save appear here.",
            style="Muted.TLabel",
        ).grid(row=1, column=0, sticky="w", pady=(5, 0))

        actions = ttk.Frame(self)
        actions.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        ttk.Button(actions, text="Refresh", command=self.refresh).pack(side="left")
        ttk.Button(actions, text="Delete selected", command=self.delete_selected).pack(
            side="left", padx=8
        )
        self._history_status = ttk.Label(actions, style="Muted.TLabel")
        self._history_status.pack(side="left", padx=10)
        ttk.Button(actions, text="Clear all history", command=self.clear_all).pack(side="right")

        content = ttk.Frame(self, style="Surface.TFrame", padding=12)
        content.grid(row=2, column=0, sticky="nsew")
        content.columnconfigure(0, weight=1)
        content.rowconfigure(0, weight=3)
        content.rowconfigure(2, weight=2)
        columns = ("date", "mode", "score", "level", "preview")
        self._tree = ttk.Treeview(content, columns=columns, show="headings", selectmode="browse")
        for name, label, width in (
            ("date", "SAVED", 155),
            ("mode", "TYPE", 80),
            ("score", "SCORE", 75),
            ("level", "LEVEL", 100),
            ("preview", "INPUT PREVIEW", 460),
        ):
            self._tree.heading(name, text=label)
            self._tree.column(name, width=width, anchor="w")
        self._tree.grid(row=0, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(content, orient="vertical", command=self._tree.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        self._tree.configure(yscrollcommand=scrollbar.set)
        self._tree.bind("<<TreeviewSelect>>", self._show_details)
        ttk.Label(content, text="SAVED INPUT AND FINDINGS", style="SurfaceMuted.TLabel").grid(
            row=1, column=0, sticky="w", pady=(14, 6)
        )
        detail_frame = ttk.Frame(content, style="Surface.TFrame")
        detail_frame.grid(row=2, column=0, sticky="nsew")
        detail_frame.columnconfigure(0, weight=1)
        detail_frame.rowconfigure(0, weight=1)
        self._details = tk.Text(
            detail_frame,
            height=8,
            wrap="word",
            state="disabled",
            background=COLORS["input"],
            foreground=COLORS["text"],
            relief="flat",
            padx=10,
            pady=10,
            font=("Consolas", 9),
        )
        self._details.grid(row=0, column=0, sticky="nsew")
        detail_scroll = ttk.Scrollbar(detail_frame, orient="vertical", command=self._details.yview)
        detail_scroll.grid(row=0, column=1, sticky="ns")
        self._details.configure(yscrollcommand=detail_scroll.set)

    def refresh(self) -> None:
        try:
            entries = self._controller.history_entries()
        except (OSError, ValueError, sqlite3.Error) as error:
            messagebox.showerror("History could not be loaded", str(error), parent=self)
            return
        skipped_count = self._controller.history_skipped_count
        self._history_status.configure(
            text=(
                f"{skipped_count} malformed entr{'y was' if skipped_count == 1 else 'ies were'} skipped"
                if skipped_count
                else f"{len(entries)} saved entr{'y' if len(entries) == 1 else 'ies'}"
            )
        )
        self._entries.clear()
        for item in self._tree.get_children():
            self._tree.delete(item)
        for entry in entries:
            iid = str(entry.id)
            self._entries[iid] = entry
            preview = " ".join(entry.input_text.split())[:90]
            try:
                saved = datetime.fromisoformat(entry.created_at).astimezone().strftime(
                    "%Y-%m-%d  %H:%M"
                )
            except ValueError:
                saved = entry.created_at
            self._tree.insert(
                "", "end", iid=iid,
                values=(saved, entry.mode.upper(), entry.result.score,
                        entry.result.risk_level.value.upper(), preview),
            )
        if not entries:
            self._set_details("No saved analyses yet. Saving is optional on the Analyze screen.")
        else:
            self._set_details("Select a history entry to review its saved input and findings.")

    def _show_details(self, _event=None) -> None:
        selection = self._tree.selection()
        if not selection:
            return
        entry = self._entries.get(selection[0])
        if entry is None:
            return
        lines = [
            f"Saved: {entry.created_at}",
            f"Type: {entry.mode.upper()}",
            f"Score: {entry.result.score} · {entry.result.risk_level.value.upper()}",
            "",
            "INPUT (plain text; URLs are not opened)",
            entry.input_text,
            "",
            "FINDINGS",
        ]
        lines.extend(
            f"+{finding.points}  {finding.description} [{finding.code}]"
            + (f" — {finding.evidence[:180]}" if finding.evidence else "")
            for finding in entry.result.findings
        )
        lines.extend(("", entry.result.disclaimer))
        self._set_details("\n".join(lines))

    def _set_details(self, value: str) -> None:
        self._details.configure(state="normal")
        self._details.delete("1.0", "end")
        self._details.insert("1.0", value)
        self._details.configure(state="disabled")

    def delete_selected(self) -> None:
        selection = self._tree.selection()
        if not selection:
            messagebox.showinfo("Select an entry", "Choose a history entry to delete.", parent=self)
            return
        entry_id = int(selection[0])
        if not messagebox.askyesno(
            "Delete saved analysis?",
            "This removes the selected entry from PhishLens history. It does not guarantee secure erasure from storage or backups.",
            parent=self,
        ):
            return
        try:
            self._controller.delete_history_entry(entry_id)
            self.refresh()
        except (OSError, ValueError, sqlite3.Error) as error:
            messagebox.showerror("Entry could not be deleted", str(error), parent=self)

    def clear_all(self) -> None:
        if not self._entries:
            messagebox.showinfo("History is empty", "There are no saved entries to clear.", parent=self)
            return
        if not messagebox.askyesno(
            "Clear all history?",
            "This removes all entries from PhishLens history. It does not guarantee secure erasure from database files or backups.",
            parent=self,
        ):
            return
        try:
            self._controller.clear_history()
            self.refresh()
        except (OSError, ValueError, sqlite3.Error) as error:
            messagebox.showerror("History could not be cleared", str(error), parent=self)

