"""Application controller joining the UI to analysis and optional history."""

import sqlite3
from dataclasses import dataclass

from phishlens.analysis.models import AnalysisResult
from phishlens.analysis.service import analyze_email_text, analyze_url
from phishlens.storage.history import HistoryEntry, HistoryRepository


@dataclass(frozen=True, slots=True)
class AnalysisOutcome:
    """A completed analysis and its optional local history row ID."""

    result: AnalysisResult
    saved_entry_id: int | None = None
    history_save_error: str | None = None


class PhishLensController:
    """Coordinate input analysis and explicitly requested history operations."""

    def __init__(self, history: HistoryRepository | None = None) -> None:
        self._history = history if history is not None else HistoryRepository()

    def analyze(self, mode: str, input_text: str, save_history: bool = False) -> AnalysisOutcome:
        if mode == "email":
            result = analyze_email_text(input_text)
        elif mode == "url":
            result = analyze_url(input_text)
        else:
            raise ValueError("mode must be 'email' or 'url'")

        entry_id = None
        save_error = None
        if save_history:
            try:
                entry_id = self._history.save(mode, input_text, result)
            except (OSError, sqlite3.Error, UnicodeError) as error:
                save_error = str(error)
        return AnalysisOutcome(
            result=result, saved_entry_id=entry_id, history_save_error=save_error
        )

    def history_entries(self) -> tuple[HistoryEntry, ...]:
        return self._history.list_entries()

    @property
    def history_skipped_count(self) -> int:
        """Number of malformed local history rows skipped by the last read."""
        return self._history.last_skipped_count

    def delete_history_entry(self, entry_id: int) -> bool:
        return self._history.delete(entry_id)

    def clear_history(self) -> int:
        return self._history.clear()

