"""Opt-in local SQLite history for completed PhishLens analyses."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from phishlens.analysis.email_analysis import MAX_EMAIL_LENGTH
from phishlens.analysis.models import AnalysisResult, Finding, InputLimitError, RiskLevel
from phishlens.analysis.url_analysis import MAX_URL_LENGTH

MAX_HISTORY_ENTRIES = 500
_VALID_MODES = {"email", "url"}


@dataclass(frozen=True, slots=True)
class HistoryEntry:
    """One locally stored analysis, including the input chosen for saving."""

    id: int
    created_at: str
    mode: str
    input_text: str
    result: AnalysisResult


def default_database_path() -> Path:
    """Return a per-user application-data path without creating it."""
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    elif os.sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "PhishLens" / "history.sqlite3"


class HistoryRepository:
    """SQLite repository that creates its database only when history is used."""

    def __init__(self, database_path: Path | str | None = None) -> None:
        self.database_path = Path(database_path) if database_path else default_database_path()
        self.last_skipped_count = 0

    def _connect(self) -> sqlite3.Connection:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.database_path, timeout=5)
        try:
            connection.row_factory = sqlite3.Row
            connection.execute(
                """CREATE TABLE IF NOT EXISTS analysis_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    mode TEXT NOT NULL CHECK (mode IN ('email', 'url')),
                    input_text TEXT NOT NULL,
                    score INTEGER NOT NULL CHECK (score >= 0),
                    risk_level TEXT NOT NULL,
                    findings_json TEXT NOT NULL
                )"""
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_history_created_at "
                "ON analysis_history(created_at DESC)"
            )
        except Exception:
            connection.close()
            raise
        return connection

    def save(self, mode: str, input_text: str, result: AnalysisResult) -> int:
        """Persist one opted-in analysis and return its row ID."""
        if mode not in _VALID_MODES:
            raise ValueError("mode must be 'email' or 'url'")
        if not isinstance(input_text, str):
            raise TypeError("history input must be text")
        max_length = MAX_EMAIL_LENGTH if mode == "email" else MAX_URL_LENGTH
        if len(input_text) > max_length:
            raise InputLimitError(f"History input exceeds {max_length} characters")

        findings_json = json.dumps(
            [
                {
                    "code": finding.code,
                    "category": finding.category,
                    "description": finding.description,
                    "points": finding.points,
                    "evidence": finding.evidence,
                }
                for finding in result.findings
            ],
            ensure_ascii=True,
        )
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute(
                """INSERT INTO analysis_history
                   (created_at, mode, input_text, score, risk_level, findings_json)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    datetime.now(UTC).isoformat(timespec="seconds"),
                    mode,
                    input_text,
                    result.score,
                    result.risk_level.value,
                    findings_json,
                ),
            )
            connection.execute(
                """DELETE FROM analysis_history
                   WHERE id NOT IN (
                       SELECT id FROM analysis_history
                       ORDER BY created_at DESC, id DESC LIMIT ?
                   )""",
                (MAX_HISTORY_ENTRIES,),
            )
            return int(cursor.lastrowid)

    def list_entries(self, limit: int = MAX_HISTORY_ENTRIES) -> tuple[HistoryEntry, ...]:
        """Return the newest saved analyses, without creating an empty database."""
        if not 1 <= limit <= MAX_HISTORY_ENTRIES:
            raise ValueError(f"limit must be between 1 and {MAX_HISTORY_ENTRIES}")
        if not self.database_path.exists():
            self.last_skipped_count = 0
            return ()
        with closing(self._connect()) as connection, connection:
            rows = connection.execute(
                """SELECT id, created_at, mode, input_text, score, risk_level, findings_json
                   FROM analysis_history ORDER BY created_at DESC, id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        entries: list[HistoryEntry] = []
        self.last_skipped_count = 0
        for row in rows:
            try:
                entries.append(self._entry_from_row(row))
            except (IndexError, KeyError, TypeError, ValueError):
                self.last_skipped_count += 1
        return tuple(entries)

    def delete(self, entry_id: int) -> bool:
        """Delete a single saved analysis and report whether it existed."""
        if not self.database_path.exists():
            return False
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute(
                "DELETE FROM analysis_history WHERE id = ?", (entry_id,)
            )
            return cursor.rowcount > 0

    def clear(self) -> int:
        """Delete all saved analyses and return the number removed."""
        if not self.database_path.exists():
            return 0
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute("DELETE FROM analysis_history")
            return cursor.rowcount

    @staticmethod
    def _entry_from_row(row: sqlite3.Row) -> HistoryEntry:
        entry_id = row["id"]
        created_at = row["created_at"]
        mode = row["mode"]
        input_text = row["input_text"]
        score = row["score"]
        if not isinstance(entry_id, int) or entry_id < 1:
            raise ValueError("Invalid history entry ID")
        if not isinstance(created_at, str) or not created_at:
            raise ValueError("Invalid history timestamp")
        if mode not in _VALID_MODES:
            raise ValueError("Invalid history mode")
        if not isinstance(input_text, str):
            raise ValueError("Invalid history input")
        max_length = MAX_EMAIL_LENGTH if mode == "email" else MAX_URL_LENGTH
        if len(input_text) > max_length:
            raise ValueError("History input exceeds its mode limit")
        if not isinstance(score, int) or score < 0:
            raise ValueError("Invalid history score")

        stored_findings = json.loads(row["findings_json"])
        if not isinstance(stored_findings, list):
            raise ValueError("History findings must be a list")
        findings = tuple(
            _validated_finding(item) for item in stored_findings
        )
        if sum(finding.points for finding in findings) != score:
            raise ValueError("Stored score does not match stored findings")
        risk_level = RiskLevel(row["risk_level"])
        expected_level = (
            RiskLevel.LOW
            if score < 3
            else RiskLevel.MEDIUM
            if score < 7
            else RiskLevel.HIGH
        )
        if risk_level is not expected_level:
            raise ValueError("Stored risk level does not match stored score")
        result = AnalysisResult(
            score=score,
            risk_level=risk_level,
            findings=findings,
            analyzed_items=(mode,),
        )
        return HistoryEntry(
            id=entry_id,
            created_at=created_at,
            mode=mode,
            input_text=input_text,
            result=result,
        )


def _validated_finding(item: object) -> Finding:
    """Validate one JSON finding before exposing it to the UI."""
    if not isinstance(item, dict):
        raise ValueError("History finding must be an object")
    code = item.get("code")
    category = item.get("category")
    description = item.get("description")
    points = item.get("points")
    evidence = item.get("evidence")
    if not all(isinstance(value, str) for value in (code, category, description)):
        raise ValueError("History finding text fields are invalid")
    if not isinstance(points, int) or isinstance(points, bool) or points < 0:
        raise ValueError("History finding points are invalid")
    if evidence is not None and not isinstance(evidence, str):
        raise ValueError("History finding evidence is invalid")
    return Finding(code, category, description, points, evidence)

