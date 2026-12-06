import sqlite3

import pytest

from phishlens.analysis.models import InputLimitError
from phishlens.analysis.service import analyze_email_text
from phishlens.storage.history import HistoryRepository


def test_history_is_not_created_until_first_save(tmp_path):
    path = tmp_path / "history.sqlite3"
    repository = HistoryRepository(path)

    assert repository.list_entries() == ()
    assert not path.exists()


def test_save_and_reload_analysis_round_trip(tmp_path):
    repository = HistoryRepository(tmp_path / "data" / "history.sqlite3")
    text = "Please verify your password at https://example.invalid"
    result = analyze_email_text(text)

    entry_id = repository.save("email", text, result)
    (entry,) = repository.list_entries()

    assert entry.id == entry_id
    assert entry.mode == "email"
    assert entry.input_text == text
    assert entry.result.score == result.score
    assert entry.result.findings == result.findings


def test_sql_like_input_is_stored_as_text(tmp_path):
    repository = HistoryRepository(tmp_path / "history.sqlite3")
    text = "'); DROP TABLE analysis_history; --"

    repository.save("email", text, analyze_email_text(text))

    assert repository.list_entries()[0].input_text == text
    with sqlite3.connect(repository.database_path) as connection:
        assert connection.execute("SELECT count(*) FROM analysis_history").fetchone()[0] == 1


def test_delete_and_clear_history(tmp_path):
    repository = HistoryRepository(tmp_path / "history.sqlite3")
    result = analyze_email_text("ordinary message")
    first_id = repository.save("email", "ordinary message", result)
    repository.save("email", "another message", result)

    assert repository.delete(first_id)
    assert len(repository.list_entries()) == 1
    assert repository.clear() == 1
    assert repository.list_entries() == ()


def test_save_rejects_invalid_mode_and_oversized_input(tmp_path):
    repository = HistoryRepository(tmp_path / "history.sqlite3")
    result = analyze_email_text("message")

    with pytest.raises(ValueError):
        repository.save("attachment", "message", result)
    with pytest.raises(InputLimitError):
        repository.save("url", "x" * 2_049, result)


def test_malformed_history_record_is_skipped_without_hiding_valid_records(tmp_path):
    repository = HistoryRepository(tmp_path / "history.sqlite3")
    result = analyze_email_text("ordinary message")
    repository.save("email", "ordinary message", result)
    connection = sqlite3.connect(repository.database_path)
    try:
        connection.execute(
            """INSERT INTO analysis_history
               (created_at, mode, input_text, score, risk_level, findings_json)
               VALUES (?, ?, ?, ?, ?, ?)""",
            ("2026-01-01T00:00:00+00:00", "email", "bad row", 0, "low", "{}"),
        )
        connection.commit()
    finally:
        connection.close()

    entries = repository.list_entries()

    assert len(entries) == 1
    assert entries[0].input_text == "ordinary message"
    assert repository.last_skipped_count == 1


def test_database_connection_closes_if_schema_setup_fails(tmp_path, monkeypatch):
    class TrackedConnection:
        row_factory = None

        def __init__(self):
            self.closed = False

        def execute(self, *_args, **_kwargs):
            raise sqlite3.OperationalError("schema setup failed")

        def close(self):
            self.closed = True

    tracked = TrackedConnection()
    monkeypatch.setattr(sqlite3, "connect", lambda *_args, **_kwargs: tracked)
    repository = HistoryRepository(tmp_path / "history.sqlite3")

    with pytest.raises(sqlite3.OperationalError, match="schema setup failed"):
        repository._connect()

    assert tracked.closed

