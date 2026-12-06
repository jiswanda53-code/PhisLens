import sqlite3

import pytest

from phishlens.controller import PhishLensController
from phishlens.storage.history import HistoryRepository


def test_analysis_does_not_save_unless_user_opts_in(tmp_path):
    repository = HistoryRepository(tmp_path / "history.sqlite3")
    controller = PhishLensController(repository)

    outcome = controller.analyze("email", "ordinary message")

    assert outcome.saved_entry_id is None
    assert controller.history_entries() == ()
    assert not repository.database_path.exists()


def test_opted_in_analysis_is_available_in_local_history(tmp_path):
    controller = PhishLensController(HistoryRepository(tmp_path / "history.sqlite3"))

    outcome = controller.analyze("url", "https://user@example.invalid/path", save_history=True)

    assert outcome.saved_entry_id is not None
    entry = controller.history_entries()[0]
    assert entry.input_text == "https://user@example.invalid/path"
    assert entry.result == outcome.result


def test_controller_rejects_unknown_analysis_mode(tmp_path):
    controller = PhishLensController(HistoryRepository(tmp_path / "history.sqlite3"))

    with pytest.raises(ValueError, match="mode"):
        controller.analyze("attachment", "payload")


def test_analysis_result_is_returned_when_opted_in_history_save_fails():
    class FailingHistory:
        def save(self, _mode, _input_text, _result):
            raise sqlite3.OperationalError("database is unavailable")

    controller = PhishLensController(FailingHistory())

    outcome = controller.analyze("email", "ordinary message", save_history=True)

    assert outcome.result.score == 0
    assert outcome.saved_entry_id is None
    assert outcome.history_save_error == "database is unavailable"

