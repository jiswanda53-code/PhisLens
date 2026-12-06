import pytest

from phishlens.analysis.email_analysis import (
    MAX_EMAIL_LENGTH,
    analyze_email,
    extract_urls,
)
from phishlens.analysis.models import InputLimitError
from phishlens.analysis.service import analyze_email_text


def test_detects_email_signals_and_embedded_url():
    findings = analyze_email(
        "Act immediately: verify your password at https://192.0.2.10/login"
    )
    codes = {item.code for item in findings}
    assert {"email.urgent_deadline", "email.credential_request", "url.ip_host"} <= codes


def test_extract_urls_trims_common_trailing_punctuation_and_deduplicates():
    assert extract_urls("See https://example.invalid/path. Again https://example.invalid/path!") == (
        "https://example.invalid/path",
    )


def test_unusual_unicode_and_control_characters_do_not_crash():
    findings = analyze_email("Привет\x00\ud800 https://[invalid")
    assert isinstance(findings, tuple)


def test_oversized_embedded_url_is_reported_without_crashing():
    findings = analyze_email("https://example.invalid/" + "a" * 2_100)
    assert "url.too_long" in {finding.code for finding in findings}


def test_extracted_url_count_is_bounded():
    text = " ".join(f"https://host{i}.invalid" for i in range(150))
    assert len(extract_urls(text)) == 100


def test_analysis_reports_when_more_than_100_unique_urls_were_present():
    text = " ".join(f"https://host{i}.invalid" for i in range(101))

    findings = analyze_email(text)

    limit_notice = next(
        item for item in findings if item.code == "email.url_limit_reached"
    )
    assert limit_notice.points == 0
    assert "100-URL analysis limit was reached" in limit_notice.description


def test_analysis_reports_when_exactly_100_unique_urls_reach_the_limit():
    text = " ".join(f"https://host{i}.invalid" for i in range(100))

    findings = analyze_email(text)

    assert "email.url_limit_reached" in {item.code for item in findings}


def test_quoted_phrase_is_reported_as_a_context_free_indicator():
    result = analyze_email_text('The warning quoted: "verify your password".')

    assert "email.credential_request" in {item.code for item in result.findings}


def test_negated_phrase_is_reported_as_a_context_free_indicator():
    result = analyze_email_text("Do not verify your password through email.")

    assert "email.credential_request" in {item.code for item in result.findings}


def test_legitimate_text_without_rule_phrases_has_no_findings():
    result = analyze_email_text("The team meeting starts at ten in the library.")

    assert result.score == 0
    assert result.findings == ()


def test_suspicious_phrases_produce_identifiable_points():
    result = analyze_email_text(
        "Act immediately: enter your password and buy a gift card."
    )

    assert {item.code for item in result.findings} == {
        "email.urgent_deadline",
        "email.credential_request",
        "email.payment_request",
    }
    assert result.score == sum(item.points for item in result.findings) == 7


def test_oversized_email_is_rejected():
    with pytest.raises(InputLimitError):
        analyze_email("x" * (MAX_EMAIL_LENGTH + 1))


def test_non_string_email_is_rejected():
    with pytest.raises(TypeError):
        analyze_email(None)  # type: ignore[arg-type]

