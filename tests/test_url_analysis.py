import pytest

from phishlens.analysis.models import InputLimitError
from phishlens.analysis.service import analyze_url
from phishlens.analysis.url_analysis import MAX_URL_LENGTH, analyze_url_value


def test_flags_userinfo_without_network_access():
    findings = analyze_url_value("https://trusted.example@attacker.invalid/login")
    assert "url.userinfo" in {finding.code for finding in findings}


@pytest.mark.parametrize(
    "value",
    ["http://192.0.2.10/login", "https://xn--pple-43d.example", "https://a.b.c.d.e/"],
)
def test_flags_structural_url_indicators(value):
    assert analyze_url_value(value)


@pytest.mark.parametrize("value", ["http://[::1", "http://host.invalid:bad/", "http://"])
def test_malformed_urls_return_findings_instead_of_crashing(value):
    findings = analyze_url_value(value)
    assert findings
    assert all(finding.points >= 0 for finding in findings)


def test_unusual_scheme_and_missing_host_are_reported():
    codes = {item.code for item in analyze_url_value("javascript:alert(1)")}
    assert "url.unusual_scheme" in codes
    assert "url.missing_host" in codes


def test_oversized_url_is_rejected():
    with pytest.raises(InputLimitError):
        analyze_url_value("https://example.invalid/" + "x" * MAX_URL_LENGTH)


def test_oversized_raw_url_is_rejected_before_whitespace_is_trimmed():
    with pytest.raises(InputLimitError):
        analyze_url_value(" " * (MAX_URL_LENGTH + 1))


def test_control_characters_are_reported_without_parsing():
    findings = analyze_url_value("https://exa\nmple.invalid/path")

    assert len(findings) == 1
    assert findings[0].code == "url.control_characters"
    assert findings[0].evidence == "U+000A"


def test_unicode_hostname_shows_safe_idna_form_without_adding_risk_points():
    result = analyze_url("https://bücher.example/path")

    finding = next(item for item in result.findings if item.code == "url.unicode_hostname")
    assert "xn--bcher-kva.example" in finding.evidence
    assert finding.points == 0
    assert result.score == 0


def test_bare_hostname_is_a_format_note_not_a_phishing_risk():
    result = analyze_url("example.com")

    assert result.score == 0
    assert "url.missing_scheme" in {item.code for item in result.findings}
    assert all(item.points == 0 for item in result.findings)


def test_bare_hostname_with_port_is_parsed_consistently():
    result = analyze_url("example.com:8080/login")

    assert "url.missing_scheme" in {item.code for item in result.findings}
    assert "url.unusual_port" in {item.code for item in result.findings}
    assert result.score == 1


def test_invalid_url_format_does_not_add_phishing_risk_points():
    result = analyze_url("http://[::1")

    assert result.score == 0
    assert result.findings[0].category == "format"
    assert result.findings[0].points == 0


def test_non_string_url_is_rejected():
    with pytest.raises(TypeError):
        analyze_url_value(None)  # type: ignore[arg-type]

