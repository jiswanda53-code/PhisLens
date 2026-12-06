from phishlens.analysis.models import RiskLevel
from phishlens.analysis.service import analyze_email_text, analyze_url


def test_service_returns_scored_url_analysis():
    result = analyze_url("https://user@site.invalid:8080/path")
    assert result.score == sum(finding.points for finding in result.findings)
    assert result.risk_level is RiskLevel.MEDIUM
    assert result.analyzed_items == ("url",)


def test_service_returns_scored_email_analysis():
    result = analyze_email_text("Please buy a gift card immediately")
    assert result.score == sum(finding.points for finding in result.findings)
    assert result.findings
    assert result.analyzed_items == ("email",)

