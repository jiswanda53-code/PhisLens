import pytest

from phishlens.analysis.models import Finding, RiskLevel
from phishlens.analysis.risk_scoring import score_findings


def test_every_score_point_is_traceable_to_a_finding():
    findings = (
        Finding("url.userinfo", "url", "User information present", 3),
        Finding("email.urgent", "email", "Urgent language", 2),
    )
    result = score_findings(findings)
    assert result.score == sum(item.points for item in result.findings) == 5
    assert result.risk_level is RiskLevel.MEDIUM


@pytest.mark.parametrize(
    ("points", "expected"),
    [(0, RiskLevel.LOW), (2, RiskLevel.LOW), (3, RiskLevel.MEDIUM), (6, RiskLevel.MEDIUM), (7, RiskLevel.HIGH)],
)
def test_risk_band_boundaries(points, expected):
    finding = Finding("test.signal", "test", "Test signal", points)
    assert score_findings((finding,)).risk_level is expected


def test_negative_points_are_rejected():
    finding = Finding("test.invalid", "test", "Invalid", -1)
    with pytest.raises(ValueError):
        score_findings((finding,))


def test_empty_findings_have_zero_score():
    result = score_findings(())
    assert result.score == 0
    assert result.findings == ()
    assert "not proof" in result.disclaimer

