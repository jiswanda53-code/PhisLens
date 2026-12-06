"""Transparent heuristic scoring; points are rule choices, not probabilities.

The current bands are LOW below 3 points, MEDIUM from 3 through 6, and HIGH at
7 or more. They have not been calibrated against a labeled phishing dataset.
Email rules are substring checks and do not interpret quotation or negation.
"""

from collections.abc import Iterable

from phishlens.analysis.models import AnalysisResult, Finding, RiskLevel


def score_findings(
    findings: Iterable[Finding], *, analyzed_items: Iterable[str] = ()
) -> AnalysisResult:
    """Sum nonnegative finding points and classify the heuristic total."""
    finding_list = tuple(findings)
    if any(finding.points < 0 for finding in finding_list):
        raise ValueError("Finding points must be nonnegative")

    total = sum(finding.points for finding in finding_list)
    level = (
        RiskLevel.LOW
        if total < 3
        else RiskLevel.MEDIUM
        if total < 7
        else RiskLevel.HIGH
    )
    return AnalysisResult(
        score=total,
        risk_level=level,
        findings=finding_list,
        analyzed_items=tuple(analyzed_items),
    )

