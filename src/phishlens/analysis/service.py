"""Public, stateless API for offline PhishLens analysis."""

from phishlens.analysis.email_analysis import analyze_email
from phishlens.analysis.models import AnalysisResult
from phishlens.analysis.risk_scoring import score_findings
from phishlens.analysis.url_analysis import analyze_url_value


def analyze_url(value: str) -> AnalysisResult:
    """Analyze one URL using local structural checks only."""
    findings = analyze_url_value(value)
    return score_findings(findings, analyzed_items=("url",))


def analyze_email_text(text: str) -> AnalysisResult:
    """Analyze email text using local checks only; no content is saved."""
    findings = analyze_email(text)
    return score_findings(findings, analyzed_items=("email",))

