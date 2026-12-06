"""Offline analysis engine; this package performs no network access."""

from phishlens.analysis.email_analysis import analyze_email
from phishlens.analysis.service import analyze_email_text, analyze_url
from phishlens.analysis.url_analysis import analyze_url_value

__all__ = ["analyze_email", "analyze_email_text", "analyze_url", "analyze_url_value"]

