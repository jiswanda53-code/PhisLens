"""Offline checks for suspicious email text and embedded URLs."""

import re

from phishlens.analysis.models import Finding, InputLimitError
from phishlens.analysis.url_analysis import MAX_URL_LENGTH, analyze_url_value

MAX_EMAIL_LENGTH = 100_000
MAX_EXTRACTED_URLS = 100
_URL_PATTERN = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+")
_TRAILING_PUNCTUATION = ".,;:!?)]}"


def _extract_urls(text: str, limit: int) -> tuple[str, ...]:
    urls: list[str] = []
    seen: set[str] = set()
    for match in _URL_PATTERN.finditer(text):
        url = match.group(0).rstrip(_TRAILING_PUNCTUATION)
        if url.startswith("www."):
            url = "http://" + url
        if url and url not in seen:
            urls.append(url[: MAX_URL_LENGTH + 1])
            seen.add(url)
        if len(urls) >= limit:
            break
    return tuple(urls)


def extract_urls(text: str) -> tuple[str, ...]:
    """Extract at most 100 unique URL-like strings without opening them."""
    return _extract_urls(text, MAX_EXTRACTED_URLS)


def analyze_email(text: str) -> tuple[Finding, ...]:
    """Return local-language and embedded-URL findings for email text."""
    if not isinstance(text, str):
        raise TypeError("Email input must be text")
    if len(text) > MAX_EMAIL_LENGTH:
        raise InputLimitError(f"Email input exceeds {MAX_EMAIL_LENGTH} characters")

    lowered = text.casefold()
    findings: list[Finding] = []
    rules = (
        (
            "email.urgent_deadline",
            ("act immediately", "within 24 hours", "account will be suspended"),
            "Email uses urgent deadline or account-threat wording",
            2,
        ),
        (
            "email.credential_request",
            ("verify your password", "confirm your password", "enter your password"),
            "Email asks the reader to provide a password",
            3,
        ),
        (
            "email.payment_request",
            ("gift card", "wire transfer", "buy cryptocurrency"),
            "Email requests an unusual payment method",
            2,
        ),
    )
    for code, phrases, description, points in rules:
        matched = next((phrase for phrase in phrases if phrase in lowered), None)
        if matched is not None:
            findings.append(Finding(code, "email", description, points, matched))

    extracted_urls = _extract_urls(text, MAX_EXTRACTED_URLS + 1)
    limit_reached = len(extracted_urls) >= MAX_EXTRACTED_URLS
    for url in extracted_urls[:MAX_EXTRACTED_URLS]:
        if len(url) > MAX_URL_LENGTH:
            findings.append(
                Finding(
                    "url.too_long",
                    "url",
                    f"Embedded URL exceeds the {MAX_URL_LENGTH}-character analysis limit",
                    1,
                    url[:160].encode("unicode_escape").decode("ascii"),
                )
            )
            continue
        findings.extend(analyze_url_value(url))
    if limit_reached:
        findings.append(
            Finding(
                "email.url_limit_reached",
                "coverage",
                "The 100-URL analysis limit was reached; any further URLs are not checked",
                0,
                "URL analysis limit: 100",
            )
        )
    return tuple(findings)

