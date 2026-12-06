"""Offline URL parsing and structural checks. URLs are never fetched or opened."""

import re
import unicodedata
from ipaddress import ip_address
from urllib.parse import urlsplit

from phishlens.analysis.models import Finding, InputLimitError

MAX_URL_LENGTH = 2_048
_SCHEME_PREFIX = re.compile(r"^([a-z][a-z0-9+.-]*):", re.IGNORECASE)
_OPAQUE_SCHEMES = {"blob", "data", "file", "javascript", "mailto", "tel"}


def _safe_display(value: str) -> str:
    """Escape non-ASCII and control-like characters for plain-text findings."""
    return value.encode("unicode_escape").decode("ascii")


def analyze_url_value(value: str) -> tuple[Finding, ...]:
    """Return structural URL findings without resolving or contacting the host."""
    if not isinstance(value, str):
        raise TypeError("URL input must be text")
    if len(value) > MAX_URL_LENGTH:
        raise InputLimitError(f"URL exceeds {MAX_URL_LENGTH} characters")
    controls = sorted(
        {
            ord(character)
            for character in value
            if unicodedata.category(character) == "Cc"
        }
    )
    if controls:
        codepoints = ", ".join(f"U+{codepoint:04X}" for codepoint in controls)
        return (
            Finding(
                "url.control_characters",
                "url",
                "URL contains control characters and was not parsed",
                2,
                codepoints,
            ),
        )

    candidate = value.strip()
    if not candidate:
        return ()

    findings: list[Finding] = []
    scheme_match = _SCHEME_PREFIX.match(candidate)
    named_scheme = scheme_match.group(1).lower() if scheme_match else ""
    explicit_scheme = "://" in candidate or named_scheme in (
        _OPAQUE_SCHEMES | {"http", "https"}
    )
    missing_scheme = not explicit_scheme
    parse_value = candidate if explicit_scheme or candidate.startswith("//") else f"//{candidate}"
    try:
        parsed = urlsplit(parse_value)
        hostname = parsed.hostname
        # Accessing .port validates malformed numeric ports.
        port = parsed.port
    except ValueError:
        return (
            Finding(
                "url.malformed",
                "format",
                "URL format is invalid; its risk could not be assessed",
                0,
                _safe_display(candidate[:160]),
            ),
        )

    if missing_scheme:
        findings.append(
            Finding(
                "url.missing_scheme",
                "format",
                "No URL scheme was provided; the host was checked without opening it",
                0,
                _safe_display(candidate[:160]),
            )
        )

    if explicit_scheme and parsed.scheme and parsed.scheme.lower() not in {"http", "https"}:
        findings.append(
            Finding(
                "url.unusual_scheme",
                "url",
                "URL does not use the usual HTTP or HTTPS scheme",
                1,
                parsed.scheme or "(no scheme)",
            )
        )
    if not hostname or any(character.isspace() for character in hostname):
        findings.append(
            Finding(
                "url.missing_host",
                "format",
                "URL has no valid hostname; its risk could not be assessed",
                0,
                _safe_display(candidate[:160]),
            )
        )
        return tuple(findings)

    safe_hostname = _safe_display(hostname)
    if parsed.username is not None or parsed.password is not None:
        findings.append(
            Finding(
                "url.userinfo",
                "url",
                "URL contains user information before the hostname",
                3,
                safe_hostname,
            )
        )

    try:
        ip_address(hostname.strip("[]"))
    except ValueError:
        pass
    else:
        findings.append(
            Finding(
                "url.ip_host",
                "url",
                "URL uses a numeric IP address as its host",
                2,
                safe_hostname,
            )
        )

    if "xn--" in hostname.lower():
        findings.append(
            Finding(
                "url.punycode",
                "url",
                "Hostname contains a punycode label that may disguise its appearance",
                2,
                safe_hostname,
            )
        )

    if any(ord(character) > 127 for character in hostname):
        escaped_hostname = safe_hostname
        try:
            idna_hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError:
            idna_hostname = "unavailable"
        findings.append(
            Finding(
                "url.unicode_hostname",
                "information",
                "Hostname contains Unicode; compare its escaped and IDNA forms",
                0,
                f"Escaped: {escaped_hostname}; IDNA: {idna_hostname}",
            )
        )

    if hostname.count(".") >= 4:
        findings.append(
            Finding(
                "url.many_subdomains",
                "url",
                "Hostname contains many subdomain labels",
                1,
                safe_hostname,
            )
        )

    if port is not None and port not in {80, 443}:
        findings.append(
            Finding(
                "url.unusual_port",
                "url",
                "URL uses a nonstandard web port",
                1,
                str(port),
            )
        )
    return tuple(findings)

