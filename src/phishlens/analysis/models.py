"""Shared, immutable result models for PhishLens analysis."""

from dataclasses import dataclass
from enum import StrEnum


class RiskLevel(StrEnum):
    """Heuristic risk bands, not a verdict about message safety."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class InputLimitError(ValueError):
    """Raised when input exceeds a documented analysis limit."""


@dataclass(frozen=True, slots=True)
class Finding:
    """An identifiable analysis signal and its score contribution."""

    code: str
    category: str
    description: str
    points: int
    evidence: str | None = None


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    """Analysis output whose score is derived only from listed findings."""

    score: int
    risk_level: RiskLevel
    findings: tuple[Finding, ...]
    analyzed_items: tuple[str, ...] = ()
    disclaimer: str = (
        "This heuristic score is not proof that a message is malicious or safe."
    )

