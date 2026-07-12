"""Deterministic, category-capped risk scoring for analyzer signals."""

from dataclasses import dataclass
from typing import Iterable

from backend.app.schemas import Reason, Verdict
from backend.app.services.signals import DetectedSignal

CATEGORY_CAPS = {
    "reputation": 40,
    "url_domain": 20,
    "forms_content": 20,
    "redirects": 10,
    "scripts_downloads": 10,
}
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass(frozen=True, slots=True)
class ScoreResult:
    score: int
    verdict: Verdict
    malicious: bool
    summary: str
    reasons: tuple[Reason, ...]
    breakdown: dict[str, int]
    signal_codes: dict[str, list[str]]


def verdict_for_score(score: int, *, analysis_complete: bool) -> Verdict:
    bounded_score = max(0, min(100, score))
    if bounded_score >= 80:
        return Verdict.CRITICAL
    if bounded_score >= 60:
        return Verdict.DANGEROUS
    if bounded_score >= 40:
        return Verdict.SUSPICIOUS
    if bounded_score >= 20:
        return Verdict.LOW_RISK
    if not analysis_complete and bounded_score == 0:
        return Verdict.UNKNOWN
    return Verdict.SAFE


def _summary(verdict: Verdict, reasons: tuple[Reason, ...]) -> str:
    if verdict == Verdict.UNKNOWN:
        return "No URL warning was found, but the full website scan is not available yet."
    if not reasons:
        return "ThreatLens did not detect risk signals in the completed scan."

    lead = reasons[0].title
    if verdict == Verdict.LOW_RISK:
        return f"ThreatLens found URL details worth checking: {lead}."
    if verdict == Verdict.SUSPICIOUS:
        return f"ThreatLens found several suspicious signals, including: {lead}."
    if verdict in {Verdict.DANGEROUS, Verdict.CRITICAL}:
        return f"ThreatLens detected strong evidence of danger, including: {lead}."
    return "ThreatLens did not detect meaningful risk signals."


def score_signals(
    signals: Iterable[DetectedSignal], *, analysis_complete: bool = False
) -> ScoreResult:
    """Deduplicate evidence, apply category caps, and derive a verdict."""

    strongest_by_code: dict[tuple[str, str], DetectedSignal] = {}
    for signal in signals:
        key = (signal.category, signal.code)
        current = strongest_by_code.get(key)
        if current is None or signal.points > current.points:
            strongest_by_code[key] = signal

    ordered = sorted(
        strongest_by_code.values(),
        key=lambda signal: (signal.points, SEVERITY_ORDER.get(signal.severity, 0)),
        reverse=True,
    )

    breakdown = {category: 0 for category in CATEGORY_CAPS}
    reasons: list[Reason] = []
    signal_codes: dict[str, list[str]] = {category: [] for category in CATEGORY_CAPS}

    for signal in ordered:
        cap = CATEGORY_CAPS.get(signal.category, 0)
        current = breakdown.get(signal.category, 0)
        contribution = max(0, min(signal.points, cap - current))
        breakdown[signal.category] = current + contribution
        signal_codes.setdefault(signal.category, []).append(signal.code)
        reasons.append(
            Reason(
                code=signal.code,
                severity=signal.severity,
                category=signal.category,
                title=signal.title,
                description=signal.description,
                score_contribution=contribution,
                evidence=signal.evidence,
            )
        )

    score = max(0, min(100, sum(breakdown.values())))
    score_floor = max((signal.score_floor for signal in ordered), default=0)
    if score_floor > score:
        breakdown["confirmed_evidence_floor"] = score_floor - score
        score = min(100, score_floor)
    verdict = verdict_for_score(score, analysis_complete=analysis_complete)
    reason_tuple = tuple(reasons)
    return ScoreResult(
        score=score,
        verdict=verdict,
        malicious=verdict in {Verdict.DANGEROUS, Verdict.CRITICAL},
        summary=_summary(verdict, reason_tuple),
        reasons=reason_tuple,
        breakdown=breakdown,
        signal_codes={
            category: codes for category, codes in signal_codes.items() if codes
        },
    )
