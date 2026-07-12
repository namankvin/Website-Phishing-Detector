"""Orchestration layer that turns analyzer evidence into an API response."""

from datetime import UTC, datetime
from time import perf_counter

from backend.app.schemas import MlResult, ScanRequest, ScanResponse, ScanStatus
from backend.app.config import settings
from backend.app.services.page_analyzer import analyze_page
from backend.app.services.redirect_analyzer import analyze_redirects
from backend.app.services.reputation.google_safe_browsing import (
    GoogleSafeBrowsingClient,
)
from backend.app.services.reputation.models import ReputationResult
from backend.app.services.scoring import score_signals
from backend.app.services.signals import DetectedSignal
from backend.app.services.url_analyzer import analyze_url

google_safe_browsing = GoogleSafeBrowsingClient(
    api_key=settings.google_safe_browsing_api_key,
    timeout_seconds=settings.provider_timeout_seconds,
)


def _reputation_signals(result: ReputationResult) -> tuple[DetectedSignal, ...]:
    if not result.malicious_match:
        return ()
    return (
        DetectedSignal(
            code="GOOGLE_SAFE_BROWSING_MATCH",
            category="reputation",
            severity="critical",
            points=40,
            score_floor=80,
            title="Google Safe Browsing identified this URL as unsafe",
            description=(
                "The URL matched Google's current lists of malware, social "
                "engineering, or unwanted software threats."
            ),
            evidence={"threat_types": list(result.threat_types)},
        ),
    )


async def scan_request(request: ScanRequest) -> ScanResponse:
    started = perf_counter()
    analysis = analyze_url(str(request.url))
    page_signals = analyze_page(analysis.normalized_url, request.page_signals)

    sanitized_chain: list[str] = []
    for redirect_url in request.redirect_chain:
        normalized = analyze_url(str(redirect_url)).normalized_url
        if not sanitized_chain or sanitized_chain[-1] != normalized:
            sanitized_chain.append(normalized)
    if sanitized_chain and sanitized_chain[-1] != analysis.normalized_url:
        sanitized_chain.append(analysis.normalized_url)

    redirect_signals = analyze_redirects(sanitized_chain)
    reputation = await google_safe_browsing.lookup(
        analysis.normalized_url,
        eligible=analysis.provider_eligible,
    )
    reputation_signals = _reputation_signals(reputation)
    provider_complete = reputation.status in {"no_match", "malicious_match"}
    analysis_complete = provider_complete and request.page_signals.content_inspected
    score = score_signals(
        (
            *analysis.signals,
            *page_signals,
            *redirect_signals,
            *reputation_signals,
        ),
        analysis_complete=analysis_complete,
    )

    final_url = sanitized_chain[-1] if sanitized_chain else analysis.normalized_url
    limitations: list[str] = []
    if not provider_complete:
        limitations.append(
            f"Google Safe Browsing was unavailable: {reputation.status}."
        )
    if not request.page_signals.content_inspected:
        limitations.append("Page content was unavailable to the extension.")
    partial_scan = bool(limitations)

    return ScanResponse(
        # Do not echo embedded credentials or sensitive query values.
        url=analysis.normalized_url,
        normalized_url=analysis.normalized_url,
        final_url=final_url,
        score=score.score,
        verdict=score.verdict,
        malicious=score.malicious,
        summary=score.summary,
        reasons=list(score.reasons),
        signals={
            "url_domain": {
                "features": analysis.features,
                "detected": score.signal_codes.get("url_domain", []),
                "provider_eligible": analysis.provider_eligible,
            },
            "page": request.page_signals.model_dump(),
            "forms_content": score.signal_codes.get("forms_content", []),
            "scripts_downloads": score.signal_codes.get("scripts_downloads", []),
            "redirects": score.signal_codes.get("redirects", []),
            "reputation": score.signal_codes.get("reputation", []),
        },
        score_breakdown=score.breakdown,
        redirect_chain=sanitized_chain,
        providers={"google_safe_browsing": reputation.to_dict()},
        ml=MlResult(),
        scan_status=ScanStatus.PARTIAL if partial_scan else ScanStatus.COMPLETED,
        partial_scan=partial_scan,
        limitations=limitations,
        scan_time_ms=max(0, round((perf_counter() - started) * 1_000)),
        scanned_at=datetime.now(UTC),
    )
