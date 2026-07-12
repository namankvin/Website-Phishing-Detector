"""Orchestration layer that turns analyzer evidence into an API response."""

from datetime import UTC, datetime
from time import perf_counter

from backend.app.schemas import MlResult, ScanRequest, ScanResponse, ScanStatus
from backend.app.services.scoring import score_signals
from backend.app.services.url_analyzer import analyze_url


def scan_request(request: ScanRequest) -> ScanResponse:
    started = perf_counter()
    analysis = analyze_url(str(request.url))
    score = score_signals(analysis.signals, analysis_complete=False)

    sanitized_chain = []
    for redirect_url in request.redirect_chain:
        sanitized_chain.append(analyze_url(str(redirect_url)).normalized_url)
    final_url = sanitized_chain[-1] if sanitized_chain else analysis.normalized_url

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
        },
        score_breakdown=score.breakdown,
        redirect_chain=sanitized_chain,
        providers={"google_safe_browsing": {"status": "not_configured"}},
        ml=MlResult(),
        scan_status=ScanStatus.PARTIAL,
        partial_scan=True,
        limitations=[
            "Page-content analysis is added in the Day 3 checkpoint.",
            "Threat-reputation checks are added in the Day 4 checkpoint.",
        ],
        scan_time_ms=max(0, round((perf_counter() - started) * 1_000)),
        scanned_at=datetime.now(UTC),
    )

