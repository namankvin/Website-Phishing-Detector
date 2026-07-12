"""ThreatLens FastAPI application and Day 1 scan contract."""

from datetime import UTC, datetime
from time import perf_counter

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.config import settings
from backend.app.schemas import (
    HealthResponse,
    MlResult,
    Reason,
    ScanRequest,
    ScanResponse,
    ScanStatus,
    Verdict,
)

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Explainable website-risk analysis for the ThreatLens extension.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^(chrome-extension://[a-p]{32}|https?://(localhost|127\.0\.0\.1)(:\d+)?)$",
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.get("/health", response_model=HealthResponse, tags=["system"])
async def health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
    )


@app.post("/v1/scan", response_model=ScanResponse, tags=["scanning"])
async def scan(request: ScanRequest) -> ScanResponse:
    """Return a safe Day 1 placeholder until analyzers are implemented."""

    started = perf_counter()
    original_url = str(request.url)
    redirect_chain = [str(url) for url in request.redirect_chain]
    final_url = redirect_chain[-1] if redirect_chain else original_url
    reason = Reason(
        code="ANALYZERS_NOT_CONFIGURED",
        severity="info",
        category="system",
        title="Analysis pipeline is not configured yet",
        description=(
            "ThreatLens received the page metadata, but Day 1 does not assign "
            "risk scores. This site has not been classified as safe."
        ),
    )

    return ScanResponse(
        url=original_url,
        normalized_url=original_url,
        final_url=final_url,
        score=0,
        verdict=Verdict.UNKNOWN,
        malicious=False,
        summary="ThreatLens has not classified this website yet.",
        reasons=[reason],
        signals=request.page_signals.model_dump(),
        score_breakdown={},
        redirect_chain=redirect_chain,
        providers={"google_safe_browsing": {"status": "not_configured"}},
        ml=MlResult(),
        scan_status=ScanStatus.PARTIAL,
        partial_scan=True,
        limitations=["Risk analyzers are added in the Day 2 and Day 3 checkpoints."],
        scan_time_ms=max(0, round((perf_counter() - started) * 1_000)),
        scanned_at=datetime.now(UTC),
    )

