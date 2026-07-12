"""ThreatLens FastAPI application."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.config import settings
from backend.app.security.request_size import RequestSizeLimitMiddleware
from backend.app.schemas import (
    HealthResponse,
    ScanRequest,
    ScanResponse,
)
from backend.app.services.scanner import scan_request

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Explainable website-risk analysis for the ThreatLens extension.",
)

app.add_middleware(RequestSizeLimitMiddleware, max_bytes=65_536)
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
    return await scan_request(request)
