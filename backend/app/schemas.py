"""Validated request and response models for the public scan contract."""

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, HttpUrl


class Verdict(StrEnum):
    SAFE = "safe"
    LOW_RISK = "low_risk"
    SUSPICIOUS = "suspicious"
    DANGEROUS = "dangerous"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


class ScanStatus(StrEnum):
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    UNSUPPORTED = "unsupported"


class PageSignals(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title_present: bool = False
    form_count: int = Field(default=0, ge=0, le=1_000)
    password_field_count: int = Field(default=0, ge=0, le=1_000)
    iframe_count: int = Field(default=0, ge=0, le=1_000)
    script_count: int = Field(default=0, ge=0, le=10_000)
    download_link_count: int = Field(default=0, ge=0, le=10_000)


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: HttpUrl
    redirect_chain: list[HttpUrl] = Field(default_factory=list, max_length=10)
    page_signals: PageSignals = Field(default_factory=PageSignals)


class Reason(BaseModel):
    code: str
    severity: str
    category: str
    title: str
    description: str
    score_contribution: int = 0
    evidence: dict[str, Any] = Field(default_factory=dict)


class MlResult(BaseModel):
    available: bool = False
    reason: str = "No validated model configured"


class ScanResponse(BaseModel):
    url: str
    normalized_url: str
    final_url: str
    score: int = Field(ge=0, le=100)
    verdict: Verdict
    malicious: bool
    summary: str
    reasons: list[Reason]
    signals: dict[str, Any]
    score_breakdown: dict[str, int]
    redirect_chain: list[str]
    providers: dict[str, Any]
    ml: MlResult
    scan_status: ScanStatus
    partial_scan: bool
    limitations: list[str]
    scan_time_ms: int = Field(ge=0)
    scanned_at: datetime


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    environment: str

