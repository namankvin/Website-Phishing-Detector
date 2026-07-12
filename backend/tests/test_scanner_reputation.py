import asyncio

from backend.app.schemas import PageSignals, ScanRequest, Verdict
from backend.app.services.reputation.models import ReputationResult
from backend.app.services import scanner


class FakeProvider:
    def __init__(self, result: ReputationResult) -> None:
        self.result = result

    async def lookup(self, _url: str, *, eligible: bool = True) -> ReputationResult:
        assert eligible is True
        return self.result


def test_clean_completed_scan_can_be_safe(monkeypatch) -> None:
    monkeypatch.setattr(
        scanner,
        "google_safe_browsing",
        FakeProvider(
            ReputationResult(
                provider="google_safe_browsing",
                status="no_match",
                checked=True,
            )
        ),
    )
    request = ScanRequest(
        url="https://example.com/",
        page_signals=PageSignals(content_inspected=True),
    )

    result = asyncio.run(scanner.scan_request(request))

    assert result.verdict == Verdict.SAFE
    assert result.partial_scan is False
    assert result.scan_status.value == "completed"


def test_confirmed_match_applies_critical_score_floor(monkeypatch) -> None:
    monkeypatch.setattr(
        scanner,
        "google_safe_browsing",
        FakeProvider(
            ReputationResult(
                provider="google_safe_browsing",
                status="malicious_match",
                checked=True,
                malicious_match=True,
                threat_types=("SOCIAL_ENGINEERING",),
            )
        ),
    )
    request = ScanRequest(
        url="https://bad.example/",
        page_signals=PageSignals(content_inspected=True),
    )

    result = asyncio.run(scanner.scan_request(request))

    assert result.score >= 80
    assert result.verdict == Verdict.CRITICAL
    assert result.malicious is True
    assert result.score_breakdown["reputation"] == 40
    assert result.score_breakdown["confirmed_evidence_floor"] == 40

