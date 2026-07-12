"""Google Safe Browsing v5 real-time URL lookup with bounded caching."""

from collections import OrderedDict
from dataclasses import dataclass, replace
from threading import Lock
from time import monotonic
from typing import Any

import httpx

from backend.app.services.reputation.models import ReputationResult

ENDPOINT = "https://safebrowsing.googleapis.com/v5/urls:search"
DEFAULT_CACHE_SECONDS = 300.0
MAX_CACHE_SECONDS = 86_400.0


@dataclass(frozen=True, slots=True)
class _CacheEntry:
    result: ReputationResult
    expires_at: float


class GoogleSafeBrowsingClient:
    def __init__(
        self,
        api_key: str,
        timeout_seconds: float = 3.0,
        max_cache_entries: int = 1_000,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.api_key = api_key.strip()
        self.timeout_seconds = timeout_seconds
        self.max_cache_entries = max_cache_entries
        self.transport = transport
        self._cache: OrderedDict[str, _CacheEntry] = OrderedDict()
        self._cache_lock = Lock()

    @staticmethod
    def _parse_cache_duration(value: Any) -> float:
        if not isinstance(value, str) or not value.endswith("s"):
            return DEFAULT_CACHE_SECONDS
        try:
            seconds = float(value[:-1])
        except ValueError:
            return DEFAULT_CACHE_SECONDS
        return max(1.0, min(MAX_CACHE_SECONDS, seconds))

    def _get_cached(self, url: str) -> ReputationResult | None:
        now = monotonic()
        with self._cache_lock:
            entry = self._cache.get(url)
            if entry is None:
                return None
            if entry.expires_at <= now:
                del self._cache[url]
                return None
            self._cache.move_to_end(url)
            return replace(entry.result, cache_hit=True)

    def _store(self, url: str, result: ReputationResult, duration: float) -> None:
        with self._cache_lock:
            self._cache[url] = _CacheEntry(result=result, expires_at=monotonic() + duration)
            self._cache.move_to_end(url)
            while len(self._cache) > self.max_cache_entries:
                self._cache.popitem(last=False)

    async def lookup(self, url: str, *, eligible: bool = True) -> ReputationResult:
        if not eligible:
            return ReputationResult(
                provider="google_safe_browsing",
                status="skipped_private_or_local",
            )
        if not self.api_key:
            return ReputationResult(
                provider="google_safe_browsing",
                status="api_key_missing",
            )

        cached = self._get_cached(url)
        if cached is not None:
            return cached

        try:
            async with httpx.AsyncClient(
                transport=self.transport,
                timeout=httpx.Timeout(self.timeout_seconds),
                follow_redirects=False,
            ) as client:
                response = await client.get(
                    ENDPOINT,
                    params=[("key", self.api_key), ("urls", url)],
                    headers={"Accept": "application/json"},
                )
        except httpx.TimeoutException:
            return ReputationResult(
                provider="google_safe_browsing",
                status="timeout",
                error="The provider did not respond before the timeout.",
            )
        except httpx.HTTPError:
            return ReputationResult(
                provider="google_safe_browsing",
                status="provider_error",
                error="The provider request failed.",
            )

        if response.status_code == 429:
            return ReputationResult(
                provider="google_safe_browsing",
                status="rate_limited",
                error="The provider rate limit was reached.",
            )
        if response.status_code in {401, 403}:
            return ReputationResult(
                provider="google_safe_browsing",
                status="api_key_invalid",
                error="The provider rejected the configured API key.",
            )
        if response.is_error:
            return ReputationResult(
                provider="google_safe_browsing",
                status="provider_error",
                error=f"The provider returned HTTP {response.status_code}.",
            )

        try:
            payload = response.json()
            if not isinstance(payload, dict):
                raise ValueError
            threats = payload.get("threats", [])
            if not isinstance(threats, list):
                raise ValueError
            threat_types = sorted(
                {
                    str(threat_type)
                    for threat in threats
                    if isinstance(threat, dict)
                    for threat_type in threat.get("threatTypes", [])
                }
            )
            duration = self._parse_cache_duration(payload.get("cacheDuration"))
        except (ValueError, TypeError):
            return ReputationResult(
                provider="google_safe_browsing",
                status="provider_error",
                error="The provider returned an invalid response.",
            )

        malicious = bool(threats)
        result = ReputationResult(
            provider="google_safe_browsing",
            status="malicious_match" if malicious else "no_match",
            checked=True,
            malicious_match=malicious,
            threat_types=tuple(threat_types),
            cache_duration_seconds=duration,
        )
        self._store(url, result, duration)
        return result
