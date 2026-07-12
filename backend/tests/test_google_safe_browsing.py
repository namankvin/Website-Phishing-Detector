import asyncio

import httpx

from backend.app.services.reputation.google_safe_browsing import (
    GoogleSafeBrowsingClient,
)


def run_lookup(client: GoogleSafeBrowsingClient, url: str = "https://example.com"):
    return asyncio.run(client.lookup(url))


def test_missing_key_is_explicit() -> None:
    result = run_lookup(GoogleSafeBrowsingClient(api_key=""))

    assert result.status == "api_key_missing"
    assert result.checked is False


def test_private_url_is_skipped_before_key_check() -> None:
    result = asyncio.run(
        GoogleSafeBrowsingClient(api_key="key").lookup(
            "http://127.0.0.1", eligible=False
        )
    )

    assert result.status == "skipped_private_or_local"


def test_clean_result_is_checked_and_cached() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        assert request.url.params["key"] == "test-key"
        assert request.url.params["urls"] == "https://example.com"
        return httpx.Response(200, json={"threats": [], "cacheDuration": "120s"})

    client = GoogleSafeBrowsingClient(
        api_key="test-key",
        transport=httpx.MockTransport(handler),
    )
    first = run_lookup(client)
    second = run_lookup(client)

    assert first.status == "no_match"
    assert first.checked is True
    assert first.cache_hit is False
    assert second.cache_hit is True
    assert calls == 1


def test_malicious_match_preserves_threat_types() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "threats": [
                    {
                        "url": "https://bad.example",
                        "threatTypes": ["SOCIAL_ENGINEERING", "MALWARE"],
                    }
                ],
                "cacheDuration": "60.5s",
            },
        )

    result = run_lookup(
        GoogleSafeBrowsingClient(
            api_key="test-key",
            transport=httpx.MockTransport(handler),
        ),
        "https://bad.example",
    )

    assert result.status == "malicious_match"
    assert result.malicious_match is True
    assert result.threat_types == ("MALWARE", "SOCIAL_ENGINEERING")
    assert result.cache_duration_seconds == 60.5


def test_rate_limit_and_invalid_key_have_distinct_states() -> None:
    rate_client = GoogleSafeBrowsingClient(
        api_key="key",
        transport=httpx.MockTransport(lambda _request: httpx.Response(429)),
    )
    key_client = GoogleSafeBrowsingClient(
        api_key="key",
        transport=httpx.MockTransport(lambda _request: httpx.Response(403)),
    )

    assert run_lookup(rate_client).status == "rate_limited"
    assert run_lookup(key_client).status == "api_key_invalid"


def test_timeout_does_not_escape_provider_boundary() -> None:
    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("late", request=request)

    result = run_lookup(
        GoogleSafeBrowsingClient(
            api_key="key",
            transport=httpx.MockTransport(timeout),
        )
    )

    assert result.status == "timeout"
    assert result.error


def test_malformed_provider_response_is_handled() -> None:
    client = GoogleSafeBrowsingClient(
        api_key="key",
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(200, json={"threats": "invalid"})
        ),
    )

    assert run_lookup(client).status == "provider_error"


def test_cache_duration_is_bounded_to_twenty_four_hours() -> None:
    client = GoogleSafeBrowsingClient(api_key="key")

    assert client._parse_cache_duration("999999s") == 86_400.0
    assert client._parse_cache_duration("invalid") == 300.0

