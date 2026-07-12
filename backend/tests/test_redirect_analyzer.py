from backend.app.services.redirect_analyzer import analyze_redirects
from backend.app.services.scoring import score_signals


def codes(urls: list[str]) -> set[str]:
    return {signal.code for signal in analyze_redirects(urls)}


def test_single_navigation_has_no_redirect_evidence() -> None:
    assert analyze_redirects(["https://example.com/"]) == ()


def test_cross_domain_redirect_is_detected() -> None:
    assert "CROSS_DOMAIN_REDIRECT" in codes(
        ["https://short.example/a", "https://destination.example/login"]
    )


def test_https_downgrade_reaches_redirect_category_cap() -> None:
    result = score_signals(
        analyze_redirects(["https://example.com/", "http://example.com/login"])
    )

    assert result.breakdown["redirects"] == 10
    assert "HTTPS_DOWNGRADE_REDIRECT" in {reason.code for reason in result.reasons}


def test_redirect_to_ip_and_punycode_are_explainable() -> None:
    assert "REDIRECT_TO_IP_HOST" in codes(
        ["https://example.com/", "http://203.0.113.10/login"]
    )
    assert "REDIRECT_TO_PUNYCODE_HOST" in codes(
        ["https://example.com/", "https://xn--pple-43d.com/"]
    )


def test_long_chain_is_flagged() -> None:
    assert "EXCESSIVE_REDIRECTS" in codes(
        [
            "https://one.example/",
            "https://two.example/",
            "https://three.example/",
            "https://four.example/",
            "https://five.example/",
        ]
    )

