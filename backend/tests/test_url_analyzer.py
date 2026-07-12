import pytest

from backend.app.services.url_analyzer import analyze_url


def signal_codes(url: str) -> set[str]:
    return {signal.code for signal in analyze_url(url).signals}


def test_normal_https_url_is_normalized_without_warning() -> None:
    result = analyze_url("HTTPS://Example.COM:443/docs#section")

    assert result.normalized_url == "https://example.com/docs"
    assert result.registered_domain == "example.com"
    assert result.signals == ()


def test_raw_ip_address_is_high_risk_evidence() -> None:
    result = analyze_url("http://203.0.113.10/login")

    assert "IP_ADDRESS_HOST" in {signal.code for signal in result.signals}
    assert result.features["is_ip_host"] is True


def test_private_ip_is_not_eligible_for_provider_submission() -> None:
    result = analyze_url("http://127.0.0.1:8000/")

    assert result.provider_eligible is False
    assert result.features["is_local_or_private"] is True


def test_punycode_hostname_is_exposed_and_flagged() -> None:
    result = analyze_url("https://xn--pple-43d.com/")

    assert result.normalized_url.startswith("https://xn--")
    assert "PUNYCODE_HOSTNAME" in signal_codes(result.normalized_url)


def test_long_url_generates_one_length_signal() -> None:
    url = f"https://example.com/reset?payload={'a' * 160}"
    codes = signal_codes(url)

    assert "EXCESSIVE_URL_LENGTH" in codes
    assert "LONG_URL" not in codes


def test_many_subdomains_are_measured_against_registered_domain() -> None:
    result = analyze_url("https://a.b.c.d.e.example.com/login")

    assert result.features["subdomain_count"] == 5
    assert "EXCESSIVE_SUBDOMAINS" in {signal.code for signal in result.signals}


def test_unusual_port_is_flagged_but_default_port_is_removed() -> None:
    unusual = analyze_url("https://example.com:8443/")
    default = analyze_url("https://example.com:443/")

    assert "UNUSUAL_PORT" in {signal.code for signal in unusual.signals}
    assert default.normalized_url == "https://example.com/"
    assert "UNUSUAL_PORT" not in {signal.code for signal in default.signals}


def test_heavily_encoded_path_is_flagged() -> None:
    codes = signal_codes("https://example.com/%2e%2e/%2faccount%3flogin")

    assert "EXCESSIVE_URL_ENCODING" in codes


def test_service_name_in_subdomain_does_not_hide_registered_domain() -> None:
    result = analyze_url("https://paypal.login.verify.attacker-example.com/")

    assert result.registered_domain == "attacker-example.com"
    assert "IMPERSONATION_TERM_IN_SUBDOMAIN" in {
        signal.code for signal in result.signals
    }


def test_embedded_credentials_are_removed_from_normalized_url() -> None:
    result = analyze_url("https://paypal.com:secret@attacker.example/login")

    assert "paypal.com" not in result.normalized_url
    assert "secret" not in result.normalized_url
    assert "EMBEDDED_URL_CREDENTIALS" in {
        signal.code for signal in result.signals
    }


def test_sensitive_query_values_are_redacted() -> None:
    result = analyze_url("https://example.com/callback?token=secret&view=full")

    assert "secret" not in result.normalized_url
    assert "view=full" in result.normalized_url
    assert "%5BREDACTED%5D" in result.normalized_url


@pytest.mark.parametrize(
    "url",
    ["javascript:alert(1)", "file:///etc/passwd", "https:///missing-host"],
)
def test_unsupported_or_malformed_urls_are_rejected(url: str) -> None:
    with pytest.raises(ValueError):
        analyze_url(url)

