from backend.app.schemas import DownloadSummary, FormSummary, PageSignals
from backend.app.services.page_analyzer import analyze_page
from backend.app.services.scoring import score_signals


def codes(page: PageSignals, url: str = "https://example.com/") -> set[str]:
    return {signal.code for signal in analyze_page(url, page)}


def test_uninspected_page_produces_no_page_evidence() -> None:
    assert analyze_page("https://example.com/", PageSignals()) == ()


def test_ordinary_same_domain_login_form_is_not_a_risk_signal() -> None:
    page = PageSignals(
        content_inspected=True,
        form_count=1,
        password_field_count=1,
        forms=[
            FormSummary(
                action="https://example.com/session",
                method="post",
                field_count=2,
                sensitive_field_types=["email", "password"],
            )
        ],
    )

    assert codes(page) == set()


def test_cross_domain_password_form_is_strong_evidence() -> None:
    page = PageSignals(
        content_inspected=True,
        forms=[
            FormSummary(
                action="https://credential-collector.example/submit",
                method="post",
                sensitive_field_types=["password"],
            )
        ],
    )
    result = score_signals(analyze_page("https://example.com/login", page))

    assert "CROSS_DOMAIN_PASSWORD_FORM" in {reason.code for reason in result.reasons}
    assert result.breakdown["forms_content"] == 20


def test_sensitive_http_form_is_flagged() -> None:
    page = PageSignals(
        content_inspected=True,
        forms=[
            FormSummary(
                action="http://example.com/session",
                method="post",
                sensitive_field_types=["password"],
            )
        ],
    )

    assert "INSECURE_SENSITIVE_FORM" in codes(page)


def test_recovery_phrase_form_reaches_form_category_cap() -> None:
    page = PageSignals(
        content_inspected=True,
        forms=[FormSummary(sensitive_field_types=["recovery_phrase"])],
    )
    result = score_signals(analyze_page("https://wallet.example/", page))

    assert result.breakdown["forms_content"] == 20
    assert "RECOVERY_PHRASE_FORM" in {reason.code for reason in result.reasons}


def test_scam_and_notification_phrase_codes_are_scored() -> None:
    page = PageSignals(
        content_inspected=True,
        matched_phrases=["ACCOUNT_SUSPENDED", "CLICK_ALLOW", "UNKNOWN_CODE"],
    )

    assert codes(page) == {"ACCOUNT_SUSPENDED", "CLICK_ALLOW"}


def test_brand_name_on_unrelated_domain_is_flagged() -> None:
    page = PageSignals(content_inspected=True, brand_terms=["paypal"])

    assert "BRAND_DOMAIN_MISMATCH" in codes(page, "https://unrelated.example/")
    assert "BRAND_DOMAIN_MISMATCH" not in codes(page, "https://paypal.com/")


def test_script_patterns_share_a_ten_point_category_cap() -> None:
    page = PageSignals(
        content_inspected=True,
        script_patterns=[
            "SCRIPT_EVAL",
            "SCRIPT_LONG_BASE64",
            "SCRIPT_AUTOMATIC_DOWNLOAD",
        ],
    )
    result = score_signals(analyze_page("https://example.com/", page))

    assert result.breakdown["scripts_downloads"] == 10


def test_risky_cross_domain_misleading_download_is_explainable() -> None:
    page = PageSignals(
        content_inspected=True,
        downloads=[
            DownloadSummary(
                url="https://files.unrelated.example/invoice.exe",
                extension=".exe",
                misleading_label=True,
            )
        ],
    )
    found = codes(page)

    assert "RISKY_EXECUTABLE_DOWNLOAD" in found
    assert "CROSS_DOMAIN_DOWNLOAD" in found
    assert "MISLEADING_DOWNLOAD_LABEL" in found


def test_excessive_and_cross_domain_iframes_are_flagged() -> None:
    page = PageSignals(
        content_inspected=True,
        iframe_count=7,
        iframe_sources=["https://frames.unrelated.example/login"],
    )

    assert codes(page) == {"EXCESSIVE_IFRAMES", "CROSS_DOMAIN_IFRAMES"}

