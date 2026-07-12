"""Analyze privacy-safe page summaries produced by the Chrome extension."""

from urllib.parse import urlsplit

from backend.app.schemas import PageSignals
from backend.app.services.signals import DetectedSignal
from backend.app.services.url_analyzer import analyze_url

FORM_CATEGORY = "forms_content"
SCRIPT_CATEGORY = "scripts_downloads"

BRAND_DOMAINS = {
    "amazon": {"amazon.com"},
    "apple": {"apple.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "facebook": {"facebook.com"},
    "google": {"google.com"},
    "instagram": {"instagram.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com"},
    "netflix": {"netflix.com"},
    "paypal": {"paypal.com"},
}

PHRASE_SIGNALS = {
    "ACCOUNT_SUSPENDED": ("medium", 5, "Page uses account-suspension pressure"),
    "VERIFY_IMMEDIATELY": ("medium", 5, "Page demands immediate verification"),
    "UNUSUAL_ACTIVITY": ("low", 3, "Page claims unusual account activity"),
    "PAYMENT_FAILED": ("low", 3, "Page claims a payment failed"),
    "FAKE_GIVEAWAY": ("medium", 7, "Page promotes an urgent prize or giveaway"),
    "VIRUS_ALERT": ("high", 12, "Page displays a browser virus warning"),
    "TECH_SUPPORT_URGENCY": ("high", 10, "Page pressures the user to contact support"),
    "CLICK_ALLOW": ("high", 10, "Page asks the user to click Allow to continue"),
    "FAKE_CAPTCHA": ("high", 10, "Page uses suspicious CAPTCHA instructions"),
    "CLIPBOARD_INSTRUCTION": ("high", 10, "Page asks the user to paste a command"),
    "SEED_PHRASE_REQUEST": ("high", 18, "Page requests a wallet recovery phrase"),
}

SCRIPT_SIGNALS = {
    "SCRIPT_EVAL": ("medium", 3, "Page scripts use eval"),
    "SCRIPT_FUNCTION_CONSTRUCTOR": ("medium", 3, "Page scripts construct executable code"),
    "SCRIPT_ATOB": ("low", 2, "Page scripts decode Base64 text"),
    "SCRIPT_LONG_BASE64": ("medium", 5, "Page scripts contain a long encoded payload"),
    "SCRIPT_FORCED_REDIRECT": ("medium", 6, "Page scripts can force a redirect"),
    "SCRIPT_AUTOMATIC_DOWNLOAD": ("high", 8, "Page scripts can trigger a download automatically"),
    "SCRIPT_CLIPBOARD": ("medium", 4, "Page scripts access the clipboard"),
    "SCRIPT_DISABLES_CONTEXT_MENU": ("low", 2, "Page attempts to disable the context menu"),
}

RISKY_EXTENSIONS = {
    ".apk",
    ".app",
    ".bat",
    ".cmd",
    ".com",
    ".dmg",
    ".exe",
    ".jar",
    ".js",
    ".msi",
    ".pkg",
    ".ps1",
    ".scr",
    ".vbs",
}
SENSITIVE_FIELDS = {"password", "payment_card", "otp", "recovery_phrase"}


def _signal(
    code: str,
    category: str,
    severity: str,
    points: int,
    title: str,
    description: str,
    **evidence: object,
) -> DetectedSignal:
    return DetectedSignal(
        code=code,
        category=category,
        severity=severity,
        points=points,
        title=title,
        description=description,
        evidence=evidence,
    )


def _registered_domain(url: str) -> str:
    if not url:
        return ""
    try:
        return analyze_url(url).registered_domain
    except ValueError:
        return ""


def analyze_page(page_url: str, page: PageSignals) -> tuple[DetectedSignal, ...]:
    if not page.content_inspected:
        return ()

    page_domain = _registered_domain(page_url)
    signals: list[DetectedSignal] = []

    phrase_codes = set(page.matched_phrases)
    for code in sorted(phrase_codes):
        details = PHRASE_SIGNALS.get(code)
        if details is None:
            continue
        severity, points, title = details
        signals.append(
            _signal(
                code,
                FORM_CATEGORY,
                severity,
                points,
                title,
                "This wording is commonly used to create urgency or manipulate users.",
            )
        )

    for brand in sorted(set(page.brand_terms)):
        trusted_domains = BRAND_DOMAINS.get(brand)
        if trusted_domains and page_domain not in trusted_domains:
            signals.append(
                _signal(
                    "BRAND_DOMAIN_MISMATCH",
                    FORM_CATEGORY,
                    "high",
                    10,
                    "Page branding does not match its domain",
                    "The page mentions a recognizable service but is hosted on an unrelated registered domain.",
                    brand=brand,
                    page_domain=page_domain,
                )
            )

    for index, form in enumerate(page.forms):
        sensitive = set(form.sensitive_field_types)
        action_domain = _registered_domain(form.action)
        cross_domain = bool(action_domain and page_domain and action_domain != page_domain)
        insecure_action = urlsplit(form.action).scheme.casefold() == "http"

        if "recovery_phrase" in sensitive:
            signals.append(
                _signal(
                    "RECOVERY_PHRASE_FORM",
                    FORM_CATEGORY,
                    "critical",
                    20,
                    "Page requests a wallet recovery phrase",
                    "Recovery phrases provide complete control of a wallet and should not be entered into untrusted websites.",
                    form_index=index,
                )
            )
        if "password" in sensitive and cross_domain:
            signals.append(
                _signal(
                    "CROSS_DOMAIN_PASSWORD_FORM",
                    FORM_CATEGORY,
                    "critical",
                    20,
                    "Password would be sent to another domain",
                    "This page requests a password but submits the form to a different registered domain.",
                    page_domain=page_domain,
                    form_domain=action_domain,
                    form_index=index,
                )
            )
        elif sensitive.intersection(SENSITIVE_FIELDS) and cross_domain:
            signals.append(
                _signal(
                    "CROSS_DOMAIN_SENSITIVE_FORM",
                    FORM_CATEGORY,
                    "high",
                    16,
                    "Sensitive information would be sent to another domain",
                    "The form submits sensitive information to a different registered domain.",
                    field_types=sorted(sensitive.intersection(SENSITIVE_FIELDS)),
                    page_domain=page_domain,
                    form_domain=action_domain,
                    form_index=index,
                )
            )
        if sensitive.intersection(SENSITIVE_FIELDS) and insecure_action:
            signals.append(
                _signal(
                    "INSECURE_SENSITIVE_FORM",
                    FORM_CATEGORY,
                    "high",
                    15,
                    "Sensitive form uses an insecure destination",
                    "Information submitted through this form would be sent over HTTP instead of HTTPS.",
                    form_index=index,
                )
            )
        if "payment_card" in sensitive:
            signals.append(
                _signal(
                    "PAYMENT_DETAILS_REQUESTED",
                    FORM_CATEGORY,
                    "low",
                    4,
                    "Page requests payment-card information",
                    "Payment forms require additional domain and reputation checks.",
                    form_index=index,
                )
            )
        if "otp" in sensitive:
            signals.append(
                _signal(
                    "OTP_REQUESTED",
                    FORM_CATEGORY,
                    "low",
                    3,
                    "Page requests a one-time security code",
                    "One-time codes are sensitive and should only be entered on the expected domain.",
                    form_index=index,
                )
            )

    if page.iframe_count >= 6:
        signals.append(
            _signal(
                "EXCESSIVE_IFRAMES",
                FORM_CATEGORY,
                "low",
                4,
                "Page embeds many frames",
                "A large number of embedded frames can make page ownership and content harder to verify.",
                count=page.iframe_count,
            )
        )

    cross_domain_frames = {
        domain
        for source in page.iframe_sources
        if (domain := _registered_domain(source)) and domain != page_domain
    }
    if cross_domain_frames:
        signals.append(
            _signal(
                "CROSS_DOMAIN_IFRAMES",
                FORM_CATEGORY,
                "low",
                3,
                "Page embeds content from other domains",
                "Cross-domain frames can host forms or prompts controlled by another website.",
                domains=sorted(cross_domain_frames)[:10],
            )
        )

    if page.fullscreen_overlay_count:
        signals.append(
            _signal(
                "FULLSCREEN_OVERLAY",
                FORM_CATEGORY,
                "low",
                3,
                "Page contains a full-screen overlay",
                "Full-screen overlays are sometimes used for fake alerts or deceptive prompts.",
                count=page.fullscreen_overlay_count,
            )
        )

    for code in sorted(set(page.script_patterns)):
        details = SCRIPT_SIGNALS.get(code)
        if details is None:
            continue
        severity, points, title = details
        signals.append(
            _signal(
                code,
                SCRIPT_CATEGORY,
                severity,
                points,
                title,
                "This script behavior is a risk signal, but is not proof of malicious code by itself.",
            )
        )

    risky_downloads = [
        download for download in page.downloads if download.extension in RISKY_EXTENSIONS
    ]
    if risky_downloads:
        signals.append(
            _signal(
                "RISKY_EXECUTABLE_DOWNLOAD",
                SCRIPT_CATEGORY,
                "high",
                8,
                "Page links to executable software",
                "Executable downloads can install software and deserve careful verification.",
                extensions=sorted({download.extension for download in risky_downloads}),
            )
        )

    cross_domain_downloads = {
        domain
        for download in page.downloads
        if (domain := _registered_domain(download.url)) and domain != page_domain
    }
    if cross_domain_downloads:
        signals.append(
            _signal(
                "CROSS_DOMAIN_DOWNLOAD",
                SCRIPT_CATEGORY,
                "medium",
                4,
                "Download is hosted on another domain",
                "The file would be downloaded from a different registered domain.",
                domains=sorted(cross_domain_downloads)[:10],
            )
        )

    if any(download.misleading_label for download in page.downloads):
        signals.append(
            _signal(
                "MISLEADING_DOWNLOAD_LABEL",
                SCRIPT_CATEGORY,
                "medium",
                6,
                "Executable download is presented as another file type",
                "The download wording suggests a document, invoice, image, or update while linking to executable software.",
            )
        )

    return tuple(signals)

