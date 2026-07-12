"""Explainable analysis of top-level navigation redirects."""

from backend.app.services.signals import DetectedSignal
from backend.app.services.url_analyzer import analyze_url

CATEGORY = "redirects"


def _signal(
    code: str,
    severity: str,
    points: int,
    title: str,
    description: str,
    **evidence: object,
) -> DetectedSignal:
    return DetectedSignal(
        code=code,
        category=CATEGORY,
        severity=severity,
        points=points,
        title=title,
        description=description,
        evidence=evidence,
    )


def analyze_redirects(urls: list[str]) -> tuple[DetectedSignal, ...]:
    if len(urls) < 2:
        return ()

    analyses = [analyze_url(url) for url in urls]
    domains = [analysis.registered_domain for analysis in analyses]
    signals: list[DetectedSignal] = []

    if len(urls) >= 5:
        signals.append(
            _signal(
                "EXCESSIVE_REDIRECTS",
                "medium",
                5,
                "Navigation used several redirects",
                "Long redirect chains can conceal the final website destination.",
                redirect_count=len(urls) - 1,
            )
        )

    if any(
        previous.features["scheme"] == "https" and current.features["scheme"] == "http"
        for previous, current in zip(analyses, analyses[1:], strict=False)
    ):
        signals.append(
            _signal(
                "HTTPS_DOWNGRADE_REDIRECT",
                "high",
                10,
                "Redirect downgraded from HTTPS to HTTP",
                "The navigation left an encrypted connection for an unencrypted destination.",
            )
        )

    domain_changes = [
        (previous, current)
        for previous, current in zip(domains, domains[1:], strict=False)
        if previous and current and previous != current
    ]
    if domain_changes:
        signals.append(
            _signal(
                "CROSS_DOMAIN_REDIRECT",
                "medium",
                6,
                "Navigation changed registered domains",
                "The final website belongs to a different registered domain than an earlier navigation step.",
                changes=[{"from": start, "to": end} for start, end in domain_changes[:5]],
            )
        )

    if analyses[-1].features["is_ip_host"]:
        signals.append(
            _signal(
                "REDIRECT_TO_IP_HOST",
                "high",
                8,
                "Redirect ended at an IP address",
                "The navigation redirected from a named website to a raw IP address.",
                destination=analyses[-1].features["hostname"],
            )
        )

    if analyses[-1].features["has_punycode"]:
        signals.append(
            _signal(
                "REDIRECT_TO_PUNYCODE_HOST",
                "medium",
                6,
                "Redirect ended at a Punycode hostname",
                "The final internationalized hostname should be checked for lookalike characters.",
                destination=analyses[-1].features["hostname"],
            )
        )

    return tuple(signals)

