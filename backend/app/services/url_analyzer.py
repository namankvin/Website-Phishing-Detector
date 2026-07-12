"""Normalization and explainable lexical analysis for HTTP(S) URLs."""

from dataclasses import dataclass
from math import log2
import ipaddress
import re
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

import idna
import tldextract

from backend.app.services.signals import DetectedSignal

URL_CATEGORY = "url_domain"
DEFAULT_PORTS = {"http": 80, "https": 443}
SUSPICIOUS_KEYWORDS = frozenset(
    {
        "account",
        "auth",
        "authentication",
        "confirm",
        "invoice",
        "login",
        "password",
        "payment",
        "recover",
        "recovery",
        "secure",
        "security",
        "signin",
        "support",
        "unlock",
        "update",
        "verification",
        "verify",
        "wallet",
    }
)
IMPERSONATION_TERMS = frozenset(
    {
        "amazon",
        "apple",
        "binance",
        "coinbase",
        "facebook",
        "google",
        "instagram",
        "microsoft",
        "netflix",
        "paypal",
    }
)
SENSITIVE_QUERY_KEYS = frozenset(
    {"access_token", "api_key", "apikey", "auth", "code", "key", "password", "session", "token"}
)
TOKEN_PATTERN = re.compile(r"[a-z0-9]+", re.IGNORECASE)
ENCODED_PATTERN = re.compile(r"%[0-9a-fA-F]{2}")
SPECIAL_PATTERN = re.compile(r"[^a-zA-Z0-9/._?=&%-]")

# The bundled Public Suffix List snapshot keeps scans deterministic and offline.
DOMAIN_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


@dataclass(frozen=True, slots=True)
class UrlAnalysis:
    original_url: str
    normalized_url: str
    registered_domain: str
    provider_eligible: bool
    features: dict[str, object]
    signals: tuple[DetectedSignal, ...]


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    return -sum(
        (count / len(value)) * log2(count / len(value))
        for count in (value.count(character) for character in set(value))
    )


def _is_ip(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _is_public_ip(hostname: str) -> bool:
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return True
    return address.is_global


def _redacted_query(query: str) -> str:
    values = parse_qsl(query, keep_blank_values=True)
    redacted = [
        (key, "[REDACTED]" if key.casefold() in SENSITIVE_QUERY_KEYS else value)
        for key, value in values
    ]
    return urlencode(redacted, doseq=True, quote_via=quote)


def _registered_domain(hostname: str) -> tuple[str, int, str]:
    if _is_ip(hostname) or hostname == "localhost":
        return hostname, 0, ""

    extracted = DOMAIN_EXTRACTOR(hostname)
    registered = extracted.top_domain_under_public_suffix or hostname
    labels_before_domain = 0
    if registered != hostname and hostname.endswith(f".{registered}"):
        prefix = hostname[: -(len(registered) + 1)]
        labels_before_domain = len([label for label in prefix.split(".") if label])
    return registered, labels_before_domain, extracted.subdomain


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
        category=URL_CATEGORY,
        severity=severity,
        points=points,
        title=title,
        description=description,
        evidence=evidence,
    )


def analyze_url(raw_url: str) -> UrlAnalysis:
    parsed = urlsplit(raw_url)
    scheme = parsed.scheme.casefold()
    if scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("ThreatLens only analyzes absolute HTTP and HTTPS URLs.")

    try:
        hostname = idna.encode(parsed.hostname.casefold(), uts46=True).decode("ascii")
    except idna.IDNAError as error:
        raise ValueError("The URL contains an invalid internationalized hostname.") from error

    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("The URL contains an invalid port.") from error

    default_port = DEFAULT_PORTS[scheme]
    display_port = port if port is not None and port != default_port else None
    host_for_netloc = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{host_for_netloc}:{display_port}" if display_port else host_for_netloc
    path = parsed.path or "/"
    normalized = urlunsplit((scheme, netloc, path, _redacted_query(parsed.query), ""))

    registered_domain, subdomain_count, subdomain = _registered_domain(hostname)
    is_ip_host = _is_ip(hostname)
    is_local = hostname == "localhost" or (is_ip_host and not _is_public_ip(hostname))
    tokens = TOKEN_PATTERN.findall(f"{hostname} {parsed.path} {parsed.query}".casefold())
    suspicious_terms = sorted(SUSPICIOUS_KEYWORDS.intersection(tokens))
    subdomain_tokens = set(TOKEN_PATTERN.findall(subdomain.casefold()))
    impersonation_terms = sorted(IMPERSONATION_TERMS.intersection(subdomain_tokens))
    digit_count = sum(character.isdigit() for character in hostname)
    digit_ratio = digit_count / len(hostname) if hostname else 0.0
    hyphen_count = hostname.count("-")
    encoded_count = len(ENCODED_PATTERN.findall(raw_url))
    special_count = len(SPECIAL_PATTERN.findall(f"{parsed.path}?{parsed.query}"))
    inspected_length = max(1, len(parsed.path) + len(parsed.query))
    special_ratio = special_count / inspected_length
    hostname_entropy = _entropy(hostname.replace(".", ""))
    has_credentials = parsed.username is not None or parsed.password is not None
    has_punycode = any(label.startswith("xn--") for label in hostname.split("."))
    unusual_port = port is not None and port != default_port

    signals: list[DetectedSignal] = []
    if scheme == "http":
        signals.append(
            _signal(
                "INSECURE_HTTP",
                "low",
                3,
                "Connection does not use HTTPS",
                "Information sent to this address would not be protected by HTTPS.",
            )
        )
    if is_ip_host:
        signals.append(
            _signal(
                "IP_ADDRESS_HOST",
                "high",
                12,
                "Website uses an IP address",
                "Phishing links sometimes use a raw IP address instead of a recognizable domain.",
                hostname=hostname,
            )
        )
    if has_credentials:
        signals.append(
            _signal(
                "EMBEDDED_URL_CREDENTIALS",
                "high",
                15,
                "URL contains embedded credentials",
                "Text before the hostname can disguise the website that will actually receive the request.",
            )
        )
    if has_punycode:
        signals.append(
            _signal(
                "PUNYCODE_HOSTNAME",
                "medium",
                8,
                "Internationalized hostname uses Punycode",
                "Punycode can be legitimate, but it is also used to create lookalike domain names.",
                hostname=hostname,
            )
        )
    if unusual_port:
        signals.append(
            _signal(
                "UNUSUAL_PORT",
                "medium",
                6,
                "Website uses an unusual network port",
                "Public websites normally use port 80 for HTTP or 443 for HTTPS.",
                port=port,
            )
        )
    if len(raw_url) >= 150:
        signals.append(
            _signal(
                "EXCESSIVE_URL_LENGTH",
                "medium",
                8,
                "URL is unusually long",
                "Very long URLs can conceal the meaningful destination or suspicious parameters.",
                length=len(raw_url),
            )
        )
    elif len(raw_url) >= 100:
        signals.append(
            _signal(
                "LONG_URL",
                "low",
                4,
                "URL is longer than usual",
                "Long URLs deserve additional inspection because important parts are easier to hide.",
                length=len(raw_url),
            )
        )
    if subdomain_count >= 5:
        signals.append(
            _signal(
                "EXCESSIVE_SUBDOMAINS",
                "medium",
                8,
                "Hostname contains many subdomains",
                "Extra subdomain labels can make an unrelated registered domain difficult to notice.",
                count=subdomain_count,
                registered_domain=registered_domain,
            )
        )
    elif subdomain_count >= 3:
        signals.append(
            _signal(
                "MANY_SUBDOMAINS",
                "low",
                4,
                "Hostname contains several subdomains",
                "Check the registered domain carefully before entering sensitive information.",
                count=subdomain_count,
                registered_domain=registered_domain,
            )
        )
    if impersonation_terms:
        signals.append(
            _signal(
                "IMPERSONATION_TERM_IN_SUBDOMAIN",
                "high",
                10,
                "Recognizable service name appears only in a subdomain",
                "The registered domain does not match a recognizable service name shown earlier in the hostname.",
                terms=impersonation_terms,
                registered_domain=registered_domain,
            )
        )
    if suspicious_terms:
        signals.append(
            _signal(
                "SUSPICIOUS_URL_TERMS",
                "medium" if len(suspicious_terms) >= 3 else "low",
                min(8, 2 * len(suspicious_terms)),
                "URL contains security-sensitive wording",
                "Several phishing campaigns use urgent account, login, payment, or verification wording.",
                terms=suspicious_terms,
            )
        )
    if hyphen_count >= 3:
        signals.append(
            _signal(
                "EXCESSIVE_HOSTNAME_HYPHENS",
                "low",
                4,
                "Hostname contains several hyphens",
                "Multiple hyphens can be used to imitate a legitimate service name.",
                count=hyphen_count,
            )
        )
    if digit_ratio >= 0.30 and digit_count >= 4:
        signals.append(
            _signal(
                "HIGH_HOSTNAME_DIGIT_RATIO",
                "low",
                4,
                "Hostname contains an unusual number of digits",
                "Automatically generated or deceptive domains often contain many digits.",
                ratio=round(digit_ratio, 3),
            )
        )
    if encoded_count >= 3:
        signals.append(
            _signal(
                "EXCESSIVE_URL_ENCODING",
                "medium",
                5,
                "URL contains substantial encoded text",
                "Heavy percent-encoding can make a path or query difficult to inspect.",
                count=encoded_count,
            )
        )
    if special_ratio >= 0.20 and special_count >= 5:
        signals.append(
            _signal(
                "HIGH_SPECIAL_CHARACTER_RATIO",
                "low",
                3,
                "URL path contains many special characters",
                "An unusual character pattern can indicate an encoded or generated link.",
                ratio=round(special_ratio, 3),
            )
        )
    if hostname_entropy >= 3.8 and len(hostname.replace(".", "")) >= 20:
        signals.append(
            _signal(
                "HIGH_HOSTNAME_ENTROPY",
                "low",
                3,
                "Hostname appears randomly generated",
                "A high variety of characters can indicate an automatically generated domain.",
                entropy=round(hostname_entropy, 3),
            )
        )

    features: dict[str, object] = {
        "scheme": scheme,
        "hostname": hostname,
        "registered_domain": registered_domain,
        "url_length": len(raw_url),
        "hostname_length": len(hostname),
        "subdomain_count": subdomain_count,
        "hyphen_count": hyphen_count,
        "digit_ratio": round(digit_ratio, 3),
        "encoded_character_count": encoded_count,
        "hostname_entropy": round(hostname_entropy, 3),
        "has_credentials": has_credentials,
        "has_punycode": has_punycode,
        "is_ip_host": is_ip_host,
        "is_local_or_private": is_local,
        "unusual_port": unusual_port,
        "suspicious_terms": suspicious_terms,
    }

    return UrlAnalysis(
        original_url=raw_url,
        normalized_url=normalized,
        registered_domain=registered_domain,
        provider_eligible=not is_local,
        features=features,
        signals=tuple(signals),
    )
