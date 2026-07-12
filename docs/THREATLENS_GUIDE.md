# ThreatLens Technical Guide

This guide explains how ThreatLens works in beginner-friendly language. It is
updated alongside the code at every development checkpoint.

## 1. What ThreatLens Does

ThreatLens is made of three cooperating applications:

1. The Chrome extension observes the current public webpage and collects
   structural security signals.
2. The FastAPI backend validates those signals and calculates a risk verdict.
3. The Next.js dashboard provides a portfolio-friendly web interface for URL
   scans when the extension is not being demonstrated.

The Day 5 checkpoint completes the product interface. The popup exposes scan
coverage and failure states, settings directly change protection behavior, and
the Next.js dashboard performs real URL-only scans using the same API contract.

## 2. Current Data Flow

```mermaid
sequenceDiagram
    actor User
    participant Popup as Extension popup
    participant Worker as MV3 service worker
    participant Page as Content script
    participant API as FastAPI backend
    participant Analyzer as URL analyzer
    participant PageAnalyzer as Page analyzer
    participant GSB as Google Safe Browsing
    participant Scorer as Risk scorer
    participant Warning as Warning page
    participant Console as Next.js console

    User->>Popup: Opens ThreatLens
    Popup->>Worker: SCAN_ACTIVE_TAB
    Worker->>Page: COLLECT_PAGE_SIGNALS
    Page->>Page: Inspect text and scripts locally
    Page-->>Worker: Codes and summaries, no values or raw text
    Worker->>API: POST /v1/scan
    API->>Analyzer: Normalize and extract URL signals
    API->>PageAnalyzer: Validate forms, codes, and resource summaries
    API->>GSB: GET v5/urls:search
    GSB-->>API: Threat matches and cache duration
    Analyzer-->>Scorer: Typed URL evidence
    PageAnalyzer-->>Scorer: Typed page evidence
    Scorer-->>API: Capped score, verdict, reasons
    API-->>Worker: Explainable result
    Worker->>Worker: Verify scan token and current tab URL
    alt dangerous or critical
        Worker->>Warning: Store session context and open warning
    else suspicious
        Worker-->>User: Show per-tab badge
    else safe
        Worker-->>User: Remain silent
    end
    User->>Console: Submits a public URL
    Console->>API: URL-only POST /v1/scan
    API-->>Console: Partial result and limitations
```

The content script can inspect the page's DOM and locally derives:

- Whether a title exists.
- Number of forms.
- Number of password fields.
- Number of iframes.
- Number of scripts.
- Form, iframe, script, overlay, and download summaries.
- Predefined scam, branding, and script-pattern codes.

It does not read what a user types into an input.

## 3. Repository Structure

```text
ThreatLens/
├── backend/
│   ├── app/
│   │   ├── config.py       Environment-backed settings
│   │   ├── main.py         FastAPI app and routes
│   │   ├── schemas.py      Validated request/response models
│   │   └── services/
│   │       ├── scanner.py      Pipeline orchestration
│   │       ├── scoring.py      Caps, deduplication, and verdicts
│   │       ├── signals.py      Internal typed evidence
│   │       ├── url_analyzer.py URL normalization and features
│   │       ├── page_analyzer.py Form, content, script, and download evidence
│   │       ├── redirect_analyzer.py Navigation-chain evidence
│   │       └── reputation/      Safe Browsing client and provider models
│   ├── tests/               URL, scoring, and API tests
│   ├── main.py             Uvicorn-compatible entry point
│   └── requirements.txt    Python packages
├── extension/
│   ├── background.js       Network calls and extension coordination
│   ├── content.js          Privacy-safe DOM signal collection
│   ├── manifest.json       Chrome permissions and entry points
│   ├── shared/page-analysis.js  Locally executed detection rules
│   ├── shared/protection.mjs     Cache, badge, warning, and bypass policy
│   ├── tests/              Node tests for browser-side analysis
│   ├── options/            Backend URL settings
│   ├── popup/              Toolbar popup
│   ├── shared/             Shared extension configuration
│   └── warning/            Dangerous-site warning UI
├── frontend/
│   ├── app/                Next.js console and product styling
│   ├── components/         URL input and scan result surfaces
│   ├── public/og.png       ThreatLens social-preview image
│   └── types.ts            Shared frontend scan-response types
├── docs/                   This living guide
├── .env.example            Safe environment-variable template
├── LICENSE                 MIT open-source license
└── README.md               Setup and project overview
```

## 4. Libraries And Platform APIs

### FastAPI

FastAPI creates the HTTP backend. A route is declared with a decorator:

```python
@app.get("/health")
async def health():
    return {"status": "ok"}
```

- `@app.get("/health")` connects the URL to the function.
- `async def` allows the server to handle other work while waiting for I/O.
- Returning a Python object makes FastAPI send JSON.

### Pydantic

Pydantic validates incoming and outgoing data:

```python
class ScanRequest(BaseModel):
    url: HttpUrl
    page_signals: PageSignals
```

If `url` is not an HTTP or HTTPS URL, FastAPI automatically returns a useful
validation error. `extra="forbid"` rejects unexpected fields instead of
silently accepting them.

### Uvicorn

Uvicorn runs the FastAPI application:

```bash
uvicorn backend.main:app --reload --port 8000
```

- `backend.main` means `backend/main.py`.
- `:app` refers to the `app` object imported by that file.
- `--reload` restarts the development server when Python files change.

### tldextract and idna

`tldextract` uses the Public Suffix List to distinguish subdomains from the
registered domain. For `login.paypal.example.co.uk`, it can identify
`example.co.uk` as the registrable domain instead of incorrectly treating
`co.uk` as the destination.

ThreatLens disables network updates and uses the package's bundled suffix-list
snapshot, making scans deterministic and fast.

`idna` converts internationalized hostnames into their ASCII Punycode form:

```python
ascii_hostname = idna.encode(hostname, uts46=True).decode("ascii")
```

Displaying the ASCII representation helps reveal lookalike domains that use
visually similar Unicode characters.

### Dataclasses and immutable signals

Each analyzer returns `DetectedSignal` objects rather than assigning a verdict:

```python
@dataclass(frozen=True, slots=True)
class DetectedSignal:
    code: str
    category: str
    severity: str
    points: int
```

`frozen=True` prevents evidence from being changed accidentally after it is
created. The scorer remains responsible for caps and verdict policy.

### pytest and HTTPX

`pytest` discovers functions beginning with `test_`. HTTPX is the HTTP client
used by FastAPI's test tooling and will later call threat-intelligence APIs.

```python
def test_incomplete_zero_score_is_unknown():
    assert score_signals([], analysis_complete=False).verdict == Verdict.UNKNOWN
```

HTTPX now calls Google Safe Browsing asynchronously. The client uses a strict
three-second timeout, follows no redirects, and converts every provider failure
into a structured state rather than allowing it to crash the scan.

```python
response = await client.get(
    "https://safebrowsing.googleapis.com/v5/urls:search",
    params=[("key", api_key), ("urls", url)],
)
```

### Chrome navigation, session storage, and badges

`chrome.webNavigation` emits events for top-level page navigation. ThreatLens
uses `onBeforeNavigate`, `onCommitted`, and `onCompleted` to clear stale state,
record the initial and final URL, and scan only after loading completes.

`chrome.storage.session` keeps results, warning context, redirect chains, and
continue bypasses in memory. Chrome clears this storage when the browser or
extension restarts. User settings remain in `storage.sync`.

Per-tab badges use the `chrome.action` API:

```javascript
await chrome.action.setBadgeText({ tabId, text: "!" });
await chrome.action.setBadgeBackgroundColor({ tabId, color: "#d06f22" });
```

Safe and low-risk results use no badge. Suspicious pages show `!`; dangerous
and critical pages show `!!` and open the warning page.

### Synced settings

The options page validates and stores five settings:

- `backendUrl`: normalized HTTP or HTTPS API address.
- `automaticScanning`: enables post-navigation scans.
- `warningThreshold`: `40`, `60`, or `80`.
- `privacyMode`: sends URL signals without page-structure summaries.
- `diagnosticLogging`: records status, score, and verdict without URLs.

A non-local backend uses `chrome.permissions.request` to ask for only that
origin. Credentials, query strings, fragments, and unsupported schemes are
rejected before permission is requested.

The popup represents loading, completed, partial, cached, offline, timeout, and
unsupported states. Its expandable details expose provider status, content
coverage, redirect count, ML availability, scan duration, and limitations.

### Chrome Manifest V3

`manifest.json` tells Chrome what the extension contains and what it may do.
Day 4 uses these permissions:

- `activeTab`: temporarily interact with the page the user is viewing.
- `tabs`: obtain the active tab URL.
- `storage`: remember the selected backend URL.
- `webNavigation`: observe top-level navigation completion and redirect qualifiers.
- Localhost host permissions: send scans to the local FastAPI server.

The extension does not request browsing-history, cookies, downloads, or
notification permissions.

### Chrome messaging

Extension pages cannot directly share JavaScript variables. They communicate
with messages:

```javascript
chrome.runtime.sendMessage({ type: "SCAN_ACTIVE_TAB" }, (response) => {
  console.log(response);
});
```

The service worker listens with `chrome.runtime.onMessage.addListener`. It
returns `true` when it will answer asynchronously; without that `true`, Chrome
may close the response channel too early.

### DOM queries and bounded snapshots

The content script uses CSS selectors to find page structure:

```javascript
document.querySelectorAll("form")
document.querySelectorAll("iframe")
```

It reads field attributes such as `type`, `name`, `autocomplete`, and
`placeholder`, but never reads the `value` property. Arrays are truncated before
analysis: at most 50 forms, 200 fields per form, 200 scripts, 2,000 links, and
50 returned resources. This prevents unusually large pages from creating
unbounded requests.

Page text and inline script text exist only in a temporary local snapshot. The
snapshot is analyzed in the content script and discarded. Neither text field is
present in the result returned to the service worker.

### Regular-expression rules

Local rules convert known scam wording and script syntax into stable codes:

```javascript
["CLICK_ALLOW", /click\s+["']?allow["']?\s+to\s+(?:continue|verify)/i]
```

- `\s+` matches one or more whitespace characters.
- `(?:...)` groups choices without creating a captured result.
- `|` means “or.”
- The `i` flag makes matching case-insensitive.

Risky JavaScript patterns are evidence, not automatic proof of malware. For
example, `atob` is common on legitimate pages and therefore contributes only a
small amount.

### Fetch

The service worker calls FastAPI with the browser's Fetch API:

```javascript
await fetch(`${backendUrl}/v1/scan`, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(scanRequest),
});
```

`JSON.stringify` converts a JavaScript object into the JSON text expected by
FastAPI.

### Next.js, React, TypeScript, and Tailwind

The dashboard uses:

- Next.js for application routing and production builds.
- React for interactive UI state.
- TypeScript for compile-time type checking.
- Tailwind CSS for utility-based styling.

`useState` stores the URL, result, error, loading state, and backend health.
`useEffect` performs the initial health check, while `AbortController` enforces
four-second health and eight-second scan deadlines. The dashboard submits
`content_inspected: false`, making its URL-only limitation explicit in the API
result rather than pretending that browser content was inspected.

`NEXT_PUBLIC_THREATLENS_API_URL` selects a non-default backend at build time.
The generated `og.png` and dynamic request-host metadata produce a project-
specific social preview without hardcoding the deployment domain.

## 5. API Contract

### Health check

```http
GET /health
```

Example response:

```json
{
  "status": "ok",
  "service": "ThreatLens API",
  "version": "0.5.0",
  "environment": "development"
}
```

### Scan request

```http
POST /v1/scan
Content-Type: application/json
```

```json
{
  "url": "https://example.com/",
  "redirect_chain": [],
  "page_signals": {
    "content_inspected": true,
    "title_present": true,
    "form_count": 1,
    "password_field_count": 1,
    "iframe_count": 0,
    "script_count": 3,
    "download_link_count": 0,
    "forms": [
      {
        "action": "https://example.com/session",
        "method": "post",
        "field_count": 2,
        "hidden_field_count": 0,
        "sensitive_field_types": ["email", "password"]
      }
    ],
    "matched_phrases": [],
    "brand_terms": [],
    "script_patterns": [],
    "external_script_origins": [],
    "iframe_sources": [],
    "downloads": [],
    "fullscreen_overlay_count": 0
  }
}
```

The current API returns:

- A URL/domain contribution capped at `20`.
- A forms/content contribution capped at `20`.
- A scripts/downloads contribution capped at `10`.
- A redirects contribution capped at `10`.
- A reputation contribution capped at `40`.
- A combined suspicious verdict when independent categories reach `40`.
- A confirmed provider match applies an explainable score-floor adjustment so
  the final score is at least `80`.
- `safe` only when page inspection and reputation lookup both complete.
- `unknown` when required evidence is unavailable.
- `scan_status` of `completed` or `partial`.
- Structured features, detected signal codes, reasons, and score contributions.

This distinction is important: zero calculated risk is not evidence of safety
when no analysis has taken place.

## 6. Security And Privacy Model

- API keys will exist only in backend environment variables.
- `.env` files are excluded from Git; `.env.example` contains empty templates.
- The backend does not fetch arbitrary websites.
- The extension sends counts and predefined findings instead of full HTML.
- The extension never reads input values, passwords, cookies, or tokens.
- Raw page text and inline script text never leave the content script.
- Form actions and resource URLs have credentials, queries, and fragments removed.
- Only recognized HTTP and HTTPS resource URLs are included.
- Pydantic bounds every list, string, count, and nested object in page signals.
- Requests declaring a body larger than 64 KB are rejected before JSON parsing.
- Only HTTP and HTTPS tabs are supported.
- Pydantic rejects malformed and unexpected API input.
- CORS currently permits Chrome extensions and local development origins.
- Embedded URL credentials are detected but removed from returned URLs.
- Token, password, session, key, auth, and code query values are redacted.
- Private and local hosts are marked ineligible for reputation-provider calls.
- URL fragments are removed during normalization.
- Google credentials exist only in `.env` and backend process memory.
- Provider clients never run in the extension and never return the API key.
- Safe Browsing is skipped for local, private, reserved, and non-global IP URLs.
- Provider failures become partial results rather than safe verdicts.
- The provider cache is bounded to 1,000 URLs and 24 hours.
- Warning details are stored in session memory, not URL parameters.
- Continue bypasses apply to one exact URL for 15 minutes and never persist.

## 7. Run And Verify

```bash
source .venv/bin/activate
pip install -r backend/requirements-dev.txt
cp .env.example .env
uvicorn backend.main:app --reload --port 8000 --env-file .env
```

Verify the health route:

```bash
curl http://127.0.0.1:8000/health
```

### Configure Google Safe Browsing

1. Create or select a project in Google Cloud Console.
2. Enable the **Safe Browsing API**.
3. Create an API key under **APIs & Services → Credentials**.
4. Restrict that key to the Safe Browsing API.
5. Add it to `.env` as `GOOGLE_SAFE_BROWSING_API_KEY`.
6. Restart FastAPI so environment-backed settings reload.

The integration follows Google's current
[v5 URL search contract](https://developers.google.com/safe-browsing/reference/rest/v5/urls/search).
Safe Browsing is free for non-commercial use, which covers this academic and
portfolio project.

Verify a scan:

```bash
curl -X POST http://127.0.0.1:8000/v1/scan \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com","redirect_chain":[],"page_signals":{}}'
```

Run the full test suite:

```bash
pytest -q
node --test extension/tests/page-analysis.test.js extension/tests/protection.test.mjs
node --test extension/tests/settings.test.mjs
```

### Day 2 scoring rules

The URL analyzer currently detects HTTP, raw IP hosts, embedded credentials,
Punycode, unusual ports, long URLs, many subdomains, service names used only in
subdomains, suspicious terms, excessive hyphens or digits, heavy encoding,
special-character density, and high hostname entropy.

Signals with the same category and code are counted once. The strongest copy
is retained, and each category contribution is capped before the total score is
calculated. This prevents repeated versions of one clue from dominating the
result.

### Day 3 page rules

The local extension detects predefined codes for account pressure, immediate
verification, unusual activity, failed payments, fake giveaways, virus alerts,
urgent technical support, notification abuse, fake CAPTCHA instructions,
clipboard commands, and wallet recovery phrases.

Form summaries identify password, email, phone, payment-card, OTP, and recovery
phrase fields without reading their values. The backend strongly weights forms
that send passwords or other sensitive data to another registered domain or an
insecure HTTP destination. A normal same-domain password form adds no risk.

Static script rules cover `eval`, the `Function` constructor, `atob`, long
Base64 payloads, forced redirects, automatic downloads, clipboard access, and
disabled context menus. Download rules cover executable extensions,
cross-domain files, and executables presented as documents or updates.

### Day 4 provider states

The response reports one of these Google Safe Browsing states:

- `no_match`: lookup completed without a known threat; this is neutral evidence.
- `malicious_match`: one or more threat types matched.
- `api_key_missing`: no key was configured.
- `api_key_invalid`: Google rejected the configured key.
- `rate_limited`: the quota or request rate was exceeded.
- `timeout`: the provider did not answer before the timeout.
- `provider_error`: networking, HTTP, or response validation failed.
- `skipped_private_or_local`: the URL must not be submitted externally.

Clean and malicious responses are cached using Google's `cacheDuration`. A clean
lookup does not subtract points; it only completes the reputation stage.

### Automatic protection lifecycle

The service worker debounces completed navigations for 600 ms. It caches each
result for 10 minutes using the exact tab ID and URL. Before applying a result,
it checks a unique scan token and retrieves the current tab URL; a navigation
during the backend request makes that response stale and unusable.

For dangerous and critical pages, the warning offers Go back, Close tab, View
reasons, and Continue anyway. Go back returns to the last fully scanned safe URL
when one exists, otherwise it closes the tab. Continue creates a session-only,
exact-URL bypass for 15 minutes while preserving the risk badge.

## 8. Daily Development Log

### Day 1 — Foundation

- Consolidated the project as one root repository.
- Added MIT licensing and safe ignore rules.
- Created the typed FastAPI API contract.
- Created the complete MV3 extension file structure.
- Connected popup, service worker, content script, and backend.
- Added settings and warning-page foundations.
- Preserved honest unknown/partial behavior until scoring exists.

### Day 2 — URL Analysis And Scoring

- Added deterministic URL normalization and sensitive-value redaction.
- Added offline registered-domain and subdomain extraction.
- Added 14 explainable lexical and domain signal types.
- Added immutable analyzer evidence and centralized score policy.
- Added signal deduplication and category caps.
- Preserved `unknown` for incomplete zero-risk scans.
- Added URL scores and top reasons to the extension popup.
- Added 25 passing URL, scoring, and API tests.

### Day 3 — Page Analysis

- Added local scam-text and title-brand detection.
- Added privacy-safe form and sensitive-field summaries.
- Added cross-domain and insecure credential-form analysis.
- Added static JavaScript and obfuscation pattern detection.
- Added iframe, overlay, and executable-download analysis.
- Removed queries and credentials from transmitted resource URLs.
- Added strict page-signal size and type validation.
- Added combined URL, form/content, and scripts/download scoring.
- Added 13 backend page/API tests and 7 browser-analyzer tests.

### Day 4 — Reputation And Automatic Protection

- Added Google Safe Browsing v5 URL lookup and server-only key handling.
- Added provider timeout, error, rate-limit, invalid-key, and missing-key states.
- Added bounded cache-duration handling for clean and malicious lookups.
- Added a confirmed-threat score floor and explainable adjustment.
- Added redirect signals for domain changes, HTTPS downgrades, IP hosts,
  Punycode destinations, and excessive redirects.
- Added automatic post-navigation scanning with a 600 ms debounce.
- Added exact-tab/URL caching, scan tokens, and stale-navigation protection.
- Added suspicious and dangerous per-tab badges.
- Added the warning page and session-scoped continue bypass.
- Added 16 provider/redirect/scanner tests and 5 protection-policy tests.

### Day 5 — Product Polish

- Added complete popup states for loading, completed, partial, cached, offline,
  timeout, and unsupported scans.
- Added rescan, provider, page-coverage, redirect, ML, timing, and limitation UI.
- Added backend connection testing and optional host-permission requests.
- Validated backend service identity instead of accepting any HTTP health response.
- Added automatic-scan, warning-threshold, URL-only privacy, and diagnostic settings.
- Ensured diagnostic logs omit visited URLs.
- Replaced the mocked Next.js page with a working URL-only scan console.
- Added backend health, validation, loading, failure, breakdown, findings, and
  limitation states to the dashboard.
- Added shared TypeScript response types and responsive product styling.
- Added a generated ThreatLens Open Graph image and social metadata.
- Added 5 settings-policy tests; the extension suite now contains 17 tests.

### Day 6 — Release

Pending implementation.
