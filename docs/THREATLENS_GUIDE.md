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

The Day 2 checkpoint adds deterministic URL analysis and explainable scoring.
Page and reputation analyzers are not available yet, so a URL with no detected
warning remains `unknown` and `partial` rather than being called safe.

## 2. Current Data Flow

```mermaid
sequenceDiagram
    actor User
    participant Popup as Extension popup
    participant Worker as MV3 service worker
    participant Page as Content script
    participant API as FastAPI backend
    participant Analyzer as URL analyzer
    participant Scorer as Risk scorer

    User->>Popup: Opens ThreatLens
    Popup->>Worker: SCAN_ACTIVE_TAB
    Worker->>Page: COLLECT_PAGE_SIGNALS
    Page-->>Worker: Counts only, no field values
    Worker->>API: POST /v1/scan
    API->>Analyzer: Normalize and extract URL signals
    Analyzer-->>Scorer: Typed evidence
    Scorer-->>API: Capped score, verdict, reasons
    API-->>Worker: Explainable partial result
    Worker-->>Popup: Scan response
    Popup-->>User: Unknown, not falsely safe
```

The content script can inspect the page's DOM, but Day 1 only collects:

- Whether a title exists.
- Number of forms.
- Number of password fields.
- Number of iframes.
- Number of scripts.
- Number of links with a `download` attribute.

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
│   │       └── url_analyzer.py URL normalization and features
│   ├── tests/               URL, scoring, and API tests
│   ├── main.py             Uvicorn-compatible entry point
│   └── requirements.txt    Python packages
├── extension/
│   ├── background.js       Network calls and extension coordination
│   ├── content.js          Privacy-safe DOM signal collection
│   ├── manifest.json       Chrome permissions and entry points
│   ├── options/            Backend URL settings
│   ├── popup/              Toolbar popup
│   ├── shared/             Shared extension configuration
│   └── warning/            Future full-tab warning UI
├── frontend/               Next.js demonstration dashboard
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

### Chrome Manifest V3

`manifest.json` tells Chrome what the extension contains and what it may do.
Day 1 uses these permissions:

- `activeTab`: temporarily interact with the page the user is viewing.
- `tabs`: obtain the active tab URL.
- `storage`: remember the selected backend URL.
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

The existing dashboard uses:

- Next.js for application routing and production builds.
- React for interactive UI state.
- TypeScript for compile-time type checking.
- Tailwind CSS for utility-based styling.

The dashboard is polished and connected to the backend during Day 5.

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
  "version": "0.1.0",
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
    "title_present": true,
    "form_count": 0,
    "password_field_count": 0,
    "iframe_count": 0,
    "script_count": 3,
    "download_link_count": 0
  }
}
```

Day 2 returns:

- An explainable URL score from `0` to the URL-category cap of `20`.
- A `low_risk` verdict when the URL category reaches 20.
- An `unknown` verdict when no URL warning exists but the scan is incomplete.
- `scan_status: "partial"`.
- Structured features, detected signal codes, reasons, and score contributions.

This distinction is important: zero calculated risk is not evidence of safety
when no analysis has taken place.

## 6. Security And Privacy Model

- API keys will exist only in backend environment variables.
- `.env` files are excluded from Git; `.env.example` contains empty templates.
- The backend does not fetch arbitrary websites.
- The extension sends counts and predefined findings instead of full HTML.
- The extension never reads input values, passwords, cookies, or tokens.
- Only HTTP and HTTPS tabs are supported.
- Pydantic rejects malformed and unexpected API input.
- CORS currently permits Chrome extensions and local development origins.
- Embedded URL credentials are detected but removed from returned URLs.
- Token, password, session, key, auth, and code query values are redacted.
- Private and local hosts are marked ineligible for reputation-provider calls.
- URL fragments are removed during normalization.

## 7. Run And Verify

```bash
source .venv/bin/activate
pip install -r backend/requirements-dev.txt
uvicorn backend.main:app --reload --port 8000
```

Verify the health route:

```bash
curl http://127.0.0.1:8000/health
```

Verify a scan:

```bash
curl -X POST http://127.0.0.1:8000/v1/scan \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com","redirect_chain":[],"page_signals":{}}'
```

Run the full test suite:

```bash
pytest -q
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

Pending implementation.

### Day 4 — Reputation And Automatic Protection

Pending implementation.

### Day 5 — Product Polish

Pending implementation.

### Day 6 — Release

Pending implementation.
