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

The Day 1 checkpoint completes the communication foundation. It deliberately
does not classify websites yet. The backend returns `unknown` and `partial`
until real analyzers are introduced.

## 2. Day 1 Data Flow

```mermaid
sequenceDiagram
    actor User
    participant Popup as Extension popup
    participant Worker as MV3 service worker
    participant Page as Content script
    participant API as FastAPI backend

    User->>Popup: Opens ThreatLens
    Popup->>Worker: SCAN_ACTIVE_TAB
    Worker->>Page: COLLECT_PAGE_SIGNALS
    Page-->>Worker: Counts only, no field values
    Worker->>API: POST /v1/scan
    API-->>Worker: Validated partial result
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
│   │   └── schemas.py      Validated request/response models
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

Day 1 returns:

- `score: 0`, because no scoring rules have run.
- `verdict: "unknown"`, not `safe`.
- `scan_status: "partial"`.
- A limitation explaining which analyzers are still unavailable.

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

## 7. Run And Verify

```bash
source .venv/bin/activate
pip install -r backend/requirements.txt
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

Pending implementation.

### Day 3 — Page Analysis

Pending implementation.

### Day 4 — Reputation And Automatic Protection

Pending implementation.

### Day 5 — Product Polish

Pending implementation.

### Day 6 — Release

Pending implementation.

