# ThreatLens

ThreatLens is a Chrome Manifest V3 extension and FastAPI service that will
identify phishing, scam, and malicious websites using explainable signals.

This repository is currently at the **Day 3 page-analysis checkpoint**. The
extension privately inspects the active page for form, scam-text, script,
iframe, branding, overlay, and download signals. It sends only bounded finding
codes and structural summaries to the backend, which combines them with URL
evidence in an explainable score. Reputation analysis is still pending, so
zero-risk scans remain `unknown` instead of being presented as definitively safe.

## Repository

```text
backend/    FastAPI application and scan contract
extension/  Unpacked Chrome Manifest V3 extension
frontend/   Next.js demonstration dashboard
docs/       Beginner-friendly architecture and development guide
```

## Run the Day 1 checkpoint

Create and activate a virtual environment, then install the backend:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements-dev.txt
uvicorn backend.main:app --reload --port 8000
```

Open `http://127.0.0.1:8000/health` to verify the API.

To load the extension:

1. Open `chrome://extensions`.
2. Enable **Developer mode**.
3. Choose **Load unpacked** and select the `extension/` directory.
4. Open an HTTP or HTTPS page and click the ThreatLens toolbar button.

The extension defaults to `http://127.0.0.1:8000`. Change it from the extension
options page if needed.

## Documentation

See [docs/THREATLENS_GUIDE.md](docs/THREATLENS_GUIDE.md) for the data flow,
library explanations, syntax walkthroughs, privacy model, and daily log.

## Current limitations

- Day 3 analyzes URLs and public page structure, but not external reputation.
- Safe verdicts remain unavailable until the complete scan pipeline exists.
- Only HTTP and HTTPS tabs are supported.
- The backend must be running locally.
- A ThreatLens result is guidance, never a guarantee that a website is safe.

## Tests

```bash
source .venv/bin/activate
pytest -q
node --test extension/tests/page-analysis.test.js
```

## License

MIT
