# ThreatLens

ThreatLens is a Chrome Manifest V3 extension and FastAPI service that will
identify phishing, scam, and malicious websites using explainable signals.

This repository is currently at the **Day 1 foundation checkpoint**. The
extension can inspect the active tab, collect privacy-preserving page metadata,
call the backend, and display a contract-valid result. Risk analyzers and real
scoring are added in later checkpoints; until then, scans correctly return an
`unknown` partial result instead of claiming a page is safe.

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
pip install -r backend/requirements.txt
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

- Day 1 does not classify websites yet.
- Only HTTP and HTTPS tabs are supported.
- The backend must be running locally.
- A ThreatLens result is guidance, never a guarantee that a website is safe.

## License

MIT
