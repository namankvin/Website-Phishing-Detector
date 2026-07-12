# ThreatLens

ThreatLens is a Chrome Manifest V3 extension and FastAPI service that will
identify phishing, scam, and malicious websites using explainable signals.

This repository is currently at the **Day 5 product-polish checkpoint**. The
extension now has complete popup, warning, retry, rescan, provider, redirect,
coverage, and settings states. The Next.js dashboard is a working URL-only scan
console with backend health, score breakdowns, reasons, and limitations.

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
cp .env.example .env
uvicorn backend.main:app --reload --port 8000 --env-file .env
```

Open `http://127.0.0.1:8000/health` to verify the API.

To load the extension:

1. Open `chrome://extensions`.
2. Enable **Developer mode**.
3. Choose **Load unpacked** and select the `extension/` directory.
4. Open an HTTP or HTTPS page and click the ThreatLens toolbar button.

The extension defaults to `http://127.0.0.1:8000`. Change it from the extension
options page if needed.

## Google Safe Browsing

For live reputation checks:

1. Create or select a project in Google Cloud Console.
2. Enable **Safe Browsing API** for that project.
3. Create an API key under **APIs & Services → Credentials**.
4. Restrict the key to the Safe Browsing API.
5. Set `GOOGLE_SAFE_BROWSING_API_KEY` in the root `.env` file.
6. Restart FastAPI.

The key stays in the backend and is never stored in the extension. Safe
Browsing remains free for this non-commercial academic project.

## Documentation

See [docs/THREATLENS_GUIDE.md](docs/THREATLENS_GUIDE.md) for the data flow,
library explanations, syntax walkthroughs, privacy model, and daily log.

## Web console

With FastAPI running, start the dashboard in another terminal:

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:3000`. Set `NEXT_PUBLIC_THREATLENS_API_URL` before
starting Next.js when the backend does not use `http://127.0.0.1:8000`.

The web console performs URL and reputation analysis only. Full page inspection
is available through the Chrome extension.

## Current limitations

- Safe verdicts require a completed page inspection and reputation lookup.
- Missing, invalid, timed-out, or rate-limited provider checks produce partial
  results rather than safe verdicts.
- Only HTTP and HTTPS tabs are supported.
- The backend must be running locally.
- A ThreatLens result is guidance, never a guarantee that a website is safe.

## Tests

```bash
source .venv/bin/activate
pytest -q
node --test extension/tests/page-analysis.test.js extension/tests/protection.test.mjs
node --test extension/tests/settings.test.mjs
```

## License

MIT
