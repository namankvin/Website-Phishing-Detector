"use client";

import { useEffect, useState } from "react";

import ResultCard from "../components/ResultCard";
import URLInput from "../components/URLInput";
import type { ScanResponse } from "../types";

const API_URL = (
  process.env.NEXT_PUBLIC_THREATLENS_API_URL ?? "http://127.0.0.1:8000"
).replace(/\/$/, "");

type BackendStatus = "checking" | "online" | "offline";

function normalizedInput(value: string): string {
  const candidate = /^https?:\/\//i.test(value.trim())
    ? value.trim()
    : `https://${value.trim()}`;
  const parsed = new URL(candidate);
  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error("Enter an HTTP or HTTPS website URL.");
  }
  return parsed.toString();
}
export default function Home() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState<ScanResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [backendStatus, setBackendStatus] =
    useState<BackendStatus>("checking");

  useEffect(() => {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 4000);
    fetch(`${API_URL}/health`, { signal: controller.signal })
      .then(async (response) => {
        if (!response.ok) throw new Error();
        const health = (await response.json()) as { service?: string };
        if (health.service !== "ThreatLens API") throw new Error();
        setBackendStatus("online");
      })
      .catch(() => setBackendStatus("offline"))
      .finally(() => window.clearTimeout(timeout));
    return () => {
      controller.abort();
      window.clearTimeout(timeout);
    };
  }, []);

  async function scan() {
    setError("");
    setResult(null);
    let normalizedUrl: string;
    try {
      normalizedUrl = normalizedInput(url);
      setUrl(normalizedUrl);
    } catch {
      setError("Enter a valid HTTP or HTTPS website URL.");
      return;
    }

    setLoading(true);
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 8000);
    try {
      const response = await fetch(`${API_URL}/v1/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: normalizedUrl,
          redirect_chain: [],
          page_signals: { content_inspected: false },
        }),
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new Error(`Backend returned HTTP ${response.status}.`);
      }
      setResult((await response.json()) as ScanResponse);
      setBackendStatus("online");
    } catch (scanError) {
      setBackendStatus("offline");
      setError(
        scanError instanceof DOMException && scanError.name === "AbortError"
          ? "The backend took too long to respond. Try again shortly."
          : scanError instanceof Error
            ? scanError.message
            : "ThreatLens could not complete the scan.",
      );
    } finally {
      window.clearTimeout(timeout);
      setLoading(false);
    }
  }

  return (
    <>
      <header className="site-header">
        <div className="header-inner">
          <div className="site-brand">
            <span className="site-mark" aria-hidden="true">TL</span>
            <div><strong>ThreatLens</strong><span>Website risk console</span></div>
          </div>
          <div className={`backend-status status-${backendStatus}`}>
            <span aria-hidden="true" />
            {backendStatus === "checking" ? "Checking backend" : `Backend ${backendStatus}`}
          </div>
        </div>
      </header>

      <main className="workspace">
        <section className="workspace-heading">
          <div>
            <p className="eyebrow">URL-only inspection</p>
            <h1>Website risk scanner</h1>
          </div>
          <p>Public URL and threat-intelligence analysis</p>
        </section>

        <section className="scanner-panel">
          <URLInput
            value={url}
            loading={loading}
            onChange={setUrl}
            onSubmit={scan}
          />
          {error && <p className="error-banner" role="alert">{error}</p>}
        </section>

        {loading && (
          <section className="loading-panel" aria-live="polite">
            <span className="loading-spinner" aria-hidden="true" />
            <div><strong>Analyzing URL</strong><p>Checking lexical, domain, redirect, and reputation signals.</p></div>
          </section>
        )}

        {result ? (
          <ResultCard result={result} />
        ) : !loading ? (
          <section className="empty-state">
            <strong>Ready for inspection</strong>
            <p>Results will appear here after a URL scan.</p>
          </section>
        ) : null}
      </main>

      <footer className="site-footer">
        ThreatLens provides risk guidance and cannot guarantee that a website is safe.
      </footer>
    </>
  );
}
