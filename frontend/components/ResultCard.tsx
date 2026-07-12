import type { ScanResponse } from "../types";

const VERDICT_LABELS: Record<string, string> = {
  unknown: "Incomplete",
  safe: "No risk detected",
  low_risk: "Low risk",
  suspicious: "Suspicious",
  dangerous: "Dangerous",
  critical: "Critical",
};

const CATEGORY_LABELS: Record<string, string> = {
  reputation: "Reputation",
  url_domain: "URL and domain",
  forms_content: "Forms and content",
  redirects: "Redirects",
  scripts_downloads: "Scripts and downloads",
  confirmed_evidence_floor: "Confirmed-threat adjustment",
};

const PROVIDER_LABELS: Record<string, string> = {
  no_match: "Checked · no known threat",
  malicious_match: "Known threat detected",
  api_key_missing: "API key not configured",
  api_key_invalid: "API key rejected",
  rate_limited: "Rate limited",
  timeout: "Provider timed out",
  provider_error: "Provider unavailable",
  skipped_private_or_local: "Skipped for local/private URL",
};

export default function ResultCard({ result }: { result: ScanResponse }) {
  const provider = result.providers.google_safe_browsing;
  const categories = Object.entries(result.score_breakdown).filter(
    ([, value]) => value > 0,
  );

  return (
    <section className="result-panel" aria-live="polite">
      <div className={`result-status verdict-${result.verdict}`}>
        <div>
          <span className="result-kicker">
            {result.partial_scan ? "Partial scan" : "Completed scan"}
          </span>
          <h2>{VERDICT_LABELS[result.verdict] ?? result.verdict}</h2>
          <p>{result.summary}</p>
        </div>
        <div className="score-display">
          <strong>{result.score}</strong>
          <span>/100</span>
        </div>
      </div>

      <div className="result-url" title={result.normalized_url}>
        {result.normalized_url}
      </div>

      <div className="result-grid">
        <section className="result-section">
          <h3>Risk breakdown</h3>
          {categories.length ? (
            <div className="breakdown-list">
              {categories.map(([category, score]) => (
                <div key={category}>
                  <span>{CATEGORY_LABELS[category] ?? category}</span>
                  <div className="meter" aria-hidden="true">
                    <span style={{ width: `${Math.min(100, score * 2.5)}%` }} />
                  </div>
                  <strong>+{score}</strong>
                </div>
              ))}
            </div>
          ) : (
            <p className="empty-copy">No analyzer contributed risk points.</p>
          )}
        </section>

        <section className="result-section">
          <h3>Inspection status</h3>
          <dl className="inspection-list">
            <div>
              <dt>Safe Browsing</dt>
              <dd>{PROVIDER_LABELS[provider?.status ?? ""] ?? provider?.status ?? "Not reported"}</dd>
            </div>
            <div>
              <dt>Page content</dt>
              <dd>Unavailable in web console</dd>
            </div>
            <div>
              <dt>Redirects</dt>
              <dd>{Math.max(0, result.redirect_chain.length - 1)} observed</dd>
            </div>
            <div>
              <dt>ML layer</dt>
              <dd>{result.ml.available ? result.ml.model_name ?? "Available" : "Not configured"}</dd>
            </div>
            <div>
              <dt>Duration</dt>
              <dd>{result.scan_time_ms} ms</dd>
            </div>
          </dl>
        </section>
      </div>

      <section className="result-section findings-section">
        <h3>Findings</h3>
        {result.reasons.length ? (
          <ul className="finding-list">
            {result.reasons.map((reason) => (
              <li key={`${reason.category}-${reason.code}`}>
                <div>
                  <strong>{reason.title}</strong>
                  <p>{reason.description}</p>
                </div>
                <span>{reason.score_contribution ? `+${reason.score_contribution}` : "Info"}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="empty-copy">No risk signals were detected by the completed analyzers.</p>
        )}
      </section>

      {result.limitations.length > 0 && (
        <details className="limitations-panel">
          <summary>Scan limitations</summary>
          <ul>
            {result.limitations.map((limitation) => (
              <li key={limitation}>{limitation}</li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
