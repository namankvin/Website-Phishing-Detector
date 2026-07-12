const content = document.querySelector("#content");
const settingsButton = document.querySelector("#settings");
const rescanButton = document.querySelector("#rescan");

const VERDICT_LABELS = {
  unknown: "Scan incomplete",
  safe: "No risk detected",
  low_risk: "Low risk",
  suspicious: "Suspicious website",
  dangerous: "Dangerous website",
  critical: "Critical warning",
};

const PROVIDER_LABELS = {
  no_match: "Checked · no known threat",
  malicious_match: "Known threat detected",
  api_key_missing: "API key not configured",
  api_key_invalid: "API key rejected",
  rate_limited: "Rate limited",
  timeout: "Provider timed out",
  provider_error: "Provider unavailable",
  skipped_private_or_local: "Skipped for local/private URL",
};

settingsButton.addEventListener("click", () => chrome.runtime.openOptionsPage());
rescanButton.addEventListener("click", () => runScan("RESCAN_ACTIVE_TAB"));

function escapeHtml(value) {
  const element = document.createElement("span");
  element.textContent = String(value ?? "");
  return element.innerHTML;
}

function sendMessage(type) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage({ type }, (response) => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, error: chrome.runtime.lastError.message, kind: "error" });
        return;
      }
      resolve(response);
    });
  });
}

function renderLoading(label = "Inspecting this page") {
  rescanButton.disabled = true;
  content.innerHTML = `
    <section class="status loading">
      <span class="status-dot"></span>
      <div><h2>${escapeHtml(label)}</h2><p>Collecting privacy-safe signals…</p></div>
    </section>
  `;
}

function renderError(response) {
  rescanButton.disabled = false;
  const unsupported = response?.kind === "unsupported";
  const timedOut = response?.kind === "timeout";
  const heading = unsupported
    ? "Unsupported page"
    : timedOut
      ? "Backend timed out"
      : "Scan unavailable";
  content.innerHTML = `
    <section class="status error">
      <span class="status-dot"></span>
      <div>
        <h2>${heading}</h2>
        <p>${escapeHtml(response?.error ?? "ThreatLens could not complete the scan.")}</p>
      </div>
    </section>
    ${unsupported ? "" : '<button id="retry" class="command" type="button">Try again</button>'}
  `;
  document.querySelector("#retry")?.addEventListener("click", () => runScan("RESCAN_ACTIVE_TAB"));
}

function reasonMarkup(reasons) {
  if (!reasons?.length) {
    return '<p class="empty">No risk signals were detected by the completed analyzers.</p>';
  }
  return `<ul class="reasons">${reasons
    .slice(0, 5)
    .map(
      (reason) => `
        <li>
          <div><strong>${escapeHtml(reason.title)}</strong><p>${escapeHtml(reason.description)}</p></div>
          <span>${reason.score_contribution ? `+${escapeHtml(reason.score_contribution)}` : "Info"}</span>
        </li>
      `,
    )
    .join("")}</ul>`;
}

function renderResult(result, cached) {
  rescanButton.disabled = false;
  const provider = result.providers?.google_safe_browsing ?? {};
  const inspected = Boolean(result.signals?.page?.content_inspected);
  const redirectCount = Math.max(0, (result.redirect_chain?.length ?? 1) - 1);
  const scanLabel = result.partial_scan ? "Partial scan" : "Completed scan";
  const limitations = result.limitations?.length
    ? `<ul class="limitations">${result.limitations.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`
    : '<p class="detail-value success-text">All configured analyzers completed.</p>';

  content.innerHTML = `
    <section class="status ${escapeHtml(result.verdict)}">
      <span class="status-dot"></span>
      <div>
        <div class="status-heading">
          <h2>${escapeHtml(VERDICT_LABELS[result.verdict] ?? result.verdict)}</h2>
          <span class="scan-chip ${result.partial_scan ? "partial" : "complete"}">${scanLabel}${cached ? " · cached" : ""}</span>
        </div>
        <p>${escapeHtml(result.summary)}</p>
      </div>
    </section>

    <p class="url" title="${escapeHtml(result.normalized_url)}">${escapeHtml(result.normalized_url)}</p>

    <div class="score-row">
      <span>Risk score</span>
      <strong>${escapeHtml(result.score)}<small>/100</small></strong>
    </div>

    <section class="reason-section">
      <h3>Key findings</h3>
      ${reasonMarkup(result.reasons)}
    </section>

    <details>
      <summary>Inspection details</summary>
      <dl>
        <div><dt>Safe Browsing</dt><dd>${escapeHtml(PROVIDER_LABELS[provider.status] ?? provider.status ?? "Not reported")}</dd></div>
        <div><dt>Page content</dt><dd>${inspected ? "Inspected privately" : "Not inspected"}</dd></div>
        <div><dt>Redirects</dt><dd>${redirectCount ? `${redirectCount} observed` : "None observed"}</dd></div>
        <div><dt>ML analysis</dt><dd>${result.ml?.available ? escapeHtml(result.ml.model_name ?? "Available") : "Not configured"}</dd></div>
        <div><dt>Scan time</dt><dd>${escapeHtml(result.scan_time_ms)} ms</dd></div>
      </dl>
      <h4>Coverage</h4>
      ${limitations}
    </details>
  `;
}

async function runScan(type = "SCAN_ACTIVE_TAB") {
  renderLoading(type === "RESCAN_ACTIVE_TAB" ? "Rescanning this page" : "Inspecting this page");
  const response = await sendMessage(type);
  if (!response?.ok) {
    renderError(response);
    return;
  }
  renderResult(response.result, Boolean(response.cached));
}

runScan();
