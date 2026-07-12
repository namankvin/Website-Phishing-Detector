const content = document.querySelector("#content");
const settingsButton = document.querySelector("#settings");

settingsButton.addEventListener("click", () => chrome.runtime.openOptionsPage());

function escapeHtml(value) {
  const element = document.createElement("span");
  element.textContent = value;
  return element.innerHTML;
}

function renderError(message) {
  content.innerHTML = `
    <section class="status error">
      <span class="status-dot"></span>
      <div>
        <h2>Scan unavailable</h2>
        <p>${escapeHtml(message)}</p>
      </div>
    </section>
  `;
}

function renderResult(result) {
  const labels = {
    unknown: "Scan incomplete",
    safe: "No risk detected",
    low_risk: "Low URL risk",
    suspicious: "Suspicious website",
    dangerous: "Dangerous website",
    critical: "Critical warning",
  };
  const reasons = (result.reasons ?? [])
    .slice(0, 3)
    .map(
      (reason) => `
        <li>
          <span>${escapeHtml(reason.title)}</span>
          <strong>+${escapeHtml(reason.score_contribution)}</strong>
        </li>
      `,
    )
    .join("");
  content.innerHTML = `
    <section class="status ${escapeHtml(result.verdict)}">
      <span class="status-dot"></span>
      <div>
        <h2>${escapeHtml(labels[result.verdict] ?? result.verdict)}</h2>
        <p>${escapeHtml(result.summary)}</p>
      </div>
    </section>
    <p class="url" title="${escapeHtml(result.normalized_url)}">${escapeHtml(result.normalized_url)}</p>
    <div class="score-row">
      <span>URL risk score</span>
      <strong>${escapeHtml(result.score)}<small>/100</small></strong>
    </div>
    ${reasons ? `<ul class="reasons">${reasons}</ul>` : ""}
  `;
}

chrome.runtime.sendMessage({ type: "SCAN_ACTIVE_TAB" }, (response) => {
  if (chrome.runtime.lastError) {
    renderError(chrome.runtime.lastError.message);
    return;
  }
  if (!response?.ok) {
    renderError(response?.error ?? "ThreatLens could not complete the scan.");
    return;
  }
  renderResult(response.result);
});
