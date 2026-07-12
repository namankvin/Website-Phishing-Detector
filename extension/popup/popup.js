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
  const reason = result.reasons?.[0]?.description ?? "No explanation was returned.";
  content.innerHTML = `
    <section class="status ${escapeHtml(result.verdict)}">
      <span class="status-dot"></span>
      <div>
        <h2>${result.verdict === "unknown" ? "Not classified yet" : escapeHtml(result.verdict)}</h2>
        <p>${escapeHtml(result.summary)}</p>
      </div>
    </section>
    <p class="url" title="${escapeHtml(result.normalized_url)}">${escapeHtml(result.normalized_url)}</p>
    <p class="reason">${escapeHtml(reason)}</p>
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

