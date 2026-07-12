import { getBackendUrl, isSupportedPage } from "./shared/config.js";

async function getPageSignals(tabId) {
  try {
    return await chrome.tabs.sendMessage(tabId, {
      type: "COLLECT_PAGE_SIGNALS",
    });
  } catch {
    return {
      content_inspected: false,
      title_present: false,
      form_count: 0,
      password_field_count: 0,
      iframe_count: 0,
      script_count: 0,
      download_link_count: 0,
      forms: [],
      matched_phrases: [],
      brand_terms: [],
      script_patterns: [],
      external_script_origins: [],
      iframe_sources: [],
      downloads: [],
      fullscreen_overlay_count: 0,
    };
  }
}

async function scanTab(tab) {
  if (!tab?.id || !tab.url || !isSupportedPage(tab.url)) {
    return {
      ok: false,
      error: "ThreatLens can only scan HTTP and HTTPS pages.",
      kind: "unsupported",
    };
  }

  const pageSignals = await getPageSignals(tab.id);
  const backendUrl = await getBackendUrl();

  try {
    const response = await fetch(`${backendUrl}/v1/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: tab.url,
        redirect_chain: [],
        page_signals: pageSignals,
      }),
    });

    if (!response.ok) {
      throw new Error(`Backend returned HTTP ${response.status}`);
    }

    return { ok: true, result: await response.json() };
  } catch (error) {
    return {
      ok: false,
      kind: "offline",
      error:
        error instanceof Error
          ? error.message
          : "ThreatLens could not reach the backend.",
    };
  }
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type !== "SCAN_ACTIVE_TAB") {
    return false;
  }

  chrome.tabs
    .query({ active: true, currentWindow: true })
    .then(([tab]) => scanTab(tab))
    .then(sendResponse)
    .catch((error) =>
      sendResponse({
        ok: false,
        kind: "error",
        error: error instanceof Error ? error.message : "Scan failed.",
      }),
    );

  return true;
});
