import { getBackendUrl, isSupportedPage } from "./shared/config.js";
import {
  BYPASS_TTL_MS,
  RESULT_TTL_MS,
  appendNavigationUrl,
  badgeForResult,
  bypassKey,
  isBypassActive,
  isFreshResult,
  lastSafeKey,
  navigationKey,
  resultKey,
  shouldWarn,
  warningKey,
} from "./shared/protection.mjs";
import { DEFAULT_SETTINGS, normalizeSettings } from "./shared/settings.mjs";

const scanTokens = new Map();
const debounceTimers = new Map();
const navigationStates = new Map();
const WARNING_PAGE = chrome.runtime.getURL("warning/warning.html");

function emptyPageSignals() {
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

async function sessionValue(key) {
  return (await chrome.storage.session.get(key))[key];
}

async function getSettings() {
  return normalizeSettings(
    await chrome.storage.sync.get(DEFAULT_SETTINGS),
  );
}

async function diagnosticLog(event, details = {}) {
  const { diagnosticLogging } = await getSettings();
  if (diagnosticLogging) {
    console.info(`[ThreatLens] ${event}`, details);
  }
}

async function getPageSignals(tabId) {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      return await chrome.tabs.sendMessage(tabId, {
        type: "COLLECT_PAGE_SIGNALS",
      });
    } catch {
      if (attempt === 0) {
        await new Promise((resolve) => setTimeout(resolve, 250));
      }
    }
  }
  return emptyPageSignals();
}

async function getRedirectChain(tabId, currentUrl) {
  const navigation =
    navigationStates.get(tabId) ?? (await sessionValue(navigationKey(tabId)));
  return appendNavigationUrl(navigation?.urls, currentUrl);
}

async function clearBadge(tabId) {
  await chrome.action.setBadgeText({ tabId, text: "" });
  await chrome.action.setTitle({ tabId, title: "Open ThreatLens" });
}

async function applyBadge(tabId, result) {
  const badge = badgeForResult(result);
  await chrome.action.setBadgeBackgroundColor({ tabId, color: badge.color });
  await chrome.action.setBadgeText({ tabId, text: badge.text });
  await chrome.action.setTitle({
    tabId,
    title: badge.text
      ? `ThreatLens: ${result.verdict} (${result.score}/100)`
      : "Open ThreatLens",
  });
}

async function maybeShowWarning(tabId, url, result, warningThreshold) {
  if (!shouldWarn(result, warningThreshold)) return;

  const bypass = await sessionValue(bypassKey(tabId));
  if (isBypassActive(bypass, url)) return;

  const returnUrl = await sessionValue(lastSafeKey(tabId));
  await chrome.storage.session.set({
    [warningKey(tabId)]: {
      originalUrl: url,
      returnUrl: returnUrl?.url && returnUrl.url !== url ? returnUrl.url : "",
      result,
      createdAt: Date.now(),
    },
  });
  await chrome.tabs.update(tabId, { url: WARNING_PAGE });
}

async function cachedResult(tabId, url) {
  const entry = await sessionValue(resultKey(tabId));
  return isFreshResult(entry, url) ? entry.result : null;
}

async function scanTab(tab, { force = false } = {}) {
  if (!tab?.id || !tab.url || !isSupportedPage(tab.url)) {
    return {
      ok: false,
      error: "ThreatLens can only scan HTTP and HTTPS pages.",
      kind: "unsupported",
    };
  }

  const tabId = tab.id;
  const scannedUrl = tab.url;
  const settings = await getSettings();
  if (!force) {
    const cached = await cachedResult(tabId, scannedUrl);
    if (cached) return { ok: true, result: cached, cached: true };
  }

  const token = crypto.randomUUID();
  scanTokens.set(tabId, token);
  const pageSignals = settings.privacyMode
    ? emptyPageSignals()
    : await getPageSignals(tabId);
  const redirectChain = await getRedirectChain(tabId, scannedUrl);
  const backendUrl = await getBackendUrl();
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);

  try {
    const response = await fetch(`${backendUrl}/v1/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: scannedUrl,
        redirect_chain: redirectChain,
        page_signals: pageSignals,
      }),
      signal: controller.signal,
    });
    if (!response.ok) throw new Error(`Backend returned HTTP ${response.status}`);

    const result = await response.json();
    const currentTab = await chrome.tabs.get(tabId);
    if (scanTokens.get(tabId) !== token || currentTab.url !== scannedUrl) {
      return { ok: false, kind: "stale", error: "The tab navigated during the scan." };
    }

    await chrome.storage.session.set({
      [resultKey(tabId)]: {
        url: scannedUrl,
        result,
        createdAt: Date.now(),
        expiresAt: Date.now() + RESULT_TTL_MS,
      },
    });
    if (result.verdict === "safe" && !result.partial_scan) {
      await chrome.storage.session.set({
        [lastSafeKey(tabId)]: { url: scannedUrl, recordedAt: Date.now() },
      });
    }
    await applyBadge(tabId, result);
    await maybeShowWarning(tabId, scannedUrl, result, settings.warningThreshold);
    await diagnosticLog("scan_completed", {
      cached: false,
      partial: result.partial_scan,
      score: result.score,
      verdict: result.verdict,
    });
    return { ok: true, result, cached: false };
  } catch (error) {
    await diagnosticLog("scan_failed", {
      kind: error?.name === "AbortError" ? "timeout" : "offline",
    });
    return {
      ok: false,
      kind: error?.name === "AbortError" ? "timeout" : "offline",
      error:
        error?.name === "AbortError"
          ? "ThreatLens timed out while contacting the backend."
          : error instanceof Error
            ? error.message
            : "ThreatLens could not reach the backend.",
    };
  } finally {
    clearTimeout(timeout);
    if (scanTokens.get(tabId) === token) scanTokens.delete(tabId);
  }
}

async function activeTabResponse({ force = false } = {}) {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.id && tab.url === WARNING_PAGE) {
    const context = await sessionValue(warningKey(tab.id));
    if (context?.result) return { ok: true, result: context.result, cached: true };
  }
  return scanTab(tab, { force });
}

function scheduleAutomaticScan(tabId) {
  clearTimeout(debounceTimers.get(tabId));
  const timer = setTimeout(async () => {
    debounceTimers.delete(tabId);
    const { automaticScanning } = await getSettings();
    if (!automaticScanning) return;
    try {
      const tab = await chrome.tabs.get(tabId);
      await scanTab(tab);
    } catch {
      // The tab may have closed between navigation and the debounce callback.
    }
  }, 600);
  debounceTimers.set(tabId, timer);
}

chrome.webNavigation.onBeforeNavigate.addListener(
  async (details) => {
    if (details.frameId !== 0) return;
    scanTokens.delete(details.tabId);
    clearTimeout(debounceTimers.get(details.tabId));
    const navigation = {
      urls: [details.url],
      startedAt: Date.now(),
    };
    navigationStates.set(details.tabId, navigation);
    await chrome.storage.session.remove([
      resultKey(details.tabId),
      warningKey(details.tabId),
    ]);
    await chrome.storage.session.set({
      [navigationKey(details.tabId)]: navigation,
    });
    await clearBadge(details.tabId);
  },
  { url: [{ schemes: ["http", "https"] }] },
);

chrome.webNavigation.onCommitted.addListener(
  async (details) => {
    if (details.frameId !== 0) return;
    const key = navigationKey(details.tabId);
    const navigation =
      navigationStates.get(details.tabId) ?? (await sessionValue(key));
    const committed = {
      urls: appendNavigationUrl(navigation?.urls, details.url),
      documentId: details.documentId,
      transitionQualifiers: details.transitionQualifiers ?? [],
      committedAt: Date.now(),
    };
    navigationStates.set(details.tabId, committed);
    await chrome.storage.session.set({ [key]: committed });
  },
  { url: [{ schemes: ["http", "https"] }] },
);

chrome.webNavigation.onCompleted.addListener(
  (details) => {
    if (details.frameId === 0) scheduleAutomaticScan(details.tabId);
  },
  { url: [{ schemes: ["http", "https"] }] },
);

chrome.tabs.onRemoved.addListener((tabId) => {
  scanTokens.delete(tabId);
  navigationStates.delete(tabId);
  clearTimeout(debounceTimers.get(tabId));
  debounceTimers.delete(tabId);
  chrome.storage.session.remove([
    resultKey(tabId),
    navigationKey(tabId),
    warningKey(tabId),
    bypassKey(tabId),
    lastSafeKey(tabId),
  ]);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const respond = async () => {
    if (message?.type === "SCAN_ACTIVE_TAB") return activeTabResponse();
    if (message?.type === "RESCAN_ACTIVE_TAB") return activeTabResponse({ force: true });

    const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const tabId = sender.tab?.id ?? activeTab?.id;
    if (!tabId) return { ok: false, error: "No active tab is available." };

    if (message?.type === "GET_WARNING_CONTEXT") {
      return { ok: true, context: await sessionValue(warningKey(tabId)) };
    }
    if (message?.type === "CONTINUE_WARNING") {
      const context = await sessionValue(warningKey(tabId));
      if (!context?.originalUrl) return { ok: false, error: "Warning context expired." };
      await chrome.storage.session.set({
        [bypassKey(tabId)]: {
          url: context.originalUrl,
          expiresAt: Date.now() + BYPASS_TTL_MS,
        },
      });
      await chrome.tabs.update(tabId, { url: context.originalUrl });
      return { ok: true };
    }
    if (message?.type === "LEAVE_WARNING") {
      const context = await sessionValue(warningKey(tabId));
      if (context?.returnUrl) {
        await chrome.tabs.update(tabId, { url: context.returnUrl });
      } else {
        await chrome.tabs.remove(tabId);
      }
      return { ok: true };
    }
    if (message?.type === "CLOSE_WARNING") {
      await chrome.tabs.remove(tabId);
      return { ok: true };
    }
    return { ok: false, error: "Unknown ThreatLens message." };
  };

  respond().then(sendResponse).catch((error) =>
    sendResponse({
      ok: false,
      error: error instanceof Error ? error.message : "ThreatLens operation failed.",
    }),
  );
  return true;
});
