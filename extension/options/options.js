import {
  DEFAULT_SETTINGS,
  backendPermissionPattern,
  normalizeBackendUrl,
  normalizeSettings,
} from "../shared/settings.mjs";

const form = document.querySelector("#settings-form");
const backendInput = document.querySelector("#backend-url");
const automaticInput = document.querySelector("#automatic-scanning");
const privacyInput = document.querySelector("#privacy-mode");
const diagnosticsInput = document.querySelector("#diagnostic-logging");
const message = document.querySelector("#message");
const connectionStatus = document.querySelector("#connection-status");

function renderSettings(settings) {
  backendInput.value = settings.backendUrl;
  automaticInput.checked = settings.automaticScanning;
  privacyInput.checked = settings.privacyMode;
  diagnosticsInput.checked = settings.diagnosticLogging;
  document.querySelector(
    `input[name="warning-threshold"][value="${settings.warningThreshold}"]`,
  ).checked = true;
}

async function ensureBackendPermission(backendUrl) {
  const origins = [backendPermissionPattern(backendUrl)];
  if (await chrome.permissions.contains({ origins })) return true;
  return chrome.permissions.request({ origins });
}

async function testConnection() {
  connectionStatus.className = "hint checking";
  connectionStatus.textContent = "Checking backend…";
  let timeout;
  try {
    const backendUrl = normalizeBackendUrl(backendInput.value);
    if (!(await ensureBackendPermission(backendUrl))) {
      throw new Error("Backend permission was not granted.");
    }
    const controller = new AbortController();
    timeout = setTimeout(() => controller.abort(), 5000);
    const response = await fetch(`${backendUrl}/health`, { signal: controller.signal });
    if (!response.ok) throw new Error(`Backend returned HTTP ${response.status}.`);
    const health = await response.json();
    if (health.service !== "ThreatLens API") {
      throw new Error("This URL does not point to a ThreatLens backend.");
    }
    connectionStatus.className = "hint success";
    connectionStatus.textContent = `Connected to ${health.service} v${health.version}.`;
    return true;
  } catch (error) {
    connectionStatus.className = "hint error";
    connectionStatus.textContent =
      error?.name === "AbortError"
        ? "Connection timed out."
        : error instanceof Error
          ? error.message
          : "Connection failed.";
    return false;
  } finally {
    clearTimeout(timeout);
  }
}

renderSettings(normalizeSettings(await chrome.storage.sync.get(DEFAULT_SETTINGS)));

document.querySelector("#test-backend").addEventListener("click", testConnection);

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  message.className = "";
  try {
    const backendUrl = normalizeBackendUrl(backendInput.value);
    if (!(await ensureBackendPermission(backendUrl))) {
      throw new Error("Backend permission is required to save this URL.");
    }
    const settings = normalizeSettings({
      backendUrl,
      automaticScanning: automaticInput.checked,
      warningThreshold: Number(
        document.querySelector('input[name="warning-threshold"]:checked').value,
      ),
      privacyMode: privacyInput.checked,
      diagnosticLogging: diagnosticsInput.checked,
    });
    await chrome.storage.sync.set(settings);
    renderSettings(settings);
    message.className = "success";
    message.textContent = "Settings saved.";
  } catch (error) {
    message.className = "error";
    message.textContent = error instanceof Error ? error.message : "Settings could not be saved.";
  }
});
