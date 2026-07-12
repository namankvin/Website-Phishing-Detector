export const DEFAULT_SETTINGS = Object.freeze({
  backendUrl: "http://127.0.0.1:8000",
  automaticScanning: true,
  warningThreshold: 60,
  privacyMode: false,
  diagnosticLogging: false,
});

const WARNING_THRESHOLDS = new Set([40, 60, 80]);

export function normalizeBackendUrl(value) {
  const parsed = new URL(String(value).trim());
  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error("Use an HTTP or HTTPS backend URL.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Backend URLs cannot contain credentials.");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("Remove query parameters and fragments from the backend URL.");
  }
  parsed.pathname = parsed.pathname.replace(/\/+$/, "") || "/";
  return parsed.toString().replace(/\/$/, "");
}

export function backendPermissionPattern(value) {
  const parsed = new URL(normalizeBackendUrl(value));
  return `${parsed.origin}/*`;
}

export function normalizeSettings(value = {}) {
  const threshold = Number(value.warningThreshold);
  return {
    backendUrl: normalizeBackendUrl(
      value.backendUrl ?? DEFAULT_SETTINGS.backendUrl,
    ),
    automaticScanning:
      value.automaticScanning ?? DEFAULT_SETTINGS.automaticScanning,
    warningThreshold: WARNING_THRESHOLDS.has(threshold)
      ? threshold
      : DEFAULT_SETTINGS.warningThreshold,
    privacyMode: value.privacyMode ?? DEFAULT_SETTINGS.privacyMode,
    diagnosticLogging:
      value.diagnosticLogging ?? DEFAULT_SETTINGS.diagnosticLogging,
  };
}

