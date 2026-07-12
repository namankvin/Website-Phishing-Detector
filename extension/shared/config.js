import { DEFAULT_SETTINGS, normalizeBackendUrl } from "./settings.mjs";

export const DEFAULT_BACKEND_URL = DEFAULT_SETTINGS.backendUrl;

export async function getBackendUrl() {
  const { backendUrl } = await chrome.storage.sync.get({
    backendUrl: DEFAULT_BACKEND_URL,
  });
  return normalizeBackendUrl(backendUrl);
}

export function isSupportedPage(url) {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}
