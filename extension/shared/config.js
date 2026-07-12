export const DEFAULT_BACKEND_URL = "http://127.0.0.1:8000";

export async function getBackendUrl() {
  const { backendUrl } = await chrome.storage.sync.get({
    backendUrl: DEFAULT_BACKEND_URL,
  });
  return backendUrl.replace(/\/$/, "");
}

export function isSupportedPage(url) {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

