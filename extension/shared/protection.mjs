export const RESULT_TTL_MS = 10 * 60 * 1000;
export const BYPASS_TTL_MS = 15 * 60 * 1000;
export const MAX_REDIRECT_URLS = 10;

export function resultKey(tabId) {
  return `result:${tabId}`;
}

export function navigationKey(tabId) {
  return `navigation:${tabId}`;
}

export function warningKey(tabId) {
  return `warning:${tabId}`;
}

export function bypassKey(tabId) {
  return `bypass:${tabId}`;
}

export function lastSafeKey(tabId) {
  return `last-safe:${tabId}`;
}

export function isFreshResult(entry, url, now = Date.now()) {
  return Boolean(entry && entry.url === url && entry.expiresAt > now && entry.result);
}

export function isBypassActive(entry, url, now = Date.now()) {
  return Boolean(entry && entry.url === url && entry.expiresAt > now);
}

export function appendNavigationUrl(urls, url) {
  const next = Array.isArray(urls) ? [...urls] : [];
  if (!url || next.at(-1) === url) return next.slice(-MAX_REDIRECT_URLS);
  next.push(url);
  return next.slice(-MAX_REDIRECT_URLS);
}

export function shouldWarn(result, threshold = 60) {
  return Boolean(
    result &&
      result.score >= threshold &&
      ["suspicious", "dangerous", "critical"].includes(result.verdict),
  );
}

export function badgeForResult(result) {
  if (!result || result.score < 40) return { text: "", color: "#64757a" };
  if (["dangerous", "critical"].includes(result.verdict)) {
    return { text: "!!", color: "#b42318" };
  }
  return { text: "!", color: "#d06f22" };
}
