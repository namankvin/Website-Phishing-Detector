(function attachPageAnalysis(root, factory) {
  const api = factory();
  root.ThreatLensPageAnalysis = api;
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function createPageAnalysis() {
  "use strict";

  const PHRASE_RULES = [
    ["ACCOUNT_SUSPENDED", /account\s+(?:has\s+been\s+)?(?:suspended|locked|disabled)/i],
    ["VERIFY_IMMEDIATELY", /(?:verify|confirm)\s+(?:your\s+)?(?:account|identity).{0,30}(?:immediately|now|urgent)/i],
    ["UNUSUAL_ACTIVITY", /(?:unusual|suspicious)\s+(?:account\s+)?activity/i],
    ["PAYMENT_FAILED", /payment\s+(?:has\s+)?(?:failed|declined|overdue)/i],
    ["FAKE_GIVEAWAY", /(?:claim|collect).{0,30}(?:prize|reward|giveaway|gift)/i],
    ["VIRUS_ALERT", /(?:virus|malware|spyware)\s+(?:was\s+)?(?:detected|found)/i],
    ["TECH_SUPPORT_URGENCY", /(?:call|contact)\s+(?:technical\s+)?support.{0,40}(?:immediately|now|urgent)/i],
    ["CLICK_ALLOW", /click\s+["']?allow["']?\s+to\s+(?:continue|proceed|verify|watch)/i],
    ["FAKE_CAPTCHA", /(?:captcha|not\s+a\s+robot).{0,50}(?:allow|notification|press|windows\s*\+\s*r)/i],
    ["CLIPBOARD_INSTRUCTION", /(?:paste|copy).{0,40}(?:command|powershell|terminal|run\s+dialog)/i],
    ["SEED_PHRASE_REQUEST", /(?:seed|recovery|secret)\s+phrase|(?:12|18|24)[- ]word\s+phrase/i],
  ];

  const BRAND_RULES = [
    ["amazon", /\bamazon\b/i],
    ["apple", /\bapple(?:\s+id)?\b/i],
    ["binance", /\bbinance\b/i],
    ["coinbase", /\bcoinbase\b/i],
    ["facebook", /\bfacebook\b/i],
    ["google", /\bgoogle\b/i],
    ["instagram", /\binstagram\b/i],
    ["microsoft", /\bmicrosoft|office\s*365|outlook\b/i],
    ["netflix", /\bnetflix\b/i],
    ["paypal", /\bpaypal\b/i],
  ];

  const SCRIPT_RULES = [
    ["SCRIPT_EVAL", /\beval\s*\(/],
    ["SCRIPT_FUNCTION_CONSTRUCTOR", /(?:new\s+)?Function\s*\(/],
    ["SCRIPT_ATOB", /\batob\s*\(/],
    ["SCRIPT_LONG_BASE64", /[A-Za-z0-9+/]{100,}={0,2}/],
    ["SCRIPT_FORCED_REDIRECT", /(?:window\.|document\.)?location\s*(?:=|\.|\[)|location\.(?:assign|replace)\s*\(/],
    ["SCRIPT_AUTOMATIC_DOWNLOAD", /(?:\.download\s*=|setAttribute\s*\(\s*["']download|createObjectURL[\s\S]{0,500}\.click\s*\(\s*\))/],
    ["SCRIPT_CLIPBOARD", /navigator\.clipboard|execCommand\s*\(\s*["']copy/i],
    ["SCRIPT_DISABLES_CONTEXT_MENU", /contextmenu.{0,100}preventDefault|oncontextmenu\s*=/i],
  ];

  const RISKY_EXTENSIONS = new Set([
    ".apk", ".app", ".bat", ".cmd", ".com", ".dmg", ".exe", ".jar",
    ".js", ".msi", ".pkg", ".ps1", ".scr", ".vbs",
  ]);
  const MISLEADING_DOWNLOAD_WORDS = /\b(?:document|invoice|image|photo|pdf|update|video)\b/i;

  function unique(values, limit) {
    return [...new Set(values)].slice(0, limit);
  }

  function sanitizeResourceUrl(value, pageUrl) {
    if (!value) return "";
    try {
      const parsed = new URL(value, pageUrl);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
      return `${parsed.protocol}//${parsed.host}${parsed.pathname || "/"}`;
    } catch {
      return "";
    }
  }

  function classifyField(field) {
    const type = String(field.type || "text").toLowerCase();
    const descriptor = `${field.name || ""} ${field.autocomplete || ""} ${field.placeholder || ""}`.toLowerCase();
    const kinds = [];
    if (type === "password" || /\bpass(?:word|code)?\b/.test(descriptor)) kinds.push("password");
    if (type === "email" || /\bemail\b/.test(descriptor)) kinds.push("email");
    if (type === "tel" || /\b(?:phone|mobile|telephone)\b/.test(descriptor)) kinds.push("phone");
    if (/\b(?:cc-number|card.?number|credit.?card|cvv|cvc|expiry)\b/.test(descriptor)) kinds.push("payment_card");
    if (/\b(?:otp|one.?time|verification.?code|security.?code|auth.?code)\b/.test(descriptor)) kinds.push("otp");
    if (/\b(?:seed.?phrase|recovery.?phrase|secret.?phrase|mnemonic)\b/.test(descriptor)) kinds.push("recovery_phrase");
    return kinds;
  }

  function extensionFromUrl(value, pageUrl) {
    try {
      const pathname = new URL(value, pageUrl).pathname.toLowerCase();
      const match = pathname.match(/(\.[a-z0-9]{1,8})$/);
      return match ? match[1] : "";
    } catch {
      return "";
    }
  }

  function analyzeSnapshot(snapshot) {
    const pageUrl = snapshot.url || "";
    const pageTitle = String(snapshot.title || "").slice(0, 500);
    const pageText = `${pageTitle}\n${snapshot.text || ""}`.slice(0, 200000);
    const matchedPhrases = PHRASE_RULES
      .filter(([, pattern]) => pattern.test(pageText))
      .map(([code]) => code);
    const brandTerms = BRAND_RULES
      .filter(([, pattern]) => pattern.test(pageTitle))
      .map(([brand]) => brand);

    const forms = (snapshot.forms || []).slice(0, 50).map((form) => {
      const fields = (form.fields || []).slice(0, 200);
      return {
        action: sanitizeResourceUrl(form.action, pageUrl),
        method: String(form.method || "get").toLowerCase().slice(0, 10),
        field_count: fields.length,
        hidden_field_count: fields.filter((field) => String(field.type).toLowerCase() === "hidden").length,
        sensitive_field_types: unique(fields.flatMap(classifyField), 20),
      };
    });

    const scriptText = (snapshot.scripts || [])
      .slice(0, 200)
      .map((script) => String(script.text || "").slice(0, 20000))
      .join("\n")
      .slice(0, 250000);
    const scriptPatterns = SCRIPT_RULES
      .filter(([, pattern]) => pattern.test(scriptText))
      .map(([code]) => code);
    const externalScriptOrigins = unique(
      (snapshot.scripts || []).flatMap((script) => {
        const sanitized = sanitizeResourceUrl(script.src, pageUrl);
        if (!sanitized) return [];
        try {
          return [new URL(sanitized).origin];
        } catch {
          return [];
        }
      }),
      50,
    );

    const downloads = (snapshot.links || []).flatMap((link) => {
      const extension = extensionFromUrl(link.href, pageUrl);
      if (!link.download && !RISKY_EXTENSIONS.has(extension)) return [];
      const url = sanitizeResourceUrl(link.href, pageUrl);
      if (!url) return [];
      return [{
        url,
        extension,
        download_attribute: Boolean(link.download),
        misleading_label: RISKY_EXTENSIONS.has(extension) && MISLEADING_DOWNLOAD_WORDS.test(link.text || ""),
      }];
    }).slice(0, 50);

    const iframeSources = unique(
      (snapshot.iframes || [])
        .map((frame) => sanitizeResourceUrl(frame.src, pageUrl))
        .filter(Boolean),
      50,
    );

    return {
      content_inspected: true,
      title_present: Boolean(String(snapshot.title || "").trim()),
      form_count: (snapshot.forms || []).length,
      password_field_count: (snapshot.forms || []).reduce(
        (total, form) => total + (form.fields || []).filter((field) => classifyField(field).includes("password")).length,
        0,
      ),
      iframe_count: (snapshot.iframes || []).length,
      script_count: (snapshot.scripts || []).length,
      download_link_count: downloads.length,
      forms,
      matched_phrases: unique(matchedPhrases, 50),
      brand_terms: unique(brandTerms, 20),
      script_patterns: unique(scriptPatterns, 30),
      external_script_origins: externalScriptOrigins,
      iframe_sources: iframeSources,
      downloads,
      fullscreen_overlay_count: Math.max(0, Math.min(100, Number(snapshot.fullscreenOverlayCount) || 0)),
    };
  }

  return { analyzeSnapshot, classifyField, sanitizeResourceUrl };
});
