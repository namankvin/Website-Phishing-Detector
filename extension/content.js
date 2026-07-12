chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type !== "COLLECT_PAGE_SIGNALS") {
    return false;
  }

  const elements = Array.from(
    new Set(
      document.querySelectorAll(
        "body > *, [role='dialog'], [class*='modal'], [class*='overlay']",
      ),
    ),
  ).slice(0, 500);
  const fullscreenOverlayCount = elements.filter((element) => {
    const style = getComputedStyle(element);
    const rectangle = element.getBoundingClientRect();
    return (
      (style.position === "fixed" || style.position === "sticky") &&
      rectangle.width >= window.innerWidth * 0.9 &&
      rectangle.height >= window.innerHeight * 0.9 &&
      style.visibility !== "hidden" &&
      style.display !== "none"
    );
  }).length;

  const snapshot = {
    url: location.href,
    title: document.title,
    text: (document.body?.innerText || "").slice(0, 200000),
    forms: Array.from(document.forms).slice(0, 50).map((form) => ({
      action: form.getAttribute("action") || "",
      method: form.method,
      fields: Array.from(form.elements).slice(0, 200).map((field) => ({
        type: field.getAttribute?.("type") || "",
        name: field.getAttribute?.("name") || "",
        autocomplete: field.getAttribute?.("autocomplete") || "",
        placeholder: field.getAttribute?.("placeholder") || "",
      })),
    })),
    iframes: Array.from(document.querySelectorAll("iframe")).slice(0, 50).map((frame) => ({
      src: frame.getAttribute("src") || "",
    })),
    scripts: Array.from(document.scripts).slice(0, 200).map((script) => ({
      src: script.getAttribute("src") || "",
      text: script.src ? "" : (script.textContent || "").slice(0, 20000),
    })),
    links: Array.from(document.links).slice(0, 2000).map((link) => ({
      href: link.getAttribute("href") || "",
      text: (link.textContent || "").trim().slice(0, 120),
      download: link.hasAttribute("download"),
    })),
    fullscreenOverlayCount,
  };

  sendResponse(globalThis.ThreatLensPageAnalysis.analyzeSnapshot(snapshot));
  return false;
});
