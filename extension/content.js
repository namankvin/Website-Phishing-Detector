chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type !== "COLLECT_PAGE_SIGNALS") {
    return false;
  }

  const forms = document.querySelectorAll("form");
  const passwordFields = document.querySelectorAll('input[type="password"]');
  const iframes = document.querySelectorAll("iframe");
  const scripts = document.querySelectorAll("script");
  const downloadLinks = document.querySelectorAll("a[download]");

  sendResponse({
    title_present: document.title.trim().length > 0,
    form_count: forms.length,
    password_field_count: passwordFields.length,
    iframe_count: iframes.length,
    script_count: scripts.length,
    download_link_count: downloadLinks.length,
  });
  return false;
});

