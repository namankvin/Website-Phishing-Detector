const assert = require("node:assert/strict");
const test = require("node:test");

const {
  analyzeSnapshot,
  classifyField,
  sanitizeResourceUrl,
} = require("../shared/page-analysis.js");

test("ordinary login form produces a minimal structured summary", () => {
  const result = analyzeSnapshot({
    url: "https://example.com/login",
    title: "Sign in",
    text: "Sign in to continue",
    forms: [
      {
        action: "/session?csrf=secret",
        method: "post",
        fields: [
          { type: "email", name: "email" },
          { type: "password", name: "password" },
        ],
      },
    ],
  });

  assert.equal(result.content_inspected, true);
  assert.deepEqual(result.forms[0].sensitive_field_types, ["email", "password"]);
  assert.equal(result.forms[0].action, "https://example.com/session");
  assert.deepEqual(result.matched_phrases, []);
  assert.equal(JSON.stringify(result).includes("secret"), false);
});

test("fake login text becomes codes rather than transmitted page text", () => {
  const secretText = "PayPal account suspended. Verify your identity immediately.";
  const result = analyzeSnapshot({
    url: "https://unrelated.example/",
    title: "PayPal security",
    text: secretText,
  });

  assert.deepEqual(result.brand_terms, ["paypal"]);
  assert.ok(result.matched_phrases.includes("ACCOUNT_SUSPENDED"));
  assert.ok(result.matched_phrases.includes("VERIFY_IMMEDIATELY"));
  assert.equal(JSON.stringify(result).includes(secretText), false);
});

test("suspicious inline scripts are inspected locally", () => {
  const result = analyzeSnapshot({
    url: "https://example.com/",
    scripts: [
      {
        text: `eval(atob("${"A".repeat(120)}")); location.replace("https://elsewhere.example");`,
      },
    ],
  });

  assert.ok(result.script_patterns.includes("SCRIPT_EVAL"));
  assert.ok(result.script_patterns.includes("SCRIPT_ATOB"));
  assert.ok(result.script_patterns.includes("SCRIPT_LONG_BASE64"));
  assert.ok(result.script_patterns.includes("SCRIPT_FORCED_REDIRECT"));
  assert.equal(Object.hasOwn(result, "scripts"), false);
});

test("ordinary click calls are not mistaken for automatic downloads", () => {
  const ordinary = analyzeSnapshot({
    url: "https://example.com/",
    scripts: [{ text: "document.querySelector('#save').click();" }],
  });
  const automatic = analyzeSnapshot({
    url: "https://example.com/",
    scripts: [{ text: "a.href = URL.createObjectURL(blob); a.click();" }],
  });

  assert.equal(ordinary.script_patterns.includes("SCRIPT_AUTOMATIC_DOWNLOAD"), false);
  assert.equal(automatic.script_patterns.includes("SCRIPT_AUTOMATIC_DOWNLOAD"), true);
});

test("risky download metadata is sanitized and classified", () => {
  const result = analyzeSnapshot({
    url: "https://example.com/",
    links: [
      {
        href: "https://files.example.net/invoice.exe?token=secret#download",
        text: "Download invoice PDF",
        download: false,
      },
    ],
  });

  assert.equal(result.downloads[0].url, "https://files.example.net/invoice.exe");
  assert.equal(result.downloads[0].extension, ".exe");
  assert.equal(result.downloads[0].misleading_label, true);
});

test("field classification never requires a field value", () => {
  assert.deepEqual(
    classifyField({ type: "text", name: "wallet_seed_phrase", placeholder: "Recovery phrase" }),
    ["recovery_phrase"],
  );
});

test("resource sanitizer rejects executable and credential-style schemes", () => {
  assert.equal(sanitizeResourceUrl("javascript:alert(1)", "https://example.com"), "");
  assert.equal(sanitizeResourceUrl("data:text/plain,secret", "https://example.com"), "");
});
