import assert from "node:assert/strict";
import test from "node:test";

import {
  appendNavigationUrl,
  badgeForResult,
  isBypassActive,
  isFreshResult,
  shouldWarn,
} from "../shared/protection.mjs";

test("result cache requires an exact URL and unexpired entry", () => {
  const entry = { url: "https://example.com/a", expiresAt: 200, result: { score: 0 } };

  assert.equal(isFreshResult(entry, "https://example.com/a", 100), true);
  assert.equal(isFreshResult(entry, "https://example.com/b", 100), false);
  assert.equal(isFreshResult(entry, "https://example.com/a", 201), false);
});

test("continue bypass is exact URL and session-time bounded", () => {
  const bypass = { url: "https://bad.example/a", expiresAt: 500 };

  assert.equal(isBypassActive(bypass, "https://bad.example/a", 499), true);
  assert.equal(isBypassActive(bypass, "https://bad.example/b", 499), false);
  assert.equal(isBypassActive(bypass, "https://bad.example/a", 500), false);
});

test("navigation chain deduplicates consecutive URLs and stays bounded", () => {
  let chain = [];
  for (let index = 0; index < 12; index += 1) {
    chain = appendNavigationUrl(chain, `https://${index}.example/`);
  }
  const duplicate = appendNavigationUrl(chain, chain.at(-1));

  assert.equal(chain.length, 10);
  assert.deepEqual(duplicate, chain);
});

test("warning threshold controls suspicious, dangerous, and critical results", () => {
  assert.equal(shouldWarn({ score: 59, verdict: "suspicious" }), false);
  assert.equal(shouldWarn({ score: 40, verdict: "suspicious" }, 40), true);
  assert.equal(shouldWarn({ score: 60, verdict: "dangerous" }), true);
  assert.equal(shouldWarn({ score: 80, verdict: "critical" }), true);
});

test("badges are silent below suspicious and stronger for danger", () => {
  assert.equal(badgeForResult({ score: 0, verdict: "safe" }).text, "");
  assert.equal(badgeForResult({ score: 45, verdict: "suspicious" }).text, "!");
  assert.equal(badgeForResult({ score: 70, verdict: "dangerous" }).text, "!!");
});
