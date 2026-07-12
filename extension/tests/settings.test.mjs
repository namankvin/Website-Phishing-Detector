import assert from "node:assert/strict";
import test from "node:test";

import {
  DEFAULT_SETTINGS,
  backendPermissionPattern,
  normalizeBackendUrl,
  normalizeSettings,
} from "../shared/settings.mjs";

test("backend URL normalization removes only trailing slashes", () => {
  assert.equal(
    normalizeBackendUrl("https://api.example.com/threatlens///"),
    "https://api.example.com/threatlens",
  );
});

test("backend URL rejects unsafe schemes, credentials, queries, and fragments", () => {
  assert.throws(() => normalizeBackendUrl("file:///tmp/backend"));
  assert.throws(() => normalizeBackendUrl("https://user:pass@example.com"));
  assert.throws(() => normalizeBackendUrl("https://example.com?token=secret"));
  assert.throws(() => normalizeBackendUrl("https://example.com#settings"));
});

test("permission pattern grants only the selected backend origin", () => {
  assert.equal(
    backendPermissionPattern("https://api.example.com/backend"),
    "https://api.example.com/*",
  );
});

test("settings normalize booleans and supported warning thresholds", () => {
  const settings = normalizeSettings({
    backendUrl: "http://localhost:8000/",
    automaticScanning: false,
    warningThreshold: 40,
    privacyMode: true,
    diagnosticLogging: true,
  });

  assert.deepEqual(settings, {
    backendUrl: "http://localhost:8000",
    automaticScanning: false,
    warningThreshold: 40,
    privacyMode: true,
    diagnosticLogging: true,
  });
});

test("unsupported threshold falls back to the safe default", () => {
  assert.equal(normalizeSettings({ warningThreshold: 55 }).warningThreshold, 60);
  assert.deepEqual(normalizeSettings({}), DEFAULT_SETTINGS);
});
