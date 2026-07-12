import { DEFAULT_BACKEND_URL } from "../shared/config.js";

const form = document.querySelector("#settings-form");
const backendInput = document.querySelector("#backend-url");
const message = document.querySelector("#message");

const stored = await chrome.storage.sync.get({ backendUrl: DEFAULT_BACKEND_URL });
backendInput.value = stored.backendUrl;

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const parsed = new URL(backendInput.value);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    message.textContent = "Use an HTTP or HTTPS backend URL.";
    return;
  }

  const backendUrl = parsed.toString().replace(/\/$/, "");
  await chrome.storage.sync.set({ backendUrl });
  backendInput.value = backendUrl;
  message.textContent = "Settings saved.";
});

