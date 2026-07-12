const summary = document.querySelector("#summary");
const score = document.querySelector("#score");
const verdict = document.querySelector("#verdict");
const url = document.querySelector("#url");
const reasons = document.querySelector("#reasons");
const reasonSection = document.querySelector("#reason-section");
const detailsButton = document.querySelector("#details");

function send(type) {
  return chrome.runtime.sendMessage({ type });
}

function addReason(reason) {
  const item = document.createElement("li");
  const text = document.createElement("div");
  const title = document.createElement("strong");
  const description = document.createElement("p");
  const contribution = document.createElement("span");

  title.textContent = reason.title;
  description.textContent = reason.description;
  contribution.textContent = `+${reason.score_contribution}`;
  text.append(title, description);
  item.append(text, contribution);
  reasons.append(item);
}

async function loadContext() {
  const response = await send("GET_WARNING_CONTEXT");
  const context = response?.context;
  if (!response?.ok || !context?.result) {
    summary.textContent = "The warning details have expired. Close this tab and scan the page again.";
    verdict.textContent = "Unavailable";
    return;
  }

  const result = context.result;
  summary.textContent = result.summary;
  score.replaceChildren(document.createTextNode(String(result.score)));
  const suffix = document.createElement("small");
  suffix.textContent = "/100";
  score.append(suffix);
  verdict.textContent = result.verdict.replace("_", " ");
  url.textContent = context.originalUrl;
  url.title = context.originalUrl;
  (result.reasons || []).slice(0, 8).forEach(addReason);
}

detailsButton.addEventListener("click", () => {
  const willOpen = reasonSection.hidden;
  reasonSection.hidden = !willOpen;
  detailsButton.setAttribute("aria-expanded", String(willOpen));
  detailsButton.textContent = willOpen ? "Hide reasons" : "View reasons";
});

document.querySelector("#leave").addEventListener("click", () => send("LEAVE_WARNING"));
document.querySelector("#close").addEventListener("click", () => send("CLOSE_WARNING"));
document.querySelector("#continue").addEventListener("click", () => send("CONTINUE_WARNING"));

loadContext().catch(() => {
  summary.textContent = "ThreatLens could not load the warning details.";
});

