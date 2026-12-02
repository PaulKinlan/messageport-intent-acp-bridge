const originEl = document.getElementById("popup-origin");
const storageEl = document.getElementById("popup-storage");
const intentEl = document.getElementById("popup-intent");
const toolSelect = /** @type {HTMLSelectElement | null} */ (
  document.getElementById("popup-tool-select")
);
const approveBtn = document.getElementById("popup-approve-btn");
const denyBtn = document.getElementById("popup-deny-btn");
const statusEl = document.getElementById("popup-status");

const HUB_ORIGIN = window.location.origin;
const STORAGE_KEY = "mp_bridge_hub_visits";

let storageProof = { writable: false, visits: 0, isTopLevel: window.top === window };
try {
  const prev = Number(window.localStorage.getItem(STORAGE_KEY) || "0");
  const next = Number.isFinite(prev) ? prev + 1 : 1;
  window.localStorage.setItem(STORAGE_KEY, String(next));
  storageProof = { writable: true, visits: next, isTopLevel: window.top === window };
} catch {
  storageProof = { writable: false, visits: 0, isTopLevel: window.top === window };
}

if (originEl) originEl.textContent = HUB_ORIGIN;
if (storageEl) {
  storageEl.textContent = storageProof.writable
    ? `writable (topLevel=${storageProof.isTopLevel}, visits=${storageProof.visits})`
    : "blocked";
}

let activeIntent = "find books about capability browsers";

window.addEventListener("message", (event) => {
  if (event.origin !== HUB_ORIGIN || event.source !== window.opener) return;
  const data = event.data || {};
  if (data.pa === "hub-pick-request") {
    activeIntent = String(data.intent || activeIntent);
    if (intentEl) intentEl.textContent = activeIntent;
    if (toolSelect && activeIntent.toLowerCase().includes("slot")) {
      toolSelect.value = "planner.find_slot";
    }
    if (statusEl) statusEl.textContent = `Verified opener origin ${event.origin}. Choose one tool to grant.`;
  }
});

function replyAndClose(ok) {
  const selectedTool = toolSelect ? toolSelect.value : "catalog.search_books";
  if (window.opener) {
    window.opener.postMessage(
      {
        pa: "hub-pick-result",
        ok,
        toolName: selectedTool,
        intent: activeIntent,
        hubOrigin: HUB_ORIGIN,
        storageProof,
      },
      HUB_ORIGIN
    );
  }
  if (statusEl) {
    statusEl.textContent = ok
      ? `Granted ${selectedTool}. Closing hub window...`
      : "Declined request. Closing hub window...";
  }
  setTimeout(() => window.close(), 180);
}

approveBtn?.addEventListener("click", () => replyAndClose(true));
denyBtn?.addEventListener("click", () => replyAndClose(false));

if (window.opener) {
  window.opener.postMessage(
    { pa: "hub-popup-ready", hubOrigin: HUB_ORIGIN, storageProof },
    HUB_ORIGIN
  );
} else if (intentEl) {
  intentEl.textContent = "standalone (no window.opener)";
}
