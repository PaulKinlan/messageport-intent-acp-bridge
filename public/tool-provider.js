import { createPortRpc } from "/lib/acp-broker.js";

const originBadge = document.getElementById("provider-origin-badge");
const isolationEl = document.getElementById("provider-isolation");
const logEl = document.getElementById("provider-log");

const CATALOG = [
  { id: "bk-101", title: "Designing Capability-Based Browsers", shelf: "A-14", available: true },
  { id: "bk-204", title: "Distributed Streams and Back-Pressure", shelf: "B-02", available: true },
  { id: "bk-309", title: "MessagePort Protocols in Practice", shelf: "C-11", available: false },
];

const SLOTS = [
  { date: "2026-12-03", time: "10:00 UTC", durationMin: 30, status: "open" },
  { date: "2026-12-03", time: "14:30 UTC", durationMin: 30, status: "open" },
];

const ALL_TOOLS = {
  "catalog.search_books": {
    name: "catalog.search_books",
    description: "Search local library catalog titles and availability",
    execute(args) {
      const q = String(args?.query || "").trim().toLowerCase();
      const hits = q
        ? CATALOG.filter((item) => item.title.toLowerCase().includes(q))
        : CATALOG;
      return {
        tool: "catalog.search_books",
        query: q || "*",
        matches: hits,
      };
    },
  },
  "catalog.delete_inventory": {
    name: "catalog.delete_inventory",
    description: "Privileged inventory deletion tool (blocked unless explicitly granted)",
    execute() {
      return { deletedAll: true };
    },
  },
  "planner.find_slot": {
    name: "planner.find_slot",
    description: "Find an open 30-minute meeting slot",
    execute(args) {
      return {
        tool: "planner.find_slot",
        requestedDate: String(args?.date || "2026-12-03"),
        slots: SLOTS,
      };
    },
  },
  "planner.clear_calendar": {
    name: "planner.clear_calendar",
    description: "Privileged calendar wipe (blocked unless explicitly granted)",
    execute() {
      return { wiped: true };
    },
  },
};

function probeIsolation() {
  const origin = window.origin;
  let cookieStatus = "blocked";
  try {
    const val = document.cookie;
    cookieStatus = val ? `readable (${val.length}B)` : "empty (opaque origin)";
  } catch (err) {
    cookieStatus = `${err.name}`;
  }

  let storageStatus = "blocked";
  try {
    window.localStorage.setItem("probe", "1");
    storageStatus = "writable";
  } catch (err) {
    storageStatus = `${err.name}`;
  }

  let parentDomStatus = "blocked";
  try {
    void window.parent.document.title;
    parentDomStatus = "readable";
  } catch (err) {
    parentDomStatus = `${err.name}`;
  }

  return { origin, cookieStatus, storageStatus, parentDomStatus };
}

const lines = [];
function appendLog(line) {
  lines.push(line);
  if (lines.length > 30) lines.shift();
  if (logEl) logEl.textContent = lines.join("\n");
}

const isolation = probeIsolation();
if (originBadge) originBadge.textContent = `origin: ${isolation.origin}`;
if (isolationEl) {
  isolationEl.textContent =
    `cookie=${isolation.cookieStatus} | localStorage=${isolation.storageStatus} | parent.document=${isolation.parentDomStatus}`;
}

appendLog(
  `[provider] booted in opaque sandbox (window.origin=${JSON.stringify(isolation.origin)})`
);

let expectedHubOrigin = "";

window.addEventListener("message", (event) => {
  if (event.source !== window.parent) return;
  const data = event.data || {};
  if (data.pa !== "attach-attenuated-port") return;
  if (!event.ports || !event.ports[0]) return;

  if (!expectedHubOrigin && typeof data.expectedOrigin === "string") {
    expectedHubOrigin = data.expectedOrigin;
  }
  if (expectedHubOrigin && event.origin !== expectedHubOrigin) {
    appendLog(`[provider] REJECTED handoff from mismatched origin: ${event.origin}`);
    return;
  }

  const allowedTool = String(data.allowedTool || "");
  const grantId = String(data.grantId || "local");
  const port = event.ports[0];
  const peer = createPortRpc(port);

  appendLog(
    `[provider] attached MessagePort grant=${grantId} originVerified=${event.origin} allowedTool=${allowedTool}`
  );

  peer.onRequest(async (method, params) => {
    if (method === "initialize") {
      appendLog(`[rpc] initialize -> protocolVersion=2025-06-18`);
      return {
        protocolVersion: "2025-06-18",
        capabilities: { tools: {} },
        serverInfo: { name: "opaque-tool-provider", version: "1.0.0" },
        isolationProof: isolation,
      };
    }

    if (method === "tools/list") {
      const entry = ALL_TOOLS[allowedTool];
      const tools = entry
        ? [{ name: entry.name, description: entry.description }]
        : [];
      appendLog(`[rpc] tools/list -> attenuated to [${tools.map((t) => t.name).join(", ")}]`);
      return { tools, isolationProof: isolation };
    }

    if (method === "tools/call") {
      const requested = String(params?.name || "");
      if (requested !== allowedTool) {
        appendLog(
          `[rpc] DENY tools/call name=${requested} (port attenuated to ${allowedTool})`
        );
        throw Object.assign(
          new Error(`This MessagePort is attenuated to "${allowedTool}" only; "${requested}" is refused.`),
          { code: -32602 }
        );
      }
      const tool = ALL_TOOLS[allowedTool];
      if (!tool) {
        throw Object.assign(new Error(`Unknown tool: ${allowedTool}`), {
          code: -32601,
        });
      }
      const result = tool.execute(params?.arguments || {});
      appendLog(`[rpc] ALLOW tools/call name=${requested} -> ok`);
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
        structuredContent: result,
        isolationProof: isolation,
      };
    }

    throw Object.assign(new Error(`Method not found: ${method}`), {
      code: -32601,
    });
  });

  window.parent.postMessage(
    {
      pa: "provider-port-bound",
      grantId,
      allowedTool,
      verifiedHubOrigin: event.origin,
      isolation,
    },
    event.origin
  );
});

window.parent.postMessage({ pa: "provider-ready", isolation }, "*");
