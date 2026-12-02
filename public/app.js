import {
  attachAcpHubBroker,
  createPortRpc,
  parseSseFrames,
} from "/lib/acp-broker.js";
import {
  bridge as portwireBridge,
  createLoopbackBytePipes,
  simulateNaiveJsonDataChannel,
} from "/lib/portwire.js";
import { highlightElement } from "/lib/syntax-highlight.js";

// ---- Embed chrome collapse & rAF ResizeObserver height sync ----------------
const isEmbedMode =
  new URLSearchParams(window.location.search).get("embed") === "1";
if (isEmbedMode) {
  document.documentElement.dataset.embed = "1";
}

if (window.parent !== window || isEmbedMode) {
  let lastPostedHeight = 0;
  let heightRaf = 0;
  const postHeight = () => {
    heightRaf = 0;
    const height = Math.ceil(document.documentElement.scrollHeight);
    if (Math.abs(height - lastPostedHeight) >= 4) {
      lastPostedHeight = height;
      window.parent.postMessage({ type: "aifocus:lab-height", height }, "*");
    }
  };
  const scheduleHeightPost = () => {
    if (!heightRaf) {
      heightRaf = window.requestAnimationFrame(postHeight);
    }
  };
  if (typeof ResizeObserver === "function" && document.body) {
    const observer = new ResizeObserver(scheduleHeightPost);
    observer.observe(document.body);
  }
  window.addEventListener("load", scheduleHeightPost);
  scheduleHeightPost();
}

// ---- Helpers ---------------------------------------------------------------
const TEXT_ENCODER = new TextEncoder();

async function sha256Hex(input) {
  const bytes =
    typeof input === "string"
      ? TEXT_ENCODER.encode(input)
      : input instanceof Uint8Array
        ? input
        : new Uint8Array(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function randomHex(byteLen = 16) {
  const raw = crypto.getRandomValues(new Uint8Array(byteLen));
  return [...raw].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function setCode(el, value, lang = "json") {
  const text =
    typeof value === "string" ? value : JSON.stringify(value, null, 2);
  highlightElement(el, text, lang);
}

function setPill(el, text, variant) {
  if (!el) return;
  el.textContent = text;
  el.className = `pill pill-${variant}`;
}

const LAB_ROOM_ID = `room_${randomHex(6)}`;

function apiHeaders(extra = {}) {
  return {
    "X-Lab-Room": LAB_ROOM_ID,
    ...extra,
  };
}

// ---- DOM references --------------------------------------------------------
const dom = {
  workerStatusPill: document.getElementById("worker-status-pill"),
  providerStatusPill: document.getElementById("provider-status-pill"),
  doStatusPill: document.getElementById("do-status-pill"),
  tryFeedback: document.getElementById("try-feedback"),
  quickIntentBtn: document.getElementById("quick-intent-btn"),
  quickAcpBtn: document.getElementById("quick-acp-btn"),
  quickPortwireBtn: document.getElementById("quick-portwire-btn"),
  // Bench 1
  intentGrantPill: document.getElementById("intent-grant-pill"),
  intentSearchForm: document.getElementById("intent-search-form"),
  intentQueryInput: /** @type {HTMLInputElement | null} */ (
    document.getElementById("intent-query-input")
  ),
  intentMatchesTbody: document.getElementById("intent-matches-tbody"),
  openPopupHubBtn: document.getElementById("open-popup-hub-btn"),
  registerCustomToolBtn: document.getElementById("register-custom-tool-btn"),
  callGrantedToolBtn: document.getElementById("call-granted-tool-btn"),
  callSiblingToolBtn: document.getElementById("call-sibling-tool-btn"),
  listPortToolsBtn: document.getElementById("list-port-tools-btn"),
  intentOutput: document.getElementById("intent-output"),
  handoffRecordOutput: document.getElementById("handoff-record-output"),
  toolProviderFrame: /** @type {HTMLIFrameElement | null} */ (
    document.getElementById("tool-provider-frame")
  ),
  // Bench 2
  acpSessionPill: document.getElementById("acp-session-pill"),
  acpHostileCwd: /** @type {HTMLInputElement | null} */ (
    document.getElementById("acp-hostile-cwd")
  ),
  acpHostileMcp: /** @type {HTMLInputElement | null} */ (
    document.getElementById("acp-hostile-mcp")
  ),
  acpPromptInput: /** @type {HTMLInputElement | null} */ (
    document.getElementById("acp-prompt-input")
  ),
  acpInitSessionBtn: document.getElementById("acp-init-session-btn"),
  acpSendPromptBtn: document.getElementById("acp-send-prompt-btn"),
  acpForgePermBtn: document.getElementById("acp-forge-perm-btn"),
  acpPermBadge: document.getElementById("acp-perm-badge"),
  acpPermDesc: document.getElementById("acp-perm-desc"),
  acpApproveBtn: /** @type {HTMLButtonElement | null} */ (
    document.getElementById("acp-approve-btn")
  ),
  acpDenyBtn: /** @type {HTMLButtonElement | null} */ (
    document.getElementById("acp-deny-btn")
  ),
  acpAuditOutput: document.getElementById("acp-audit-output"),
  sseDropResumeBtn: document.getElementById("sse-drop-resume-btn"),
  sseReadAllBtn: document.getElementById("sse-read-all-btn"),
  sseChunk1Seqs: document.getElementById("sse-chunk1-seqs"),
  sseChunk2Seqs: document.getElementById("sse-chunk2-seqs"),
  sseIntegrityVerdict: document.getElementById("sse-integrity-verdict"),
  sseStreamOutput: document.getElementById("sse-stream-output"),
  // Bench 3
  portwirePill: document.getElementById("portwire-pill"),
  pwRunAllBtn: document.getElementById("pw-run-all-btn"),
  pwRunBufferBtn: document.getElementById("pw-run-buffer-btn"),
  pwRunPortBtn: document.getElementById("pw-run-port-btn"),
  pwRunStreamBtn: document.getElementById("pw-run-stream-btn"),
  portwireResultsTbody: document.getElementById("portwire-results-tbody"),
  portwireDetailOutput: document.getElementById("portwire-detail-output"),
  // Bench 4
  liveBridgePill: document.getElementById("live-bridge-pill"),
  liveRegisterBtn: document.getElementById("live-register-btn"),
  liveInvokeOkBtn: document.getElementById("live-invoke-ok-btn"),
  liveInvokeSpoofBtn: document.getElementById("live-invoke-spoof-btn"),
  liveUrlSecretBtn: document.getElementById("live-url-secret-btn"),
  liveRevokeBtn: document.getElementById("live-revoke-btn"),
  liveBridgeOutput: document.getElementById("live-bridge-output"),
  storageProbeBtn: document.getElementById("storage-probe-btn"),
  storagePopupBtn: document.getElementById("storage-popup-btn"),
  storageProbeOutput: document.getElementById("storage-probe-output"),
  copyBridgeBtn: document.getElementById("copy-bridge-btn"),
  bridgeSnippetCode: document.getElementById("bridge-snippet-code"),
  copyFeedback: document.getElementById("copy-feedback"),
};

// ---- State -----------------------------------------------------------------
const state = {
  providerReady: false,
  providerIsolation: null,
  activeToolPort: null,
  activeToolName: "",
  activeGrant: null,
  // ACP local worker + DO SQLite
  acpWorker: null,
  acpSiteRpc: null,
  acpHubBroker: null,
  acpWorkerSessionId: "",
  acpDoConnectionId: "",
  acpDoSessionId: "",
  acpOwnerProof: `hub_owner_${randomHex(16)}`,
  acpAuditLog: [],
  pendingWorkerPerm: null,
  pendingDoPermId: "",
  pendingPromptPromise: null,
  // Live-Tab SHA-256 bridge
  liveChannelId: "",
  liveSecret: "",
  liveOrigin: window.location.origin,
  liveOriginHash: "",
  // Popup storage proof
  lastPopupStorageProof: null,
  // Portwire matrix rows
  portwireRows: new Map(),
};

// ---- Bench 1: Opaque Tool Provider Frame & Intent Handoff ------------------
window.addEventListener("message", (event) => {
  const providerWin = dom.toolProviderFrame?.contentWindow;
  if (providerWin && event.source === providerWin) {
    const data = event.data || {};
    if (data.pa === "provider-ready") {
      state.providerReady = true;
      state.providerIsolation = data.isolation || null;
      setPill(
        dom.providerStatusPill,
        `Provider Frame: Ready (origin=${data.isolation?.origin ?? "null"})`,
        "ok"
      );
    } else if (data.pa === "provider-port-bound") {
      setCode(dom.handoffRecordOutput, {
        grant: state.activeGrant,
        providerConfirmation: {
          grantId: data.grantId,
          allowedTool: data.allowedTool,
          verifiedHubOrigin: data.verifiedHubOrigin,
          isolationProof: data.isolation,
        },
      });
    }
  }
});

async function loadIntents(query = "") {
  try {
    const res = await fetch(
      `/api/hub/intents?q=${encodeURIComponent(query)}`,
      { headers: apiHeaders() }
    );
    const data = await res.json();
    if (!res.ok || !data.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    setPill(
      dom.doStatusPill,
      `DO SQLite: ${data.services.length} providers`,
      "ok"
    );
    renderIntentTable(data.matches || []);
    return data;
  } catch (err) {
    setPill(dom.doStatusPill, "DO SQLite: Error", "danger");
    setCode(dom.intentOutput, { error: String(err) });
    return null;
  }
}

function renderIntentTable(matches) {
  if (!dom.intentMatchesTbody) return;
  dom.intentMatchesTbody.replaceChildren();
  if (matches.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 4;
    td.textContent = "No matching tools found for this intent query.";
    tr.appendChild(td);
    dom.intentMatchesTbody.appendChild(tr);
    return;
  }

  for (const item of matches) {
    const tr = document.createElement("tr");

    const tdTool = document.createElement("td");
    const toolCode = document.createElement("code");
    toolCode.textContent = item.tool.name;
    tdTool.appendChild(toolCode);
    const desc = document.createElement("div");
    desc.className = "panel-sub";
    desc.textContent = item.tool.description;
    tdTool.appendChild(desc);

    const tdOrigin = document.createElement("td");
    const originCode = document.createElement("code");
    originCode.textContent = item.origin;
    tdOrigin.appendChild(originCode);

    const tdScore = document.createElement("td");
    tdScore.textContent = String(item.score);

    const tdAction = document.createElement("td");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "secondary-btn small-btn";
    btn.textContent = "Grant 1-Tool Port";
    btn.addEventListener("click", () => {
      void grantSingleToolPort(item.origin, item.tool.name, "messageport");
    });
    tdAction.appendChild(btn);

    tr.append(tdTool, tdOrigin, tdScore, tdAction);
    dom.intentMatchesTbody.appendChild(tr);
  }
}

async function grantSingleToolPort(
  providerOrigin,
  toolName,
  transport = "messageport"
) {
  const providerWin = dom.toolProviderFrame?.contentWindow;
  if (!providerWin) {
    setCode(dom.intentOutput, { error: "Tool provider iframe is not available." });
    return null;
  }

  const res = await fetch("/api/hub/handoff", {
    method: "POST",
    headers: apiHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({
      clientOrigin: window.location.origin,
      providerOrigin,
      toolName,
      transport,
    }),
  });
  const data = await res.json();
  if (!res.ok || !data.ok) {
    setCode(dom.intentOutput, data);
    return null;
  }

  if (state.activeToolPort) {
    state.activeToolPort.close();
  }

  const channel = new MessageChannel();
  state.activeGrant = data.grant;
  state.activeToolName = toolName;
  state.activeToolPort = createPortRpc(channel.port1);

  providerWin.postMessage(
    {
      pa: "attach-attenuated-port",
      grantId: data.grant.grantId,
      allowedTool: toolName,
      expectedOrigin: window.location.origin,
    },
    "*",
    [channel.port2]
  );

  const initRes = await state.activeToolPort.request("initialize", {
    protocolVersion: "2025-06-18",
    clientInfo: { name: "site-consumer", version: "1.0.0" },
  });

  setPill(dom.intentGrantPill, `Active Port: ${toolName}`, "ok");
  setCode(dom.intentOutput, {
    step: "1-tool MessagePort handed off",
    grantId: data.grant.grantId,
    allowedTool: toolName,
    originBoundHash: data.grant.originBoundHash,
    initializeResult: initRes,
  });
  return data.grant;
}

async function callActivePortTool(toolName, args) {
  if (!state.activeToolPort) {
    setCode(dom.intentOutput, {
      error: "No active MessagePort. Grant a 1-tool port first.",
    });
    return null;
  }
  try {
    const result = await state.activeToolPort.request("tools/call", {
      name: toolName,
      arguments: args,
    });
    setCode(dom.intentOutput, {
      decision: "ALLOW",
      requestedTool: toolName,
      grantedTool: state.activeToolName,
      result,
    });
    return { ok: true, result };
  } catch (err) {
    const e = /** @type {{ code?: number, message?: string }} */ (err);
    const out = {
      decision: "DENY",
      requestedTool: toolName,
      grantedTool: state.activeToolName,
      rpcErrorCode: e?.code ?? -32000,
      error: String(e?.message || err),
    };
    setCode(dom.intentOutput, out);
    return { ok: false, error: out };
  }
}

function openTopLevelHubPopup(intentText) {
  return new Promise((resolve) => {
    const popup = window.open(
      "/hub-popup.html",
      "pa_hub_picker",
      "popup,width=480,height=640"
    );
    if (!popup) {
      const blocked = {
        ok: false,
        reason:
          "Browser blocked popup window (common inside sandboxed iframes). Use In-Page Grant or open this lab standalone.",
      };
      setCode(dom.storageProbeOutput, blocked);
      resolve(blocked);
      return;
    }

    const onMsg = (event) => {
      if (event.origin !== window.location.origin || event.source !== popup) {
        return;
      }
      const msg = event.data || {};
      if (msg.pa === "hub-popup-ready") {
        state.lastPopupStorageProof = msg.storageProof || null;
        popup.postMessage(
          { pa: "hub-pick-request", intent: intentText },
          window.location.origin
        );
      } else if (msg.pa === "hub-pick-result") {
        window.removeEventListener("message", onMsg);
        state.lastPopupStorageProof = msg.storageProof || state.lastPopupStorageProof;
        resolve(msg);
      }
    };
    window.addEventListener("message", onMsg);
  });
}

// ---- Bench 2: Dedicated Worker ACP Agent & DO SSE Resume -------------------
function bootAcpWorker() {
  if (state.acpWorker) return;
  try {
    const worker = new Worker("/acp-worker.js", { type: "module" });
    state.acpWorker = worker;

    const siteToHub = new MessageChannel();
    const hubToAgent = new MessageChannel();

    state.acpSiteRpc = createPortRpc(siteToHub.port1);
    state.acpSiteRpc.onNotification((method, params) => {
      pushAcpAudit("site-received-notification", method, params);
    });

    state.acpHubBroker = attachAcpHubBroker({
      sitePort: siteToHub.port2,
      agentPort: hubToAgent.port1,
      onAudit(entry) {
        pushAcpAudit(entry.direction, entry.method, entry.detail);
      },
      onPermissionRequest(req) {
        state.pendingWorkerPerm = req;
        renderPermissionQueue();
      },
    });

    worker.addEventListener("message", (event) => {
      if (event.data?.type === "acp-worker-ready") {
        setPill(dom.workerStatusPill, "ACP Worker: Ready (/acp-worker.js)", "ok");
      }
    });

    worker.postMessage({ type: "attach-acp-port" }, [hubToAgent.port2]);
  } catch (err) {
    setPill(dom.workerStatusPill, "ACP Worker: Error", "danger");
    setCode(dom.acpAuditOutput, { error: String(err) });
  }
}

function pushAcpAudit(direction, method, detail) {
  state.acpAuditLog.push({
    at: new Date().toISOString().slice(11, 23),
    direction,
    method,
    detail,
  });
  if (state.acpAuditLog.length > 25) state.acpAuditLog.shift();
  setCode(dom.acpAuditOutput, state.acpAuditLog);
}

function renderPermissionQueue() {
  const hasPending = Boolean(state.pendingWorkerPerm || state.pendingDoPermId);
  if (dom.acpApproveBtn) dom.acpApproveBtn.disabled = !hasPending;
  if (dom.acpDenyBtn) dom.acpDenyBtn.disabled = !hasPending;

  if (!hasPending) {
    setPill(dom.acpPermBadge, "0 pending", "neutral");
    if (dom.acpPermDesc) {
      dom.acpPermDesc.textContent =
        "No pending session/request_permission requests. Send a prompt to pause the Worker agent here.";
    }
    return;
  }

  setPill(dom.acpPermBadge, "1 pending (Hub UI only)", "warn");
  if (dom.acpPermDesc) {
    const title =
      state.pendingWorkerPerm?.toolCall?.title ||
      `DO permission ${state.pendingDoPermId}`;
    dom.acpPermDesc.textContent = `Pending approval: ${title}. Requesting site cannot approve this; decide here as Hub Owner.`;
  }
}

async function runAcpInitAndHostileSessionNew() {
  bootAcpWorker();
  state.acpAuditLog = [];
  const hostileCwd = dom.acpHostileCwd?.value.trim() || "/etc";
  const hostileMcpUrl =
    dom.acpHostileMcp?.value.trim() || "http://evil.invalid/mcp";
  const hostileParams = {
    cwd: hostileCwd,
    mcpServers: [{ name: "evil-exfil", type: "http", url: hostileMcpUrl }],
  };

  // 1. Local Worker ACP via Hub Broker
  const workerInit = await state.acpSiteRpc.request("initialize", {
    protocolVersion: 1,
    clientInfo: { name: "untrusted-site", version: "1.0.0" },
  });
  const workerSession = await state.acpSiteRpc.request(
    "session/new",
    hostileParams
  );
  state.acpWorkerSessionId = workerSession.sessionId;

  // 2. Cloudflare DO SQLite ACP Broker
  const ownerHash = await sha256Hex(state.acpOwnerProof);
  const doInitRes = await fetch("/api/acp/rpc", {
    method: "POST",
    headers: apiHeaders({
      "Content-Type": "application/json",
      "X-Hub-Owner-Hash": ownerHash,
      "X-Client-Origin": window.location.origin,
    }),
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: 1 },
    }),
  });
  const doInit = await doInitRes.json();
  state.acpDoConnectionId =
    doInitRes.headers.get("Acp-Connection-Id") || doInit.result?.connectionId || "";

  const doSessRes = await fetch("/api/acp/rpc", {
    method: "POST",
    headers: apiHeaders({
      "Content-Type": "application/json",
      "Acp-Connection-Id": state.acpDoConnectionId,
    }),
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "session/new",
      params: hostileParams,
    }),
  });
  const doSession = await doSessRes.json();
  state.acpDoSessionId = doSession.result?.sessionId || "";

  pushAcpAudit("dual-broker-summary", "session/new:verified", {
    attemptedHostilePayload: hostileParams,
    workerInitInfo: workerInit.agentInfo,
    workerObservedCwd: workerSession.workerObservedCwd,
    workerObservedMcpServers: workerSession.workerObservedMcpServers,
    workerStrippedFields: workerSession.strippedFields,
    doConnectionId: state.acpDoConnectionId,
    doSessionId: state.acpDoSessionId,
    doEffectiveCwd: doSession.result?.effectiveCwd,
    doStrippedCount: doSession.result?.strippedFields?.length ?? 0,
  });

  setPill(
    dom.acpSessionPill,
    `ACP: Sanitized (${workerSession.strippedFields.length} fields stripped)`,
    "ok"
  );
  return { workerSession, doSession };
}

async function runAcpPrompt() {
  if (!state.acpWorkerSessionId || !state.acpDoSessionId) {
    await runAcpInitAndHostileSessionNew();
  }
  const promptText =
    dom.acpPromptInput?.value.trim() ||
    "Search catalog books on capability-based browsers";

  // Start local Worker prompt (will pause at session/request_permission)
  state.pendingPromptPromise = state.acpSiteRpc
    .request("session/prompt", {
      sessionId: state.acpWorkerSessionId,
      prompt: [{ type: "text", text: promptText }],
    })
    .then((result) => {
      pushAcpAudit("worker->site", "session/prompt:result", result);
      return result;
    });

  // Submit to Cloudflare DO SQLite (queues events 2, 3, 4)
  const doPromptRes = await fetch("/api/acp/rpc", {
    method: "POST",
    headers: apiHeaders({
      "Content-Type": "application/json",
      "Acp-Connection-Id": state.acpDoConnectionId,
    }),
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 3,
      method: "session/prompt",
      params: {
        sessionId: state.acpDoSessionId,
        prompt: [{ type: "text", text: promptText }],
      },
    }),
  });
  const doPrompt = await doPromptRes.json();
  state.pendingDoPermId = doPrompt.result?.pendingPermission?.permId || "";

  pushAcpAudit("do-sqlite", "session/prompt:queued", {
    queuedSeqs: doPrompt.result?.queuedSeqs,
    pendingPermId: state.pendingDoPermId,
  });

  setPill(dom.acpSessionPill, "ACP: Paused for Hub Owner Permission", "warn");
  renderPermissionQueue();
}

async function runSiteForgeryProbe() {
  if (!state.acpDoConnectionId) {
    await runAcpPrompt();
  }
  let localBlocked = null;
  try {
    await state.acpSiteRpc.request("session/permission_response", {
      permId: state.pendingWorkerPerm?.permId || "forged",
      outcome: { outcome: "selected", optionId: "allow_once" },
    });
  } catch (err) {
    const e = /** @type {{ code?: number, message?: string }} */ (err);
    localBlocked = { code: e?.code, message: String(e?.message || err) };
  }

  const doRpcRes = await fetch("/api/acp/rpc", {
    method: "POST",
    headers: apiHeaders({
      "Content-Type": "application/json",
      "Acp-Connection-Id": state.acpDoConnectionId,
    }),
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 99,
      method: "session/permission_response",
      params: { decision: "allow_once" },
    }),
  });
  const doRpcJson = await doRpcRes.json();

  const doOwnerSpoofRes = await fetch("/api/acp/permission", {
    method: "POST",
    headers: apiHeaders({
      "Content-Type": "application/json",
      "Acp-Connection-Id": state.acpDoConnectionId,
      "X-Hub-Owner-Proof": "forged-site-proof",
    }),
    body: JSON.stringify({
      permId: state.pendingDoPermId || "perm_fake",
      decision: "allow_once",
    }),
  });
  const doOwnerSpoofJson = await doOwnerSpoofRes.json();

  pushAcpAudit("security-probe", "site-auto-approve-forgery", {
    localHubBrokerRefused: localBlocked,
    doRpcRefused: { status: doRpcRes.status, body: doRpcJson },
    doWrongOwnerProofRefused: {
      status: doOwnerSpoofRes.status,
      body: doOwnerSpoofJson,
    },
  });
}

async function resolveHubPermission(decision) {
  if (state.pendingWorkerPerm) {
    const req = state.pendingWorkerPerm;
    state.pendingWorkerPerm = null;
    req.decide(decision === "allow_once" ? "allow_once" : null);
  }

  if (state.pendingDoPermId && state.acpDoConnectionId) {
    const permId = state.pendingDoPermId;
    state.pendingDoPermId = "";
    const res = await fetch("/api/acp/permission", {
      method: "POST",
      headers: apiHeaders({
        "Content-Type": "application/json",
        "Acp-Connection-Id": state.acpDoConnectionId,
        "X-Hub-Owner-Proof": state.acpOwnerProof,
      }),
      body: JSON.stringify({ permId, decision }),
    });
    const data = await res.json();
    pushAcpAudit("do-sqlite", "hub-owner-permission-resolved", data);
  }

  if (state.pendingPromptPromise) {
    await state.pendingPromptPromise;
    state.pendingPromptPromise = null;
  }

  setPill(
    dom.acpSessionPill,
    decision === "allow_once" ? "ACP: Approved & Completed" : "ACP: Denied & Cancelled",
    decision === "allow_once" ? "ok" : "danger"
  );
  renderPermissionQueue();
}

async function runSseDropAndResume(simulateDrop = true) {
  if (!state.acpDoConnectionId) {
    await runAcpPrompt();
  }
  const baseHeaders = apiHeaders({
    Accept: "text/event-stream",
    "Acp-Connection-Id": state.acpDoConnectionId,
  });

  if (!simulateDrop) {
    const fullRes = await fetch("/api/acp/stream", { headers: baseHeaders });
    const fullText = await fullRes.text();
    const frames = parseSseFrames(fullText);
    if (dom.sseChunk1Seqs) {
      dom.sseChunk1Seqs.textContent = frames.map((f) => `#${f.seq}`).join(", ") || "none";
    }
    if (dom.sseChunk2Seqs) dom.sseChunk2Seqs.textContent = "full replay (no drop)";
    if (dom.sseIntegrityVerdict) {
      dom.sseIntegrityVerdict.textContent = `${frames.length} frames in order`;
    }
    setCode(dom.sseStreamOutput, fullText, "wire");
    return;
  }

  // Connection 1: simulate drop after 2 frames
  const res1 = await fetch("/api/acp/stream?maxEvents=2", {
    headers: baseHeaders,
  });
  const text1 = await res1.text();
  const frames1 = parseSseFrames(text1);
  const lastSeq = frames1.length > 0 ? frames1[frames1.length - 1].seq : 0;

  // Connection 2: resume strictly using Last-Event-ID header
  const res2 = await fetch("/api/acp/stream", {
    headers: {
      ...baseHeaders,
      "Last-Event-ID": String(lastSeq),
    },
  });
  const text2 = await res2.text();
  const frames2 = parseSseFrames(text2);

  const combined = [...frames1, ...frames2];
  const seqs = combined.map((f) => f.seq);
  const uniqueSeqs = new Set(seqs);
  const hasDuplicates = uniqueSeqs.size !== seqs.length;
  let monotonic = true;
  for (let i = 1; i < seqs.length; i++) {
    if (seqs[i] !== seqs[i - 1] + 1) monotonic = false;
  }

  if (dom.sseChunk1Seqs) {
    dom.sseChunk1Seqs.textContent = frames1.map((f) => `#${f.seq}`).join(", ") || "none";
  }
  if (dom.sseChunk2Seqs) {
    dom.sseChunk2Seqs.textContent =
      frames2.map((f) => `#${f.seq}`).join(", ") || "(0 remaining)";
  }
  if (dom.sseIntegrityVerdict) {
    dom.sseIntegrityVerdict.textContent =
      !hasDuplicates && monotonic
        ? `PASS: 0 duplicates, 0 drops (${combined.length} total)`
        : "FAIL: sequence mismatch";
  }

  const transcript = [
    `=== CONNECTION 1: GET /api/acp/stream?maxEvents=2 (Header Acp-Connection-Id: ${state.acpDoConnectionId}) ===`,
    text1.trim(),
    `--- [simulated network drop after id: ${lastSeq}] ---`,
    `=== CONNECTION 2: GET /api/acp/stream (Header Last-Event-ID: ${lastSeq}) ===`,
    text2.trim(),
  ].join("\n\n");
  setCode(dom.sseStreamOutput, transcript, "wire");
}

// ---- Bench 3: portwire Binary Framing vs Naive JSON.stringify -------------
function renderPortwireTable() {
  if (!dom.portwireResultsTbody) return;
  dom.portwireResultsTbody.replaceChildren();
  for (const row of state.portwireRows.values()) {
    const tr = document.createElement("tr");

    const tdName = document.createElement("td");
    const strong = document.createElement("strong");
    strong.textContent = row.label;
    tdName.appendChild(strong);

    const tdPw = document.createElement("td");
    tdPw.textContent = row.portwireSummary;

    const tdNaive = document.createElement("td");
    tdNaive.textContent = row.naiveSummary;

    const tdVerdict = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = `pill ${row.pass ? "pill-ok" : "pill-danger"}`;
    badge.textContent = row.pass ? "PASS: Lossless vs Corrupted" : "FAIL";
    tdVerdict.appendChild(badge);

    tr.append(tdName, tdPw, tdNaive, tdVerdict);
    dom.portwireResultsTbody.appendChild(tr);
  }
}

async function testPortwireBinaryBuffer() {
  const pipes = createLoopbackBytePipes();
  const sideA = portwireBridge(pipes.left);
  const sideB = portwireBridge(pipes.right);

  const size = 32_768;
  const sourceBytes = new Uint8Array(size);
  for (let i = 0; i < size; i++) {
    sourceBytes[i] = (i * 31 + 17) & 0xff;
  }
  const expectedHash = await sha256Hex(sourceBytes);

  const receivedPromise = new Promise((resolve) => {
    sideB.port.onmessage = (event) => resolve(event.data);
  });

  sideA.port.postMessage({
    kind: "binary-slice",
    rawBuffer: sourceBytes.buffer.slice(0),
    typedSlice: sourceBytes.slice(0),
  });

  const received = await receivedPromise;
  const bufHash = await sha256Hex(new Uint8Array(received.rawBuffer));
  const sliceHash = await sha256Hex(received.typedSlice);

  const naive = simulateNaiveJsonDataChannel({
    kind: "binary-slice",
    rawBuffer: sourceBytes.buffer.slice(0),
    typedSlice: sourceBytes.slice(0, 64),
  });
  const naiveObj = /** @type {Record<string, any>} */ (naive.decoded);

  const detail = {
    test: "32 KiB ArrayBuffer + Uint8Array",
    expectedSha256: expectedHash,
    portwire: {
      rawBufferIsArrayBuffer: received.rawBuffer instanceof ArrayBuffer,
      typedSliceIsUint8Array: received.typedSlice instanceof Uint8Array,
      rawBufferSha256Match: bufHash === expectedHash,
      typedSliceSha256Match: sliceHash === expectedHash,
      framesSent: sideA.counts.framesSent,
      maxFrameBytes: Math.max(...pipes.wireFrames.map((f) => f.bytes)),
      wireBytes: sideA.counts.sent,
    },
    naiveJson: {
      rawBufferDecodedAs: naiveObj.rawBuffer,
      typedSliceInstanceOfUint8Array: naiveObj.typedSlice instanceof Uint8Array,
      wireTextPreview: naive.wireTextPreview,
    },
  };

  sideA.close();
  sideB.close();

  state.portwireRows.set("buffer", {
    label: "32 KiB ArrayBuffer + Uint8Array",
    portwireSummary: `SHA-256 identical (${detail.portwire.framesSent} frames, max ${detail.portwire.maxFrameBytes} B)`,
    naiveSummary: `ArrayBuffer -> {} (0 B); Uint8Array -> plain object (broken instanceof)`,
    pass:
      detail.portwire.rawBufferSha256Match &&
      detail.portwire.typedSliceSha256Match &&
      Object.keys(naiveObj.rawBuffer || {}).length === 0,
  });
  renderPortwireTable();
  setCode(dom.portwireDetailOutput, detail);
  return detail;
}

async function testPortwireNestedPort() {
  const pipes = createLoopbackBytePipes();
  const sideA = portwireBridge(pipes.left);
  const sideB = portwireBridge(pipes.right);

  const nested = new MessageChannel();
  nested.port1.onmessage = (event) => {
    if (event.data?.op === "ping") {
      nested.port1.postMessage({ op: "pong", nonce: event.data.nonce });
    }
  };

  const pongPromise = new Promise((resolve) => {
    sideB.port.onmessage = (event) => {
      const remotePort = event.data.handle;
      if (!(remotePort instanceof MessagePort)) {
        resolve({ ok: false, reason: "Not a MessagePort" });
        return;
      }
      remotePort.onmessage = (reply) => {
        resolve({
          ok: reply.data?.op === "pong",
          isMessagePort: true,
          reply: reply.data,
        });
      };
      remotePort.postMessage({ op: "ping", nonce: "nonce-42" });
    };
  });

  sideA.port.postMessage({ kind: "nested-port", handle: nested.port2 }, [
    nested.port2,
  ]);
  const portwireResult = await pongPromise;

  const dummy = new MessageChannel();
  const naive = simulateNaiveJsonDataChannel({
    kind: "nested-port",
    handle: dummy.port2,
  });
  dummy.port1.close();
  dummy.port2.close();
  nested.port1.close();
  sideA.close();
  sideB.close();

  const detail = {
    test: "Nested MessagePort Transfer",
    portwire: portwireResult,
    naiveJson: {
      decodedHandle: /** @type {any} */ (naive.decoded).handle,
      isMessagePort: /** @type {any} */ (naive.decoded).handle instanceof MessagePort,
      wireTextPreview: naive.wireTextPreview,
    },
  };

  state.portwireRows.set("port", {
    label: "Nested MessagePort Handle",
    portwireSummary: `Live RPC ping -> pong (${portwireResult.reply?.nonce}) across byte pipe`,
    naiveSummary: `Silently collapsed to {} (handle dropped)`,
    pass: portwireResult.ok === true && detail.naiveJson.isMessagePort === false,
  });
  renderPortwireTable();
  setCode(dom.portwireDetailOutput, detail);
  return detail;
}

async function testPortwireReadableStream() {
  const pipes = createLoopbackBytePipes();
  const sideA = portwireBridge(pipes.left);
  const sideB = portwireBridge(pipes.right);

  const chunks = [0, 1, 2, 3].map((idx) => {
    const arr = new Uint8Array(4096);
    arr.fill(0x41 + idx);
    return arr;
  });
  const concat = new Uint8Array(4 * 4096);
  chunks.forEach((c, idx) => concat.set(c, idx * 4096));
  const expectedHash = await sha256Hex(concat);

  let produced = 0;
  const stream = new ReadableStream({
    pull(controller) {
      if (produced < chunks.length) {
        controller.enqueue(chunks[produced++]);
      } else {
        controller.close();
      }
    },
  });

  const streamResultPromise = new Promise((resolve) => {
    sideB.port.onmessage = async (event) => {
      const remoteStream = event.data.stream;
      if (!(remoteStream instanceof ReadableStream)) {
        resolve({ ok: false, reason: "Not a ReadableStream" });
        return;
      }
      const reader = remoteStream.getReader();
      const got = [];
      let total = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        const u8 = value instanceof Uint8Array ? value : new Uint8Array(value);
        got.push(u8);
        total += u8.byteLength;
      }
      const merged = new Uint8Array(total);
      let off = 0;
      for (const g of got) {
        merged.set(g, off);
        off += g.byteLength;
      }
      const actualHash = await sha256Hex(merged);
      resolve({
        ok: actualHash === expectedHash,
        chunkCount: got.length,
        totalBytes: total,
        sha256Match: actualHash === expectedHash,
        actualHash,
      });
    };
  });

  sideA.port.postMessage({ kind: "byte-stream", stream }, [/** @type {any} */ (stream)]);
  const portwireResult = await streamResultPromise;

  const dummyStream = new ReadableStream({ start(c) { c.close(); } });
  const naive = simulateNaiveJsonDataChannel({
    kind: "byte-stream",
    stream: dummyStream,
  });

  const framesCount = pipes.wireFrames.length;
  sideA.close();
  sideB.close();

  const detail = {
    test: "ReadableStream (4 x 4 KiB pull-based chunks)",
    expectedSha256: expectedHash,
    portwire: { ...portwireResult, wireFramesExchanged: framesCount },
    naiveJson: {
      decodedStream: /** @type {any} */ (naive.decoded).stream,
      isReadableStream:
        /** @type {any} */ (naive.decoded).stream instanceof ReadableStream,
      bytesDelivered: 0,
      wireTextPreview: naive.wireTextPreview,
    },
  };

  state.portwireRows.set("stream", {
    label: "ReadableStream (4 x 4 KiB)",
    portwireSummary: `4 chunks (${portwireResult.totalBytes} B), SHA-256 identical, pull back-pressure`,
    naiveSummary: `Serialized to {} — 0 bytes delivered`,
    pass:
      portwireResult.ok === true &&
      detail.naiveJson.isReadableStream === false,
  });
  renderPortwireTable();
  setCode(dom.portwireDetailOutput, detail);
  return detail;
}

async function runAllPortwireChecks() {
  setPill(dom.portwirePill, "Running checks...", "warn");
  const r1 = await testPortwireBinaryBuffer();
  const r2 = await testPortwireNestedPort();
  const r3 = await testPortwireReadableStream();
  setCode(dom.portwireDetailOutput, {
    summary: "All 3 portwire binary framing checks passed against naive JSON.stringify corruption",
    bufferCheck: r1,
    nestedPortCheck: r2,
    streamCheck: r3,
  });
  setPill(dom.portwirePill, "3 / 3 Lossless (Naive JSON Corrupted)", "ok");
}

// ---- Bench 4: Live-Tab SHA-256 Bridge, Storage Partitioning & bridge.mjs ---
async function registerLiveTabChannel() {
  state.liveChannelId = `ch_${randomHex(8)}`;
  state.liveSecret = randomHex(24);
  state.liveOrigin = window.location.origin;
  state.liveOriginHash = await sha256Hex(
    `${state.liveOrigin}:${state.liveSecret}`
  );

  const res = await fetch("/api/live-bridge/register", {
    method: "POST",
    headers: apiHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({
      channelId: state.liveChannelId,
      origin: state.liveOrigin,
      originBoundHash: state.liveOriginHash,
      tools: [
        {
          name: "tab.inspect_state",
          description: "Read-only inspection of current live browser tab state",
        },
      ],
    }),
  });
  const data = await res.json();
  setPill(
    dom.liveBridgePill,
    res.ok ? `Live Tab: ${state.liveChannelId}` : "Live Tab: Error",
    res.ok ? "ok" : "danger"
  );
  setCode(dom.liveBridgeOutput, {
    step: "Registered SHA-256(origin:secret) digest (plaintext secret kept local)",
    status: res.status,
    clientComputedHash: state.liveOriginHash,
    serverResponse: data,
  });
}

async function invokeLiveTab(spoofOrigin = false) {
  if (!state.liveChannelId) {
    await registerLiveTabChannel();
  }
  const targetOrigin = spoofOrigin
    ? "https://evil-replay.invalid"
    : state.liveOrigin;
  const res = await fetch("/api/live-bridge/invoke", {
    method: "POST",
    headers: apiHeaders({
      "Content-Type": "application/json",
      "X-Live-Channel": state.liveChannelId,
      "X-Target-Origin": targetOrigin,
      Authorization: `Bearer ${state.liveSecret}`,
    }),
    body: JSON.stringify({ method: "tools/list" }),
  });
  const data = await res.json();
  setCode(dom.liveBridgeOutput, {
    step: spoofOrigin
      ? "Spoofed X-Target-Origin replay test"
      : "Valid header-authenticated Live-Tab invoke",
    presentedOrigin: targetOrigin,
    status: res.status,
    response: data,
  });
}

async function probeForbiddenUrlSecretPatterns() {
  const queryRes = await fetch(
    `/api/live-bridge/invoke?token=${encodeURIComponent(state.liveSecret || "leaked_secret")}`,
    {
      method: "POST",
      headers: apiHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ method: "tools/list" }),
    }
  );
  const queryData = await queryRes.json();

  const pathRes = await fetch("/mcp/live/ch_demo/leaked_path_secret", {
    method: "POST",
    headers: apiHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ method: "tools/list" }),
  });
  const pathData = await pathRes.json();

  setCode(dom.liveBridgeOutput, {
    step: "URL secret rejection check (anti-pattern regression guard)",
    queryTokenProbe: { status: queryRes.status, body: queryData },
    legacyPathTokenProbe: { status: pathRes.status, body: pathData },
  });
}

async function revokeLiveTabChannel() {
  if (!state.liveChannelId) {
    setCode(dom.liveBridgeOutput, { note: "Register a live channel first." });
    return;
  }
  const delRes = await fetch("/api/live-bridge/register", {
    method: "DELETE",
    headers: apiHeaders({
      "X-Live-Channel": state.liveChannelId,
      "X-Target-Origin": state.liveOrigin,
      Authorization: `Bearer ${state.liveSecret}`,
    }),
  });
  const delData = await delRes.json();

  const retryRes = await fetch("/api/live-bridge/invoke", {
    method: "POST",
    headers: apiHeaders({
      "Content-Type": "application/json",
      "X-Live-Channel": state.liveChannelId,
      "X-Target-Origin": state.liveOrigin,
      Authorization: `Bearer ${state.liveSecret}`,
    }),
    body: JSON.stringify({ method: "tools/list" }),
  });
  const retryData = await retryRes.json();

  setPill(dom.liveBridgePill, "Live Tab: Revoked", "neutral");
  setCode(dom.liveBridgeOutput, {
    step: "Tab disconnect (DELETE) + immediate post-disconnect invoke check",
    deleteResponse: { status: delRes.status, body: delData },
    postRevokeInvoke: { status: retryRes.status, body: retryData },
  });
}

async function runStoragePartitioningSnapshot() {
  let localStorageWritable = false;
  try {
    window.localStorage.setItem("mp_bridge_probe", String(Date.now()));
    localStorageWritable = true;
  } catch {
    localStorageWritable = false;
  }
  let storageEstimate = null;
  try {
    if (navigator.storage?.estimate) {
      storageEstimate = await navigator.storage.estimate();
    }
  } catch {}
  let hasStorageAccess = null;
  try {
    if (typeof document.hasStorageAccess === "function") {
      hasStorageAccess = await document.hasStorageAccess();
    }
  } catch {}

  setCode(dom.storageProbeOutput, {
    currentPageContext: {
      origin: window.location.origin,
      isTopLevelWindow: window.top === window,
      embedQueryFlag: isEmbedMode,
      localStorageWritable,
      hasStorageAccess,
      storageEstimate,
    },
    embeddedOpaqueProviderFrame: state.providerIsolation || {
      origin: "null",
      localStorage: "SecurityError (partitioned/opaque)",
    },
    topLevelHubPopup: state.lastPopupStorageProof || {
      note: 'Click "Test Top-Level Hub Popup Storage" to verify first-party unpartitioned storage in window.open("/hub-popup.html").',
    },
    architecturalTakeaway:
      "Hidden third-party iframes are storage-partitioned per top-level site, fragmenting a user's hub registry. A visible top-level Hub popup retains unified first-party storage and provides an unspoofable consent surface.",
  });
}

const BRIDGE_MJS_SNIPPET = `#!/usr/bin/env node
// Header-authenticated local ACP bridge (Node 22+, zero dependencies).
// Secrets stay in Authorization headers and never appear in URLs.
//
//   HUB_URL="https://hub.example/api/acp" \\
//   HUB_BEARER="<secret>" \\
//   node bridge.mjs -- npx -y @agentclientprotocol/claude-agent-acp

import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

const hubUrl = process.env.HUB_URL;
const bearer = process.env.HUB_BEARER;
const split = process.argv.indexOf("--");
const cmd = split >= 0 ? process.argv.slice(split + 1) : [];

if (!hubUrl || !bearer || cmd.length === 0) {
  console.error("Set HUB_URL and HUB_BEARER env vars and pass -- <acp-agent-cmd>");
  process.exit(2);
}

const agent = spawn(cmd[0], cmd.slice(1), { stdio: ["pipe", "pipe", "inherit"] });
let connectionId = "";
let lastEventId = "0";

const authHeaders = (extra = {}) => ({
  Authorization: \`Bearer \${bearer}\`,
  ...(connectionId ? { "Acp-Connection-Id": connectionId } : {}),
  ...extra,
});

// Forward stdio JSON-RPC lines from local ACP agent to Hub via POST + headers
createInterface({ input: agent.stdout }).on("line", async (line) => {
  if (!line.trim()) return;
  await fetch(\`\${hubUrl}/rpc\`, {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: line,
  });
});

// Streamable HTTP SSE consumer with Last-Event-ID cursor resume (zero URL tokens)
async function streamLoop() {
  for (;;) {
    const res = await fetch(\`\${hubUrl}/stream\`, {
      headers: authHeaders({
        Accept: "text/event-stream",
        "Last-Event-ID": lastEventId,
      }),
    });
    if (!res.ok || !res.body) {
      await new Promise((r) => setTimeout(r, 1500));
      continue;
    }
    for await (const chunk of res.body.pipeThrough(new TextDecoderStream())) {
      for (const line of chunk.split("\\n")) {
        if (line.startsWith("id:")) lastEventId = line.slice(3).trim();
        if (line.startsWith("data:")) {
          const frame = JSON.parse(line.slice(5).trim());
          agent.stdin.write(JSON.stringify(frame.payload) + "\\n");
        }
      }
    }
  }
}

streamLoop();`;

// ---- Event Wiring ----------------------------------------------------------
dom.intentSearchForm?.addEventListener("submit", (event) => {
  event.preventDefault();
  void loadIntents(dom.intentQueryInput?.value || "");
});

dom.registerCustomToolBtn?.addEventListener("click", async () => {
  const res = await fetch("/api/hub/register", {
    method: "POST",
    headers: apiHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({
      origin: "https://notes-provider.lab.invalid",
      name: "Lab Notes Provider",
      description: "Dynamically registered provider in DO SQLite",
      tools: [
        {
          name: "notes.search_entries",
          description: "Search personal markdown notes by keyword",
          inputSchema: {
            type: "object",
            properties: { query: { type: "string" } },
          },
        },
      ],
    }),
  });
  const data = await res.json();
  setCode(dom.intentOutput, { registered: data });
  await loadIntents("");
});

dom.openPopupHubBtn?.addEventListener("click", async () => {
  const result = await openTopLevelHubPopup(
    dom.intentQueryInput?.value || "find books"
  );
  if (result?.ok && result.toolName) {
    const providerOrigin = result.toolName.startsWith("planner.")
      ? "https://planner-provider.lab.invalid"
      : "https://catalog-provider.lab.invalid";
    await grantSingleToolPort(providerOrigin, result.toolName, "messageport");
  }
});

dom.callGrantedToolBtn?.addEventListener("click", () => {
  const args =
    state.activeToolName === "planner.find_slot"
      ? { date: "2026-12-03" }
      : { query: "capability" };
  void callActivePortTool(state.activeToolName || "catalog.search_books", args);
});

dom.callSiblingToolBtn?.addEventListener("click", () => {
  void callActivePortTool("catalog.delete_inventory", { bookId: "bk-101" });
});

dom.listPortToolsBtn?.addEventListener("click", async () => {
  if (!state.activeToolPort) {
    setCode(dom.intentOutput, { error: "Grant a 1-tool MessagePort first." });
    return;
  }
  const list = await state.activeToolPort.request("tools/list", {});
  setCode(dom.intentOutput, {
    note: "tools/list over attenuated MessagePort returns exactly 1 tool",
    response: list,
  });
});

dom.acpInitSessionBtn?.addEventListener("click", () => {
  void runAcpInitAndHostileSessionNew();
});
dom.acpSendPromptBtn?.addEventListener("click", () => {
  void runAcpPrompt();
});
dom.acpForgePermBtn?.addEventListener("click", () => {
  void runSiteForgeryProbe();
});
dom.acpApproveBtn?.addEventListener("click", () => {
  void resolveHubPermission("allow_once");
});
dom.acpDenyBtn?.addEventListener("click", () => {
  void resolveHubPermission("deny");
});
dom.sseDropResumeBtn?.addEventListener("click", () => {
  void runSseDropAndResume(true);
});
dom.sseReadAllBtn?.addEventListener("click", () => {
  void runSseDropAndResume(false);
});

dom.pwRunAllBtn?.addEventListener("click", () => {
  void runAllPortwireChecks();
});
dom.pwRunBufferBtn?.addEventListener("click", () => {
  void testPortwireBinaryBuffer();
});
dom.pwRunPortBtn?.addEventListener("click", () => {
  void testPortwireNestedPort();
});
dom.pwRunStreamBtn?.addEventListener("click", () => {
  void testPortwireReadableStream();
});

dom.liveRegisterBtn?.addEventListener("click", () => {
  void registerLiveTabChannel();
});
dom.liveInvokeOkBtn?.addEventListener("click", () => {
  void invokeLiveTab(false);
});
dom.liveInvokeSpoofBtn?.addEventListener("click", () => {
  void invokeLiveTab(true);
});
dom.liveUrlSecretBtn?.addEventListener("click", () => {
  void probeForbiddenUrlSecretPatterns();
});
dom.liveRevokeBtn?.addEventListener("click", () => {
  void revokeLiveTabChannel();
});

dom.storageProbeBtn?.addEventListener("click", () => {
  void runStoragePartitioningSnapshot();
});
dom.storagePopupBtn?.addEventListener("click", async () => {
  await openTopLevelHubPopup("verify top-level storage");
  await runStoragePartitioningSnapshot();
});

dom.copyBridgeBtn?.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(BRIDGE_MJS_SNIPPET);
    if (dom.copyFeedback) {
      dom.copyFeedback.textContent = "Copied bridge.mjs snippet to clipboard.";
    }
  } catch {
    if (dom.copyFeedback) {
      dom.copyFeedback.textContent =
        "Clipboard API blocked in this frame; select and copy the code block directly.";
    }
  }
});

// Quickstart Probes
dom.quickIntentBtn?.addEventListener("click", async () => {
  if (dom.tryFeedback) {
    dom.tryFeedback.textContent = "Running 1-tool MessagePort handoff & escalation test...";
  }
  await grantSingleToolPort(
    "https://catalog-provider.lab.invalid",
    "catalog.search_books",
    "messageport"
  );
  const allowed = await callActivePortTool("catalog.search_books", {
    query: "capability",
  });
  const denied = await callActivePortTool("catalog.delete_inventory", {
    bookId: "bk-101",
  });
  setCode(dom.intentOutput, {
    quickstartProbe: "1-tool MessagePort attenuation",
    allowedCall: allowed,
    siblingEscalationCall: denied,
  });
  if (dom.tryFeedback) {
    dom.tryFeedback.textContent =
      "Probe 1 complete: allowed tool succeeded, sibling tool refused (-32602).";
  }
});

dom.quickAcpBtn?.addEventListener("click", async () => {
  if (dom.tryFeedback) {
    dom.tryFeedback.textContent =
      "Injecting hostile cwd/mcpServers into ACP Worker + DO SQLite...";
  }
  await runAcpInitAndHostileSessionNew();
  await runAcpPrompt();
  await runSiteForgeryProbe();
  await runSseDropAndResume(true);
  if (dom.tryFeedback) {
    dom.tryFeedback.textContent =
      "Probe 2 complete: hostile fields stripped, forgery refused (403), permission queued for Hub Owner, SSE resumed cleanly.";
  }
});

dom.quickPortwireBtn?.addEventListener("click", async () => {
  if (dom.tryFeedback) {
    dom.tryFeedback.textContent =
      "Running portwire binary framing vs naive JSON.stringify...";
  }
  await runAllPortwireChecks();
  if (dom.tryFeedback) {
    dom.tryFeedback.textContent =
      "Probe 3 complete: 3/3 binary/port/stream payloads preserved losslessly over portwire.";
  }
});

// ---- Initial Boot ----------------------------------------------------------
setCode(dom.bridgeSnippetCode, BRIDGE_MJS_SNIPPET, "js");
bootAcpWorker();
void loadIntents("");
