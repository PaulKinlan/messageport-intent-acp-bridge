// Browser-side ACP Hub Broker, JSON-RPC 2.0 MessagePort helper, and SSE
// Last-Event-ID parser. Mirrors server-side invariants so both local
// Dedicated Worker ACP agents and Durable Object streams enforce identical
// cwd/mcpServers stripping and Hub-UI-only permission gating.

export const HUB_SAFE_CWD = "/sandbox/hub-workspace";
export const HUB_SAFE_MCP_SERVERS = Object.freeze([
  Object.freeze({
    name: "hub-attenuated-registry",
    transport: "header-bound-http",
    auth: "Authorization: Bearer (never URL)",
  }),
]);

/**
 * Strips client-supplied cwd and mcpServers fields from ACP session/new params.
 * @param {unknown} rawParams
 */
export function sanitizeSessionNew(rawParams) {
  /** @type {Array<{ field: "cwd" | "mcpServers", attemptedValue: unknown, reason: string }>} */
  const strippedFields = [];
  const params =
    rawParams && typeof rawParams === "object" && !Array.isArray(rawParams)
      ? /** @type {Record<string, unknown>} */ (rawParams)
      : {};

  if (Object.hasOwn(params, "cwd") && params.cwd !== undefined) {
    strippedFields.push({
      field: "cwd",
      attemptedValue: params.cwd,
      reason: "Client-supplied cwd stripped by Hub Broker.",
    });
  }
  if (Object.hasOwn(params, "mcpServers") && params.mcpServers !== undefined) {
    strippedFields.push({
      field: "mcpServers",
      attemptedValue: params.mcpServers,
      reason: "Client-supplied mcpServers stripped by Hub Broker.",
    });
  }

  return {
    effectiveCwd: HUB_SAFE_CWD,
    effectiveMcpServers: HUB_SAFE_MCP_SERVERS.map((s) => ({ ...s })),
    strippedFields,
  };
}

/**
 * Minimal JSON-RPC 2.0 peer over a MessagePort (MCP & ACP).
 * @param {MessagePort} port
 */
export function createPortRpc(port) {
  let nextId = 1;
  /** @type {Map<number | string, { resolve: (v: any) => void, reject: (e: Error) => void }>} */
  const pending = new Map();
  /** @type {Set<(method: string, params: any) => void>} */
  const noteHandlers = new Set();
  /** @type {((method: string, params: any) => Promise<any> | any) | null} */
  let requestHandler = null;

  port.onmessage = async (event) => {
    const msg = event.data;
    if (!msg || typeof msg !== "object") return;
    if (typeof msg.method === "string" && msg.id !== undefined) {
      let reply;
      try {
        if (!requestHandler) {
          throw Object.assign(new Error("Method not found"), { code: -32601 });
        }
        const result = await requestHandler(msg.method, msg.params);
        reply = { jsonrpc: "2.0", id: msg.id, result };
      } catch (err) {
        const errorObj = /** @type {{ code?: number, message?: string }} */ (err);
        reply = {
          jsonrpc: "2.0",
          id: msg.id,
          error: {
            code: typeof errorObj?.code === "number" ? errorObj.code : -32000,
            message: String(errorObj?.message || err),
          },
        };
      }
      port.postMessage(reply);
    } else if (typeof msg.method === "string") {
      for (const fn of noteHandlers) fn(msg.method, msg.params);
    } else if (pending.has(msg.id)) {
      const waiter = pending.get(msg.id);
      pending.delete(msg.id);
      if (!waiter) return;
      if (msg.error) {
        waiter.reject(
          Object.assign(new Error(String(msg.error.message || "RPC error")), msg.error)
        );
      } else {
        waiter.resolve(msg.result);
      }
    }
  };

  return {
    port,
    /**
     * @param {string} method
     * @param {unknown} [params]
     */
    request(method, params) {
      const id = nextId++;
      return new Promise((resolve, reject) => {
        pending.set(id, { resolve, reject });
        port.postMessage({ jsonrpc: "2.0", id, method, params });
      });
    },
    /**
     * @param {string} method
     * @param {unknown} [params]
     */
    notify(method, params) {
      port.postMessage({ jsonrpc: "2.0", method, params });
    },
    /** @param {(method: string, params: any) => void} fn */
    onNotification(fn) {
      noteHandlers.add(fn);
      return () => noteHandlers.delete(fn);
    },
    /** @param {(method: string, params: any) => Promise<any> | any} fn */
    onRequest(fn) {
      requestHandler = fn;
    },
    close() {
      port.close();
      for (const { reject } of pending.values()) {
        reject(new Error("MessagePort closed"));
      }
      pending.clear();
    },
  };
}

/**
 * Mediates ACP traffic between a requesting site MessagePort and the Worker ACP
 * agent port. Strips hostile cwd/mcpServers and intercepts
 * session/request_permission exclusively for the Hub Owner UI.
 * @param {{
 *   sitePort: MessagePort,
 *   agentPort: MessagePort,
 *   onPermissionRequest: (req: { permId: string, sessionId: string, toolCall: { title: string, kind: string }, options: Array<{ optionId: string, name: string, kind: string }>, decide: (optionId: string | null) => void }) => void,
 *   onAudit?: (entry: { direction: string, method: string, detail: unknown }) => void
 * }} config
 */
export function attachAcpHubBroker({
  sitePort,
  agentPort,
  onPermissionRequest,
  onAudit = () => {},
}) {
  const sitePeer = createPortRpc(sitePort);
  const agentPeer = createPortRpc(agentPort);
  const ownedSessions = new Set();
  let permCounter = 0;

  agentPeer.onNotification((method, params) => {
    if (method === "session/update") {
      onAudit({ direction: "agent->site", method, detail: params });
      sitePeer.notify(method, params);
    }
  });

  // Route permission prompts ONLY to Hub Owner UI, never to the requesting site.
  agentPeer.onRequest((method, params) => {
    if (method === "session/request_permission") {
      const permId = `hub_perm_${++permCounter}`;
      onAudit({
        direction: "agent->hub-owner",
        method,
        detail: {
          permId,
          routedTo: "hub-owner-ui-only",
          blockedFromSite: true,
          toolCall: params?.toolCall,
        },
      });
      return new Promise((resolve) => {
        onPermissionRequest({
          permId,
          sessionId: String(params?.sessionId || ""),
          toolCall: params?.toolCall || { title: "Tool Action", kind: "tool" },
          options: Array.isArray(params?.options) ? params.options : [],
          decide(optionId) {
            const outcome = optionId
              ? { outcome: "selected", optionId }
              : { outcome: "cancelled" };
            onAudit({
              direction: "hub-owner->agent",
              method: "session/request_permission:reply",
              detail: { permId, outcome },
            });
            resolve({ outcome });
          },
        });
      });
    }
    throw Object.assign(new Error(`Blocked agent request: ${method}`), {
      code: -32601,
    });
  });

  sitePeer.onRequest(async (method, params) => {
    if (method === "initialize") {
      onAudit({ direction: "site->hub->agent", method, detail: params });
      return agentPeer.request("initialize", {
        protocolVersion: 1,
        clientCapabilities: {
          fs: { readTextFile: false, writeTextFile: false },
          terminal: false,
        },
        clientInfo: { name: "hub-broker", version: "1.0.0" },
      });
    }

    if (method === "session/new") {
      const sanitized = sanitizeSessionNew(params);
      onAudit({
        direction: "site->hub(SANITIZED)->agent",
        method,
        detail: {
          attemptedParams: params,
          effectiveCwd: sanitized.effectiveCwd,
          effectiveMcpServers: sanitized.effectiveMcpServers,
          strippedFields: sanitized.strippedFields,
        },
      });
      const res = await agentPeer.request("session/new", {
        cwd: sanitized.effectiveCwd,
        mcpServers: sanitized.effectiveMcpServers,
      });
      if (res?.sessionId) ownedSessions.add(res.sessionId);
      return {
        ...res,
        effectiveCwd: sanitized.effectiveCwd,
        effectiveMcpServers: sanitized.effectiveMcpServers,
        strippedFields: sanitized.strippedFields,
      };
    }

    if (method === "session/prompt") {
      if (!ownedSessions.has(params?.sessionId)) {
        throw Object.assign(new Error("Unknown session"), { code: -32000 });
      }
      onAudit({ direction: "site->hub->agent", method, detail: params });
      return agentPeer.request("session/prompt", {
        sessionId: params.sessionId,
        prompt: params.prompt,
      });
    }

    if (
      method === "session/request_permission" ||
      method === "session/permission_response"
    ) {
      onAudit({
        direction: "site->hub(BLOCKED)",
        method,
        detail: { reason: "Site cannot auto-approve or forge permission responses" },
      });
      throw Object.assign(
        new Error("Permission decisions are exclusive to the Hub Owner UI."),
        { code: -32003 }
      );
    }

    throw Object.assign(new Error(`Method not found: ${method}`), {
      code: -32601,
    });
  });

  return {
    close() {
      sitePeer.close();
      agentPeer.close();
    },
  };
}

/**
 * Parses an SSE text stream into ordered frame objects with id, event, and JSON data.
 * @param {string} rawSse
 */
export function parseSseFrames(rawSse) {
  const blocks = rawSse.split(/\r?\n\r?\n/);
  /** @type {Array<{ id: string, seq: number, event: string, data: any }>} */
  const frames = [];
  for (const block of blocks) {
    const lines = block.split(/\r?\n/).filter((l) => l && !l.startsWith(":"));
    if (lines.length === 0) continue;
    let id = "";
    let event = "message";
    /** @type {string[]} */
    const dataParts = [];
    for (const line of lines) {
      if (line.startsWith("id:")) id = line.slice(3).trim();
      else if (line.startsWith("event:")) event = line.slice(6).trim();
      else if (line.startsWith("data:")) dataParts.push(line.slice(5).trim());
    }
    if (dataParts.length === 0) continue;
    const rawData = dataParts.join("\n");
    let data = rawData;
    try {
      data = JSON.parse(rawData);
    } catch {}
    frames.push({
      id,
      seq: /^\d+$/.test(id) ? Number(id) : -1,
      event,
      data,
    });
  }
  return frames;
}
