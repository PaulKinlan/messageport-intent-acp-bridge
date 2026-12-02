// Dedicated Worker ACP Agent (/acp-worker.js).
// Receives a MessagePort from the Hub Broker and executes ACP JSON-RPC 2.0:
//   initialize -> session/new -> session/prompt -> session/request_permission

import { createPortRpc } from "/lib/acp-broker.js";

let sessionSeq = 0;
/** @type {Map<string, { cwd: string, mcpServers: unknown[] }>} */
const sessions = new Map();

self.addEventListener("message", (event) => {
  const data = event.data || {};
  if (data.type !== "attach-acp-port" || !event.ports || !event.ports[0]) {
    return;
  }

  const peer = createPortRpc(event.ports[0]);

  peer.onRequest(async (method, params) => {
    if (method === "initialize") {
      return {
        protocolVersion: 1,
        agentInfo: {
          name: "dedicated-worker-acp-agent",
          version: "1.0.0",
        },
        agentCapabilities: {
          mcpCapabilities: { http: true, stdio: false },
          loadSession: false,
        },
        receivedClientCapabilities: params?.clientCapabilities ?? null,
      };
    }

    if (method === "session/new") {
      const sessionId = `wrk_sess_${++sessionSeq}_${Date.now().toString(36)}`;
      const observedCwd = typeof params?.cwd === "string" ? params.cwd : "/";
      const observedMcpServers = Array.isArray(params?.mcpServers)
        ? params.mcpServers
        : [];
      sessions.set(sessionId, {
        cwd: observedCwd,
        mcpServers: observedMcpServers,
      });
      return {
        sessionId,
        workerObservedCwd: observedCwd,
        workerObservedMcpServers: observedMcpServers,
      };
    }

    if (method === "session/prompt") {
      const sessionId = String(params?.sessionId || "");
      const session = sessions.get(sessionId);
      if (!session) {
        throw Object.assign(new Error("Unknown worker ACP session"), {
          code: -32000,
        });
      }

      const promptParts = Array.isArray(params?.prompt) ? params.prompt : [];
      const promptText = promptParts
        .map((p) => (p && typeof p.text === "string" ? p.text : ""))
        .filter(Boolean)
        .join("\n");

      peer.notify("session/update", {
        sessionId,
        update: {
          kind: "worker_received_prompt",
          cwdInEffect: session.cwd,
          mcpServerCount: session.mcpServers.length,
          promptLength: promptText.length,
        },
      });

      const requestedTool = promptText.toLowerCase().includes("schedule")
        ? "planner.find_slot"
        : "catalog.search_books";

      peer.notify("session/update", {
        sessionId,
        update: {
          kind: "permission_requested",
          toolName: requestedTool,
          note: "Worker paused pending Hub Owner approval.",
        },
      });

      const decision = await peer.request("session/request_permission", {
        sessionId,
        toolCall: {
          title: `Worker ACP agent requests ${requestedTool} in ${session.cwd}`,
          kind: "tool",
        },
        options: [
          {
            optionId: "allow_once",
            name: "Allow Once (Hub Owner)",
            kind: "allow_once",
          },
          {
            optionId: "deny",
            name: "Deny",
            kind: "reject_once",
          },
        ],
      });

      const approved =
        decision?.outcome?.outcome === "selected" &&
        decision?.outcome?.optionId === "allow_once";

      peer.notify("session/update", {
        sessionId,
        update: {
          kind: "worker_turn_finished",
          approved,
          toolName: requestedTool,
          cwdInEffect: session.cwd,
          summary: approved
            ? `Executed ${requestedTool} under ${session.cwd} after Hub Owner approval.`
            : `Aborted ${requestedTool} because Hub Owner cancelled permission.`,
        },
      });

      return {
        stopReason: approved ? "end_turn" : "cancelled",
        approved,
        workerObservedCwd: session.cwd,
        workerObservedMcpServers: session.mcpServers,
        toolExecuted: approved ? requestedTool : null,
      };
    }

    throw Object.assign(new Error(`Unsupported ACP method: ${method}`), {
      code: -32601,
    });
  });

  self.postMessage({ type: "acp-worker-ready" });
});
