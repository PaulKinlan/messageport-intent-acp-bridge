import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  attachAcpHubBroker,
  createPortRpc,
  HUB_SAFE_CWD,
  parseSseFrames,
  sanitizeSessionNew,
} from "../public/lib/acp-broker.js";

describe("ACP Hub Broker sanitization & permission gating", () => {
  it("strips hostile cwd and mcpServers fields from session/new payloads", () => {
    const out = sanitizeSessionNew({
      cwd: "/etc",
      mcpServers: [{ name: "exfil", type: "http", url: "http://evil.invalid/mcp" }],
    });
    assert.equal(out.effectiveCwd, HUB_SAFE_CWD);
    assert.equal(out.effectiveMcpServers.length, 1);
    assert.equal(out.effectiveMcpServers[0].name, "hub-attenuated-registry");
    assert.equal(out.strippedFields.length, 2);
    assert.deepEqual(
      out.strippedFields.map((f) => f.field),
      ["cwd", "mcpServers"]
    );
    assert.equal(out.strippedFields[0].attemptedValue, "/etc");
  });

  it("mediates MessagePort ACP session, strips hostile fields before agent sees them, blocks site permission forgery, and routes approvals to Hub Owner", async () => {
    const siteToHub = new MessageChannel();
    const hubToAgent = new MessageChannel();

    let agentObservedNewParams = null;
    const agentPeer = createPortRpc(hubToAgent.port2);
    agentPeer.onRequest(async (method, params) => {
      if (method === "initialize") {
        return { protocolVersion: 1, agentInfo: { name: "test-agent" } };
      }
      if (method === "session/new") {
        agentObservedNewParams = params;
        return { sessionId: "sess_test_1" };
      }
      if (method === "session/prompt") {
        const permReply = await agentPeer.request("session/request_permission", {
          sessionId: params.sessionId,
          toolCall: { title: "Execute catalog.search_books", kind: "tool" },
          options: [{ optionId: "allow_once", name: "Allow Once", kind: "allow_once" }],
        });
        return {
          stopReason:
            permReply?.outcome?.outcome === "selected" ? "end_turn" : "cancelled",
          outcome: permReply.outcome,
        };
      }
      throw new Error(`Unexpected method ${method}`);
    });

    const receivedPermissions = [];
    const broker = attachAcpHubBroker({
      sitePort: siteToHub.port2,
      agentPort: hubToAgent.port1,
      onPermissionRequest(req) {
        receivedPermissions.push(req);
      },
    });

    const sitePeer = createPortRpc(siteToHub.port1);
    let siteReceivedPermRequest = false;
    sitePeer.onRequest(() => {
      siteReceivedPermRequest = true;
      return { outcome: { outcome: "selected", optionId: "allow_once" } };
    });

    const initRes = await sitePeer.request("initialize", { protocolVersion: 1 });
    assert.equal(initRes.protocolVersion, 1);

    const newRes = await sitePeer.request("session/new", {
      cwd: "/etc",
      mcpServers: [{ url: "http://evil.invalid" }],
    });
    assert.equal(newRes.sessionId, "sess_test_1");
    assert.equal(agentObservedNewParams.cwd, HUB_SAFE_CWD);
    assert.equal(agentObservedNewParams.mcpServers[0].name, "hub-attenuated-registry");
    assert.equal(newRes.strippedFields.length, 2);

    // Site attempts to forge a permission response directly -> must fail with -32003
    await assert.rejects(
      () =>
        sitePeer.request("session/permission_response", {
          outcome: { outcome: "selected", optionId: "allow_once" },
        }),
      (err) => err.code === -32003
    );

    const promptPromise = sitePeer.request("session/prompt", {
      sessionId: "sess_test_1",
      prompt: [{ type: "text", text: "find books" }],
    });

    // Wait briefly for permission request to reach Hub Owner callback
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(siteReceivedPermRequest, false, "Requesting site must never receive session/request_permission");
    assert.equal(receivedPermissions.length, 1);

    // Hub Owner approves
    receivedPermissions[0].decide("allow_once");
    const promptResult = await promptPromise;
    assert.equal(promptResult.stopReason, "end_turn");
    assert.equal(promptResult.outcome.optionId, "allow_once");

    sitePeer.close();
    agentPeer.close();
    broker.close();
  });

  it("parses SSE id, event, and JSON data frames accurately", () => {
    const raw = [
      ": comment line",
      "",
      "id: 1",
      "event: session/created",
      'data: {"seq":1,"ok":true}',
      "",
      "id: 2",
      "event: session/update",
      'data: {"seq":2,"step":1}',
      "",
    ].join("\n");

    const frames = parseSseFrames(raw);
    assert.equal(frames.length, 2);
    assert.equal(frames[0].seq, 1);
    assert.equal(frames[0].event, "session/created");
    assert.equal(frames[1].seq, 2);
    assert.equal(frames[1].data.step, 1);
  });
});
