import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { BridgeRegistryStore, HUB_DEFAULT_CWD, sha256Hex } from "../src/bridge-store.ts";
import { handleFetch } from "../src/router.ts";
import { parseSseFrames } from "../public/lib/acp-broker.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

function createSqliteTestEnv() {
  const rooms = new Map();

  function getRegistry(roomId) {
    if (!rooms.has(roomId)) {
      const db = new DatabaseSync(":memory:");
      const store = new BridgeRegistryStore({
        sqlExec(query, ...bindings) {
          const stmt = db.prepare(query);
          if (/^\s*SELECT\b/i.test(query)) {
            return stmt.all(...bindings);
          }
          stmt.run(...bindings);
          return [];
        },
      });
      store.ensureSchema();
      rooms.set(roomId, store);
    }
    return rooms.get(roomId);
  }

  return {
    ASSETS: {
      async fetch(request) {
        const url = new URL(request.url);
        const rel = url.pathname === "/" ? "/index.html" : url.pathname;
        const fullPath = path.join(root, "public", rel);
        if (!fs.existsSync(fullPath)) {
          return new Response("Not Found", { status: 404 });
        }
        const ext = path.extname(fullPath);
        const contentType =
          ext === ".html"
            ? "text/html; charset=utf-8"
            : ext === ".css"
              ? "text/css; charset=utf-8"
              : "application/javascript; charset=utf-8";
        return new Response(fs.readFileSync(fullPath), {
          status: 200,
          headers: {
            "Content-Type": contentType,
            "X-Frame-Options": "DENY",
          },
        });
      },
    },
    getRegistry,
  };
}

describe("Cloudflare Worker Router + BridgeRegistry SQLite DO", () => {
  it("serves / and all static assets with strict CSP frame-ancestors, no-cache, nosniff, and no X-Frame-Options", async () => {
    const env = createSqliteTestEnv();
    const res = await handleFetch(
      new Request("https://messageport-intent-acp-bridge.kinlan-test.workers.dev/"),
      env
    );
    assert.equal(res.status, 200);
    const csp = res.headers.get("Content-Security-Policy") || "";
    assert.match(
      csp,
      /frame-ancestors 'self' https:\/\/aifoc\.us https:\/\/\*\.aifoc\.us http:\/\/localhost:\* http:\/\/127\.0\.0\.1:\*/
    );
    assert.equal(res.headers.get("X-Frame-Options"), null);
    assert.equal(res.headers.get("Cache-Control"), "no-cache");
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");

    const wranglerCfg = JSON.parse(
      fs.readFileSync(path.join(root, "wrangler.jsonc"), "utf8")
    );
    assert.deepEqual(wranglerCfg.migrations?.[0]?.new_sqlite_classes, [
      "BridgeRegistry",
    ]);

    const workerFirst = wranglerCfg.assets?.run_worker_first || [];
    for (const asset of [
      "/",
      "/index.html",
      "/styles.css",
      "/app.js",
      "/acp-worker.js",
      "/tool-provider.html",
      "/tool-provider.js",
      "/tool-provider.css",
      "/hub-popup.html",
      "/hub-popup.js",
      "/hub-popup.css",
    ]) {
      const aRes = await handleFetch(
        new Request(`https://messageport-intent-acp-bridge.kinlan-test.workers.dev${asset}`),
        env
      );
      assert.equal(aRes.status, 200, `Expected 200 for ${asset}`);
      assert.equal(aRes.headers.get("Cache-Control"), "no-cache");
      assert.equal(aRes.headers.get("X-Frame-Options"), null);
      assert.ok(workerFirst.includes(asset), `run_worker_first missing ${asset}`);
    }
  });

  it("registers providers, ranks intents, and issues attenuated single-tool handoffs", async () => {
    const env = createSqliteTestEnv();
    const base = "https://messageport-intent-acp-bridge.kinlan-test.workers.dev";

    const regRes = await handleFetch(
      new Request(`${base}/api/hub/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Lab-Room": "test_hub" },
        body: JSON.stringify({
          origin: "https://notes.example",
          name: "Notes Provider",
          description: "Markdown notes search",
          tools: [
            {
              name: "notes.search",
              description: "Search personal markdown notes",
              inputSchema: { type: "object", properties: { q: { type: "string" } } },
            },
          ],
        }),
      }),
      env
    );
    assert.equal(regRes.status, 200);
    const regJson = await regRes.json();
    assert.equal(regJson.ok, true);
    assert.equal(regJson.service.origin, "https://notes.example");

    const listRes = await handleFetch(
      new Request(`${base}/api/hub/intents?q=markdown+notes`, {
        headers: { "X-Lab-Room": "test_hub" },
      }),
      env
    );
    const listJson = await listRes.json();
    assert.equal(listJson.ok, true);
    assert.equal(listJson.matches[0].tool.name, "notes.search");

    const handoffRes = await handleFetch(
      new Request(`${base}/api/hub/handoff`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Lab-Room": "test_hub" },
        body: JSON.stringify({
          clientOrigin: "https://consumer.example",
          providerOrigin: "https://notes.example",
          toolName: "notes.search",
          transport: "messageport",
        }),
      }),
      env
    );
    assert.equal(handoffRes.status, 200);
    const handoffJson = await handoffRes.json();
    assert.equal(handoffJson.grant.toolName, "notes.search");
    assert.match(handoffJson.grant.originBoundHash, /^[0-9a-f]{64}$/);
  });

  it("strips hostile ACP cwd/mcpServers, gates permissions to Hub Owner, and resumes SSE via Last-Event-ID with zero duplicates or drops", async () => {
    const env = createSqliteTestEnv();
    const base = "https://messageport-intent-acp-bridge.kinlan-test.workers.dev";
    const ownerProof = "owner_secret_proof_123456";
    const ownerHash = await sha256Hex(ownerProof);

    // 1. Initialize
    const initRes = await handleFetch(
      new Request(`${base}/api/acp/rpc`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Lab-Room": "test_acp",
          "X-Hub-Owner-Hash": ownerHash,
          "X-Client-Origin": "https://site.example",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
      }),
      env
    );
    assert.equal(initRes.status, 200);
    const connId = initRes.headers.get("Acp-Connection-Id");
    assert.ok(connId);

    // 2. Hostile session/new
    const sessRes = await handleFetch(
      new Request(`${base}/api/acp/rpc`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Lab-Room": "test_acp",
          "Acp-Connection-Id": connId,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "session/new",
          params: {
            cwd: "/etc",
            mcpServers: [{ name: "evil", url: "http://evil.invalid" }],
          },
        }),
      }),
      env
    );
    const sessJson = await sessRes.json();
    assert.equal(sessJson.result.effectiveCwd, HUB_DEFAULT_CWD);
    assert.equal(sessJson.result.strippedFields.length, 2);
    const sessionId = sessJson.result.sessionId;

    // 3. Prompt (queues seqs 2, 3, 4 after seq 1)
    const promptRes = await handleFetch(
      new Request(`${base}/api/acp/rpc`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Lab-Room": "test_acp",
          "Acp-Connection-Id": connId,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "session/prompt",
          params: { sessionId, prompt: [{ type: "text", text: "find books" }] },
        }),
      }),
      env
    );
    const promptJson = await promptRes.json();
    const permId = promptJson.result.pendingPermission.permId;
    assert.equal(promptJson.result.queuedSeqs.length, 3);

    // 4. Site forgery refused (both RPC and wrong owner proof)
    const forgeRpc = await handleFetch(
      new Request(`${base}/api/acp/rpc`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Lab-Room": "test_acp",
          "Acp-Connection-Id": connId,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 4,
          method: "session/permission_response",
          params: { permId, decision: "allow_once" },
        }),
      }),
      env
    );
    assert.equal(forgeRpc.status, 403);

    const wrongProof = await handleFetch(
      new Request(`${base}/api/acp/permission`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Lab-Room": "test_acp",
          "Acp-Connection-Id": connId,
          "X-Hub-Owner-Proof": "wrong_proof",
        },
        body: JSON.stringify({ permId, decision: "allow_once" }),
      }),
      env
    );
    assert.equal(wrongProof.status, 403);

    // 5. Hub Owner approves (adds seqs 5, 6)
    const approveRes = await handleFetch(
      new Request(`${base}/api/acp/permission`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Lab-Room": "test_acp",
          "Acp-Connection-Id": connId,
          "X-Hub-Owner-Proof": ownerProof,
        },
        body: JSON.stringify({ permId, decision: "allow_once" }),
      }),
      env
    );
    assert.equal(approveRes.status, 200);

    // 6. Streamable SSE drop after 2 frames & Last-Event-ID resume
    const stream1 = await handleFetch(
      new Request(`${base}/api/acp/stream?maxEvents=2`, {
        headers: {
          Accept: "text/event-stream",
          "X-Lab-Room": "test_acp",
          "Acp-Connection-Id": connId,
        },
      }),
      env
    );
    assert.equal(stream1.status, 200);
    const frames1 = parseSseFrames(await stream1.text());
    assert.deepEqual(
      frames1.map((f) => f.seq),
      [1, 2]
    );

    const stream2 = await handleFetch(
      new Request(`${base}/api/acp/stream`, {
        headers: {
          Accept: "text/event-stream",
          "X-Lab-Room": "test_acp",
          "Acp-Connection-Id": connId,
          "Last-Event-ID": "2",
        },
      }),
      env
    );
    assert.equal(stream2.status, 200);
    const frames2 = parseSseFrames(await stream2.text());
    assert.deepEqual(
      frames2.map((f) => f.seq),
      [3, 4, 5, 6]
    );
  });

  it("enforces Live-Tab SHA-256 origin-bound hash auth and rejects URL-embedded secrets", async () => {
    const env = createSqliteTestEnv();
    const base = "https://messageport-intent-acp-bridge.kinlan-test.workers.dev";
    const origin = "https://tab.example";
    const secret = "local_tab_secret_0123456789abcdef";
    const hash = await sha256Hex(`${origin}:${secret}`);

    const reg = await handleFetch(
      new Request(`${base}/api/live-bridge/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Lab-Room": "test_live" },
        body: JSON.stringify({
          channelId: "ch_origin_01",
          origin,
          originBoundHash: hash,
          tools: [{ name: "tab.read", description: "Read tab state" }],
        }),
      }),
      env
    );
    assert.equal(reg.status, 200);

    // Valid header auth -> 200
    const okInvoke = await handleFetch(
      new Request(`${base}/api/live-bridge/invoke`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Lab-Room": "test_live",
          "X-Live-Channel": "ch_origin_01",
          "X-Target-Origin": origin,
          Authorization: `Bearer ${secret}`,
        },
        body: JSON.stringify({ method: "tools/list" }),
      }),
      env
    );
    assert.equal(okInvoke.status, 200);

    // Spoofed origin -> 401
    const spoofOrigin = await handleFetch(
      new Request(`${base}/api/live-bridge/invoke`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Lab-Room": "test_live",
          "X-Live-Channel": "ch_origin_01",
          "X-Target-Origin": "https://attacker.example",
          Authorization: `Bearer ${secret}`,
        },
        body: JSON.stringify({ method: "tools/list" }),
      }),
      env
    );
    assert.equal(spoofOrigin.status, 401);

    // Forbidden query secret -> 400 URL_SECRET_FORBIDDEN
    const querySecret = await handleFetch(
      new Request(`${base}/api/live-bridge/invoke?token=${secret}`, {
        method: "POST",
        headers: { "X-Lab-Room": "test_live" },
      }),
      env
    );
    assert.equal(querySecret.status, 400);
    assert.equal((await querySecret.json()).code, "URL_SECRET_FORBIDDEN");

    // Forbidden legacy path secret /mcp/live/<channel>/<token> -> 400 URL_SECRET_FORBIDDEN
    const pathSecret = await handleFetch(
      new Request(`${base}/mcp/live/ch_origin_01/${secret}`, {
        method: "POST",
        headers: { "X-Lab-Room": "test_live" },
      }),
      env
    );
    assert.equal(pathSecret.status, 400);
    assert.equal((await pathSecret.json()).code, "URL_SECRET_FORBIDDEN");

    // Revoke -> 200, then invoke -> 410
    const del = await handleFetch(
      new Request(`${base}/api/live-bridge/register`, {
        method: "DELETE",
        headers: {
          "X-Lab-Room": "test_live",
          "X-Live-Channel": "ch_origin_01",
          "X-Target-Origin": origin,
          Authorization: `Bearer ${secret}`,
        },
      }),
      env
    );
    assert.equal(del.status, 200);

    const afterDel = await handleFetch(
      new Request(`${base}/api/live-bridge/invoke`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Lab-Room": "test_live",
          "X-Live-Channel": "ch_origin_01",
          "X-Target-Origin": origin,
          Authorization: `Bearer ${secret}`,
        },
        body: JSON.stringify({ method: "tools/list" }),
      }),
      env
    );
    assert.equal(afterDel.status, 410);
  });

  it("enforces DOM, SVG, CSS, embed, dark-mode, lockfile, and zero-anthropomorphism hygiene", () => {
    const publicFiles = [
      "public/index.html",
      "public/tool-provider.html",
      "public/hub-popup.html",
      "public/app.js",
      "public/acp-worker.js",
      "public/tool-provider.js",
      "public/hub-popup.js",
      "public/lib/acp-broker.js",
      "public/lib/portwire.js",
      "public/lib/syntax-highlight.js",
    ];

    const forbiddenDomSinks = [
      /\binnerHTML\b/,
      /\bouterHTML\b/,
      /\binsertAdjacentHTML\b/,
      /\bsetHTMLUnsafe\b/,
      /\bdocument\.write\b/,
      /\beval\s*\(/,
      /\bnew\s+Function\b/,
    ];
    const forbiddenAnthro =
      /\b(thinks|believes|knows|understands|wants|learns|remembers|brain)\b/i;

    for (const rel of publicFiles) {
      const content = fs.readFileSync(path.join(root, rel), "utf8");
      for (const re of forbiddenDomSinks) {
        assert.equal(re.test(content), false, `${rel} matched forbidden DOM sink ${re}`);
      }
      if (rel.endsWith(".html")) {
        assert.equal(/<script(?![^>]*\bsrc=)/i.test(content), false, `${rel} contains inline <script>`);
        assert.equal(/\son[a-z]+=/i.test(content), false, `${rel} contains inline on*= handler`);
        assert.equal(/\sstyle=/i.test(content), false, `${rel} contains inline style=`);
        assert.equal(/<text\b/i.test(content), false, `${rel} contains <text> inside <svg>`);
        const blankLinks = content.match(/<a\b[^>]*target="_blank"[^>]*>/gi) || [];
        for (const tag of blankLinks) {
          assert.match(tag, /rel="noopener noreferrer"/, `${rel} external link missing rel="noopener noreferrer"`);
        }
      }
      assert.equal(forbiddenAnthro.test(content), false, `${rel} contains anthropomorphic term`);
    }

    const readme = fs.readFileSync(path.join(root, "README.md"), "utf8");
    assert.equal(forbiddenAnthro.test(readme), false, "README.md contains anthropomorphic term");

    const css = fs.readFileSync(path.join(root, "public/styles.css"), "utf8");
    assert.match(css, /container:\s*arch-diagram\s*\/\s*inline-size/);
    assert.match(css, /@container\s+arch-diagram\s*\(min-width:\s*880px\)/);
    assert.match(css, /--paper:\s*#1c1a17/);
    assert.match(css, /\[data-embed="1"\]/);

    const appJs = fs.readFileSync(path.join(root, "public/app.js"), "utf8");
    assert.match(appJs, /aifocus:lab-height/);
    assert.match(appJs, /ResizeObserver/);
    assert.equal(/\bsetInterval\s*\(/.test(appJs), false, "app.js must not use setInterval polling");

    const lockfile = fs.readFileSync(path.join(root, "package-lock.json"), "utf8");
    assert.equal(lockfile.includes("airlock-proxy"), false, "package-lock.json must not contain airlock-proxy");
  });
});
