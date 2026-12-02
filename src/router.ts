import {
  applySecurityHeaders,
  buildProviderSandboxCsp,
  detectUrlSecretViolation,
  HUB_POPUP_CSP,
  MAIN_CSP,
} from "./headers.ts";
import type {
  AcpEventRecord,
  AcpPermissionRecord,
  HandoffGrantRecord,
  HubServiceRecord,
  IntentMatch,
  LiveChannelRecord,
  SanitizedSessionNew,
} from "./bridge-store.ts";

export interface BridgeRegistryRpc {
  registerService(input: {
    origin: string;
    name: string;
    description?: string;
    tools: unknown;
  }): Promise<HubServiceRecord>;
  listIntents(query?: string): Promise<{
    services: HubServiceRecord[];
    matches: IntentMatch[];
  }>;
  authorizeHandoff(input: {
    clientOrigin: string;
    providerOrigin: string;
    toolName: string;
    transport?: string;
  }): Promise<HandoffGrantRecord>;
  initializeAcpConnection(input: {
    clientOrigin: string;
    ownerHash?: string;
  }): Promise<{
    connectionId: string;
    protocolVersion: number;
    agentInfo: { name: string; version: string };
    clientCapabilities: {
      fs: { readTextFile: false; writeTextFile: false };
      terminal: false;
    };
  }>;
  createAcpSession(input: {
    connectionId: string;
    rawParams: unknown;
  }): Promise<{
    sessionId: string;
    sanitized: SanitizedSessionNew;
    event: AcpEventRecord;
  }>;
  submitAcpPrompt(input: {
    connectionId: string;
    sessionId: string;
    promptText: string;
    requestedTool?: string;
  }): Promise<{
    sessionId: string;
    permission: AcpPermissionRecord;
    events: AcpEventRecord[];
  }>;
  resolveAcpPermission(input: {
    connectionId: string;
    permId: string;
    ownerProof: string;
    decision: "allow_once" | "deny";
  }): Promise<{
    permission: AcpPermissionRecord;
    events: AcpEventRecord[];
  }>;
  getAcpEventsAfter(
    connectionId: string,
    afterSeq: number,
    maxEvents?: number
  ): Promise<AcpEventRecord[]>;
  registerLiveChannel(input: {
    channelId: string;
    origin: string;
    originBoundHash: string;
    tools?: unknown;
  }): Promise<LiveChannelRecord>;
  verifyLiveChannelBearer(input: {
    channelId: string;
    presentedOrigin: string;
    bearerSecret: string;
  }): Promise<
    | { ok: true; channel: LiveChannelRecord; computedHashPrefix: string }
    | { ok: false; status: 401 | 404 | 410; code: string; error: string }
  >;
  revokeLiveChannel(input: {
    channelId: string;
    presentedOrigin: string;
    bearerSecret: string;
  }): Promise<{ ok: boolean; status: number; code: string; error?: string }>;
}

export interface RouterEnv {
  ASSETS: { fetch(request: Request): Promise<Response> };
  getRegistry(roomId: string): BridgeRegistryRpc;
}

const MAX_JSON_BODY_BYTES = 32_768;
const ROOM_ID_RE = /^[A-Za-z0-9_-]{3,48}$/;

function resolveRoomId(request: Request): string {
  const headerRoom = request.headers.get("X-Lab-Room")?.trim() || "";
  if (ROOM_ID_RE.test(headerRoom)) return headerRoom;
  return "default-bridge-lab";
}

function jsonResponse(
  body: unknown,
  status: number,
  extraHeaders: Record<string, string> = {},
  method = "GET"
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  applySecurityHeaders(headers);
  const text = method === "HEAD" ? null : JSON.stringify(body, null, 2);
  return new Response(text, { status, headers });
}

async function readJsonBody(
  request: Request
): Promise<
  | { ok: true; value: unknown }
  | { ok: false; status: number; code: string; error: string }
> {
  const declared = Number(request.headers.get("Content-Length") ?? 0);
  if (Number.isFinite(declared) && declared > MAX_JSON_BODY_BYTES) {
    return {
      ok: false,
      status: 413,
      code: "BODY_TOO_LARGE",
      error: `Request body exceeds ${MAX_JSON_BODY_BYTES} bytes.`,
    };
  }
  const bytes = new Uint8Array(await request.arrayBuffer());
  if (bytes.byteLength > MAX_JSON_BODY_BYTES) {
    return {
      ok: false,
      status: 413,
      code: "BODY_TOO_LARGE",
      error: `Request body exceeds ${MAX_JSON_BODY_BYTES} bytes.`,
    };
  }
  try {
    return { ok: true, value: JSON.parse(new TextDecoder().decode(bytes)) };
  } catch {
    return {
      ok: false,
      status: 400,
      code: "INVALID_JSON",
      error: "Request body must be valid JSON.",
    };
  }
}

function parseBearerHeader(request: Request): string {
  const auth = request.headers.get("Authorization") || "";
  const match = /^Bearer\s+(\S+)$/i.exec(auth.trim());
  return match ? match[1] : "";
}

async function handleAcpRpc(
  request: Request,
  registry: BridgeRegistryRpc,
  url: URL
): Promise<Response> {
  if (request.method !== "POST") {
    return jsonResponse(
      { ok: false, error: "Use POST /api/acp/rpc" },
      405,
      { Allow: "POST" }
    );
  }
  const parsed = await readJsonBody(request);
  if (!parsed.ok) {
    return jsonResponse(
      { jsonrpc: "2.0", id: null, error: { code: -32700, message: parsed.error } },
      parsed.status
    );
  }
  if (Array.isArray(parsed.value)) {
    return jsonResponse(
      {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "One message at a time: ACP has no batches." },
      },
      400
    );
  }
  if (!parsed.value || typeof parsed.value !== "object") {
    return jsonResponse(
      {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "JSON-RPC object required." },
      },
      400
    );
  }

  const msg = parsed.value as {
    id?: string | number | null;
    method?: unknown;
    params?: unknown;
  };
  const rpcId = msg.id ?? null;
  const method = typeof msg.method === "string" ? msg.method : "";
  const connectionId = request.headers.get("Acp-Connection-Id")?.trim() || "";
  const clientOrigin =
    request.headers.get("X-Client-Origin") ||
    request.headers.get("Origin") ||
    url.origin;

  if (method === "initialize") {
    const ownerHash = request.headers.get("X-Hub-Owner-Hash")?.trim() || undefined;
    const init = await registry.initializeAcpConnection({
      clientOrigin,
      ownerHash,
    });
    return jsonResponse(
      {
        jsonrpc: "2.0",
        id: rpcId,
        result: init,
      },
      200,
      { "Acp-Connection-Id": init.connectionId }
    );
  }

  if (!connectionId) {
    return jsonResponse(
      {
        jsonrpc: "2.0",
        id: rpcId,
        error: {
          code: -32001,
          message: "Missing Acp-Connection-Id header; call initialize first.",
        },
      },
      400
    );
  }

  if (method === "session/new") {
    try {
      const created = await registry.createAcpSession({
        connectionId,
        rawParams: msg.params,
      });
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id: rpcId,
          result: {
            sessionId: created.sessionId,
            effectiveCwd: created.sanitized.effectiveCwd,
            effectiveMcpServers: created.sanitized.effectiveMcpServers,
            strippedFields: created.sanitized.strippedFields,
            eventSeq: created.event.seq,
          },
        },
        200
      );
    } catch (err) {
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id: rpcId,
          error: { code: -32000, message: err instanceof Error ? err.message : String(err) },
        },
        400
      );
    }
  }

  if (method === "session/prompt") {
    const params =
      msg.params && typeof msg.params === "object" && !Array.isArray(msg.params)
        ? (msg.params as Record<string, unknown>)
        : {};
    const sessionId = typeof params.sessionId === "string" ? params.sessionId : "";
    let promptText = "";
    if (typeof params.text === "string") {
      promptText = params.text;
    } else if (Array.isArray(params.prompt)) {
      promptText = params.prompt
        .map((part) =>
          part && typeof part === "object" && typeof (part as { text?: unknown }).text === "string"
            ? (part as { text: string }).text
            : ""
        )
        .filter(Boolean)
        .join("\n");
    }
    const requestedTool =
      typeof params.requestedTool === "string" ? params.requestedTool : undefined;
    try {
      const submitted = await registry.submitAcpPrompt({
        connectionId,
        sessionId,
        promptText,
        requestedTool,
      });
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id: rpcId,
          result: {
            sessionId: submitted.sessionId,
            pendingPermission: submitted.permission,
            queuedSeqs: submitted.events.map((e) => e.seq),
          },
        },
        200
      );
    } catch (err) {
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id: rpcId,
          error: { code: -32000, message: err instanceof Error ? err.message : String(err) },
        },
        400
      );
    }
  }

  if (
    method === "session/request_permission" ||
    method === "session/permission_response"
  ) {
    return jsonResponse(
      {
        jsonrpc: "2.0",
        id: rpcId,
        error: {
          code: -32003,
          message:
            "Requesting sites cannot approve or forge session/request_permission decisions; route approvals through the Hub Owner UI (POST /api/acp/permission).",
        },
      },
      403
    );
  }

  return jsonResponse(
    {
      jsonrpc: "2.0",
      id: rpcId,
      error: { code: -32601, message: `Method not found: ${method}` },
    },
    404
  );
}

async function handleAcpPermission(
  request: Request,
  registry: BridgeRegistryRpc
): Promise<Response> {
  if (request.method !== "POST") {
    return jsonResponse(
      { ok: false, error: "Use POST /api/acp/permission" },
      405,
      { Allow: "POST" }
    );
  }
  const connectionId = request.headers.get("Acp-Connection-Id")?.trim() || "";
  const ownerProof = request.headers.get("X-Hub-Owner-Proof")?.trim() || "";
  if (!connectionId || !ownerProof) {
    return jsonResponse(
      {
        ok: false,
        code: "HUB_OWNER_AUTH_REQUIRED",
        error: "Both Acp-Connection-Id and X-Hub-Owner-Proof headers are required.",
      },
      401
    );
  }
  const parsed = await readJsonBody(request);
  if (!parsed.ok || !parsed.value || typeof parsed.value !== "object") {
    return jsonResponse(
      { ok: false, code: "INVALID_JSON", error: "JSON object body required." },
      400
    );
  }
  const body = parsed.value as Record<string, unknown>;
  const permId = typeof body.permId === "string" ? body.permId : "";
  const decision = body.decision === "allow_once" ? "allow_once" : "deny";

  try {
    const resolved = await registry.resolveAcpPermission({
      connectionId,
      permId,
      ownerProof,
      decision,
    });
    return jsonResponse(
      {
        ok: true,
        permission: resolved.permission,
        emittedSeqs: resolved.events.map((e) => e.seq),
      },
      200
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg === "HUB_OWNER_AUTH_REQUIRED") {
      return jsonResponse(
        {
          ok: false,
          code: "HUB_OWNER_AUTH_REQUIRED",
          error: "Invalid X-Hub-Owner-Proof header; site cannot impersonate Hub Owner.",
        },
        403
      );
    }
    return jsonResponse({ ok: false, code: "PERMISSION_ERROR", error: msg }, 400);
  }
}

async function handleAcpStream(
  request: Request,
  registry: BridgeRegistryRpc,
  url: URL
): Promise<Response> {
  if (request.method !== "GET") {
    return jsonResponse(
      { ok: false, error: "Use GET /api/acp/stream with Accept: text/event-stream" },
      405,
      { Allow: "GET" }
    );
  }
  const accept = request.headers.get("Accept") || "";
  if (!/\btext\/event-stream\b/i.test(accept)) {
    return jsonResponse(
      {
        ok: false,
        code: "NOT_ACCEPTABLE",
        error: "SSE stream requires Accept: text/event-stream header.",
      },
      406
    );
  }
  const connectionId = request.headers.get("Acp-Connection-Id")?.trim() || "";
  if (!connectionId) {
    return jsonResponse(
      {
        ok: false,
        code: "CONNECTION_ID_REQUIRED",
        error: "Send Acp-Connection-Id header (never in URL query parameters).",
      },
      400
    );
  }

  const lastEventIdRaw = request.headers.get("Last-Event-ID")?.trim() || "0";
  const afterSeq = /^\d{1,12}$/.test(lastEventIdRaw) ? Number(lastEventIdRaw) : 0;
  const maxEventsParam = url.searchParams.get("maxEvents");
  const maxEvents =
    maxEventsParam && /^\d{1,3}$/.test(maxEventsParam)
      ? Math.max(1, Math.min(100, Number(maxEventsParam)))
      : 50;

  let events: AcpEventRecord[];
  try {
    events = await registry.getAcpEventsAfter(connectionId, afterSeq, maxEvents);
  } catch (err) {
    return jsonResponse(
      {
        ok: false,
        code: "UNKNOWN_CONNECTION",
        error: err instanceof Error ? err.message : String(err),
      },
      404
    );
  }

  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(
        encoder.encode(
          `: acp-cursor after=${afterSeq} returned=${events.length}\n\n`
        )
      );
      for (const evt of events) {
        const frame = [
          `id: ${evt.seq}`,
          `event: ${evt.eventType}`,
          `data: ${JSON.stringify({ seq: evt.seq, sessionId: evt.sessionId, payload: evt.payload })}`,
          "",
          "",
        ].join("\n");
        controller.enqueue(encoder.encode(frame));
      }
      controller.close();
    },
  });

  const headers = new Headers({
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-store",
    "X-ACP-Last-Event-ID": String(afterSeq),
    "X-ACP-Frames-Returned": String(events.length),
  });
  applySecurityHeaders(headers);
  return new Response(stream, { status: 200, headers });
}

export async function handleFetch(
  request: Request,
  env: RouterEnv
): Promise<Response> {
  try {
    const url = new URL(request.url);
    const { pathname } = url;

    // Enforce zero-secrets-in-URL invariant across all API and MCP paths
    if (pathname.startsWith("/api/") || pathname.startsWith("/mcp/")) {
      const secretViolation = detectUrlSecretViolation(url);
      if (secretViolation) {
        return jsonResponse(
          {
            ok: false,
            code: "URL_SECRET_FORBIDDEN",
            error: secretViolation,
          },
          400,
          {},
          request.method
        );
      }
    }

    const registry = env.getRegistry(resolveRoomId(request));

    if (pathname === "/api/hub/intents") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonResponse(
          { ok: false, error: "Method not allowed" },
          405,
          { Allow: "GET, HEAD" }
        );
      }
      const query = url.searchParams.get("q") || "";
      const listing = await registry.listIntents(query);
      return jsonResponse(
        { ok: true, query, ...listing },
        200,
        {},
        request.method
      );
    }

    if (pathname === "/api/hub/register") {
      if (request.method !== "POST") {
        return jsonResponse(
          { ok: false, error: "Use POST /api/hub/register" },
          405,
          { Allow: "POST" }
        );
      }
      const parsed = await readJsonBody(request);
      if (!parsed.ok || !parsed.value || typeof parsed.value !== "object") {
        return jsonResponse(
          { ok: false, code: "INVALID_JSON", error: "JSON object required." },
          parsed.ok ? 400 : parsed.status
        );
      }
      const body = parsed.value as Record<string, unknown>;
      try {
        const record = await registry.registerService({
          origin:
            typeof body.origin === "string"
              ? body.origin
              : request.headers.get("Origin") || url.origin,
          name: typeof body.name === "string" ? body.name : "Custom Provider",
          description:
            typeof body.description === "string" ? body.description : "",
          tools: body.tools,
        });
        return jsonResponse({ ok: true, service: record }, 200);
      } catch (err) {
        return jsonResponse(
          {
            ok: false,
            code: "REGISTRATION_ERROR",
            error: err instanceof Error ? err.message : String(err),
          },
          400
        );
      }
    }

    if (pathname === "/api/hub/handoff") {
      if (request.method !== "POST") {
        return jsonResponse(
          { ok: false, error: "Use POST /api/hub/handoff" },
          405,
          { Allow: "POST" }
        );
      }
      const parsed = await readJsonBody(request);
      if (!parsed.ok || !parsed.value || typeof parsed.value !== "object") {
        return jsonResponse(
          { ok: false, code: "INVALID_JSON", error: "JSON object required." },
          parsed.ok ? 400 : parsed.status
        );
      }
      const body = parsed.value as Record<string, unknown>;
      try {
        const grant = await registry.authorizeHandoff({
          clientOrigin:
            typeof body.clientOrigin === "string"
              ? body.clientOrigin
              : request.headers.get("Origin") || url.origin,
          providerOrigin:
            typeof body.providerOrigin === "string" ? body.providerOrigin : "",
          toolName: typeof body.toolName === "string" ? body.toolName : "",
          transport: typeof body.transport === "string" ? body.transport : "messageport",
        });
        return jsonResponse({ ok: true, grant }, 200);
      } catch (err) {
        return jsonResponse(
          {
            ok: false,
            code: "HANDOFF_DENIED",
            error: err instanceof Error ? err.message : String(err),
          },
          400
        );
      }
    }

    if (pathname === "/api/acp/rpc") {
      return await handleAcpRpc(request, registry, url);
    }

    if (pathname === "/api/acp/permission") {
      return await handleAcpPermission(request, registry);
    }

    if (pathname === "/api/acp/stream") {
      return await handleAcpStream(request, registry, url);
    }

    if (pathname === "/api/live-bridge/register") {
      if (request.method === "POST") {
        const parsed = await readJsonBody(request);
        if (!parsed.ok || !parsed.value || typeof parsed.value !== "object") {
          return jsonResponse(
            { ok: false, code: "INVALID_JSON", error: "JSON object required." },
            parsed.ok ? 400 : parsed.status
          );
        }
        const body = parsed.value as Record<string, unknown>;
        try {
          const channel = await registry.registerLiveChannel({
            channelId: typeof body.channelId === "string" ? body.channelId : "",
            origin:
              typeof body.origin === "string"
                ? body.origin
                : request.headers.get("Origin") || url.origin,
            originBoundHash:
              typeof body.originBoundHash === "string" ? body.originBoundHash : "",
            tools: body.tools,
          });
          return jsonResponse(
            {
              ok: true,
              channel,
              note: "Stored SHA-256(origin:secret) digest only; plaintext secret was never transmitted in URL or registration body.",
            },
            200
          );
        } catch (err) {
          return jsonResponse(
            {
              ok: false,
              code: "LIVE_BRIDGE_REGISTER_ERROR",
              error: err instanceof Error ? err.message : String(err),
            },
            400
          );
        }
      }

      if (request.method === "DELETE") {
        const channelId = request.headers.get("X-Live-Channel")?.trim() || "";
        const bearerSecret = parseBearerHeader(request);
        const presentedOrigin =
          request.headers.get("X-Target-Origin") ||
          request.headers.get("Origin") ||
          "";
        const result = await registry.revokeLiveChannel({
          channelId,
          presentedOrigin,
          bearerSecret,
        });
        return jsonResponse(result, result.status);
      }

      return jsonResponse(
        { ok: false, error: "Use POST or DELETE /api/live-bridge/register" },
        405,
        { Allow: "POST, DELETE" }
      );
    }

    if (pathname === "/api/live-bridge/invoke") {
      if (request.method !== "POST") {
        return jsonResponse(
          { ok: false, error: "Use POST /api/live-bridge/invoke" },
          405,
          { Allow: "POST" }
        );
      }
      const channelId = request.headers.get("X-Live-Channel")?.trim() || "";
      const bearerSecret = parseBearerHeader(request);
      const presentedOrigin =
        request.headers.get("X-Target-Origin") ||
        request.headers.get("Origin") ||
        "";

      const check = await registry.verifyLiveChannelBearer({
        channelId,
        presentedOrigin,
        bearerSecret,
      });
      if (!check.ok) {
        return jsonResponse(
          {
            ok: false,
            code: check.code,
            error: check.error,
          },
          check.status
        );
      }

      const parsed = await readJsonBody(request);
      const body =
        parsed.ok && parsed.value && typeof parsed.value === "object"
          ? (parsed.value as Record<string, unknown>)
          : {};
      return jsonResponse(
        {
          ok: true,
          verified: true,
          channelId: check.channel.channelId,
          origin: check.channel.origin,
          hashPrefix: check.computedHashPrefix,
          method: typeof body.method === "string" ? body.method : "tools/list",
          tools: check.channel.tools,
          authTransport: "Authorization: Bearer + X-Target-Origin (zero URL secrets)",
        },
        200
      );
    }

    if (pathname.startsWith("/api/") || pathname.startsWith("/mcp/")) {
      return jsonResponse(
        { ok: false, code: "NOT_FOUND", error: "Unknown endpoint", path: pathname },
        404,
        {},
        request.method
      );
    }

    // Static assets (all routed via run_worker_first)
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse(
        { ok: false, error: "Method not allowed" },
        405,
        { Allow: "GET, HEAD" }
      );
    }

    const assetPath = pathname === "/" ? "/index.html" : pathname;
    const assetRequest = new Request(new URL(assetPath, url.origin).toString(), {
      method: request.method,
      headers: request.headers,
    });
    const assetResponse = await env.ASSETS.fetch(assetRequest);
    const headers = new Headers(assetResponse.headers);
    headers.set("Cache-Control", "no-cache");

    if (assetPath === "/index.html") {
      applySecurityHeaders(headers, MAIN_CSP);
    } else if (assetPath === "/tool-provider.html") {
      applySecurityHeaders(headers, buildProviderSandboxCsp(url.origin));
    } else if (assetPath === "/hub-popup.html") {
      applySecurityHeaders(headers, HUB_POPUP_CSP);
    } else {
      applySecurityHeaders(headers);
    }

    return new Response(request.method === "HEAD" ? null : assetResponse.body, {
      status: assetResponse.status,
      statusText: assetResponse.statusText,
      headers,
    });
  } catch (error) {
    console.error(
      JSON.stringify({
        message: "unhandled worker error",
        error: error instanceof Error ? error.message : String(error),
      })
    );
    return jsonResponse({ ok: false, error: "Internal server error" }, 500);
  }
}
