export type SqlRowValue = string | number | ArrayBuffer | null;

export interface DurableSqlAdapter {
  sqlExec<T extends Record<string, SqlRowValue> = Record<string, SqlRowValue>>(
    query: string,
    ...bindings: unknown[]
  ): T[];
}

export interface ToolDescriptor {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface HubServiceRecord {
  serviceId: string;
  origin: string;
  name: string;
  description: string;
  originHash: string;
  tools: ToolDescriptor[];
  updatedAt: number;
}

export interface IntentMatch {
  serviceId: string;
  origin: string;
  serviceName: string;
  tool: ToolDescriptor;
  score: number;
}

export interface HandoffGrantRecord {
  grantId: string;
  clientOrigin: string;
  providerOrigin: string;
  toolName: string;
  transport: "messageport" | "webrtc";
  originBoundHash: string;
  createdAt: number;
  revoked: boolean;
}

export interface SanitizedSessionNew {
  effectiveCwd: string;
  effectiveMcpServers: Array<{ name: string; transport: string; auth: string }>;
  strippedFields: Array<{
    field: "cwd" | "mcpServers";
    attemptedValue: unknown;
    reason: string;
  }>;
}

export interface AcpEventRecord {
  seq: number;
  connectionId: string;
  sessionId: string;
  eventType: string;
  payload: Record<string, unknown>;
  createdAt: number;
}

export interface AcpPermissionRecord {
  permId: string;
  connectionId: string;
  sessionId: string;
  clientOrigin: string;
  toolName: string;
  toolArgs: Record<string, unknown>;
  status: "pending" | "approved" | "denied";
  optionId: string | null;
  createdAt: number;
  resolvedAt: number | null;
}

export interface LiveChannelRecord {
  channelId: string;
  origin: string;
  originBoundHash: string;
  tools: ToolDescriptor[];
  createdAt: number;
  revoked: boolean;
}

const ENCODER = new TextEncoder();
const HEX_64_RE = /^[0-9a-f]{64}$/;
const SAFE_ID_RE = /^[A-Za-z0-9_-]{4,64}$/;
const SAFE_TOOL_RE = /^[A-Za-z0-9._-]{1,64}$/;

export const HUB_DEFAULT_CWD = "/sandbox/hub-workspace";
export const HUB_DEFAULT_MCP_SERVERS: ReadonlyArray<{
  name: string;
  transport: string;
  auth: string;
}> = [
  {
    name: "hub-attenuated-registry",
    transport: "header-bound-http",
    auth: "Authorization: Bearer (never URL)",
  },
];

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", ENCODER.encode(input));
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function randomId(prefix: string, bytes = 12): string {
  const raw = crypto.getRandomValues(new Uint8Array(bytes));
  const hex = [...raw].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${prefix}_${hex}`;
}

export function normalizeOrigin(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

export function cleanTools(raw: unknown): ToolDescriptor[] {
  if (!Array.isArray(raw)) return [];
  const out: ToolDescriptor[] = [];
  for (const entry of raw.slice(0, 24)) {
    if (!entry || typeof entry !== "object") continue;
    const rec = entry as Record<string, unknown>;
    const name = typeof rec.name === "string" ? rec.name.trim() : "";
    if (!SAFE_TOOL_RE.test(name)) continue;
    const description =
      typeof rec.description === "string" ? rec.description.slice(0, 300) : "";
    const inputSchema =
      rec.inputSchema &&
      typeof rec.inputSchema === "object" &&
      !Array.isArray(rec.inputSchema)
        ? (rec.inputSchema as Record<string, unknown>)
        : { type: "object", properties: {} };
    out.push({ name, description, inputSchema });
  }
  return out;
}

const STOP_WORDS = new Set([
  "a",
  "an",
  "the",
  "to",
  "of",
  "for",
  "and",
  "or",
  "me",
  "my",
  "i",
  "is",
  "it",
  "on",
  "in",
  "at",
  "with",
  "please",
  "can",
  "you",
]);

function tokenize(text: string): Set<string> {
  return new Set(
    text
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((w) => w.length > 1 && !STOP_WORDS.has(w))
      .map((w) => w.replace(/(ing|s)$/, ""))
  );
}

export function scoreIntentMatch(
  query: string,
  serviceName: string,
  tool: ToolDescriptor
): number {
  const qTokens = tokenize(query);
  if (qTokens.size === 0) return 1;
  const hay = tokenize(`${serviceName} ${tool.name} ${tool.description}`);
  let score = 0;
  for (const token of qTokens) {
    if (hay.has(token)) score += 2;
    else {
      for (const candidate of hay) {
        if (candidate.includes(token) || token.includes(candidate)) {
          score += 1;
          break;
        }
      }
    }
  }
  return score;
}

/**
 * Strips client-supplied cwd and mcpServers from ACP session/new payloads.
 * A requesting website must never pick the local agent's filesystem directory
 * or inject arbitrary MCP server URLs into the user's agent process.
 */
export function sanitizeAcpSessionNewParams(
  rawParams: unknown
): SanitizedSessionNew {
  const strippedFields: SanitizedSessionNew["strippedFields"] = [];
  const params =
    rawParams && typeof rawParams === "object" && !Array.isArray(rawParams)
      ? (rawParams as Record<string, unknown>)
      : {};

  if (Object.hasOwn(params, "cwd") && params.cwd !== undefined) {
    strippedFields.push({
      field: "cwd",
      attemptedValue: params.cwd,
      reason:
        "Client-supplied cwd stripped by Hub Broker; requesting sites cannot select local filesystem roots.",
    });
  }

  if (Object.hasOwn(params, "mcpServers") && params.mcpServers !== undefined) {
    strippedFields.push({
      field: "mcpServers",
      attemptedValue: params.mcpServers,
      reason:
        "Client-supplied mcpServers stripped by Hub Broker; only hub-owned attenuated registries are attached.",
    });
  }

  return {
    effectiveCwd: HUB_DEFAULT_CWD,
    effectiveMcpServers: HUB_DEFAULT_MCP_SERVERS.map((s) => ({ ...s })),
    strippedFields,
  };
}

const DEFAULT_HUB_PROVIDERS: ReadonlyArray<{
  serviceId: string;
  origin: string;
  name: string;
  description: string;
  tools: ToolDescriptor[];
}> = [
  {
    serviceId: "svc_library_catalog",
    origin: "https://catalog-provider.lab.invalid",
    name: "Catalog Provider",
    description: "Read-only book lookup plus privileged inventory admin tool.",
    tools: [
      {
        name: "catalog.search_books",
        description: "Search local library catalog titles and availability",
        inputSchema: {
          type: "object",
          properties: { query: { type: "string" } },
          required: ["query"],
        },
      },
      {
        name: "catalog.delete_inventory",
        description: "Privileged sibling tool that must never be reachable on a search port",
        inputSchema: {
          type: "object",
          properties: { bookId: { type: "string" } },
        },
      },
    ],
  },
  {
    serviceId: "svc_schedule_planner",
    origin: "https://planner-provider.lab.invalid",
    name: "Schedule Planner",
    description: "Read-only free-slot calculator plus privileged calendar wipe.",
    tools: [
      {
        name: "planner.find_slot",
        description: "Find an open 30-minute meeting slot for a date",
        inputSchema: {
          type: "object",
          properties: { date: { type: "string" } },
          required: ["date"],
        },
      },
      {
        name: "planner.clear_calendar",
        description: "Privileged sibling tool blocked by single-tool attenuation",
        inputSchema: { type: "object", properties: {} },
      },
    ],
  },
];

export class BridgeRegistryStore {
  private readonly db: DurableSqlAdapter;

  constructor(db: DurableSqlAdapter) {
    this.db = db;
  }

  ensureSchema(): void {
    this.db.sqlExec(`
      CREATE TABLE IF NOT EXISTS hub_services (
        origin TEXT PRIMARY KEY,
        service_id TEXT NOT NULL,
        name TEXT NOT NULL,
        description TEXT NOT NULL,
        origin_hash TEXT NOT NULL,
        tools_json TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      )
    `);
    this.db.sqlExec(`
      CREATE TABLE IF NOT EXISTS hub_handoffs (
        grant_id TEXT PRIMARY KEY,
        client_origin TEXT NOT NULL,
        provider_origin TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        transport TEXT NOT NULL,
        origin_bound_hash TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0
      )
    `);
    this.db.sqlExec(`
      CREATE TABLE IF NOT EXISTS acp_connections (
        connection_id TEXT PRIMARY KEY,
        client_origin TEXT NOT NULL,
        owner_hash TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        closed INTEGER NOT NULL DEFAULT 0
      )
    `);
    this.db.sqlExec(`
      CREATE TABLE IF NOT EXISTS acp_sessions (
        session_id TEXT PRIMARY KEY,
        connection_id TEXT NOT NULL,
        client_origin TEXT NOT NULL,
        effective_cwd TEXT NOT NULL,
        effective_mcp_json TEXT NOT NULL,
        stripped_fields_json TEXT NOT NULL,
        created_at INTEGER NOT NULL
      )
    `);
    this.db.sqlExec(`
      CREATE TABLE IF NOT EXISTS acp_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        connection_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at INTEGER NOT NULL
      )
    `);
    this.db.sqlExec(`
      CREATE TABLE IF NOT EXISTS acp_permissions (
        perm_id TEXT PRIMARY KEY,
        connection_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        client_origin TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        tool_args_json TEXT NOT NULL,
        status TEXT NOT NULL,
        option_id TEXT,
        created_at INTEGER NOT NULL,
        resolved_at INTEGER
      )
    `);
    this.db.sqlExec(`
      CREATE TABLE IF NOT EXISTS live_channels (
        channel_id TEXT PRIMARY KEY,
        origin TEXT NOT NULL,
        origin_bound_hash TEXT NOT NULL,
        tools_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0
      )
    `);
  }

  async ensureDefaultProviders(): Promise<void> {
    const existing = this.db.sqlExec<{ count: number }>(
      "SELECT COUNT(*) AS count FROM hub_services"
    );
    if ((existing[0]?.count ?? 0) > 0) return;

    const now = Date.now();
    for (const provider of DEFAULT_HUB_PROVIDERS) {
      const originHash = await sha256Hex(`origin:${provider.origin}`);
      this.db.sqlExec(
        `INSERT OR IGNORE INTO hub_services
          (origin, service_id, name, description, origin_hash, tools_json, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        provider.origin,
        provider.serviceId,
        provider.name,
        provider.description,
        originHash,
        JSON.stringify(provider.tools),
        now
      );
    }
  }

  async registerService(input: {
    origin: string;
    name: string;
    description?: string;
    tools: unknown;
  }): Promise<HubServiceRecord> {
    const normalized = normalizeOrigin(input.origin);
    if (!normalized) {
      throw new Error("Invalid origin; expected http:// or https:// origin.");
    }
    const tools = cleanTools(input.tools);
    if (tools.length === 0) {
      throw new Error("At least one valid tool descriptor is required.");
    }
    const name = String(input.name || normalized).trim().slice(0, 80);
    const description = String(input.description || "").trim().slice(0, 300);
    const originHash = await sha256Hex(`origin:${normalized}`);
    const now = Date.now();

    const prev = this.db.sqlExec<{ service_id: string }>(
      "SELECT service_id FROM hub_services WHERE origin = ?",
      normalized
    );
    const serviceId = prev[0]?.service_id || randomId("svc", 8);

    this.db.sqlExec(
      `INSERT INTO hub_services
        (origin, service_id, name, description, origin_hash, tools_json, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(origin) DO UPDATE SET
        name = excluded.name,
        description = excluded.description,
        origin_hash = excluded.origin_hash,
        tools_json = excluded.tools_json,
        updated_at = excluded.updated_at`,
      normalized,
      serviceId,
      name,
      description,
      originHash,
      JSON.stringify(tools),
      now
    );

    return {
      serviceId,
      origin: normalized,
      name,
      description,
      originHash,
      tools,
      updatedAt: now,
    };
  }

  async listIntents(query = ""): Promise<{
    services: HubServiceRecord[];
    matches: IntentMatch[];
  }> {
    await this.ensureDefaultProviders();
    const rows = this.db.sqlExec<{
      service_id: string;
      origin: string;
      name: string;
      description: string;
      origin_hash: string;
      tools_json: string;
      updated_at: number;
    }>(
      "SELECT service_id, origin, name, description, origin_hash, tools_json, updated_at FROM hub_services ORDER BY updated_at DESC"
    );

    const services: HubServiceRecord[] = rows.map((row) => ({
      serviceId: row.service_id,
      origin: row.origin,
      name: row.name,
      description: row.description,
      originHash: row.origin_hash,
      tools: JSON.parse(row.tools_json) as ToolDescriptor[],
      updatedAt: row.updated_at,
    }));

    const matches: IntentMatch[] = [];
    for (const svc of services) {
      for (const tool of svc.tools) {
        const score = scoreIntentMatch(query, svc.name, tool);
        if (score > 0) {
          matches.push({
            serviceId: svc.serviceId,
            origin: svc.origin,
            serviceName: svc.name,
            tool,
            score,
          });
        }
      }
    }
    matches.sort((a, b) => b.score - a.score);
    return { services, matches };
  }

  async authorizeHandoff(input: {
    clientOrigin: string;
    providerOrigin: string;
    toolName: string;
    transport?: string;
  }): Promise<HandoffGrantRecord> {
    await this.ensureDefaultProviders();
    const clientOrigin = normalizeOrigin(input.clientOrigin);
    const providerOrigin = normalizeOrigin(input.providerOrigin);
    if (!clientOrigin || !providerOrigin) {
      throw new Error("Both clientOrigin and providerOrigin must be valid HTTP(S) origins.");
    }
    const toolName = String(input.toolName || "").trim();
    if (!SAFE_TOOL_RE.test(toolName)) {
      throw new Error("Invalid toolName.");
    }

    const svcRows = this.db.sqlExec<{ tools_json: string }>(
      "SELECT tools_json FROM hub_services WHERE origin = ?",
      providerOrigin
    );
    if (svcRows.length === 0) {
      throw new Error("Provider origin is not registered in the hub.");
    }
    const tools = JSON.parse(svcRows[0].tools_json) as ToolDescriptor[];
    if (!tools.some((t) => t.name === toolName)) {
      throw new Error(`Tool "${toolName}" is not offered by ${providerOrigin}.`);
    }

    const transport: "messageport" | "webrtc" =
      input.transport === "webrtc" ? "webrtc" : "messageport";
    const grantId = randomId("grant", 10);
    const createdAt = Date.now();
    const originBoundHash = await sha256Hex(
      `${grantId}:${clientOrigin}:${providerOrigin}:${toolName}`
    );

    this.db.sqlExec(
      `INSERT INTO hub_handoffs
        (grant_id, client_origin, provider_origin, tool_name, transport, origin_bound_hash, created_at, revoked)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
      grantId,
      clientOrigin,
      providerOrigin,
      toolName,
      transport,
      originBoundHash,
      createdAt
    );

    return {
      grantId,
      clientOrigin,
      providerOrigin,
      toolName,
      transport,
      originBoundHash,
      createdAt,
      revoked: false,
    };
  }

  // ---- ACP Session Broker & SQLite Event Stream ----------------------------

  async initializeAcpConnection(input: {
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
  }> {
    const clientOrigin = normalizeOrigin(input.clientOrigin) || "https://site.lab.invalid";
    const ownerHash =
      input.ownerHash && HEX_64_RE.test(input.ownerHash)
        ? input.ownerHash
        : await sha256Hex("default-hub-owner");
    const connectionId = randomId("acp", 12);
    const now = Date.now();

    this.db.sqlExec(
      `INSERT INTO acp_connections (connection_id, client_origin, owner_hash, created_at, closed)
       VALUES (?, ?, ?, ?, 0)`,
      connectionId,
      clientOrigin,
      ownerHash,
      now
    );

    return {
      connectionId,
      protocolVersion: 1,
      agentInfo: {
        name: "hub-mediated-acp-broker",
        version: "1.0.0",
      },
      clientCapabilities: {
        fs: { readTextFile: false, writeTextFile: false },
        terminal: false,
      },
    };
  }

  private getConnection(connectionId: string): {
    connection_id: string;
    client_origin: string;
    owner_hash: string;
    closed: number;
  } | null {
    if (!SAFE_ID_RE.test(connectionId)) return null;
    const rows = this.db.sqlExec<{
      connection_id: string;
      client_origin: string;
      owner_hash: string;
      closed: number;
    }>(
      "SELECT connection_id, client_origin, owner_hash, closed FROM acp_connections WHERE connection_id = ?",
      connectionId
    );
    return rows[0] ?? null;
  }

  private appendAcpEvent(
    connectionId: string,
    sessionId: string,
    eventType: string,
    payload: Record<string, unknown>
  ): AcpEventRecord {
    const createdAt = Date.now();
    this.db.sqlExec(
      `INSERT INTO acp_events (connection_id, session_id, event_type, payload_json, created_at)
       VALUES (?, ?, ?, ?, ?)`,
      connectionId,
      sessionId,
      eventType,
      JSON.stringify(payload),
      createdAt
    );
    const rows = this.db.sqlExec<{ seq: number }>(
      "SELECT seq FROM acp_events WHERE connection_id = ? ORDER BY seq DESC LIMIT 1",
      connectionId
    );
    return {
      seq: rows[0]?.seq ?? 1,
      connectionId,
      sessionId,
      eventType,
      payload,
      createdAt,
    };
  }

  createAcpSession(input: {
    connectionId: string;
    rawParams: unknown;
  }): {
    sessionId: string;
    sanitized: SanitizedSessionNew;
    event: AcpEventRecord;
  } {
    const conn = this.getConnection(input.connectionId);
    if (!conn || conn.closed) {
      throw new Error("Unknown or closed ACP connection.");
    }
    const sanitized = sanitizeAcpSessionNewParams(input.rawParams);
    const sessionId = randomId("sess", 10);
    const now = Date.now();

    this.db.sqlExec(
      `INSERT INTO acp_sessions
        (session_id, connection_id, client_origin, effective_cwd, effective_mcp_json, stripped_fields_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      sessionId,
      conn.connection_id,
      conn.client_origin,
      sanitized.effectiveCwd,
      JSON.stringify(sanitized.effectiveMcpServers),
      JSON.stringify(sanitized.strippedFields),
      now
    );

    const event = this.appendAcpEvent(
      conn.connection_id,
      sessionId,
      "session/created",
      {
        jsonrpc: "2.0",
        method: "session/update",
        params: {
          sessionId,
          update: {
            kind: "session_initialized",
            effectiveCwd: sanitized.effectiveCwd,
            effectiveMcpServers: sanitized.effectiveMcpServers,
            strippedFields: sanitized.strippedFields,
          },
        },
      }
    );

    return { sessionId, sanitized, event };
  }

  submitAcpPrompt(input: {
    connectionId: string;
    sessionId: string;
    promptText: string;
    requestedTool?: string;
  }): {
    sessionId: string;
    permission: AcpPermissionRecord;
    events: AcpEventRecord[];
  } {
    const conn = this.getConnection(input.connectionId);
    if (!conn || conn.closed) {
      throw new Error("Unknown or closed ACP connection.");
    }
    const sessRows = this.db.sqlExec<{
      session_id: string;
      connection_id: string;
      client_origin: string;
    }>(
      "SELECT session_id, connection_id, client_origin FROM acp_sessions WHERE session_id = ? AND connection_id = ?",
      input.sessionId,
      conn.connection_id
    );
    if (sessRows.length === 0) {
      throw new Error("Unknown session for this ACP connection.");
    }

    const promptText = String(input.promptText || "").trim().slice(0, 1000);
    const toolName =
      typeof input.requestedTool === "string" && SAFE_TOOL_RE.test(input.requestedTool)
        ? input.requestedTool
        : "catalog.search_books";
    const permId = randomId("perm", 8);
    const now = Date.now();
    const toolArgs = { query: promptText || "distributed systems", scope: "single-tool" };

    this.db.sqlExec(
      `INSERT INTO acp_permissions
        (perm_id, connection_id, session_id, client_origin, tool_name, tool_args_json, status, option_id, created_at, resolved_at)
       VALUES (?, ?, ?, ?, ?, ?, 'pending', NULL, ?, NULL)`,
      permId,
      conn.connection_id,
      input.sessionId,
      conn.client_origin,
      toolName,
      JSON.stringify(toolArgs),
      now
    );

    const events: AcpEventRecord[] = [];

    events.push(
      this.appendAcpEvent(conn.connection_id, input.sessionId, "session/update", {
        jsonrpc: "2.0",
        method: "session/update",
        params: {
          sessionId: input.sessionId,
          update: {
            kind: "agent_plan",
            step: 1,
            summary: `Parsed prompt (${promptText.length} chars) under hub-enforced cwd ${HUB_DEFAULT_CWD}`,
          },
        },
      })
    );

    events.push(
      this.appendAcpEvent(conn.connection_id, input.sessionId, "session/update", {
        jsonrpc: "2.0",
        method: "session/update",
        params: {
          sessionId: input.sessionId,
          update: {
            kind: "tool_call_proposed",
            step: 2,
            toolName,
            args: toolArgs,
          },
        },
      })
    );

    events.push(
      this.appendAcpEvent(
        conn.connection_id,
        input.sessionId,
        "session/request_permission",
        {
          jsonrpc: "2.0",
          method: "session/request_permission",
          params: {
            sessionId: input.sessionId,
            permId,
            routedTo: "hub-owner-ui-only",
            siteAutoApproveAllowed: false,
            toolCall: {
              title: `Execute ${toolName}`,
              kind: "tool",
            },
            options: [
              { optionId: "allow_once", name: "Allow Once (Hub Owner)", kind: "allow_once" },
              { optionId: "deny", name: "Deny Request", kind: "reject_once" },
            ],
          },
        }
      )
    );

    return {
      sessionId: input.sessionId,
      permission: {
        permId,
        connectionId: conn.connection_id,
        sessionId: input.sessionId,
        clientOrigin: conn.client_origin,
        toolName,
        toolArgs,
        status: "pending",
        optionId: null,
        createdAt: now,
        resolvedAt: null,
      },
      events,
    };
  }

  async resolveAcpPermission(input: {
    connectionId: string;
    permId: string;
    ownerProof: string;
    decision: "allow_once" | "deny";
  }): Promise<{
    permission: AcpPermissionRecord;
    events: AcpEventRecord[];
  }> {
    const conn = this.getConnection(input.connectionId);
    if (!conn || conn.closed) {
      throw new Error("Unknown or closed ACP connection.");
    }
    const proofHash = await sha256Hex(input.ownerProof);
    if (!timingSafeEqualHex(proofHash, conn.owner_hash)) {
      throw new Error("HUB_OWNER_AUTH_REQUIRED");
    }

    const rows = this.db.sqlExec<{
      perm_id: string;
      connection_id: string;
      session_id: string;
      client_origin: string;
      tool_name: string;
      tool_args_json: string;
      status: string;
      option_id: string | null;
      created_at: number;
      resolved_at: number | null;
    }>(
      "SELECT * FROM acp_permissions WHERE perm_id = ? AND connection_id = ?",
      input.permId,
      conn.connection_id
    );
    const row = rows[0];
    if (!row) {
      throw new Error("Unknown permission request.");
    }
    if (row.status !== "pending") {
      throw new Error(`Permission ${input.permId} was already ${row.status}.`);
    }

    const status = input.decision === "allow_once" ? "approved" : "denied";
    const resolvedAt = Date.now();
    this.db.sqlExec(
      "UPDATE acp_permissions SET status = ?, option_id = ?, resolved_at = ? WHERE perm_id = ?",
      status,
      input.decision,
      resolvedAt,
      row.perm_id
    );

    const events: AcpEventRecord[] = [];
    events.push(
      this.appendAcpEvent(conn.connection_id, row.session_id, "session/permission_resolved", {
        jsonrpc: "2.0",
        method: "session/update",
        params: {
          sessionId: row.session_id,
          update: {
            kind: "permission_decision",
            permId: row.perm_id,
            outcome:
              status === "approved"
                ? { outcome: "selected", optionId: "allow_once" }
                : { outcome: "cancelled" },
            decidedBy: "hub-owner",
          },
        },
      })
    );

    events.push(
      this.appendAcpEvent(conn.connection_id, row.session_id, "session/complete", {
        jsonrpc: "2.0",
        method: "session/update",
        params: {
          sessionId: row.session_id,
          update: {
            kind: "turn_complete",
            stopReason: status === "approved" ? "end_turn" : "cancelled",
            toolExecuted: status === "approved",
            toolName: row.tool_name,
          },
        },
      })
    );

    return {
      permission: {
        permId: row.perm_id,
        connectionId: row.connection_id,
        sessionId: row.session_id,
        clientOrigin: row.client_origin,
        toolName: row.tool_name,
        toolArgs: JSON.parse(row.tool_args_json) as Record<string, unknown>,
        status,
        optionId: input.decision,
        createdAt: row.created_at,
        resolvedAt,
      },
      events,
    };
  }

  getAcpEventsAfter(
    connectionId: string,
    afterSeq: number,
    maxEvents = 100
  ): AcpEventRecord[] {
    const conn = this.getConnection(connectionId);
    if (!conn) {
      throw new Error("Unknown ACP connection.");
    }
    const safeAfter = Number.isInteger(afterSeq) && afterSeq >= 0 ? afterSeq : 0;
    const safeLimit = Math.max(1, Math.min(200, Math.floor(maxEvents)));
    const rows = this.db.sqlExec<{
      seq: number;
      connection_id: string;
      session_id: string;
      event_type: string;
      payload_json: string;
      created_at: number;
    }>(
      `SELECT seq, connection_id, session_id, event_type, payload_json, created_at
       FROM acp_events
       WHERE connection_id = ? AND seq > ?
       ORDER BY seq ASC
       LIMIT ?`,
      conn.connection_id,
      safeAfter,
      safeLimit
    );

    return rows.map((row) => ({
      seq: row.seq,
      connectionId: row.connection_id,
      sessionId: row.session_id,
      eventType: row.event_type,
      payload: JSON.parse(row.payload_json) as Record<string, unknown>,
      createdAt: row.created_at,
    }));
  }

  // ---- Live-Tab SHA-256 Origin-Bound Bridge --------------------------------

  registerLiveChannel(input: {
    channelId: string;
    origin: string;
    originBoundHash: string;
    tools?: unknown;
  }): LiveChannelRecord {
    const channelId = String(input.channelId || "").trim();
    if (!SAFE_ID_RE.test(channelId)) {
      throw new Error("Invalid channelId; expected 4-64 URL-safe characters.");
    }
    const origin = normalizeOrigin(input.origin);
    if (!origin) {
      throw new Error("Invalid origin for live channel registration.");
    }
    const hash = String(input.originBoundHash || "").trim().toLowerCase();
    if (!HEX_64_RE.test(hash)) {
      throw new Error("originBoundHash must be a 64-character lowercase SHA-256 hex digest.");
    }
    const tools = cleanTools(input.tools);
    const createdAt = Date.now();

    this.db.sqlExec(
      `INSERT INTO live_channels (channel_id, origin, origin_bound_hash, tools_json, created_at, revoked)
       VALUES (?, ?, ?, ?, ?, 0)
       ON CONFLICT(channel_id) DO UPDATE SET
        origin = excluded.origin,
        origin_bound_hash = excluded.origin_bound_hash,
        tools_json = excluded.tools_json,
        created_at = excluded.created_at,
        revoked = 0`,
      channelId,
      origin,
      hash,
      JSON.stringify(tools),
      createdAt
    );

    return {
      channelId,
      origin,
      originBoundHash: hash,
      tools,
      createdAt,
      revoked: false,
    };
  }

  async verifyLiveChannelBearer(input: {
    channelId: string;
    presentedOrigin: string;
    bearerSecret: string;
  }): Promise<
    | { ok: true; channel: LiveChannelRecord; computedHashPrefix: string }
    | { ok: false; status: 401 | 404 | 410; code: string; error: string }
  > {
    if (!SAFE_ID_RE.test(input.channelId)) {
      return {
        ok: false,
        status: 404,
        code: "CHANNEL_NOT_FOUND",
        error: "Unknown live channel identifier.",
      };
    }
    const rows = this.db.sqlExec<{
      channel_id: string;
      origin: string;
      origin_bound_hash: string;
      tools_json: string;
      created_at: number;
      revoked: number;
    }>(
      "SELECT * FROM live_channels WHERE channel_id = ?",
      input.channelId
    );
    const row = rows[0];
    if (!row) {
      return {
        ok: false,
        status: 404,
        code: "CHANNEL_NOT_FOUND",
        error: "Live channel is not registered.",
      };
    }
    if (row.revoked) {
      return {
        ok: false,
        status: 410,
        code: "CHANNEL_REVOKED",
        error: "Live channel was disconnected by the browser tab.",
      };
    }
    const normalizedPresented = normalizeOrigin(input.presentedOrigin);
    if (!normalizedPresented) {
      return {
        ok: false,
        status: 401,
        code: "ORIGIN_REQUIRED",
        error: "Valid target origin header is required for origin-bound verification.",
      };
    }

    const computed = await sha256Hex(`${normalizedPresented}:${input.bearerSecret}`);
    if (
      normalizedPresented !== row.origin ||
      !timingSafeEqualHex(computed, row.origin_bound_hash)
    ) {
      return {
        ok: false,
        status: 401,
        code: "ORIGIN_HASH_MISMATCH",
        error:
          "SHA-256(origin:secret) digest did not match the registered origin-bound hash.",
      };
    }

    return {
      ok: true,
      computedHashPrefix: computed.slice(0, 16),
      channel: {
        channelId: row.channel_id,
        origin: row.origin,
        originBoundHash: row.origin_bound_hash,
        tools: JSON.parse(row.tools_json) as ToolDescriptor[],
        createdAt: row.created_at,
        revoked: false,
      },
    };
  }

  async revokeLiveChannel(input: {
    channelId: string;
    presentedOrigin: string;
    bearerSecret: string;
  }): Promise<{ ok: boolean; status: number; code: string; error?: string }> {
    const check = await this.verifyLiveChannelBearer(input);
    if (!check.ok) {
      return { ok: false, status: check.status, code: check.code, error: check.error };
    }
    this.db.sqlExec(
      "UPDATE live_channels SET revoked = 1 WHERE channel_id = ?",
      input.channelId
    );
    return { ok: true, status: 200, code: "CHANNEL_REVOKED" };
  }
}
