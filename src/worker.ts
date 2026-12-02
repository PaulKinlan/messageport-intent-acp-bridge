import { DurableObject } from "cloudflare:workers";
import {
  BridgeRegistryStore,
  type AcpEventRecord,
  type AcpPermissionRecord,
  type DurableSqlAdapter,
  type HandoffGrantRecord,
  type HubServiceRecord,
  type IntentMatch,
  type LiveChannelRecord,
  type SanitizedSessionNew,
  type SqlRowValue,
} from "./bridge-store.ts";
import { handleFetch, type BridgeRegistryRpc } from "./router.ts";

function createSqlAdapter(ctx: DurableObjectState): DurableSqlAdapter {
  return {
    sqlExec<T extends Record<string, SqlRowValue> = Record<string, SqlRowValue>>(
      query: string,
      ...bindings: unknown[]
    ): T[] {
      return ctx.storage.sql.exec<T>(query, ...bindings).toArray();
    },
  };
}

export class BridgeRegistry
  extends DurableObject<Env>
  implements BridgeRegistryRpc
{
  private readonly store: BridgeRegistryStore;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.store = new BridgeRegistryStore(createSqlAdapter(ctx));
    ctx.blockConcurrencyWhile(async () => {
      this.store.ensureSchema();
      await this.store.ensureDefaultProviders();
    });
  }

  async registerService(input: {
    origin: string;
    name: string;
    description?: string;
    tools: unknown;
  }): Promise<HubServiceRecord> {
    return this.store.registerService(input);
  }

  async listIntents(query = ""): Promise<{
    services: HubServiceRecord[];
    matches: IntentMatch[];
  }> {
    return this.store.listIntents(query);
  }

  async authorizeHandoff(input: {
    clientOrigin: string;
    providerOrigin: string;
    toolName: string;
    transport?: string;
  }): Promise<HandoffGrantRecord> {
    return this.store.authorizeHandoff(input);
  }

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
    return this.store.initializeAcpConnection(input);
  }

  async createAcpSession(input: {
    connectionId: string;
    rawParams: unknown;
  }): Promise<{
    sessionId: string;
    sanitized: SanitizedSessionNew;
    event: AcpEventRecord;
  }> {
    return this.store.createAcpSession(input);
  }

  async submitAcpPrompt(input: {
    connectionId: string;
    sessionId: string;
    promptText: string;
    requestedTool?: string;
  }): Promise<{
    sessionId: string;
    permission: AcpPermissionRecord;
    events: AcpEventRecord[];
  }> {
    return this.store.submitAcpPrompt(input);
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
    return this.store.resolveAcpPermission(input);
  }

  async getAcpEventsAfter(
    connectionId: string,
    afterSeq: number,
    maxEvents = 100
  ): Promise<AcpEventRecord[]> {
    return this.store.getAcpEventsAfter(connectionId, afterSeq, maxEvents);
  }

  async registerLiveChannel(input: {
    channelId: string;
    origin: string;
    originBoundHash: string;
    tools?: unknown;
  }): Promise<LiveChannelRecord> {
    return this.store.registerLiveChannel(input);
  }

  async verifyLiveChannelBearer(input: {
    channelId: string;
    presentedOrigin: string;
    bearerSecret: string;
  }): Promise<
    | { ok: true; channel: LiveChannelRecord; computedHashPrefix: string }
    | { ok: false; status: 401 | 404 | 410; code: string; error: string }
  > {
    return this.store.verifyLiveChannelBearer(input);
  }

  async revokeLiveChannel(input: {
    channelId: string;
    presentedOrigin: string;
    bearerSecret: string;
  }): Promise<{ ok: boolean; status: number; code: string; error?: string }> {
    return this.store.revokeLiveChannel(input);
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return handleFetch(request, {
      ASSETS: env.ASSETS,
      getRegistry(roomId: string): BridgeRegistryRpc {
        const stub = env.BRIDGE_REGISTRY.get(
          env.BRIDGE_REGISTRY.idFromName(roomId)
        );
        return stub as unknown as BridgeRegistryRpc;
      },
    });
  },
} satisfies ExportedHandler<Env>;
