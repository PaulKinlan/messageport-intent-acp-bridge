export interface StrippedField {
  field: "cwd" | "mcpServers";
  attemptedValue: unknown;
  reason: string;
}

export interface SanitizedSessionNewResult {
  effectiveCwd: string;
  effectiveMcpServers: Array<{ name: string; transport: string; auth: string }>;
  strippedFields: StrippedField[];
}

export interface PortRpcPeer {
  port: MessagePort;
  request(method: string, params?: unknown): Promise<any>;
  notify(method: string, params?: unknown): void;
  onNotification(fn: (method: string, params: any) => void): () => void;
  onRequest(fn: (method: string, params: any) => Promise<any> | any): void;
  close(): void;
}

export interface SseFrame {
  id: string;
  seq: number;
  event: string;
  data: any;
}

export const HUB_SAFE_CWD: string;
export const HUB_SAFE_MCP_SERVERS: ReadonlyArray<{
  readonly name: string;
  readonly transport: string;
  readonly auth: string;
}>;

export function sanitizeSessionNew(rawParams: unknown): SanitizedSessionNewResult;
export function createPortRpc(port: MessagePort): PortRpcPeer;
export function attachAcpHubBroker(config: {
  sitePort: MessagePort;
  agentPort: MessagePort;
  onPermissionRequest: (req: {
    permId: string;
    sessionId: string;
    toolCall: { title: string; kind: string };
    options: Array<{ optionId: string; name: string; kind: string }>;
    decide: (optionId: string | null) => void;
  }) => void;
  onAudit?: (entry: {
    direction: string;
    method: string;
    detail: unknown;
  }) => void;
}): { close(): void };
export function parseSseFrames(rawSse: string): SseFrame[];
