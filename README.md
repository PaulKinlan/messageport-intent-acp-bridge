# MessagePort Intent & ACP Bridge

Standalone Cloudflare Worker lab (Track 9: `agent-bridges-and-discovery`) testing origin-attenuated `MessagePort` tool handoffs, Hub-mediated ACP permission gating, `portwire` binary framing over 16 KiB-capped byte pipes, Streamable HTTP SSE `Last-Event-ID` cursor resume, and SHA-256 origin-bound live-tab authentication.

## Architecture

- **Cloudflare Worker (`src/worker.ts`, `src/router.ts`, `src/headers.ts`) + `BridgeRegistry` SQLite Durable Object (`src/bridge-store.ts`)**:
  - `GET /api/hub/intents`, `POST /api/hub/register`, `POST /api/hub/handoff`: SQLite-persisted intent discovery and single-tool grant handoffs.
  - `POST /api/acp/rpc`, `POST /api/acp/permission`, `GET /api/acp/stream`: ACP session broker that strips hostile `cwd` and `mcpServers` fields, enforces Hub-Owner-only permission approvals via `X-Hub-Owner-Proof`, and replays ordered SQLite events via `Last-Event-ID` with zero duplicates or drops.
  - `POST /api/live-bridge/register`, `POST /api/live-bridge/invoke`, `DELETE /api/live-bridge/register`: stores `SHA-256(origin:secret)` digests only and verifies `Authorization: Bearer` + `X-Target-Origin` headers in constant time.
  - Rejects URL-embedded secrets (`?token=`, `?secret=`, `/mcp/live/<channel>/<token>`) with `400 URL_SECRET_FORBIDDEN`.
- **Browser Patch Bay (`public/`)**:
  - Single-Tool `MessagePort` Intent Picker transferring an attenuated 1-tool `MessagePort` into an opaque-origin `<iframe sandbox="allow-scripts" src="/tool-provider.html">`, plus a real top-level popup picker (`/hub-popup.html`) demonstrating unpartitioned first-party storage.
  - Permission-Gated Dedicated Worker ACP Agent (`/acp-worker.js`) behind `attachAcpHubBroker()` (`/lib/acp-broker.js`).
  - `portwire` binary framing (`/lib/portwire.js`) benchmarked directly against naive `JSON.stringify` DataChannel transport for 32 KiB `ArrayBuffer`/`Uint8Array` slices, nested `MessagePort` handles, and `ReadableStream` byte chunks.

## Verification

```bash
npx wrangler types
npm run check
```
