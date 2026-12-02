export const FRAME_ANCESTORS =
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*";

export const MAIN_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "worker-src 'self'",
  "frame-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  FRAME_ANCESTORS,
].join("; ");

export function buildProviderSandboxCsp(origin: string): string {
  return [
    "default-src 'none'",
    `script-src ${origin}`,
    `style-src ${origin}`,
    "connect-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    FRAME_ANCESTORS,
  ].join("; ");
}

export const HUB_POPUP_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  FRAME_ANCESTORS,
].join("; ");

export function applySecurityHeaders(headers: Headers, csp?: string): void {
  headers.delete("X-Frame-Options");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (csp) {
    headers.set("Content-Security-Policy", csp);
  }
}

const FORBIDDEN_SECRET_PARAMS = new Set([
  "token",
  "secret",
  "key",
  "auth",
  "bearer",
  "api_key",
  "apikey",
  "access_token",
  "channel_token",
]);

/**
 * Rejects URLs that embed bearer tokens or channel secrets in query strings
 * (e.g. ?token=...) or path segments (e.g. /mcp/live/<channel>/<token>).
 */
export function detectUrlSecretViolation(url: URL): string | null {
  for (const paramName of url.searchParams.keys()) {
    if (FORBIDDEN_SECRET_PARAMS.has(paramName.toLowerCase())) {
      return `Query parameter "${paramName}" is forbidden: transmit credentials via Authorization headers or first-message handshakes, never inside URLs.`;
    }
  }

  // Legacy anti-pattern: /mcp/live/<channel>/<token>
  const liveSegments = url.pathname.split("/").filter(Boolean);
  if (
    liveSegments[0] === "mcp" &&
    liveSegments[1] === "live" &&
    liveSegments.length >= 4
  ) {
    return "Path-embedded secret (/mcp/live/<channel>/<token>) is forbidden: register an origin-bound SHA-256 hash and send credentials in headers.";
  }

  return null;
}
