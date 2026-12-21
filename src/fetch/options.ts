import type { McpSessionStore } from "../mcp/sessions.js";
import type { GuardVerdict, PolicyOptions, RouterPolicyOptions } from "../core/types.js";

export interface McpHttpGuardOptions extends PolicyOptions {
  /**
   * Optional upstream MCP HTTP URL (e.g., "http://127.0.0.1:3001/mcp") when operating
   * as a standalone reverse proxy. Omit when wrapping an in-process Express/Node/Fetch handler.
   */
  target?: string;
  /**
   * Fail-closed mode: require an allowed `initialize` handshake before accepting session calls.
   */
  requireInitialize?: boolean;
  /** Maximum JSON-RPC request body size in bytes (default: 4 MiB). */
  maxBodyBytes?: number;
  /** Maximum tracked `Mcp-Session-Id` entries in the bounded LRU cache (default: 10,000). */
  maxTrackedSessions?: number;
  /** Session quarantine TTL in milliseconds (default: 1 hour). */
  sessionTtlMs?: number;
  sessionStore?: McpSessionStore;
  /** Upstream request timeout in milliseconds when `target` is set (default: 120,000 ms). */
  upstreamTimeoutMs?: number;
  /** Optional decision telemetry callback. */
  onDecision?: (verdict: GuardVerdict) => void;
}
export interface RouterMiddlewareOptions extends RouterPolicyOptions {
  /**
   * Upstream LLM API or router base URL (e.g. "https://openrouter.ai/api" or "http://127.0.0.1:9000").
   * Omit when mounting as an in-process Express/Connect middleware with `next()`.
   */
  target?: string;
  /** Maximum request body size in bytes (default: 10 MiB). */
  maxBodyBytes?: number;
  /** Upstream request timeout in milliseconds (default: 120,000 ms). */
  upstreamTimeoutMs?: number;
  /** Optional policy decision callback (verdict values are always secret-redacted). */
  onDecision?: (verdict: GuardVerdict) => void;
}
