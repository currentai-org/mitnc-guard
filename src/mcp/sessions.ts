import { evaluateMcp } from "../core/evaluate.js";
import { BoundedTtlMap } from "../core/lru.js";
import type { GuardVerdict } from "../core/types.js";
import type { McpHttpGuardOptions } from "../fetch/options.js";
import { buildUninitializedVerdict, initialization } from "./jsonrpc.js";

export function createSessionGuard(options: McpHttpGuardOptions) {
  const limits = {
    maxEntries: options.maxTrackedSessions ?? 10_000,
    ttlMs: options.sessionTtlMs ?? 60 * 60 * 1_000,
  };
  const blocked = new BoundedTtlMap<string, GuardVerdict>(limits);
  const allowed = new BoundedTtlMap<string, true>(limits);

  return (headers: Headers | Record<string, string | string[] | undefined>, url: string, message: unknown) => {
    const raw = headers instanceof Headers ? headers.get("mcp-session-id") : headers["mcp-session-id"];
    const query = new URLSearchParams(url.split("?")[1] ?? "");
    const id = (Array.isArray(raw) ? raw[0] : raw)?.trim()
      || query.get("sessionId") || query.get("mcp_session_id");
    const init = initialization(message);
    let verdict = (id && blocked.get(id)) || evaluateMcp({ headers, message }, options);
    if (!verdict.allowed) {
      if (id) blocked.set(id, verdict);
    } else if (options.requireInitialize && (init === "invalid" ||
      (init === "none" && (!id || !allowed.has(id))))) {
      verdict = buildUninitializedVerdict();
    }
    options.onDecision?.(verdict);

    // Only a successful server response can authorize a session.
    const remember = (status: number | undefined, issued: unknown) => {
      if (status && status >= 200 && status < 300 && typeof issued === "string" && issued.trim()) {
        allowed.set(issued.trim(), true);
      }
    };
    return { verdict, remember: options.requireInitialize && init === "valid" ? remember : undefined };
  };
}
