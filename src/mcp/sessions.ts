import { applyAudit } from "../core/audit.js";
import { evaluateMcp } from "../core/evaluate.js";
import { BoundedTtlMap } from "../core/lru.js";
import type { GuardVerdict } from "../core/types.js";
import type { McpHttpGuardOptions } from "../fetch/options.js";
import { buildUninitializedVerdict, initialization } from "./jsonrpc.js";

export type McpSessionState =
  | { kind: "initialized" }
  | { kind: "blocked"; verdict: GuardVerdict };

/** Reuse a store across guards for the same MCP upstream. Treat each key as opaque. */
export interface McpSessionStore {
  /** Return undefined for a missing or expired key. */
  get(key: string): McpSessionState | undefined | Promise<McpSessionState | undefined>;
  /** Replace the value and expire it ttlMs milliseconds after the write. */
  set(key: string, state: McpSessionState, ttlMs: number): void | Promise<void>;
  delete(key: string): void | Promise<void>;
}

export type CompleteMcpSession = (status: number | undefined, issued: unknown) => void | Promise<void>;

function createLocalStore(maxEntries: number | undefined, ttlMs: number): McpSessionStore {
  const blocked = new BoundedTtlMap<string, McpSessionState>({ maxEntries, ttlMs });
  const initialized = new BoundedTtlMap<string, McpSessionState>({ maxEntries, ttlMs });
  const cacheFor = (key: string) => (key.startsWith("blocked:") || key.startsWith("audit:blocked:")) ? blocked : initialized;
  return {
    get: (key) => cacheFor(key).get(key),
    set: (key, state) => cacheFor(key).set(key, state),
    delete: (key) => { cacheFor(key).delete(key); },
  };
}

export function createSessionGuard(options: McpHttpGuardOptions) {
  const ttlMs = Math.max(1_000, options.sessionTtlMs ?? 60 * 60 * 1_000);
  const store = options.sessionStore ?? createLocalStore(options.maxTrackedSessions, ttlMs);

  // Audit simulates quarantine without authorizing or denying enforcement sessions.
  const namespace = options.mode === "audit" ? "audit:" : "";
  const blockedKey = (id: string) => `${namespace}blocked:${id}`;
  const initializedKey = (id: string) => `${namespace}initialized:${id}`;

  return async (
    headers: Headers | Record<string, string | string[] | undefined>,
    url: string,
    message: unknown,
    method: string
  ): Promise<{ verdict: GuardVerdict; complete?: CompleteMcpSession }> => {
    const raw = headers instanceof Headers ? headers.get("mcp-session-id") : headers["mcp-session-id"];
    const query = new URLSearchParams(url.split("?")[1] ?? "");
    const id = (Array.isArray(raw) ? raw[0] : raw)?.trim()
      || query.get("sessionId") || query.get("mcp_session_id");
    const init = initialization(message);
    // Separate keys keep a late initialize response from overwriting quarantine.
    const quarantined = id ? await store.get(blockedKey(id)) : undefined;
    let verdict = quarantined?.kind === "blocked"
      ? applyAudit(quarantined.verdict, options.mode)
      : evaluateMcp({ headers, message }, options);
    if (verdict.action === "block" || verdict.action === "audit") {
      if (id) await store.set(blockedKey(id), { kind: "blocked", verdict }, ttlMs);
    } else if (options.requireInitialize && (init === "invalid" ||
      (init === "none" && (!id || (await store.get(initializedKey(id)))?.kind !== "initialized")))) {
      verdict = applyAudit(buildUninitializedVerdict(), options.mode);
    }
    let complete: CompleteMcpSession | undefined;
    if (verdict.allowed && options.requireInitialize) {
      if (id && method === "DELETE") {
        complete = (status) => {
          if (status && status >= 200 && status < 300) return store.delete(initializedKey(id));
        };
      } else if (init === "valid") {
        // Only a successful server response can authorize the ID it issued.
        complete = (status, issued) => {
          const sessionId = typeof issued === "string" ? issued.trim() : "";
          if (sessionId && status && status >= 200 && status < 300) {
            if (verdict.action === "audit") {
              return store.set(blockedKey(sessionId), { kind: "blocked", verdict }, ttlMs);
            }
            return store.set(initializedKey(sessionId), { kind: "initialized" }, ttlMs);
          }
        };
      }
    }
    return { verdict, complete };
  };
}
