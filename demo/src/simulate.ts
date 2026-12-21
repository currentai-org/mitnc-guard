import {
  buildGuardHeaders,
  buildHttpBlockBody,
  buildMcpErrorResponse,
  buildRouterBlockBody,
  evaluateHttp,
  evaluateMcp,
  evaluateRouter,
  findDuplicatePolicyKeys,
  MITNC_LICENSE_URL,
  resolveOriginalModelHeader,
  rewriteFallbackBody,
  type GuardVerdict,
} from "../../src/core/index.js";
import { buildHttp451Headers } from "../../src/fetch/http.js";
import { formatJsonRpcBlockPayload } from "../../src/mcp/jsonrpc.js";
import type { RequestDraft, Surface } from "./presets.js";

export interface WireResponse {
  /** Status line of a response the guard sends itself; null when the request is forwarded upstream. */
  status: string | null;
  headers: Record<string, string>;
  body: unknown;
  /** Short label for what `body` holds. */
  bodyLabel: string;
}

export interface Simulation {
  verdict: GuardVerdict | null;
  /** Set when the custom request cannot be evaluated. */
  error: string | null;
  wire: WireResponse;
}

const BLOCKED = "451 Unavailable For Legal Reasons";

function parseJson(text: string): { value: unknown; error: string | null } {
  if (!text.trim()) return { value: null, error: null };
  try {
    return { value: JSON.parse(text), error: null };
  } catch (err) {
    return { value: null, error: err instanceof Error ? err.message : "Invalid JSON" };
  }
}

function invalid(error: string): Simulation {
  return {
    verdict: null,
    error,
    wire: { status: "400 Bad Request", headers: {}, body: { error }, bodyLabel: "Response body" },
  };
}

function simulateMcp(draft: RequestDraft): Simulation {
  const { value: message, error } = parseJson(draft.body);
  if (error) return invalid(`The JSON-RPC message is not valid JSON: ${error}`);
  const headers: Record<string, string> = {};
  if (draft.userAgent.trim()) headers["user-agent"] = draft.userAgent.trim();
  if (draft.origin.trim()) headers.origin = draft.origin.trim();
  const verdict = evaluateMcp({ message, headers });
  return {
    verdict,
    error: null,
    wire: verdict.allowed
      ? { status: null, headers: buildGuardHeaders(verdict), body: message, bodyLabel: "Forwarded to your MCP server" }
      : {
          status: BLOCKED,
          headers: { ...buildGuardHeaders(verdict), "Cache-Control": "no-store" },
          body: formatJsonRpcBlockPayload(message, verdict) ?? buildMcpErrorResponse(null, verdict),
          bodyLabel: "JSON-RPC error returned to the client",
        },
  };
}

function simulateRouter(draft: RequestDraft): Simulation {
  const duplicates = findDuplicatePolicyKeys(draft.body);
  if (duplicates.length > 0) return invalid(`Duplicate "${duplicates.join(", ")}" keys are rejected.`);
  const { value, error } = parseJson(draft.body);
  if (error) return invalid(`The request body is not valid JSON: ${error}`);
  if (draft.body.trim() && (value === null || typeof value !== "object" || Array.isArray(value))) {
    return invalid("The request body must be a JSON object.");
  }
  const body = value as Record<string, unknown> | null;
  const headers: Record<string, string> = {};
  if (draft.apiKey.trim()) headers["x-api-key"] = draft.apiKey.trim();
  const options = { mode: draft.mode, fallbackModel: draft.fallbackModel };
  const verdict = evaluateRouter({ body, path: draft.path, targetUrl: draft.target, headers, method: "POST" }, options);
  const guardHeaders = buildGuardHeaders(verdict, { originalModel: resolveOriginalModelHeader(body, verdict) });

  if (verdict.action === "block") {
    return {
      verdict,
      error: null,
      wire: { status: BLOCKED, headers: guardHeaders, body: buildRouterBlockBody(verdict), bodyLabel: "Error returned to the caller" },
    };
  }
  const forwarded = verdict.action === "fallback" ? rewriteFallbackBody(body ?? {}, verdict.fallbackModel!, verdict, options) : body;
  return { verdict, error: null, wire: { status: null, headers: guardHeaders, body: forwarded, bodyLabel: "Forwarded to the provider" } };
}

function simulateHttp(draft: RequestDraft): Simulation {
  const headers: Record<string, string> = {};
  if (draft.userAgent.trim()) headers["user-agent"] = draft.userAgent.trim();
  if (draft.origin.trim()) headers.referer = draft.origin.trim();
  const verdict = evaluateHttp({ path: draft.path, headers });
  return {
    verdict,
    error: null,
    wire: verdict.allowed
      ? {
          status: null,
          headers: { ...buildGuardHeaders(verdict), Link: `<${MITNC_LICENSE_URL}>; rel="license"` },
          body: `GET ${draft.path || "/"}`,
          bodyLabel: "Forwarded to your site",
        }
      : {
          status: BLOCKED,
          headers: buildHttp451Headers(verdict, MITNC_LICENSE_URL),
          body: buildHttpBlockBody(verdict),
          bodyLabel: "Response body",
        },
  };
}

export function simulate(surface: Surface, draft: RequestDraft): Simulation {
  if (surface === "mcp") return simulateMcp(draft);
  if (surface === "router") return simulateRouter(draft);
  return simulateHttp(draft);
}
