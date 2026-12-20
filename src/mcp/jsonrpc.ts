import {
  buildMcpErrorResponse,
  MCP_BLOCK_ERROR_CODE,
  MITNC_LICENSE_ID,
} from "../core/evaluate.js";
import type { GuardVerdict, JsonRpcErrorResponse } from "../core/types.js";

export function initialization(message: unknown): "none" | "valid" | "invalid" {
  const items = Array.isArray(message) ? message : [message];
  const init = items.find((item) => item?.method === "initialize");
  if (!init) return "none";
  const name = init.params?.clientInfo?.name;
  // A batch cannot use one initialize to authorize its sibling calls.
  return items.length === 1 && typeof name === "string" && name.trim() ? "valid" : "invalid";
}

export function messageHasInitialize(parsed: unknown): boolean {
  return initialization(parsed) !== "none";
}

/**
 * Builds spec-compliant JSON-RPC 2.0 error responses for a single message or batch.
 * Per JSON-RPC 2.0, notifications (messages without an `id` property) do not receive responses.
 */
export function formatJsonRpcBlockPayload(
  parsed: unknown,
  verdict: GuardVerdict,
  customMessage?: string
): JsonRpcErrorResponse | JsonRpcErrorResponse[] | null {
  const makeErr = (id: string | number | null): JsonRpcErrorResponse => {
    const resp = buildMcpErrorResponse(id, verdict);
    if (customMessage) {
      resp.error.message = customMessage;
    }
    return resp;
  };

  if (Array.isArray(parsed)) {
    const responses: JsonRpcErrorResponse[] = [];
    for (const item of parsed) {
      if (item && typeof item === "object" && "id" in item) {
        const rawId = (item as Record<string, unknown>).id;
        const id =
          typeof rawId === "string" || typeof rawId === "number" || rawId === null
            ? rawId
            : null;
        responses.push(makeErr(id));
      }
    }
    return responses.length > 0 ? responses : null;
  }

  if (parsed && typeof parsed === "object") {
    if (!("id" in parsed)) {
      // JSON-RPC notification -> no response emitted on stdio
      return null;
    }
    const rawId = (parsed as Record<string, unknown>).id;
    const id =
      typeof rawId === "string" || typeof rawId === "number" || rawId === null
        ? rawId
        : null;
    return makeErr(id);
  }

  return makeErr(null);
}

export function buildUninitializedVerdict(): GuardVerdict {
  return {
    allowed: false,
    action: "block",
    statusCode: 451,
    code: "mcp_initialize_required",
    rule: "mcp.protocol.require_initialize",
    surface: "mcp",
    matchedSignal: "jsonrpc.method",
    matchedValue: "uninitialized_session",
    license: MITNC_LICENSE_ID,
    reason:
      "Blocked by MITNC-1.0 guardrail: MCP initialize handshake with clientInfo is required before requests.",
  };
}

export function buildJsonRpcParseError(message = "Invalid JSON-RPC payload"): JsonRpcErrorResponse {
  return {
    jsonrpc: "2.0",
    id: null,
    error: {
      code: -32700,
      message,
    },
  };
}

export function buildJsonRpcOversizedError(maxBytes: number): JsonRpcErrorResponse {
  return {
    jsonrpc: "2.0",
    id: null,
    error: {
      code: MCP_BLOCK_ERROR_CODE,
      message: `JSON-RPC frame exceeds maximum allowed size (${maxBytes} bytes).`,
    },
  };
}
