import { buildGuardHeaders, buildMcpErrorResponse } from "../core/evaluate.js";
import { bodyError, readFetchBody } from "../internal/web.js";
import { buildJsonRpcParseError, formatJsonRpcBlockPayload } from "../mcp/jsonrpc.js";
import { createSessionGuard } from "../mcp/sessions.js";
import type { McpHttpGuardOptions } from "./options.js";

function sessionStoreError(): Response {
  return Response.json({
    jsonrpc: "2.0", id: null,
    error: { code: -32603, message: "MCP session store unavailable." },
  }, { status: 503, headers: { "Cache-Control": "no-store" } });
}

export function guardMcpFetchHandler(
  handler: (request: Request) => Response | Promise<Response>,
  options: Omit<McpHttpGuardOptions, "target"> = {}
) {
  const inspect = createSessionGuard(options);
  return async (request: Request): Promise<Response> => {
    let message: unknown;
    if (["POST", "PUT", "PATCH"].includes(request.method)) {
      try {
        const { value, text } = await readFetchBody(request, options.maxBodyBytes ?? 4 * 1024 * 1024, true);
        message = value;
        request = new Request(request, { body: text });
      } catch (err) {
        const error = bodyError(err);
        return Response.json(buildJsonRpcParseError(error.message), { status: error.status });
      }
    }
    let decision: Awaited<ReturnType<typeof inspect>>;
    try {
      decision = await inspect(request.headers, request.url, message, request.method);
    } catch {
      return sessionStoreError();
    }
    const { verdict, complete } = decision;
    options.onDecision?.(verdict);
    const guardHeaders = buildGuardHeaders(verdict);
    if (!verdict.allowed) {
      const reason = verdict.code === "mcp_initialize_required" ? verdict.reason : undefined;
      const payload = formatJsonRpcBlockPayload(message, verdict, reason) ?? buildMcpErrorResponse(null, verdict);
      return Response.json(payload, { status: 451, headers: { ...guardHeaders, "Cache-Control": "no-store" } });
    }
    const response = await handler(request);
    try {
      await complete?.(response.status, response.headers.get("mcp-session-id"));
    } catch {
      void response.body?.cancel().catch(() => {});
      return sessionStoreError();
    }
    const headers = new Headers(response.headers);
    for (const [key, value] of Object.entries(guardHeaders)) headers.set(key, value);
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
  };
}
