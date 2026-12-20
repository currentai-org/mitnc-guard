import http, { type IncomingMessage, type ServerResponse } from "node:http";
import https from "node:https";
import {
  buildGuardHeaders,
  buildMcpErrorResponse,
  evaluateMcp,
} from "../core/evaluate.js";
import { BoundedTtlMap } from "../core/lru.js";
import type { GuardVerdict, HeaderMap, PolicyOptions } from "../core/types.js";
import {
  BodyTooLargeError,
  buildUpstreamRequestHeaders,
  createReplayableRequest,
  filterUpstreamResponseHeaders,
  readBodyWithCap,
  resolveTargetUrl,
} from "../internal/http-utils.js";
import {
  buildJsonRpcParseError,
  buildUninitializedVerdict,
  formatJsonRpcBlockPayload,
  messageHasInitialize,
} from "./jsonrpc.js";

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
  /** Upstream request timeout in milliseconds when `target` is set (default: 120,000 ms). */
  upstreamTimeoutMs?: number;
  /** Optional decision telemetry callback. */
  onDecision?: (verdict: GuardVerdict) => void;
}

const DEFAULT_MAX_MCP_BODY_BYTES = 4 * 1024 * 1024;
const DEFAULT_UPSTREAM_TIMEOUT_MS = 120_000;

function extractMcpSessionId(
  headers: IncomingMessage["headers"] | Headers,
  url?: string
): string | null {
  let headerVal: string | null = null;
  if (typeof (headers as Headers).get === "function") {
    headerVal = (headers as Headers).get("mcp-session-id");
  } else {
    const raw = (headers as IncomingMessage["headers"])["mcp-session-id"];
    headerVal = Array.isArray(raw) ? (raw[0] ?? null) : (raw ?? null);
  }
  if (headerVal && headerVal.trim() !== "") {
    return headerVal.trim();
  }

  if (url) {
    const qIdx = url.indexOf("?");
    if (qIdx !== -1) {
      const params = new URLSearchParams(url.slice(qIdx + 1));
      const qp = params.get("sessionId") ?? params.get("mcp_session_id");
      if (qp && qp.trim() !== "") {
        return qp.trim();
      }
    }
  }
  return null;
}

function sendNodeJsonRpcBlock(
  res: ServerResponse,
  verdict: GuardVerdict,
  parsedMessage: unknown,
  customMessage?: string
): void {
  const payload =
    formatJsonRpcBlockPayload(parsedMessage, verdict, customMessage) ??
    buildMcpErrorResponse(null, verdict);
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  const guardHeaders = buildGuardHeaders(verdict);

  res.writeHead(451, "Unavailable For Legal Reasons", {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": String(body.length),
    "Cache-Control": "no-store",
    ...guardHeaders,
  });
  res.end(body);
}

/**
 * Creates a Node `http` / Express / Connect middleware (or standalone reverse proxy when
 * `options.target` is set) enforcing MITNC-1.0 on Streamable HTTP and HTTP+SSE MCP servers.
 */
export function createMcpHttpMiddleware(
  options: McpHttpGuardOptions = {}
): (
  req: IncomingMessage,
  res: ServerResponse,
  next?: (err?: unknown) => void
) => Promise<void> {
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_MCP_BODY_BYTES;
  const upstreamTimeoutMs = options.upstreamTimeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;
  const blockedSessions = new BoundedTtlMap<string, GuardVerdict>({
    maxEntries: options.maxTrackedSessions ?? 10_000,
    ttlMs: options.sessionTtlMs ?? 60 * 60 * 1_000,
  });
  const allowedSessions = new BoundedTtlMap<string, true>({
    maxEntries: options.maxTrackedSessions ?? 10_000,
    ttlMs: options.sessionTtlMs ?? 60 * 60 * 1_000,
  });

  return async (
    req: IncomingMessage,
    res: ServerResponse,
    next?: (err?: unknown) => void
  ): Promise<void> => {
    const method = (req.method ?? "GET").toUpperCase();
    const effectiveUrl =
      (req as IncomingMessage & { originalUrl?: string }).originalUrl ?? req.url ?? "/";
    const sessionId = extractMcpSessionId(req.headers, effectiveUrl);

    // Read body if POST/PUT/PATCH (or inspect pre-parsed `req.body` from Express if already parsed)
    let rawBody: Buffer = Buffer.alloc(0);
    let parsedMessage: unknown = undefined;
    const preParsedBody = (req as IncomingMessage & { body?: unknown }).body;
    const hasPreParsed = preParsedBody !== undefined;

    if (method === "POST" || method === "PUT" || method === "PATCH") {
      if (hasPreParsed) {
        parsedMessage = preParsedBody;
        if (typeof preParsedBody === "string") {
          if (Buffer.byteLength(preParsedBody, "utf8") > maxBodyBytes) {
            res.writeHead(413, { "Content-Type": "application/json; charset=utf-8" });
            res.end(JSON.stringify(buildJsonRpcParseError("Payload too large")));
            return;
          }
          try {
            parsedMessage = JSON.parse(preParsedBody);
          } catch {
            res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
            res.end(JSON.stringify(buildJsonRpcParseError()));
            return;
          }
        }
      } else {
        try {
          rawBody = await readBodyWithCap(req, maxBodyBytes);
        } catch (err) {
          if (err instanceof BodyTooLargeError) {
            res.writeHead(413, { "Content-Type": "application/json; charset=utf-8" });
            res.end(JSON.stringify(buildJsonRpcParseError(err.message)));
            return;
          }
          res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
          res.end(JSON.stringify(buildJsonRpcParseError("Failed reading request stream")));
          return;
        }

        if (rawBody.length > 0) {
          const text = rawBody.toString("utf8");
          const ct = (req.headers["content-type"] ?? "").toLowerCase();
          try {
            parsedMessage = JSON.parse(text);
          } catch {
            if (ct.includes("json")) {
              res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
              res.end(JSON.stringify(buildJsonRpcParseError()));
              return;
            }
          }
        }
      }
    }

    // 1. Check if `Mcp-Session-Id` is already quarantined
    if (sessionId) {
      const quarantined = blockedSessions.get(sessionId);
      if (quarantined) {
        options.onDecision?.(quarantined);
        sendNodeJsonRpcBlock(res, quarantined, parsedMessage);
        return;
      }
    }

    // 2. Evaluate headers + JSON-RPC message against MITNC-1.0
    const verdict = evaluateMcp(
      {
        headers: req.headers as HeaderMap,
        message: parsedMessage,
      },
      {
        allowlist: options.allowlist,
        extraBlockPatterns: options.extraBlockPatterns,
      }
    );

    if (!verdict.allowed) {
      if (sessionId) {
        blockedSessions.set(sessionId, verdict);
      }
      options.onDecision?.(verdict);
      sendNodeJsonRpcBlock(res, verdict, parsedMessage);
      return;
    }

    const hasInit = parsedMessage !== undefined && messageHasInitialize(parsedMessage);

    // 3. Enforce optional `requireInitialize` fail-closed mode on HTTP sessions
    if (options.requireInitialize && !hasInit) {
      if (!sessionId || !allowedSessions.has(sessionId)) {
        const uninitVerdict = buildUninitializedVerdict();
        options.onDecision?.(uninitVerdict);
        sendNodeJsonRpcBlock(res, uninitVerdict, parsedMessage, uninitVerdict.reason);
        return;
      }
    }

    if (hasInit && sessionId) {
      allowedSessions.set(sessionId, true);
    }

    options.onDecision?.(verdict);
    const guardHeaders = buildGuardHeaders(verdict);

    // 4A. Express / Connect middleware mode (`next` callback supplied and no `target` proxy)
    if (next && !options.target) {
      for (const [hk, hv] of Object.entries(guardHeaders)) {
        res.setHeader(hk, hv);
      }
      if (!hasPreParsed && (method === "POST" || method === "PUT" || method === "PATCH")) {
        const annotatedReq = req as IncomingMessage & {
          body?: unknown;
          rawBody?: Buffer;
          _body?: boolean;
        };
        annotatedReq.rawBody = rawBody;
        if (parsedMessage !== undefined) {
          annotatedReq.body = parsedMessage;
          annotatedReq._body = true;
        }
      }
      next();
      return;
    }

    // 4B. Standalone Reverse Proxy mode (`options.target` configured)
    if (!options.target) {
      res.writeHead(500, { "Content-Type": "application/json; charset=utf-8" });
      res.end(
        JSON.stringify({
          error: "createMcpHttpMiddleware requires either options.target or a next() handler.",
        })
      );
      return;
    }

    const targetUrl = resolveTargetUrl(options.target, effectiveUrl);
    const forwardBody =
      hasPreParsed && rawBody.length === 0 && parsedMessage !== undefined
        ? Buffer.from(JSON.stringify(parsedMessage), "utf8")
        : rawBody;

    const client = targetUrl.protocol === "https:" ? https : http;
    const upstreamHeaders = buildUpstreamRequestHeaders(req.headers, {
      bodyLength:
        method === "POST" || method === "PUT" || method === "PATCH"
          ? forwardBody.length
          : undefined,
      targetHost: targetUrl.host,
    });

    await new Promise<void>((resolve) => {
      const upstreamReq = client.request(
        targetUrl,
        {
          method,
          headers: upstreamHeaders,
          timeout: upstreamTimeoutMs,
        },
        (upstreamRes) => {
          // Track server-issued `Mcp-Session-Id` from allowed `initialize` responses
          if (hasInit) {
            const issuedSession = upstreamRes.headers["mcp-session-id"];
            const sid = Array.isArray(issuedSession) ? issuedSession[0] : issuedSession;
            if (sid && sid.trim()) {
              allowedSessions.set(sid.trim(), true);
            }
          }

          const filteredHeaders = filterUpstreamResponseHeaders(upstreamRes.headers);
          res.writeHead(upstreamRes.statusCode ?? 200, {
            ...filteredHeaders,
            ...guardHeaders,
          });
          // Flush headers immediately so SSE streams (`text/event-stream`) never stall
          res.flushHeaders();

          upstreamRes.on("data", (chunk: Buffer) => {
            if (!res.writableEnded) {
              res.write(chunk);
            }
          });
          upstreamRes.on("end", () => {
            if (!res.writableEnded) {
              res.end();
            }
            resolve();
          });
          upstreamRes.on("error", () => {
            if (!res.writableEnded) {
              res.end();
            }
            resolve();
          });
        }
      );

      const onClientClose = (): void => {
        if (!upstreamReq.destroyed) {
          upstreamReq.destroy();
        }
      };
      res.on("close", onClientClose);

      upstreamReq.on("timeout", () => {
        upstreamReq.destroy(new Error("Upstream MCP server timed out"));
      });

      upstreamReq.on("error", (err) => {
        res.off("close", onClientClose);
        const isTimeout = err.message.toLowerCase().includes("timed out");
        if (!res.headersSent) {
          res.writeHead(isTimeout ? 504 : 502, {
            "Content-Type": "application/json; charset=utf-8",
            ...guardHeaders,
          });
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: null,
              error: {
                code: -32603,
                message: isTimeout
                  ? "Upstream MCP server timed out."
                  : "Failed connecting to upstream MCP server.",
              },
            })
          );
        } else if (!res.writableEnded) {
          res.end();
        }
        resolve();
      });

      upstreamReq.on("close", () => {
        res.off("close", onClientClose);
      });

      if (forwardBody.length > 0) {
        upstreamReq.write(forwardBody);
      }
      upstreamReq.end();
    });
  };
}

/**
 * Wraps any Node `http` / MCP SDK `(req, res)` handler in 3 lines with full stream replay
 * so handlers that read either `req.on('data')` or `req.body` continue working transparently.
 */
export function guardMcpHandler(
  handler: (req: IncomingMessage, res: ServerResponse) => unknown | Promise<unknown>,
  options: Omit<McpHttpGuardOptions, "target"> = {}
): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const middleware = createMcpHttpMiddleware(options);
  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    let allowed = false;
    await middleware(req, res, () => {
      allowed = true;
    });
    if (!allowed || res.writableEnded) {
      return;
    }
    const annotated = req as IncomingMessage & { rawBody?: Buffer; body?: unknown };
    const replayReq =
      annotated.rawBody !== undefined
        ? createReplayableRequest(req, annotated.rawBody, annotated.body)
        : req;
    await handler(replayReq, res);
  };
}

/**
 * Wraps any Web Fetch `(request: Request) => Response | Promise<Response>` MCP server
 * (Cloudflare Workers, Vercel Edge, Hono, Bun, Deno) with MITNC-1.0 enforcement.
 */
export function guardMcpFetchHandler(
  handler: (request: Request) => Response | Promise<Response>,
  options: Omit<McpHttpGuardOptions, "target"> = {}
): (request: Request) => Promise<Response> {
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_MCP_BODY_BYTES;
  const blockedSessions = new BoundedTtlMap<string, GuardVerdict>({
    maxEntries: options.maxTrackedSessions ?? 10_000,
    ttlMs: options.sessionTtlMs ?? 60 * 60 * 1_000,
  });
  const allowedSessions = new BoundedTtlMap<string, true>({
    maxEntries: options.maxTrackedSessions ?? 10_000,
    ttlMs: options.sessionTtlMs ?? 60 * 60 * 1_000,
  });

  const makeBlockResponse = (
    verdict: GuardVerdict,
    parsedMessage: unknown,
    customMessage?: string
  ): Response => {
    const payload =
      formatJsonRpcBlockPayload(parsedMessage, verdict, customMessage) ??
      buildMcpErrorResponse(null, verdict);
    return new Response(JSON.stringify(payload), {
      status: 451,
      statusText: "Unavailable For Legal Reasons",
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        ...buildGuardHeaders(verdict),
      },
    });
  };

  return async (request: Request): Promise<Response> => {
    const method = request.method.toUpperCase();
    const sessionId = extractMcpSessionId(request.headers, request.url);

    let parsedMessage: unknown = undefined;
    if (method === "POST" || method === "PUT" || method === "PATCH") {
      const cl = request.headers.get("content-length");
      if (cl && Number(cl) > maxBodyBytes) {
        return new Response(JSON.stringify(buildJsonRpcParseError("Payload too large")), {
          status: 413,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        });
      }
      const clone = request.clone();
      const ab = await clone.arrayBuffer();
      if (ab.byteLength > maxBodyBytes) {
        return new Response(JSON.stringify(buildJsonRpcParseError("Payload too large")), {
          status: 413,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        });
      }
      if (ab.byteLength > 0) {
        const text = new TextDecoder().decode(ab);
        try {
          parsedMessage = JSON.parse(text);
        } catch {
          if ((request.headers.get("content-type") ?? "").toLowerCase().includes("json")) {
            return new Response(JSON.stringify(buildJsonRpcParseError()), {
              status: 400,
              headers: { "Content-Type": "application/json; charset=utf-8" },
            });
          }
        }
      }
    }

    if (sessionId) {
      const quarantined = blockedSessions.get(sessionId);
      if (quarantined) {
        options.onDecision?.(quarantined);
        return makeBlockResponse(quarantined, parsedMessage);
      }
    }

    const verdict = evaluateMcp(
      {
        headers: request.headers,
        message: parsedMessage,
      },
      {
        allowlist: options.allowlist,
        extraBlockPatterns: options.extraBlockPatterns,
      }
    );

    if (!verdict.allowed) {
      if (sessionId) {
        blockedSessions.set(sessionId, verdict);
      }
      options.onDecision?.(verdict);
      return makeBlockResponse(verdict, parsedMessage);
    }

    const hasInit = parsedMessage !== undefined && messageHasInitialize(parsedMessage);
    if (options.requireInitialize && !hasInit) {
      if (!sessionId || !allowedSessions.has(sessionId)) {
        const uninitVerdict = buildUninitializedVerdict();
        options.onDecision?.(uninitVerdict);
        return makeBlockResponse(uninitVerdict, parsedMessage, uninitVerdict.reason);
      }
    }

    if (hasInit && sessionId) {
      allowedSessions.set(sessionId, true);
    }

    options.onDecision?.(verdict);
    const upstreamResp = await handler(request);
    if (hasInit) {
      const issued = upstreamResp.headers.get("mcp-session-id");
      if (issued && issued.trim()) {
        allowedSessions.set(issued.trim(), true);
      }
    }

    const outHeaders = new Headers(upstreamResp.headers);
    outHeaders.delete("content-encoding");
    outHeaders.delete("content-length");
    outHeaders.delete("transfer-encoding");
    for (const [hk, hv] of Object.entries(buildGuardHeaders(verdict))) {
      outHeaders.set(hk, hv);
    }
    return new Response(upstreamResp.body, {
      status: upstreamResp.status,
      statusText: upstreamResp.statusText,
      headers: outHeaders,
    });
  };
}

export interface McpHttpServerOptions extends McpHttpGuardOptions {
  target: string;
  port: number;
  host?: string;
}

export interface RunningHttpServer {
  readonly server: http.Server;
  readonly port: number;
  readonly host: string;
  readonly url: string;
  readonly close: () => Promise<void>;
}

/**
 * Starts a standalone Streamable HTTP MCP Guardrail proxy server.
 */
export async function startMcpHttpProxyServer(
  options: McpHttpServerOptions
): Promise<RunningHttpServer> {
  const host = options.host ?? "127.0.0.1";
  const middleware = createMcpHttpMiddleware(options);
  const server = http.createServer((req, res) => {
    void middleware(req, res);
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port, host, () => {
      server.off("error", reject);
      resolve();
    });
  });

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : options.port;

  return {
    server,
    port: actualPort,
    host,
    url: `http://${host === "0.0.0.0" ? "127.0.0.1" : host}:${actualPort}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
