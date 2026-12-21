import { pipeline } from "node:stream";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import https from "node:https";
import {
  buildGuardHeaders,
  buildMcpErrorResponse,
} from "../core/evaluate.js";
import { bodyError, resolveTargetUrl } from "../internal/web.js";
import { createSessionGuard, type CompleteMcpSession } from "./sessions.js";
export { guardMcpFetchHandler } from "../fetch/mcp.js";
import type { GuardVerdict } from "../core/types.js";
import {
  readNodeBody,
  buildUpstreamRequestHeaders,
  createReplayableRequest,
  filterUpstreamResponseHeaders,
} from "../internal/http-utils.js";
import {
  buildJsonRpcParseError,
  formatJsonRpcBlockPayload,
} from "./jsonrpc.js";

import type { McpHttpGuardOptions } from "../fetch/options.js";
export type { McpHttpGuardOptions } from "../fetch/options.js";

const DEFAULT_MAX_MCP_BODY_BYTES = 4 * 1024 * 1024;
const DEFAULT_UPSTREAM_TIMEOUT_MS = 120_000;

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

function sendSessionStoreError(res: ServerResponse): void {
  if (res.destroyed || res.writableEnded) return;
  if (res.headersSent) {
    res.destroy();
    return;
  }
  res.writeHead(503, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  res.end(JSON.stringify({
    jsonrpc: "2.0", id: null,
    error: { code: -32603, message: "MCP session store unavailable." },
  }));
}

/** Keep the session ID off the wire until other guard instances can read it. */
function persistBeforeSending(res: ServerResponse, complete: CompleteMcpSession): void {
  const { writeHead, write, end, flushHeaders } = res;
  let started = false;
  let pending: Promise<void> | undefined;
  let drainScheduled = false;

  function persist(): Promise<void> | undefined {
    if (!started) {
      started = true;
      try {
        const saved = complete(res.statusCode, res.getHeader("mcp-session-id"));
        pending = saved?.then(() => { pending = undefined; });
        void pending?.catch(() => res.destroy());
      } catch {
        res.destroy();
      }
    }
    return pending;
  }

  function defer(send: () => void): boolean {
    const saving = persist();
    if (res.destroyed) return true;
    if (!saving) return false;
    void saving.then(() => {
      if (!res.destroyed) send();
    }).catch(() => res.destroy());
    return true;
  }

  res.writeHead = function (...args: unknown[]) {
    Reflect.apply(writeHead, this, args);
    persist();
    return this;
  };
  res.write = function (...args: unknown[]) {
    if (defer(() => {
      // A producer waiting for backpressure can continue once Node accepts the write.
      if (Reflect.apply(write, this, args) && !drainScheduled) {
        drainScheduled = true;
        queueMicrotask(() => {
          drainScheduled = false;
          if (!this.writableEnded && !this.destroyed && !this.writableNeedDrain) this.emit("drain");
        });
      }
    })) return false;
    return Reflect.apply(write, this, args);
  };
  res.end = function (...args: unknown[]) {
    if (!defer(() => Reflect.apply(end, this, args))) Reflect.apply(end, this, args);
    return this;
  };
  res.flushHeaders = function () {
    if (!defer(() => Reflect.apply(flushHeaders, this, []))) Reflect.apply(flushHeaders, this, []);
  };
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
  const inspect = createSessionGuard(options);

  return async (
    req: IncomingMessage,
    res: ServerResponse,
    next?: (err?: unknown) => void
  ): Promise<void> => {
    const method = (req.method ?? "GET").toUpperCase();
    const effectiveUrl =
      (req as IncomingMessage & { originalUrl?: string }).originalUrl ?? req.url ?? "/";
    let rawBody: Buffer = Buffer.alloc(0);
    let parsedMessage: unknown;
    if (method === "POST" || method === "PUT" || method === "PATCH") {
      try {
        const { raw, value } = await readNodeBody(req, maxBodyBytes, true);
        rawBody = raw;
        parsedMessage = value;
      } catch (err) {
        const error = bodyError(err);
        res.writeHead(error.status, { "Content-Type": "application/json" });
        res.end(JSON.stringify(buildJsonRpcParseError(error.message)));
        return;
      }
    }

    let decision: Awaited<ReturnType<typeof inspect>>;
    try {
      decision = await inspect(req.headers, effectiveUrl, parsedMessage, method);
    } catch {
      sendSessionStoreError(res);
      return;
    }
    const { verdict, complete } = decision;
    options.onDecision?.(verdict);
    if (!verdict.allowed) {
      sendNodeJsonRpcBlock(res, verdict, parsedMessage,
        verdict.code === "mcp_initialize_required" ? verdict.reason : undefined);
      return;
    }

    const guardHeaders = buildGuardHeaders(verdict);

    // 4A. Express / Connect middleware mode (`next` callback supplied and no `target` proxy)
    if (next && !options.target) {
      for (const [hk, hv] of Object.entries(guardHeaders)) {
        res.setHeader(hk, hv);
      }
      if (parsedMessage !== undefined) {
        const annotatedReq = req as IncomingMessage & {
          body?: unknown;
          rawBody?: Buffer;
          _body?: boolean;
        };
        annotatedReq.rawBody = rawBody;
        annotatedReq.body = parsedMessage;
        annotatedReq._body = true;
      }
      if (complete) persistBeforeSending(res, complete);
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
    const forwardBody = rawBody;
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
          const filteredHeaders = filterUpstreamResponseHeaders(upstreamRes.headers);
          if (complete) {
            // Node retains writeHead headers for getHeader only in progressive header mode.
            for (const [key, value] of Object.entries(guardHeaders)) res.setHeader(key, value);
            persistBeforeSending(res, complete);
          }
          res.writeHead(upstreamRes.statusCode ?? 200, {
            ...filteredHeaders,
            ...guardHeaders,
          });
          // Flush headers immediately so SSE streams (`text/event-stream`) never stall
          res.flushHeaders();

          // pipeline pauses on backpressure and destroys the response on truncation.
          pipeline(upstreamRes, res, () => resolve());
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
          res.destroy();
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
