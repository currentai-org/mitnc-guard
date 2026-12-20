import { pipeline } from "node:stream";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import https from "node:https";
import {
  buildGuardHeaders,
  buildRouterBlockBody,
  evaluateRouter,
} from "../core/evaluate.js";
import { resolveOriginalModelHeader, rewriteFallbackBody } from "../core/fallback.js";
import { bodyError, resolveTargetUrl, routerError } from "../internal/web.js";
export { createRouterFetchHandler } from "../fetch/router.js";
import type { HeaderMap } from "../core/types.js";
import {
  readNodeBody,
  buildUpstreamRequestHeaders,
  filterUpstreamResponseHeaders,
} from "../internal/http-utils.js";
import type { RunningHttpServer } from "../mcp/http.js";
export type { RunningHttpServer };

import type { RouterMiddlewareOptions } from "../fetch/options.js";
export type { RouterMiddlewareOptions } from "../fetch/options.js";

const DEFAULT_MAX_ROUTER_BODY_BYTES = 10 * 1024 * 1024; // 10 MiB
const DEFAULT_ROUTER_TIMEOUT_MS = 120_000;

function sendOpenAiStyleError(
  res: ServerResponse,
  statusCode: number,
  statusText: string,
  payload: unknown,
  extraHeaders?: Record<string, string>
): void {
  const buf = Buffer.from(JSON.stringify(payload), "utf8");
  res.writeHead(statusCode, statusText, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": String(buf.length),
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(buf);
}

/**
 * Drop-in Node `http` / Express / Connect middleware and reverse proxy for LLM routers/gateways.
 * Supports `block` (HTTP 451) and `fallback` (safe model rewrite) with zero-buffering SSE pass-through.
 */
export function createRouterMiddleware(
  options: RouterMiddlewareOptions = {}
): (
  req: IncomingMessage,
  res: ServerResponse,
  next?: (err?: unknown) => void
) => Promise<void> {
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_ROUTER_BODY_BYTES;
  const upstreamTimeoutMs = options.upstreamTimeoutMs ?? DEFAULT_ROUTER_TIMEOUT_MS;

  return async (
    req: IncomingMessage,
    res: ServerResponse,
    next?: (err?: unknown) => void
  ): Promise<void> => {
    const method = (req.method ?? "GET").toUpperCase();
    const effectiveUrl =
      (req as IncomingMessage & { originalUrl?: string }).originalUrl ?? req.url ?? "/";
    const hasBodyMethod = method === "POST" || method === "PUT" || method === "PATCH";
    let rawBody: Buffer = Buffer.alloc(0);
    let parsedObject: Record<string, unknown> | null = null;
    if (hasBodyMethod) {
      try {
        const { raw, value } = await readNodeBody(req, maxBodyBytes, false);
        rawBody = raw;
        parsedObject = value as Record<string, unknown>;
      } catch (err) {
        const error = bodyError(err);
        sendOpenAiStyleError(res, error.status, http.STATUS_CODES[error.status]!, routerError(error));
        return;
      }
    }

    const targetUrl = options.target ? resolveTargetUrl(options.target, effectiveUrl) : null;
    const verdict = evaluateRouter(
      {
        body: parsedObject,
        path: effectiveUrl,
        targetUrl: targetUrl?.href,
        headers: req.headers as HeaderMap,
        method,
      },
      {
        mode: options.mode,
        fallbackModel: options.fallbackModel,
        allowlist: options.allowlist,
        extraBlockPatterns: options.extraBlockPatterns,
      }
    );

    options.onDecision?.(verdict);

    if (verdict.action === "block") {
      sendOpenAiStyleError(
        res,
        451,
        "Unavailable For Legal Reasons",
        buildRouterBlockBody(verdict),
        buildGuardHeaders(verdict)
      );
      return;
    }

    let forwardBody = rawBody;
    let activeParsed = parsedObject;
    const isFallback = verdict.action === "fallback" && Boolean(verdict.fallbackModel);

    if (isFallback && parsedObject && verdict.fallbackModel) {
      activeParsed = rewriteFallbackBody(parsedObject, verdict.fallbackModel, verdict, options);
      forwardBody = Buffer.from(JSON.stringify(activeParsed), "utf8");
    }

    const originalModel = resolveOriginalModelHeader(parsedObject, verdict);

    const guardHeaders = buildGuardHeaders(verdict, { originalModel });

    // In-process Express / Connect middleware mode
    if (next && !options.target) {
      for (const [hk, hv] of Object.entries(guardHeaders)) {
        res.setHeader(hk, hv);
      }
      if (isFallback) {
        for (const hKey of Object.keys(req.headers)) {
          const lower = hKey.toLowerCase();
          if (lower.startsWith("anthropic-") || lower.startsWith("x-anthropic-")) {
            delete req.headers[hKey];
          }
        }
      }
      if (hasBodyMethod) {
        const annotatedReq = req as IncomingMessage & {
          body?: unknown;
          rawBody?: Buffer;
          _body?: boolean;
        };
        annotatedReq.rawBody = forwardBody;
        if (activeParsed !== null) {
          annotatedReq.body = activeParsed;
          annotatedReq._body = true;
        }
        req.headers["content-length"] = String(forwardBody.length);
      }
      next();
      return;
    }

    if (!targetUrl) {
      sendOpenAiStyleError(res, 500, "Internal Server Error", {
        error: {
          message: "createRouterMiddleware requires either options.target or a next() callback.",
          type: "server_error",
          code: "missing_target",
        },
      });
      return;
    }

    const client = targetUrl.protocol === "https:" ? https : http;
    const upstreamHeaders = buildUpstreamRequestHeaders(req.headers, {
      stripAnthropicHeaders: isFallback,
      bodyLength: hasBodyMethod ? forwardBody.length : undefined,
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
          res.writeHead(upstreamRes.statusCode ?? 200, {
            ...filteredHeaders,
            ...guardHeaders,
          });
          // Flush headers immediately for true unbuffered SSE (`text/event-stream`) streaming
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
        upstreamReq.destroy(new Error("Upstream LLM gateway request timed out"));
      });

      upstreamReq.on("error", (err) => {
        res.off("close", onClientClose);
        const isTimeout = err.message.toLowerCase().includes("timed out");
        if (!res.headersSent) {
          sendOpenAiStyleError(
            res,
            isTimeout ? 504 : 502,
            isTimeout ? "Gateway Timeout" : "Bad Gateway",
            {
              error: {
                message: isTimeout
                  ? "Upstream LLM gateway timed out."
                  : "Failed connecting to upstream LLM gateway.",
                type: "gateway_error",
                code: isTimeout ? "upstream_timeout" : "upstream_connection_error",
              },
            },
            guardHeaders
          );
        } else if (!res.writableEnded) {
          res.destroy();
        }
        resolve();
      });

      upstreamReq.on("close", () => {
        res.off("close", onClientClose);
      });

      if (hasBodyMethod && forwardBody.length > 0) {
        upstreamReq.write(forwardBody);
      }
      upstreamReq.end();
    });
  };
}

export interface RouterProxyServerOptions extends RouterMiddlewareOptions {
  target: string;
  port: number;
  host?: string;
}

/**
 * Starts a standalone HTTP LLM Router/Gateway Guardrail server (`mitnc-guard proxy`).
 */
export async function startRouterProxyServer(
  options: RouterProxyServerOptions
): Promise<RunningHttpServer> {
  const host = options.host ?? "127.0.0.1";
  const middleware = createRouterMiddleware(options);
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
