import http, { type IncomingMessage, type ServerResponse } from "node:http";
import https from "node:https";
import {
  buildGuardHeaders,
  buildRouterBlockBody,
  evaluateRouter,
} from "../core/evaluate.js";
import {
  isAllowlisted,
  matchExtraBlockPatterns,
  matchRouterModel,
  matchRouterProvider,
  normalizeUrlPath,
} from "../core/matchers.js";
import { findDuplicatePolicyKeys } from "../core/redact.js";
import type { GuardVerdict, HeaderMap, RouterPolicyOptions } from "../core/types.js";
import {
  BodyTooLargeError,
  buildUpstreamRequestHeaders,
  filterUpstreamResponseHeaders,
  readBodyWithCap,
  resolveTargetUrl,
} from "../internal/http-utils.js";
import type { RunningHttpServer } from "../mcp/http.js";
export type { RunningHttpServer };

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

const DEFAULT_MAX_ROUTER_BODY_BYTES = 10 * 1024 * 1024; // 10 MiB
const DEFAULT_ROUTER_TIMEOUT_MS = 120_000;

const KNOWN_JSON_LLM_PATHS = new Set([
  "/v1/chat/completions",
  "/chat/completions",
  "/v1/responses",
  "/responses",
  "/v1/completions",
  "/completions",
  "/v1/embeddings",
  "/embeddings",
  "/v1/messages",
  "/messages",
]);

function isLikelyJsonInferenceRequest(contentType: string, rawPath?: string): boolean {
  const ct = contentType.toLowerCase();
  if (ct.includes("json")) {
    return true;
  }
  if (!rawPath) {
    return false;
  }
  const norm = normalizeUrlPath(rawPath);
  if (KNOWN_JSON_LLM_PATHS.has(norm)) {
    return true;
  }
  return false;
}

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

function isModelBlockedByPolicy(
  modelValue: string,
  policy?: RouterPolicyOptions
): boolean {
  if (isAllowlisted([modelValue], policy?.allowlist)) {
    return false;
  }
  if (matchRouterModel(modelValue) !== null) {
    return true;
  }
  return (
    matchExtraBlockPatterns(
      [{ signal: "body.model", value: modelValue }],
      policy?.extraBlockPatterns
    ) !== null
  );
}

function resolveOriginalModelHeader(
  parsedObject: Record<string, unknown> | null,
  verdict: GuardVerdict
): string | undefined {
  if (
    (verdict.matchedSignal === "body.models" ||
      verdict.matchedSignal === "body.fallbacks") &&
    verdict.matchedValue
  ) {
    return verdict.matchedValue;
  }
  if (parsedObject && typeof parsedObject.model === "string") {
    return parsedObject.model;
  }
  return undefined;
}

function rewriteFallbackBody(
  originalObj: Record<string, unknown>,
  fallbackModel: string,
  verdict: GuardVerdict,
  policy?: RouterPolicyOptions
): Record<string, unknown> {
  const rewritten: Record<string, unknown> = {
    ...originalObj,
  };

  const triggeredByListOnly =
    verdict.matchedSignal === "body.models" || verdict.matchedSignal === "body.fallbacks";

  if (typeof rewritten.model === "string") {
    if (!triggeredByListOnly || isModelBlockedByPolicy(rewritten.model, policy)) {
      rewritten.model = fallbackModel;
    }
  } else if (!Array.isArray(rewritten.models)) {
    rewritten.model = fallbackModel;
  }

  if (Array.isArray(rewritten.models)) {
    const cleaned: unknown[] = [];
    for (const item of rewritten.models) {
      if (typeof item === "string" && isModelBlockedByPolicy(item, policy)) {
        if (!cleaned.includes(fallbackModel)) {
          cleaned.push(fallbackModel);
        }
      } else {
        if (typeof item === "string" && item === fallbackModel && cleaned.includes(fallbackModel)) {
          continue;
        }
        cleaned.push(item);
      }
    }
    rewritten.models = cleaned.length > 0 ? cleaned : [fallbackModel];
  }

  if (Array.isArray(rewritten.fallbacks)) {
    const cleanedFallbacks: unknown[] = [];
    for (const entry of rewritten.fallbacks) {
      if (typeof entry === "string") {
        if (!isModelBlockedByPolicy(entry, policy)) {
          cleanedFallbacks.push(entry);
        } else if (!cleanedFallbacks.includes(fallbackModel)) {
          cleanedFallbacks.push(fallbackModel);
        }
      } else if (entry && typeof entry === "object" && !Array.isArray(entry)) {
        const obj = entry as Record<string, unknown>;
        const isBlockedObj =
          (typeof obj.model === "string" && isModelBlockedByPolicy(obj.model, policy)) ||
          Object.keys(obj).some((k) => isModelBlockedByPolicy(k, policy));
        if (!isBlockedObj) {
          cleanedFallbacks.push(entry);
        }
      } else {
        cleanedFallbacks.push(entry);
      }
    }
    rewritten.fallbacks = cleanedFallbacks;
  }

  if ("provider" in rewritten && matchRouterProvider(rewritten.provider) !== null) {
    if (typeof rewritten.provider === "string" || Array.isArray(rewritten.provider)) {
      delete rewritten.provider;
    } else if (rewritten.provider && typeof rewritten.provider === "object") {
      const provObj = { ...(rewritten.provider as Record<string, unknown>) };
      const stripList = (val: unknown): unknown =>
        Array.isArray(val)
          ? val.filter((item) => typeof item !== "string" || matchRouterProvider(item) === null)
          : val;
      if (Array.isArray(provObj.only)) {
        const filtered = stripList(provObj.only) as unknown[];
        if (filtered.length === 0) {
          delete provObj.only;
        } else {
          provObj.only = filtered;
        }
      }
      if (Array.isArray(provObj.order)) {
        const filtered = stripList(provObj.order) as unknown[];
        if (filtered.length === 0) {
          delete provObj.order;
        } else {
          provObj.order = filtered;
        }
      }
      for (const k of ["name", "id", "slug", "provider"]) {
        if (typeof provObj[k] === "string" && matchRouterProvider(provObj[k]) !== null) {
          delete provObj[k];
        }
      }
      if (Object.keys(provObj).length === 0) {
        delete rewritten.provider;
      } else {
        rewritten.provider = provObj;
      }
    }
  }

  return rewritten;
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
    const preParsed = (req as IncomingMessage & { body?: unknown }).body;
    const hasPreParsed = preParsed !== undefined;

    let rawBody: Buffer = Buffer.alloc(0);
    let parsedObject: Record<string, unknown> | null = null;

    if (hasBodyMethod) {
      if (hasPreParsed) {
        if (typeof preParsed === "string") {
          if (Buffer.byteLength(preParsed, "utf8") > maxBodyBytes) {
            sendOpenAiStyleError(res, 413, "Payload Too Large", {
              error: {
                message: `Request payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
                type: "invalid_request_error",
                code: "payload_too_large",
              },
            });
            return;
          }
          const dupes = findDuplicatePolicyKeys(preParsed);
          if (dupes.length > 0) {
            sendOpenAiStyleError(res, 400, "Bad Request", {
              error: {
                message: `Duplicate policy-relevant JSON key (${dupes.join(", ")}) is not allowed.`,
                type: "invalid_request_error",
                code: "duplicate_policy_key",
              },
            });
            return;
          }
          try {
            const p = JSON.parse(preParsed) as unknown;
            if (p && typeof p === "object" && !Array.isArray(p)) {
              parsedObject = p as Record<string, unknown>;
            }
          } catch {
            sendOpenAiStyleError(res, 400, "Bad Request", {
              error: {
                message: "Malformed JSON request body.",
                type: "invalid_request_error",
                code: "invalid_json",
              },
            });
            return;
          }
        } else if (preParsed && typeof preParsed === "object" && !Array.isArray(preParsed)) {
          const serialized = JSON.stringify(preParsed);
          if (Buffer.byteLength(serialized, "utf8") > maxBodyBytes) {
            sendOpenAiStyleError(res, 413, "Payload Too Large", {
              error: {
                message: `Request payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
                type: "invalid_request_error",
                code: "payload_too_large",
              },
            });
            return;
          }
          parsedObject = preParsed as Record<string, unknown>;
          rawBody = Buffer.from(serialized, "utf8");
        }
      } else {
        try {
          rawBody = await readBodyWithCap(req, maxBodyBytes);
        } catch (err) {
          if (err instanceof BodyTooLargeError) {
            sendOpenAiStyleError(res, 413, "Payload Too Large", {
              error: {
                message: err.message,
                type: "invalid_request_error",
                code: "payload_too_large",
              },
            });
            return;
          }
          sendOpenAiStyleError(res, 400, "Bad Request", {
            error: {
              message: "Failed reading request body stream.",
              type: "invalid_request_error",
              code: "stream_read_error",
            },
          });
          return;
        }

        if (rawBody.length > 0) {
          const rawText = rawBody.toString("utf8");
          const dupes = findDuplicatePolicyKeys(rawText);
          if (dupes.length > 0) {
            sendOpenAiStyleError(res, 400, "Bad Request", {
              error: {
                message: `Duplicate policy-relevant JSON key (${dupes.join(", ")}) is not allowed.`,
                type: "invalid_request_error",
                code: "duplicate_policy_key",
              },
            });
            return;
          }

          const ct = String(req.headers["content-type"] ?? "");
          try {
            const p = JSON.parse(rawText) as unknown;
            if (p && typeof p === "object" && !Array.isArray(p)) {
              parsedObject = p as Record<string, unknown>;
            } else if (isLikelyJsonInferenceRequest(ct, effectiveUrl)) {
              sendOpenAiStyleError(res, 400, "Bad Request", {
                error: {
                  message: "Expected a JSON object body for LLM request.",
                  type: "invalid_request_error",
                  code: "invalid_json_type",
                },
              });
              return;
            }
          } catch {
            if (isLikelyJsonInferenceRequest(ct, effectiveUrl)) {
              sendOpenAiStyleError(res, 400, "Bad Request", {
                error: {
                  message: "Malformed JSON request body.",
                  type: "invalid_request_error",
                  code: "invalid_json",
                },
              });
              return;
            }
          }
        }
      }
    }

    const verdict = evaluateRouter(
      {
        body: parsedObject,
        path: effectiveUrl,
        targetUrl: options.target ?? null,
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

    if (!options.target) {
      sendOpenAiStyleError(res, 500, "Internal Server Error", {
        error: {
          message: "createRouterMiddleware requires either options.target or a next() callback.",
          type: "server_error",
          code: "missing_target",
        },
      });
      return;
    }

    const targetUrl = resolveTargetUrl(options.target, effectiveUrl);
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
          res.end();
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

/**
 * Web Fetch standard handler `(request: Request) => Promise<Response>` for Cloudflare Workers,
 * Vercel Edge, Hono, Bun, and Deno LLM gateways.
 */
export function createRouterFetchHandler(
  options: RouterMiddlewareOptions & {
    target?: string;
    upstreamFetch?: typeof fetch;
  } = {}
): (request: Request) => Promise<Response> {
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_ROUTER_BODY_BYTES;
  const fetchImpl = options.upstreamFetch ?? globalThis.fetch;

  const jsonResponse = (
    status: number,
    statusText: string,
    payload: unknown,
    extraHeaders?: Record<string, string>
  ): Response =>
    new Response(JSON.stringify(payload), {
      status,
      statusText,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        ...extraHeaders,
      },
    });

  return async (request: Request): Promise<Response> => {
    const method = request.method.toUpperCase();
    const urlObj = new URL(request.url);
    const hasBodyMethod = method === "POST" || method === "PUT" || method === "PATCH";

    let rawBytes = new Uint8Array(0);
    let parsedObject: Record<string, unknown> | null = null;

    if (hasBodyMethod) {
      const cl = request.headers.get("content-length");
      if (cl && Number(cl) > maxBodyBytes) {
        return jsonResponse(413, "Payload Too Large", {
          error: {
            message: `Request payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
            type: "invalid_request_error",
            code: "payload_too_large",
          },
        });
      }

      const ab = await request.arrayBuffer();
      if (ab.byteLength > maxBodyBytes) {
        return jsonResponse(413, "Payload Too Large", {
          error: {
            message: `Request payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
            type: "invalid_request_error",
            code: "payload_too_large",
          },
        });
      }
      rawBytes = new Uint8Array(ab);

      if (rawBytes.byteLength > 0) {
        const rawText = new TextDecoder().decode(rawBytes);
        const dupes = findDuplicatePolicyKeys(rawText);
        if (dupes.length > 0) {
          return jsonResponse(400, "Bad Request", {
            error: {
              message: `Duplicate policy-relevant JSON key (${dupes.join(", ")}) is not allowed.`,
              type: "invalid_request_error",
              code: "duplicate_policy_key",
            },
          });
        }
        const ct = request.headers.get("content-type") ?? "";
        try {
          const p = JSON.parse(rawText) as unknown;
          if (p && typeof p === "object" && !Array.isArray(p)) {
            parsedObject = p as Record<string, unknown>;
          } else if (isLikelyJsonInferenceRequest(ct, urlObj.pathname)) {
            return jsonResponse(400, "Bad Request", {
              error: {
                message: "Expected a JSON object body for LLM request.",
                type: "invalid_request_error",
                code: "invalid_json_type",
              },
            });
          }
        } catch {
          if (isLikelyJsonInferenceRequest(ct, urlObj.pathname)) {
            return jsonResponse(400, "Bad Request", {
              error: {
                message: "Malformed JSON request body.",
                type: "invalid_request_error",
                code: "invalid_json",
              },
            });
          }
        }
      }
    }

    const verdict = evaluateRouter(
      {
        body: parsedObject,
        path: `${urlObj.pathname}${urlObj.search}`,
        targetUrl: options.target ?? urlObj.origin,
        headers: request.headers,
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
      return jsonResponse(
        451,
        "Unavailable For Legal Reasons",
        buildRouterBlockBody(verdict),
        buildGuardHeaders(verdict)
      );
    }

    if (!options.target) {
      return jsonResponse(500, "Internal Server Error", {
        error: {
          message: "createRouterFetchHandler requires options.target.",
          type: "server_error",
          code: "missing_target",
        },
      });
    }

    const isFallback = verdict.action === "fallback" && Boolean(verdict.fallbackModel);
    let forwardBody: BodyInit | undefined =
      hasBodyMethod && rawBytes.byteLength > 0 ? rawBytes : undefined;

    if (isFallback && parsedObject && verdict.fallbackModel) {
      const rewritten = rewriteFallbackBody(parsedObject, verdict.fallbackModel, verdict, options);
      forwardBody = JSON.stringify(rewritten);
    }

    const outReqHeaders = new Headers();
    request.headers.forEach((value, key) => {
      const lower = key.toLowerCase();
      if (lower === "host" || lower === "content-length" || lower === "connection") {
        return;
      }
      if (isFallback && (lower.startsWith("anthropic-") || lower.startsWith("x-anthropic-"))) {
        return;
      }
      outReqHeaders.set(key, value);
    });

    const resolvedTarget = resolveTargetUrl(
      options.target,
      `${urlObj.pathname}${urlObj.search}`
    );

    const upstreamResp = await fetchImpl(resolvedTarget.toString(), {
      method,
      headers: outReqHeaders,
      body: forwardBody,
    });

    const originalModel = resolveOriginalModelHeader(parsedObject, verdict);

    const guardHeaders = buildGuardHeaders(verdict, { originalModel });
    const outResHeaders = new Headers(upstreamResp.headers);
    // `fetch()` automatically decompresses upstream bodies while preserving encoding headers;
    // strip content-encoding/content-length/transfer-encoding so callers don't fail decoding.
    outResHeaders.delete("content-encoding");
    outResHeaders.delete("content-length");
    outResHeaders.delete("transfer-encoding");
    for (const [hk, hv] of Object.entries(guardHeaders)) {
      outResHeaders.set(hk, hv);
    }

    return new Response(upstreamResp.body, {
      status: upstreamResp.status,
      statusText: upstreamResp.statusText,
      headers: outResHeaders,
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
