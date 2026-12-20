import { buildGuardHeaders, buildRouterBlockBody, evaluateRouter } from "../core/evaluate.js";
import { resolveOriginalModelHeader, rewriteFallbackBody } from "../core/fallback.js";
import { bodyError, readFetchBody, resolveTargetUrl, routerError } from "../internal/web.js";
import type { RouterMiddlewareOptions } from "./options.js";

type FetchOptions = Omit<RouterMiddlewareOptions, "target" | "upstreamTimeoutMs"> & {
  upstreamFetch?: typeof fetch;
};

type RouterFetchOptions = FetchOptions & (
  | { target: string; next?: never }
  | { next: (request: Request) => Response | Promise<Response>; target?: never }
);

export function createRouterFetchHandler(options: RouterFetchOptions) {
  return createHandler(options, !options.next);
}

function createHandler(options: RouterFetchOptions, network: boolean) {
  return async (request: Request): Promise<Response> => {
    const { method } = request;
    const url = new URL(request.url);
    const path = url.pathname + url.search;
    const target = options.target ? resolveTargetUrl(options.target, path) : url;
    let body: Record<string, unknown> | null = null;
    let text: string | undefined;
    if (["POST", "PUT", "PATCH"].includes(method)) {
      try {
        const parsed = await readFetchBody(request, options.maxBodyBytes ?? 10 * 1024 * 1024, false);
        body = parsed.value as Record<string, unknown>;
        text = parsed.text;
      } catch (err) {
        const error = bodyError(err);
        return Response.json(routerError(error), { status: error.status });
      }
    }

    const verdict = evaluateRouter({ method, body, path, targetUrl: target.href, headers: request.headers }, options);
    options.onDecision?.(verdict);
    const guardHeaders = buildGuardHeaders(verdict, { originalModel: resolveOriginalModelHeader(body, verdict) });
    if (!verdict.allowed) {
      return Response.json(buildRouterBlockBody(verdict), {
        status: 451, headers: { ...guardHeaders, "Cache-Control": "no-store" },
      });
    }
    const headers = new Headers(request.headers);
    for (const key of ["host", "content-length", "connection", "transfer-encoding"]) headers.delete(key);
    if (body && verdict.fallbackModel) {
      text = JSON.stringify(rewriteFallbackBody(body, verdict.fallbackModel, verdict, options));
      for (const key of [...headers.keys()]) {
        if (/^(x-)?anthropic-/i.test(key)) headers.delete(key);
      }
    }
    const response = options.next
      ? await options.next(new Request(request, { headers, body: text }))
      : await (options.upstreamFetch ?? fetch)(target.href, { method, headers, body: text, signal: request.signal });
    const out = new Headers(response.headers);
    // Network fetch decodes the body. In-process handlers may return compressed bytes.
    if (network) {
      for (const key of ["content-encoding", "content-length", "transfer-encoding"]) out.delete(key);
    }
    for (const [key, value] of Object.entries(guardHeaders)) out.set(key, value);
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers: out });
  };
}

export function createGuardedFetch(options: FetchOptions = {}): typeof fetch {
  const upstream = options.upstreamFetch ?? globalThis.fetch;
  const guard = createHandler({ ...options, next: (request) => upstream(request) }, true);
  return (input, init) => guard(new Request(input, init));
}
