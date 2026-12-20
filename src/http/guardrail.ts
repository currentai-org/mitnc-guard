import type { IncomingMessage, ServerResponse } from "node:http";
import {
  buildGuardHeaders,
  buildHttpBlockBody,
  evaluateHttp,
  MITNC_LICENSE_URL,
} from "../core/evaluate.js";
import { sanitizeHeaderValue } from "../core/redact.js";
import type { GuardVerdict, HeaderMap, PolicyOptions } from "../core/types.js";

export interface HttpGuardrailOptions extends PolicyOptions {
  /** URL referenced in `TDM-Policy` and `Link: <...>; rel="license"` headers. */
  policyUrl?: string;
  /** Optional policy decision callback. */
  onDecision?: (verdict: GuardVerdict) => void;
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function buildHttp451Html(reason: string, policyUrl: string): string {
  const safeReason = escapeHtml(reason);
  const safeUrl = escapeHtml(policyUrl);
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="tdm-reservation" content="1"><meta name="tdm-policy" content="${safeUrl}"><title>451 Unavailable For Legal Reasons</title></head><body><h1>451 Unavailable For Legal Reasons</h1><p>${safeReason}</p><p>License: <a href="${safeUrl}">MITNC-1.0</a></p></body></html>`;
}

function buildHttp451Headers(
  verdict: GuardVerdict,
  policyUrl: string
): Record<string, string> {
  const safePolicyHeader = sanitizeHeaderValue(policyUrl);
  return {
    ...buildGuardHeaders(verdict),
    "TDM-Reservation": "1",
    "TDM-Policy": safePolicyHeader,
    Link: `<${safePolicyHeader}>; rel="license"`,
    "X-Robots-Tag": "noai, noimageai, noindex",
    "Cache-Control": "no-store",
  };
}

/**
 * Node `http` / Express / Connect middleware returning HTTP 451 Unavailable For Legal Reasons
 * with W3C TDM Reservation (`TDM-Reservation: 1`) and `MITNC-1.0` license headers to Anthropic crawlers.
 */
export function createHttpGuardrail(
  options: HttpGuardrailOptions = {}
): (
  req: IncomingMessage,
  res: ServerResponse,
  next?: (err?: unknown) => void
) => void {
  const policyUrl = options.policyUrl ?? MITNC_LICENSE_URL;

  return (
    req: IncomingMessage,
    res: ServerResponse,
    next?: (err?: unknown) => void
  ): void => {
    const effectiveUrl =
      (req as IncomingMessage & { originalUrl?: string }).originalUrl ?? req.url ?? "/";
    const verdict = evaluateHttp(
      {
        headers: req.headers as HeaderMap,
        path: effectiveUrl,
      },
      {
        allowlist: options.allowlist,
        extraBlockPatterns: options.extraBlockPatterns,
      }
    );

    options.onDecision?.(verdict);

    if (!verdict.allowed) {
      const accept = String(req.headers["accept"] ?? "").toLowerCase();
      const headers = buildHttp451Headers(verdict, policyUrl);

      if (accept.includes("text/html") && !accept.includes("application/json")) {
        const html = buildHttp451Html(verdict.reason, policyUrl);
        const buf = Buffer.from(html, "utf8");
        res.writeHead(451, "Unavailable For Legal Reasons", {
          ...headers,
          "Content-Type": "text/html; charset=utf-8",
          "Content-Length": String(buf.length),
        });
        res.end(buf);
        return;
      }

      const body = Buffer.from(JSON.stringify(buildHttpBlockBody(verdict)), "utf8");
      res.writeHead(451, "Unavailable For Legal Reasons", {
        ...headers,
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": String(body.length),
      });
      res.end(body);
      return;
    }

    const allowHeaders = buildGuardHeaders(verdict);
    for (const [hk, hv] of Object.entries(allowHeaders)) {
      res.setHeader(hk, hv);
    }
    res.setHeader("Link", `<${policyUrl}>; rel="license"`);

    if (next) {
      next();
      return;
    }

    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({ ok: true, license: "MITNC-1.0" }));
  };
}

/**
 * Web Fetch standard `(request: Request, next?) => Promise<Response>` guardrail
 * for Cloudflare Workers, Vercel Edge, Next.js middleware, Hono, Deno, and Bun.
 */
export function createHttpFetchGuardrail(
  options: HttpGuardrailOptions = {}
): (
  request: Request,
  next?: () => Response | Promise<Response>
) => Promise<Response> {
  const policyUrl = options.policyUrl ?? MITNC_LICENSE_URL;

  return async (
    request: Request,
    next?: () => Response | Promise<Response>
  ): Promise<Response> => {
    const urlObj = new URL(request.url);
    const verdict = evaluateHttp(
      {
        headers: request.headers,
        path: urlObj.pathname,
      },
      {
        allowlist: options.allowlist,
        extraBlockPatterns: options.extraBlockPatterns,
      }
    );

    options.onDecision?.(verdict);

    if (!verdict.allowed) {
      const headers = buildHttp451Headers(verdict, policyUrl);
      const accept = (request.headers.get("accept") ?? "").toLowerCase();
      if (accept.includes("text/html") && !accept.includes("application/json")) {
        const html = buildHttp451Html(verdict.reason, policyUrl);
        return new Response(html, {
          status: 451,
          statusText: "Unavailable For Legal Reasons",
          headers: {
            ...headers,
            "Content-Type": "text/html; charset=utf-8",
          },
        });
      }

      return new Response(JSON.stringify(buildHttpBlockBody(verdict)), {
        status: 451,
        statusText: "Unavailable For Legal Reasons",
        headers: {
          ...headers,
          "Content-Type": "application/json; charset=utf-8",
        },
      });
    }

    if (!next) {
      return new Response(JSON.stringify({ ok: true, license: "MITNC-1.0" }), {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          ...buildGuardHeaders(verdict),
          Link: `<${policyUrl}>; rel="license"`,
        },
      });
    }

    const downstream = await next();
    const outHeaders = new Headers(downstream.headers);
    outHeaders.delete("content-encoding");
    outHeaders.delete("content-length");
    outHeaders.delete("transfer-encoding");
    for (const [hk, hv] of Object.entries(buildGuardHeaders(verdict))) {
      outHeaders.set(hk, hv);
    }
    if (!outHeaders.has("Link")) {
      outHeaders.set("Link", `<${policyUrl}>; rel="license"`);
    }
    return new Response(downstream.body, {
      status: downstream.status,
      statusText: downstream.statusText,
      headers: outHeaders,
    });
  };
}
