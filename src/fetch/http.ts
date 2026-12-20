import {
  buildGuardHeaders,
  buildHttpBlockBody,
  evaluateHttp,
  MITNC_LICENSE_URL,
} from "../core/evaluate.js";
import { sanitizeHeaderValue } from "../core/redact.js";
import type { GuardVerdict, PolicyOptions } from "../core/types.js";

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

export function buildHttp451Html(reason: string, policyUrl: string): string {
  const safeReason = escapeHtml(reason);
  const safeUrl = escapeHtml(policyUrl);
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="tdm-reservation" content="1"><meta name="tdm-policy" content="${safeUrl}"><title>451 Unavailable For Legal Reasons</title></head><body><h1>451 Unavailable For Legal Reasons</h1><p>${safeReason}</p><p>License: <a href="${safeUrl}">MITNC-1.0</a></p></body></html>`;
}

export function buildHttp451Headers(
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
