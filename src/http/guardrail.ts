import type { IncomingMessage, ServerResponse } from "node:http";
import {
  buildGuardHeaders,
  buildHttpBlockBody,
  evaluateHttp,
  MITNC_LICENSE_URL,
} from "../core/evaluate.js";
import { buildHttp451Headers, buildHttp451Html, type HttpGuardrailOptions } from "../fetch/http.js";
export { createHttpFetchGuardrail, type HttpGuardrailOptions } from "../fetch/http.js";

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
        headers: req.headers,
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
