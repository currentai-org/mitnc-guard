import { buildGuardHeaders, buildHttpBlockBody, evaluateHttp } from "./src/core/evaluate.js";

const discovery = new Set(["/robots.txt", "/.well-known/tdmrep.json", "/llms.txt", "/agents.md"]);

export default function middleware(request: Request) {
  if (discovery.has(new URL(request.url).pathname)) return;
  const verdict = evaluateHttp({ headers: request.headers });
  if (verdict.allowed) return;
  return Response.json(buildHttpBlockBody(verdict), {
    status: 451,
    headers: { ...buildGuardHeaders(verdict), "Cache-Control": "no-store" },
  });
}
