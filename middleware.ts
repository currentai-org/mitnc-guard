import { buildGuardHeaders, buildHttpBlockBody, evaluateHttp } from "./src/core/evaluate.js";

export default function middleware(request: Request) {
  const verdict = evaluateHttp({ headers: request.headers });
  if (verdict.allowed) return;
  return Response.json(buildHttpBlockBody(verdict), {
    status: 451,
    headers: { ...buildGuardHeaders(verdict), "Cache-Control": "no-store" },
  });
}
