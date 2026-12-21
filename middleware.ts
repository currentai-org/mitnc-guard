import { createHttpFetchGuardrail } from "./src/fetch/http.js";

const discovery = new Set(["/robots.txt", "/.well-known/tdmrep.json", "/llms.txt", "/agents.md"]);
const guard = createHttpFetchGuardrail();
// Vercel Routing Middleware continues to the deployment when a response carries this header.
const passThrough = () => new Response(null, { headers: { "x-middleware-next": "1" } });

export default function middleware(request: Request) {
  if (discovery.has(new URL(request.url).pathname)) return;
  return guard(request, passThrough);
}
