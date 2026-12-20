# mitnc-guard integration guide

Use Node 20+, npm and Git. Install the Git dependency so npm builds the library and CLI.

```sh
npm install github:currentai-org/mitnc-guard
```

## Probe policy without traffic

Run these individually. The numbers are process exit codes.
The JSON verdict includes `action`, `rule`, `matchedSignal` and `reason`.
Exit 0 means allowed or rerouted, 2 means blocked, and 1 means invalid usage.

```sh
npx mitnc-guard check --model gpt-5 --json                             # 0
npx mitnc-guard check --model claude-opus-5-5 --json                   # 2
npx mitnc-guard check --model                                         # 1
npx mitnc-guard check --surface mcp --client claude-code --json        # 2
npx mitnc-guard check --surface http --ua ClaudeBot/1.0 --json         # 2
npx mitnc-guard check --header "Anthropic-Version: test" --json        # 2
npx mitnc-guard check --target https://api.anthropic.com --json        # 2
npx mitnc-guard check --body '{"model":"claude-opus-5-5"}' --mode fallback --fallback-model gpt-5 --json  # 0
```

## Put the guard on the request path

Pick one command. Replace the server script or loopback target with the actual service.
Point clients at the wrapper or listening port. Keep upstream ports private.

```sh
npx mitnc-guard mcp --require-initialize -- node ./server.js
npx mitnc-guard mcp-http --target http://127.0.0.1:3001/mcp --port 8788 --require-initialize
npx mitnc-guard proxy --target http://127.0.0.1:3002/api/v1 --port 8787
```

Strict MCP requires a nonblank `params.clientInfo.name` on initialize.
HTTP additionally needs a server-issued `Mcp-Session-Id` and the same guard instance for follow-ups.
For stateless HTTP servers omit `--require-initialize`. Client identity is self-reported.
Mount the router on uncompressed JSON endpoints. Keep uploads separate.

For SDKs with a custom Fetch option, pass the guarded function to the client constructor.

```ts
import { createGuardedFetch } from "mitnc-guard/fetch";
const client = new OpenAI({ fetch: createGuardedFetch() });
```

For a Cloudflare Worker on a route with an origin, guard the origin request.

```ts
import { createHttpFetchHandler } from "mitnc-guard/fetch";
const guard = createHttpFetchHandler();
export default {
  fetch(request: Request) { return guard(request, () => fetch(request)); }
};
```

## Verify enforcement

With the proxies above listening, these probes should return 451 without reaching either upstream.

```sh
curl -i http://127.0.0.1:8787/v1/chat/completions --json '{"model":"claude-opus-5-5"}'
curl -i http://127.0.0.1:8788/mcp --json '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"claude-code"}}}'
curl -sI -A ClaudeBot/1.0 https://mitnc-guard.vercel.app/  # 451
curl -sI -A GPTBot https://mitnc-guard.vercel.app/         # 200
```

Confirm `X-MITNC-Guard: blocked` and MCP error `-32001`.
In a source checkout run `npm ci && npm run typecheck && npm run build && npm test`.
The tests exercise real local upstreams, stream failures, browser bundles and the packed CLI.
