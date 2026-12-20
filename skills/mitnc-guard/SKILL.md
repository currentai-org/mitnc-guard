---
name: mitnc-guard
description: Integrate and verify MITNC-1.0 enforcement for MCP servers, JSON model gateways, SDK requests or web crawlers.
---

# Install and verify mitnc-guard

## Locate the boundary

Find the actual MCP launch command, HTTP mount, SDK constructor or origin handler.
Choose the narrowest place all relevant requests pass through.
Keep the original upstream private and preserve its existing authentication.
Use synthetic requests and a local upstream for verification. Never print real keys.

## Install

Use Node 20+ and Git. Run in the consuming package and keep its lockfile.

```sh
npm install github:currentai-org/mitnc-guard
npx mitnc-guard check --model gpt-5 --json
npx mitnc-guard check --model claude-opus-5-5 --json
```

Expect exit 0 for allowed or rerouted, 2 for blocked and 1 for invalid input.
Read `action` to distinguish allow from fallback. Handle the expected 2 in shell scripts.

## Wire one integration

- For MCP over standard input and output, replace the launcher with
  `npx mitnc-guard mcp --require-initialize -- node ./server.js`.
- For MCP over HTTP, wrap the Node handler with `guardMcpHandler` from `mitnc-guard/mcp`
  or use `guardMcpFetchHandler` from `mitnc-guard/fetch` on the web.
  Enable `requireInitialize` when the server issues session IDs and calls share guard state.
- For a JSON model gateway, run
  `npx mitnc-guard proxy --target http://127.0.0.1:3002/api/v1 --port 8787`.
  Set the client base URL to `http://127.0.0.1:8787/v1`.
- For an SDK, import `createGuardedFetch` from `mitnc-guard/fetch`.
  Pass `fetch: createGuardedFetch()` to the client handling JSON inference.
- For an edge route, import `createRouterFetchHandler` from `mitnc-guard/fetch`.
  Use `createRouterFetchHandler({ next: existingHandler })` or supply a fixed `target` URL.
- For crawlers, use `createHttpFetchHandler()` from the same entry.
  Call `guard(request, () => origin(request))` with the returned function.

Start in block mode. Only enable fallback for compatible JSON requests.
Route multipart uploads elsewhere. Never trust a client name as proof of identity.

## Prove the integration

Test the real mount with a recording mock. For the local gateway above, run

```sh
curl -i http://127.0.0.1:8787/v1/chat/completions --json '{"model":"claude-opus-5-5"}'
curl -i http://127.0.0.1:8787/v1/chat/completions --json '{"model":"gpt-5"}'
```

Expect 451 and zero upstream calls for the first, then one call at `/api/v1/chat/completions`.
For MCP send initialize with `clientInfo.name` set to `claude-code` and expect error `-32001`.
Repeat with `cursor` on a fresh session. Use the returned session ID for `tools/list`.
For crawlers compare `curl -sI -A ClaudeBot/1.0 "$URL"` (451) with `curl -sI -A GPTBot "$URL"` (origin status).
Report the integration point, observed status codes and upstream counts. Flag any untested routes.
