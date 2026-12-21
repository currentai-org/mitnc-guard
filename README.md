# `mitnc-guard`

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)
[![CI](https://github.com/currentai-org/mitnc-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/currentai-org/mitnc-guard/actions/workflows/ci.yml)

**Executable runtime guardrail for enforcing [`MITNC-1.0` ("MIT + NO CLAUDE")](https://github.com/the-shop/mitnc)-aligned operator policy across live MCP servers, LLM routers/gateways, and HTTP endpoints.**

- **Live Interactive Policy Inspector:** [https://mitnc-guard.vercel.app](https://mitnc-guard.vercel.app)
- **Zero runtime dependencies** in the library and CLI (`node >= 20`, Node + Web Fetch compatible).
- **Single policy engine (`mitnc-guard/core`)** shared across the CLI proxies, Node/Edge middlewares, and browser inspector.

---

## Why This Exists

On December 18, 2026, Anthropic announced ([*Expanding our safeguards on AI research*](https://www.anthropic.com/news/expanding-safeguards-ai-research)) that starting with its next Opus release it will block public users from conducting LLM pretraining and scaling research (pretraining data, tokenizers, model architectures, optimizers, and scaling laws across all model sizes) and cap released models' AI R&D capabilities — while keeping its own internal research models uncapped.

[`MITNC-1.0`](https://github.com/the-shop/mitnc) established a permissive MIT-style license for everyone except Anthropic, PBC (including an express machine-readable text-and-data-mining reservation under EU DSM Directive 2019/790 Art. 4(3)). **`mitnc-guard` provides drop-in runtime policy enforcement** on the wire surfaces where AI agents, gateways, and crawlers interact with your tools, APIs, and hosted content.

> **Operator policy note:** By default, `mitnc-guard` enforces a strict boundary block on all Anthropic/Claude MCP clients, models, and crawlers. Because `MITNC-1.0` §2(c) permits independent third-party licensees to use covered work with their own chosen tools for non-Anthropic purposes (without granting rights to Anthropic), operators who wish to exempt specific client identifiers can pass `--allow <pattern>` or `allowlist: [...]`.

---

## Install from GitHub

Use Node 20+ with npm and Git. The Git dependency builds the CLI and library during installation.

```sh
npm install github:currentai-org/mitnc-guard
npx github:currentai-org/mitnc-guard check --model gpt-5 --json
```

See [AGENTS.md](AGENTS.md) for copyable probes and [the integration skill](skills/mitnc-guard/SKILL.md) for a verification workflow.
`check` exits 0 for allow, audit or reroute, 2 for block, and 1 for invalid input.

For an SDK that accepts a custom Fetch implementation, pass `createGuardedFetch()` as its `fetch` option.
For an in-process JSON route, pass your handler as `next`.

```ts
import { createGuardedFetch, createRouterFetchHandler } from "mitnc-guard/fetch";

const guardedFetch = createGuardedFetch();
const POST = createRouterFetchHandler({ next: request => myHandler(request) });
```

Mount on JSON routes only. POST, PUT and PATCH require uncompressed JSON. Keep file uploads on separate routes.
Strict HTTP MCP sessions require server-issued IDs and retained session state between calls.
These checks rely on observable signals. Clients can omit or spoof identifiers.

## Audit before enforcing

Add `--mode audit` to `proxy`, `mcp`, `mcp-http` or `check`. For Node and Fetch guards, pass
`{ mode: "audit", onDecision: verdict => console.log(verdict) }`. Block remains the default.
Audit sends the original request **including credentials** upstream. Use it only with a trusted target.
Body validation, size limits and transport errors still apply.

```sh
npx mitnc-guard check --mode audit --model claude-opus-5-5 --json
```

A match returns `allowed: true`, `action: "audit"` and exit 0. The proxies log matches on stderr
unless `--quiet` is set. The guard redacts Anthropic keys in diagnostics. HTTP responses keep
the upstream status and carry `X-MITNC-Guard: would-block`, `X-MITNC-License: MITNC-1.0` and
`X-MITNC-Rule`. For Python, see the [LiteLLM and ASGI integrations](python/README.md).

### Shared HTTP MCP sessions

By default, each guard keeps bounded LRU caches with a one-hour TTL. Across instances, pass the
same backing store to `guardMcpHandler`, `startMcpHttpProxyServer` or `guardMcpFetchHandler`.
The store methods can be synchronous or async. Keep keys opaque, expire writes in milliseconds
and return `undefined` on a miss. Use a distinct prefix per service and policy mode. Strict
initialization requires read-after-write consistency and a server-issued `Mcp-Session-Id`.

```ts
import { guardMcpFetchHandler, type McpSessionStore } from "mitnc-guard/fetch";

// Use an already connected node-redis client.
const prefix = "tools:production:block:";
const sessionStore: McpSessionStore = {
  async get(key) {
    const raw = await redis.get(prefix + key);
    return raw === null ? undefined : JSON.parse(raw);
  },
  async set(key, state, ttlMs) {
    await redis.set(prefix + key, JSON.stringify(state), { PX: ttlMs });
  },
  async delete(key) { await redis.del(prefix + key); },
};
const handler = guardMcpFetchHandler(mcpHandler, { requireInitialize: true, sessionStore });
```

### Web servers and CI

Run `npx mitnc-guard snippets --only nginx` inside your project and copy the output into an
Nginx `location` block. For a Caddy site block, use `--only caddy`. Both snippets return 451
with TDM reservation and license headers for the five crawler names in the generated robots file.

Add these steps to a Linux job with Node 20+ and npm. Use a released tag or pin a reviewed commit.

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: currentai-org/mitnc-guard@v0.1.0
    with:
      check-web-files: "true"
      web-root: public
      allowlist: |
        test/fixtures/*
```

The Action scans tracked text for Anthropic SDK or Claude model references, including comments.
It reports paths and line numbers. License files, robots and TDM files are skipped. Set
`exclude-docs: "false"` to include Markdown and docs directories, or `check-code: "false"` to
disable scanning. The optional web check defaults to the repository root and requires all five
crawler disallows and a reservation in `.well-known/tdmrep.json`.

## Integration recipes

### 1. Zero-Code MCP `stdio` Guardrail

Wrap any existing stdio MCP server (`2024-11-05` / `2025-06-18`) without touching its code:

```json
{
  "mcpServers": {
    "my-server": {
      "command": "npx",
      "args": ["-y", "github:currentai-org/mitnc-guard", "mcp", "--", "node", "./my-mcp-server.js"]
    }
  }
}
```

- **Anthropic clients (`claude-code`, `claude-desktop`, `claude-ai`):** Blocked at the `initialize` handshake with a spec-compliant JSON-RPC 2.0 error (`code: -32001`). Neither `initialize` nor any follow-up `tools/list` or `tools/call` reaches your upstream process (`0` upstream calls).
- **Everyone else (`codex-mcp-client`, `gemini-cli`, `cursor-vscode`, OpenCode, custom clients):** Transparently piped with zero protocol overhead.
- Add `--require-initialize` for strict fail-closed enforcement against clients that skip `initialize`.

### 2. Streamable HTTP MCP Guardrail (CLI or 3-Line Middleware)

Run as a standalone reverse proxy:

```bash
npx github:currentai-org/mitnc-guard mcp-http --target http://127.0.0.1:3001/mcp --port 8788
```

Or wrap any Node `http` / MCP SDK handler in 3 lines:

```ts
import http from "node:http";
import { guardMcpHandler } from "mitnc-guard/mcp";

http.createServer(guardMcpHandler((req, res) => mcpTransport.handleRequest(req, res))).listen(3000);
```

- Quarantines blocked `Mcp-Session-Id` tokens in a bounded LRU+TTL map (`HTTP 451 Unavailable For Legal Reasons` + JSON-RPC `-32001`) and streams SSE (`text/event-stream`) responses unbuffered for permitted clients.
- Edge / Cloudflare Workers / Bun / Deno: import `guardMcpFetchHandler` from `mitnc-guard/fetch`.

### 3. LLM Router / Gateway Guardrail (`HTTP 451` Block or Auto-Fallback)

Drop in front of OpenRouter, LiteLLM, or any OpenAI-compatible gateway:

```bash
# Block mode (default): returns HTTP 451 Unavailable For Legal Reasons
npx github:currentai-org/mitnc-guard proxy --target https://openrouter.ai/api --port 8787

# Auto-Fallback mode: rewrites Claude models -> google/gemini-2.5-pro on OpenAI-compatible routes
npx github:currentai-org/mitnc-guard proxy \
  --target https://openrouter.ai/api \
  --port 8787 \
  --mode fallback \
  --fallback-model google/gemini-2.5-pro
```

Or mount as Express / Node / Fetch middleware:

```ts
import express from "express";
import { createRouterMiddleware } from "mitnc-guard/router";

const app = express();
app.use(
  createRouterMiddleware({
    target: "https://openrouter.ai/api",
    mode: "fallback",
    fallbackModel: "google/gemini-2.5-pro",
  })
);
```

- Detects bare `claude-*` models, OpenRouter `models` & LiteLLM `fallbacks` arrays, OpenRouter/LiteLLM (`anthropic/*`), AWS Bedrock (`anthropic.claude-*` and cross-region inference profiles `us.` / `eu.` / `apac.` / `global.` + `/invoke` & `/converse` paths), Google Cloud Vertex AI (`publishers/anthropic/models/*`, `vertex_ai/claude-*`), target hosts (`api.anthropic.com`, `*.claude.com`, `*.claude.ai`), and `sk-ant-*` credentials.
- **Credential redaction:** Any `sk-ant-*` API key or OAuth token (`sk-ant-api03-*`, `sk-ant-oat01-*`, `sk-ant-admin-*`) triggering a rule is scrubbed to `sk-ant-***[redacted]` before verdict creation — secrets never appear in error payloads, headers, or logs.
- **Safe fallback boundary:** Auto-fallback rewrites OpenAI-compatible payloads and stamps `X-MITNC-Guard: rerouted`, `X-MITNC-Original-Model`, and `X-MITNC-Fallback-Model`. Native Anthropic wire requests (`/v1/messages`, `api.anthropic.com`, or `sk-ant-*` auth) cannot safely cross providers by changing `model` alone and fail closed with `HTTP 451`.
- **True streaming & parser hardening:** Streams `text/event-stream` (SSE) chunks unbuffered, enforces strict payload byte caps (`HTTP 413`), and rejects duplicate JSON policy keys (`{"model":"claude-...","model":"gpt-5"}`) with `HTTP 400`.

### 4. Web / Crawler Guardrail + W3C TDMRep (`robots.txt` & `.well-known/tdmrep.json`)

Generate ready-to-drop static files in your repository or site root:

```bash
npx github:currentai-org/mitnc-guard init --dir ./public
# Also write llms.txt and agents.md stating the policy for AI agents:
npx github:currentai-org/mitnc-guard init --dir ./public --with-discovery
# Or print snippets to stdout:
npx github:currentai-org/mitnc-guard snippets
```

Or enforce `HTTP 451` + `TDM-Reservation: 1` at the edge (Cloudflare Worker / Vercel Edge / Hono). The guard checks the `User-Agent`, Anthropic credentials and protocol headers, and `Origin` / `Referer` hosts on `claude.ai`, `claude.com` and `anthropic.com`:

```ts
import { createHttpFetchGuardrail } from "mitnc-guard/http";

const guard = createHttpFetchGuardrail();

export default {
  fetch(request: Request) {
    return guard(request, () => fetch(request));
  },
};
```

- Blocks `ClaudeBot`, `Claude-User`, `Claude-SearchBot`, `Claude-Web`, and `anthropic-ai` with `HTTP 451`, `TDM-Reservation: 1`, `TDM-Policy`, and `Link: <...>; rel="license"`.
- Explicitly allows `GPTBot`, `OAI-SearchBot`, `Google-Extended`, `PerplexityBot`, and human browsers.

---

## Core Policy API (`mitnc-guard/core`)

```ts
import { evaluateMcp, evaluateRouter, evaluateHttp } from "mitnc-guard/core";

const mcpVerdict = evaluateMcp({
  clientInfo: { name: "claude-code", version: "1.0.3" },
});
// -> { allowed: false, action: "block", statusCode: 451, rule: "mcp.client.claude_code", license: "MITNC-1.0", ... }

const safeCheck = evaluateMcp({
  clientInfo: { name: "claudius-db", version: "2.4.1" },
});
// -> { allowed: true, action: "allow", statusCode: 200, rule: null, ... } (strict token boundaries prevent false positives)
```

---

## Architecture

```text
src/
  core/       Zero-dependency policy engine (token-bounded matchers, secret redaction, LRU+TTL cache)
  mcp/        MCP JSON-RPC 2.0 stdio process proxy + Streamable HTTP proxy & Node/Fetch middlewares
  fetch/      Web Fetch adapters for SDKs and edge runtimes
  router/     OpenAI/Anthropic-compatible HTTP gateway proxy (451 block, auto-fallback, unbuffered SSE)
  http/       Web/crawler HTTP 451 + W3C TDMRep middlewares & config generators
  cli.ts      `mitnc-guard` CLI (mcp, mcp-http, proxy, snippets, init, check)
demo/         Interactive Vite + React browser inspector importing `src/core/` directly
test/         Unit + real process/loopback E2E tests (stdio MCP, HTTP MCP, SSE Router, false-positive suite)
```

## Development & Verification

```bash
npm ci
npm run typecheck
npm run build
npm test
```

## Disclaimer & License

`mitnc-guard` is a technical policy-enforcement utility modeled on [`MITNC-1.0`](https://github.com/the-shop/mitnc) and does not constitute formal legal advice. Consult qualified legal counsel regarding licensing or regulatory requirements in your jurisdiction.

Licensed under [`MITNC-1.0`](LICENSE).
