import assert from "node:assert/strict";
import { test } from "node:test";
import { evaluateHttp, evaluateMcp, evaluateRouter } from "../src/core/index.js";
import { createGuardedFetch, createRouterFetchHandler, guardMcpFetchHandler } from "../src/fetch/index.js";

const url = "https://gateway.example/v1/chat/completions";
const fallback = { mode: "fallback", fallbackModel: "gpt-5" } as const;
const post = (body: unknown) => new Request(url, { method: "POST", body: JSON.stringify(body) });

test("allowlist applies only to matching values, never peers or credentials", () => {
  const options = { allowlist: ["trusted", "gpt-5"] };
  const headers = { "x-client-name": "trusted", "user-agent": "trusted", authorization: "Bearer sk-ant-test" };
  assert.equal(evaluateMcp({ headers }, options).allowed, false);
  assert.equal(evaluateHttp({ headers }, options).allowed, false);
  assert.equal(evaluateRouter({ model: "gpt-5", headers }, options).allowed, false);
  assert.equal(evaluateMcp({ headers: { "x-client-name": "trusted" },
    clientInfo: { name: "claude-code" } }, options).allowed, false);
  assert.equal(evaluateRouter({ body: { model: "gpt-5", models: ["claude-opus-5-5"] } }, options).allowed, false);
});

test("native message paths never reroute", () => {
  for (const path of ["/messages", "/api/v1/messages", "/prefix/anthropic/v1/messages"]) {
    assert.equal(evaluateRouter({ path, model: "claude-opus-5-5" }, fallback).action, "block");
  }
});

test("LiteLLM dictionary values block, or are removed before invoking next", async () => {
  const safe = { "gpt-5": ["gemini"] };
  const body = { model: "gpt-5", fallbacks: [safe, { "gpt-5": ["anthropic/claude-sonnet-4-6"] }] };
  assert.equal(evaluateRouter({ body }).action, "block");
  const handle = createRouterFetchHandler({ ...fallback, next: async (req) => Response.json(await req.json()) });
  const response = await handle(post(body));
  assert.equal(response.headers.get("x-mitnc-guard"), "rerouted");
  assert.deepEqual(await response.json(), { model: "gpt-5", fallbacks: [safe] });
});

test("SDK fetch intercepts excluded requests locally and passes allowed bodies through", async () => {
  let calls = 0;
  const guarded = createGuardedFetch({ upstreamFetch: async (input, init) => {
    calls++;
    return new Response(await new Request(input, init).text(), { headers: { "Content-Encoding": "gzip" } });
  } });
  assert.equal((await guarded(post({ model: "claude-opus-5-5" }))).status, 451);
  assert.equal((await guarded("https://api.anthropic.com")).status, 451);
  assert.equal(calls, 0);
  const body = '{"model":"gpt-5"}';
  const response = await guarded(url, { method: "POST", body });
  assert.equal(response.headers.get("Content-Encoding"), null);
  assert.equal(await response.text(), body);
  assert.equal(calls, 1);
});

test("Fetch MCP requires a named initialize and records the server response", async () => {
  const handle = guardMcpFetchHandler(async (req) => new Response(await req.text(), {
    headers: { "Mcp-Session-Id": "issued" },
  }), { requireInitialize: true });
  assert.equal((await handle(post({ method: "initialize", params: {} }))).status, 451);
  const init = { method: "initialize", params: { clientInfo: { name: "cursor" } } };
  assert.deepEqual(await (await handle(post(init))).json(), init);
  const next = post({ method: "tools/list" });
  next.headers.set("Mcp-Session-Id", "issued");
  assert.equal((await handle(next)).status, 200);
});

test("Fetch handlers reject invalid bodies and cancel chunked uploads at the cap", async () => {
  const next = () => { throw new Error("unexpected upstream request"); };
  const options = { maxBodyBytes: 6 };
  for (const handle of [guardMcpFetchHandler(next, options), createRouterFetchHandler({ ...options, next })]) {
    const compressed = post({});
    compressed.headers.set("content-encoding", "gzip");
    assert.equal((await handle(compressed)).status, 415);
    assert.equal((await handle(new Request(url, { method: "POST", body: "{" }))).status, 400);
    let cancelled = false;
    const body = new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array(4));
        controller.enqueue(new Uint8Array(4));
      },
      cancel() { cancelled = true; },
    });
    const init = { method: "POST", body, duplex: "half" };
    assert.equal((await handle(new Request(url, init))).status, 413);
    assert.equal(cancelled, true);
  }
});
