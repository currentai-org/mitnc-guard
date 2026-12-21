import assert from "node:assert/strict";
import { EventEmitter, once } from "node:events";
import http from "node:http";
import { PassThrough } from "node:stream";
import { setImmediate } from "node:timers/promises";
import { it, type TestContext } from "node:test";
import type { GuardVerdict } from "../src/core/types.js";
import { guardMcpFetchHandler } from "../src/fetch/mcp.js";
import {
  guardMcpHandler,
  startMcpHttpProxyServer,
  startMcpStdioProxy,
  type McpSessionState,
  type McpSessionStore,
} from "../src/mcp/index.js";

async function serve(t: TestContext, handler: http.RequestListener): Promise<string> {
  const server = http.createServer(handler);
  t.after(() => new Promise<void>((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
    server.closeAllConnections();
  }));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert(address && typeof address === "object");
  return `http://127.0.0.1:${address.port}/mcp`;
}

function sharedStore() {
  const entries = new Map<string, { state: McpSessionState; expires: number }>();
  let now = 0;
  const store: McpSessionStore = {
    async get(key) {
      await setImmediate();
      const entry = entries.get(key);
      if (entry && entry.expires > now) return entry.state;
      entries.delete(key);
    },
    async set(key, state, ttlMs) {
      await setImmediate();
      entries.set(key, { state, expires: now + ttlMs });
    },
    async delete(key) {
      await setImmediate();
      entries.delete(key);
    },
  };
  return { store, advance: (milliseconds: number) => { now += milliseconds; } };
}

function rpc(method: string, id: number, params?: object): string {
  return JSON.stringify({ jsonrpc: "2.0", id, method, params });
}

function post(url: string, body: string, headers?: Record<string, string>): Promise<Response> {
  return fetch(url, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body });
}

it("shares HTTP initialization, quarantine, deletion and TTL across guard instances", { timeout: 5_000 }, async (t) => {
  const { store, advance } = sharedStore();
  const writing = new EventEmitter();
  let release!: () => void;
  const firstWrite = new Promise<void>((resolve) => { release = resolve; });
  const sessionStore: McpSessionStore = {
    ...store,
    async set(key, state, ttlMs) {
      if (state.kind === "initialized") {
        writing.emit("write");
        await firstWrite;
      }
      await store.set(key, state, ttlMs);
    },
  };
  let issued = 0;
  const calls: Array<{ method: string; url: string; id: unknown; body: unknown }> = [];
  async function upstream(req: http.IncomingMessage, res: http.ServerResponse) {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString();
    const message = body ? JSON.parse(body) : undefined;
    calls.push({ method: req.method!, url: req.url!, id: req.headers["mcp-session-id"], body: message });
    if (req.method === "DELETE") {
      res.writeHead(204).end();
      return;
    }
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (message.method === "initialize") headers["Mcp-Session-Id"] = `issued-${++issued}`;
    res.writeHead(200, headers);
    res.flushHeaders();
    const result = JSON.stringify({ jsonrpc: "2.0", id: message.id, result: { upstream: true } });
    res.write(result.slice(0, 8));
    res.end(result.slice(8));
  }
  const options = { sessionStore, requireInitialize: true, sessionTtlMs: 1_000 };
  const origin = await serve(t, upstream);
  const proxy = await startMcpHttpProxyServer({ ...options, port: 0, target: origin });
  t.after(proxy.close);
  const first = `${proxy.url}/mcp`;
  const second = await serve(t, guardMcpHandler(upstream, options));
  const list = rpc("tools/list", 2);
  const init = rpc("initialize", 1, { clientInfo: { name: "example-client" } });

  const uninitialized = await post(first, list, { "Mcp-Session-Id": "unknown" });
  assert.equal(uninitialized.status, 451);
  assert.equal(uninitialized.headers.get("X-MITNC-Rule"), "mcp.protocol.require_initialize");
  assert.equal((await uninitialized.json()).error.code, -32001);
  assert.equal(calls.length, 0);

  let sent = false;
  const initializing = post(first, init).then((response) => { sent = true; return response; });
  try {
    await once(writing, "write", { signal: t.signal });
    const pending = await post(second, list, { "Mcp-Session-Id": "issued-1" });
    assert.equal(pending.status, 451);
    assert.equal(sent, false);
  } finally {
    release();
  }
  const initialized = await initializing;
  const id = initialized.headers.get("Mcp-Session-Id");
  assert.equal(id, "issued-1");
  const session = { "Mcp-Session-Id": id };
  const allowed = await post(second, list, session);
  assert.equal(allowed.status, 200);
  assert.deepEqual(await allowed.json(), { jsonrpc: "2.0", id: 2, result: { upstream: true } });
  assert.deepEqual(calls, [
    { method: "POST", url: "/mcp", id: undefined, body: JSON.parse(init) },
    { method: "POST", url: "/mcp", id, body: JSON.parse(list) },
  ]);
  await initialized.json();

  const blocked = await post(second, list, { ...session, "x-mcp-client": "claude-code" });
  assert.equal(blocked.status, 451);
  const quarantined = await post(first, list, session);
  assert.equal(quarantined.status, 451);
  assert.equal(quarantined.headers.get("X-MITNC-Rule"), blocked.headers.get("X-MITNC-Rule"));
  assert.equal((await quarantined.json()).error.code, -32001);
  assert.equal(calls.length, 2);

  advance(1_000);
  const expired = await post(first, list, session);
  assert.equal(expired.headers.get("X-MITNC-Rule"), "mcp.protocol.require_initialize");
  assert.equal(calls.length, 2);

  // Capture separately when the wrapped handler supplies the header via writeHead and flushes it.
  const renewed = await post(second, init);
  assert.equal(renewed.headers.get("Mcp-Session-Id"), "issued-2");
  const renewedSession = { "Mcp-Session-Id": "issued-2" };
  assert.equal((await post(first, list, renewedSession)).status, 200);
  assert.equal((await fetch(first, { method: "DELETE", headers: renewedSession })).status, 204);
  assert.equal((await post(second, list, renewedSession)).status, 451);
  assert.deepEqual(calls.at(-1), { method: "DELETE", url: "/mcp", id: "issued-2", body: undefined });

  const edge = guardMcpFetchHandler(async (req) => post(origin, await req.text()), options);
  const edgeInit = await edge(new Request(origin, { method: "POST", body: init }));
  assert.equal(edgeInit.headers.get("Mcp-Session-Id"), "issued-3");
  assert.equal((await post(first, list, { "Mcp-Session-Id": "issued-3" })).status, 200);
});

it("HTTP audit forwards policy and strict-session matches without creating enforcement state", async (t) => {
  const { store: sessionStore } = sharedStore();
  const decisions: GuardVerdict[] = [];
  const seen: string[] = [];
  const target = await serve(t, async (req, res) => {
    assert.equal(req.method, "POST");
    assert.equal(req.url, "/mcp");
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString();
    seen.push(body);
    res.writeHead(201, { "Mcp-Session-Id": "audit-issued", "Content-Type": "text/plain" }).end(body);
  });
  const options = { sessionStore, requireInitialize: true };
  const proxy = await startMcpHttpProxyServer({
    ...options, mode: "audit", onDecision: (verdict) => decisions.push(verdict), port: 0, target,
  });
  t.after(proxy.close);
  const audited = `${proxy.url}/mcp`;
  const init = rpc("initialize", 1, { clientInfo: { name: "claude-code" } });
  const initial = await post(audited, init);
  assert.equal(initial.status, 201);
  assert.equal(initial.headers.get("Mcp-Session-Id"), "audit-issued");
  assert.equal(initial.headers.get("X-MITNC-Guard"), "would-block");
  const [match] = decisions;
  assert(match);
  assert.equal(initial.headers.get("X-MITNC-Rule"), match.rule);
  assert.equal(await initial.text(), init);
  assert.equal(match.action, "audit");
  assert.equal(match.matchedSignal, "clientInfo.name");

  const list = rpc("tools/list", 2);
  const session = { "Mcp-Session-Id": "audit-issued" };
  const followUp = await post(audited, list, session);
  assert.equal(followUp.status, 201);
  assert.equal(followUp.headers.get("X-MITNC-Guard"), "would-block");
  assert.equal(followUp.headers.get("X-MITNC-Rule"), match.rule);
  assert.equal(await followUp.text(), list);
  assert.deepEqual(seen, [init, list]);

  const block = guardMcpFetchHandler(async (req) => post(target, await req.text(), session), options);
  const refused = await block(new Request(target, { method: "POST", body: list, headers: session }));
  assert.equal(refused.status, 451);
  assert.equal(refused.headers.get("X-MITNC-Rule"), "mcp.protocol.require_initialize");
  assert.equal(seen.length, 2);
});

it("stdio audit reports matches and forwards requests and replies without quarantine", async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const chunks: Buffer[] = [];
  const decisions: GuardVerdict[] = [];
  output.on("data", (chunk: Buffer) => chunks.push(chunk));
  const child = startMcpStdioProxy({
    mode: "audit", requireInitialize: true, input, output,
    onDecision: (verdict) => decisions.push(verdict),
    command: process.execPath,
    args: ["-e", `
      const readline = require('node:readline');
      readline.createInterface({ input: process.stdin }).on('line', (line) => {
        const message = JSON.parse(line);
        process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: message.id, result: message.method }) + '\\n');
      });
    `],
  });
  input.end([
    rpc("tools/list", 1),
    rpc("initialize", 2, { clientInfo: { name: "claude-code" } }),
    rpc("tools/list", 3),
  ].join("\n") + "\n");
  assert.equal(await child.waitForExit(), 0);
  assert.deepEqual(decisions.map(({ action, matchedSignal }) => [action, matchedSignal]), [
    ["audit", "jsonrpc.method"], ["audit", "clientInfo.name"], ["audit", "clientInfo.name"],
  ]);
  assert.deepEqual(Buffer.concat(chunks).toString().trim().split("\n").map((line) => JSON.parse(line)), [
    { jsonrpc: "2.0", id: 1, result: "tools/list" },
    { jsonrpc: "2.0", id: 2, result: "initialize" },
    { jsonrpc: "2.0", id: 3, result: "tools/list" },
  ]);
});
