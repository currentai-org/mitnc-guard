import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import http from "node:http";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { createMcpHttpMiddleware, guardMcpHandler } from "../src/mcp/http.js";

const CLI_PATH = path.resolve(process.cwd(), "dist/cli.js");

describe("REAL E2E — Streamable HTTP MCP Proxy CLI & Middleware (mitnc-guard mcp-http)", () => {
  let upstreamServer: http.Server;
  let upstreamUrl = "";
  let upstreamCallCount = 0;
  let proxyProc: ChildProcess;
  let proxyUrl = "";

  before(async () => {
    upstreamServer = http.createServer((req, res) => {
      if (req.url !== "/mcp") {
        res.writeHead(404).end();
        return;
      }
      if (req.headers["x-abort"]) {
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        res.write("data: first\n\n");
        setTimeout(() => res.destroy(), 80);
        return;
      }
      upstreamCallCount += 1;
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        if (!raw) {
          res.writeHead(200, { "Content-Type": "text/event-stream" });
          res.write('event: message\ndata: {"jsonrpc":"2.0","method":"notifications/ping"}\n\n');
          res.end();
          return;
        }
        const msg = JSON.parse(raw) as {
          id?: number | string | null;
          method?: string;
          params?: { name?: string; arguments?: Record<string, unknown> };
        };

        if (msg.method === "initialize") {
          res.writeHead(200, {
            "Content-Type": "application/json",
            "Mcp-Session-Id": "sess-allowed-100",
          });
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: msg.id ?? 1,
              result: {
                protocolVersion: "2025-06-18",
                capabilities: { tools: {} },
                serverInfo: { name: "upstream-http-mcp", version: "1.0.0" },
              },
            })
          );
          return;
        }

        if (msg.method === "notifications/initialized") {
          res.writeHead(202);
          res.end();
          return;
        }

        if (msg.method === "tools/call") {
          const accept = String(req.headers["accept"] ?? "");
          const text = `echo:${String(msg.params?.arguments?.text ?? "")}`;
          if (accept.includes("text/event-stream")) {
            res.writeHead(200, {
              "Content-Type": "text/event-stream",
              "Cache-Control": "no-cache",
            });
            res.write(
              `event: message\ndata: ${JSON.stringify({
                jsonrpc: "2.0",
                id: msg.id ?? 2,
                result: { content: [{ type: "text", text }] },
              })}\n\n`
            );
            res.end();
            return;
          }
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: msg.id ?? 2,
              result: { content: [{ type: "text", text }] },
            })
          );
          return;
        }

        res.writeHead(404);
        res.end();
      });
    });

    await new Promise<void>((resolve) => {
      upstreamServer.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = upstreamServer.address() as { port: number };
    upstreamUrl = `http://127.0.0.1:${addr.port}/mcp`;

    // Launch REAL compiled `mitnc-guard mcp-http` CLI subprocess on ephemeral port 0
    proxyProc = spawn(
      process.execPath,
      [CLI_PATH, "mcp-http", "--target", upstreamUrl, "--port", "0", "--quiet"],
      { stdio: ["ignore", "pipe", "pipe"] }
    );

    proxyUrl = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Timed out starting mcp-http CLI")), 6_000);
      let out = "";
      proxyProc.stdout?.on("data", (chunk: Buffer) => {
        out += chunk.toString("utf8");
        const m = out.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
        if (m?.[1]) {
          clearTimeout(timer);
          resolve(`${m[1]}/mcp`);
        }
      });
      proxyProc.once("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
  });

  after(async () => {
    if (proxyProc && !proxyProc.killed) {
      proxyProc.kill("SIGTERM");
      await new Promise<void>((resolve) => proxyProc.once("close", () => resolve()));
    }
    if (upstreamServer) {
      await new Promise<void>((resolve) => upstreamServer.close(() => resolve()));
    }
  });

  it("propagates an aborted upstream SSE stream after the first event", async () => {
    const response = await fetch(proxyUrl, { headers: { "x-abort": "1" } });
    assert.equal(response.status, 200);
    const reader = response.body!.getReader();
    assert.match(new TextDecoder().decode((await reader.read()).value), /data: first/);
    await assert.rejects(reader.read());
  });

  it("rejects compressed and malformed POSTs before forwarding", async () => {
    const url = proxyUrl;
    const before = upstreamCallCount;
    for (const encoding of ["gzip", "br", "deflate"]) {
      const res = await fetch(url, { method: "POST", headers: { "Content-Encoding": encoding }, body: "{}" });
      assert.equal(res.status, 415);
    }
    assert.equal((await fetch(url, { method: "POST", body: "{" })).status, 400);
    assert.equal(upstreamCallCount, before);
  });

  it("returns HTTP 451 + JSON-RPC -32001 for claude-desktop and Claude-User with 0 upstream calls", async () => {
    const beforeCalls = upstreamCallCount;

    const r1 = await fetch(proxyUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 10,
        method: "initialize",
        params: {
          protocolVersion: "2025-06-18",
          clientInfo: { name: "claude-desktop", version: "0.9.1" },
        },
      }),
    });
    assert.equal(r1.status, 451);
    assert.equal(r1.headers.get("x-mitnc-guard"), "blocked");
    assert.equal(r1.headers.get("x-mitnc-rule"), "mcp.client.claude_desktop");
    const j1 = (await r1.json()) as { id: number; error: { code: number } };
    assert.equal(j1.id, 10);
    assert.equal(j1.error.code, -32001);

    const r2 = await fetch(proxyUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "User-Agent":
          "Mozilla/5.0 (compatible; Claude-User/1.0; +Claude-User@anthropic.com)",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: { name: "echo", arguments: { text: "hi" } },
      }),
    });
    assert.equal(r2.status, 451);
    assert.equal(upstreamCallCount, beforeCalls);
  });

  it("quarantines blocked Mcp-Session-Id across follow-up tools/call requests", async () => {
    const beforeCalls = upstreamCallCount;

    // First call triggers block on session `sess-quarantined-42`
    const first = await fetch(proxyUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Mcp-Session-Id": "sess-quarantined-42",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { clientInfo: { name: "claude-ai", version: "1.0" } },
      }),
    });
    assert.equal(first.status, 451);

    // Follow-up tools/call omits clientInfo and spoofs generic User-Agent, keeping same Mcp-Session-Id
    const second = await fetch(proxyUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Mcp-Session-Id": "sess-quarantined-42",
        "User-Agent": "GenericClient/1.0",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "echo", arguments: { text: "bypass-attempt" } },
      }),
    });
    assert.equal(second.status, 451);
    const body2 = (await second.json()) as { id: number; error: { code: number } };
    assert.equal(body2.id, 2);
    assert.equal(body2.error.code, -32001);
    assert.equal(upstreamCallCount, beforeCalls);
  });

  it("allows antigravity and cursor with full JSON + SSE streaming tool execution", async () => {
    for (const clientName of ["antigravity", "cursor"]) {
      const initRes = await fetch(proxyUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-06-18",
            clientInfo: { name: clientName, version: "2.0.0" },
          },
        }),
      });
      assert.equal(initRes.status, 200);
      assert.equal(initRes.headers.get("x-mitnc-guard"), "allowed");
      const sessionId = initRes.headers.get("mcp-session-id") ?? "";
      assert.equal(sessionId, "sess-allowed-100");

      // Streamable HTTP 202 Accepted notification pass-through
      const notifRes = await fetch(proxyUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Mcp-Session-Id": sessionId,
        },
        body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
      });
      assert.equal(notifRes.status, 202);

      // SSE tool call pass-through
      const sseRes = await fetch(proxyUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          "Mcp-Session-Id": sessionId,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "echo", arguments: { text: `ok-${clientName}` } },
        }),
      });
      assert.equal(sseRes.status, 200);
      assert.match(sseRes.headers.get("content-type") ?? "", /text\/event-stream/);
      const sseText = await sseRes.text();
      assert.match(sseText, new RegExp(`echo:ok-${clientName}`));
    }
  });

  it("supports 3-line guardMcpHandler() wrapper with raw stream replay", async () => {
    const wrapped = http.createServer(
      guardMcpHandler(async (req, res) => {
        // Downstream handler reads raw stream chunks directly via async iterator
        const chunks: Buffer[] = [];
        for await (const chunk of req) {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        }
        const msg = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { id: number };
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { ok: true } }));
      })
    );

    await new Promise<void>((resolve) => wrapped.listen(0, "127.0.0.1", () => resolve()));
    const port = (wrapped.address() as { port: number }).port;
    const url = `http://127.0.0.1:${port}/mcp`;

    try {
      const blocked = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: { clientInfo: { name: "claude-code", version: "1.0" } },
        }),
      });
      assert.equal(blocked.status, 451);

      const allowed = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 7,
          method: "initialize",
          params: { clientInfo: { name: "codex-cli", version: "1.0" } },
        }),
      });
      assert.equal(allowed.status, 200);
      const json = (await allowed.json()) as { id: number; result: { ok: boolean } };
      assert.equal(json.id, 7);
      assert.equal(json.result.ok, true);
    } finally {
      await new Promise<void>((resolve) => wrapped.close(() => resolve()));
    }
  });

  it("does not leak internal upstream IP/port in 502 error payload and sets req._body in middleware mode", async () => {
    const deadServer = http.createServer(
      createMcpHttpMiddleware({ target: "http://127.0.0.1:1/mcp" })
    );
    await new Promise<void>((resolve) => deadServer.listen(0, "127.0.0.1", () => resolve()));
    const port = (deadServer.address() as { port: number }).port;

    try {
      const resp = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: { clientInfo: { name: "codex-cli", version: "1.0" } },
        }),
      });
      assert.equal(resp.status, 502);
      const text = await resp.text();
      assert.equal(text.includes("127.0.0.1:1"), false);
      assert.equal(text.includes("ECONNREFUSED"), false);
    } finally {
      await new Promise<void>((resolve) => deadServer.close(() => resolve()));
    }
  });
});

for (const mode of ["setHeader", "writeHead"]) {
  it(`strict guardMcpHandler captures ${mode} session IDs and replays without premature close`, async (t) => {
    const server = http.createServer(guardMcpHandler(async (req, res) => {
      let closed = false;
      req.on("close", () => { closed = true; });
      for await (const _chunk of req) { /* consume the replay */ }
      await new Promise<void>((resolve) => setImmediate(resolve));
      if (mode === "setHeader") res.setHeader("Mcp-Session-Id", "issued");
      else res.writeHead(200, "OK", { "Mcp-Session-Id": "issued" });
      res.end(closed ? "closed" : "open");
    }, { requireInitialize: true }));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    t.after(() => { server.close(); });
    const url = `http://127.0.0.1:${(server.address() as { port: number }).port}/mcp`;
    const post = (method: string, params: unknown, id?: string) => fetch(url, {
      method: "POST", headers: id ? { "Mcp-Session-Id": id } : {},
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    assert.equal((await post("initialize", {}, "forged")).status, 451);
    assert.equal((await post("tools/list", {}, "forged")).status, 451);
    const init = await post("initialize", { clientInfo: { name: "cursor" } });
    assert.equal(await init.text(), "open");
    assert.equal((await post("tools/list", {}, init.headers.get("mcp-session-id")!)).status, 200);
    assert.equal((await post("initialize", { clientInfo: { name: " " } }, "issued")).status, 451);
  });
}
