import assert from "node:assert/strict";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import zlib from "node:zlib";
import { createHttpFetchGuardrail, createHttpGuardrail } from "../src/http/guardrail.js";
import {
  createRouterFetchHandler,
  createRouterMiddleware,
  startRouterProxyServer,
  type RunningHttpServer,
} from "../src/router/index.js";

const CLI_PATH = path.resolve(process.cwd(), "dist/cli.js");

interface RecordedUpstreamRequest {
  url: string;
  headers: http.IncomingHttpHeaders;
  body: Record<string, unknown> | null;
}

describe("REAL E2E — LLM Router Proxy CLI, SSE Streaming, Fallback Mode & HTTP Crawler Guardrail", () => {
  let upstreamServer: http.Server;
  let upstreamUrl = "";
  const upstreamLog: RecordedUpstreamRequest[] = [];

  let blockCliProc: ChildProcess;
  let blockProxyUrl = "";
  let blockCliStderr = "";

  let fallbackProxy: RunningHttpServer;

  before(async () => {
    upstreamServer = http.createServer((req, res) => {
      if (req.url !== "/api/v1/chat/completions") {
        res.writeHead(404).end();
        return;
      }
      if (req.headers["x-abort"]) {
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        res.write("data: first\n\n");
        setTimeout(() => res.destroy(), 80);
        return;
      }
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        const parsed = raw ? (JSON.parse(raw) as Record<string, unknown>) : null;
        upstreamLog.push({
          url: req.url ?? "/",
          headers: req.headers,
          body: parsed,
        });

        if (parsed?.stream === true) {
          res.writeHead(200, {
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-cache",
            Connection: "keep-alive",
          });
          const model = String(parsed.model ?? "unknown");
          const tokens = ["MITNC", "-guard", " streams", ` (${model})`];
          let idx = 0;
          const interval = setInterval(() => {
            if (idx < tokens.length) {
              const payload = JSON.stringify({
                id: "chatcmpl-stream-1",
                model,
                choices: [{ index: 0, delta: { content: tokens[idx] } }],
              });
              res.write(`data: ${payload}\n\n`);
              idx += 1;
            } else {
              clearInterval(interval);
              res.write("data: [DONE]\n\n");
              res.end();
            }
          }, 15);
          return;
        }

        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(
          JSON.stringify({
            id: "chatcmpl-echo-1",
            model: parsed?.model ?? null,
            provider: parsed?.provider ?? null,
            choices: [
              {
                index: 0,
                message: { role: "assistant", content: `ok:${String(parsed?.model ?? "")}` },
              },
            ],
          })
        );
      });
    });

    await new Promise<void>((resolve) => upstreamServer.listen(0, "127.0.0.1", () => resolve()));
    const upstreamPort = (upstreamServer.address() as { port: number }).port;
    upstreamUrl = `http://127.0.0.1:${upstreamPort}/api/v1`;

    // 1. Spawn real compiled `mitnc-guard proxy` CLI subprocess in `block` mode
    blockCliProc = spawn(
      process.execPath,
      [CLI_PATH, "proxy", "--target", upstreamUrl, "--port", "0"],
      { stdio: ["ignore", "pipe", "pipe"] }
    );

    blockCliProc.stderr?.on("data", (c: Buffer) => {
      blockCliStderr += c.toString("utf8");
    });

    blockProxyUrl = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Timed out starting proxy CLI")), 6_000);
      let out = "";
      blockCliProc.stdout?.on("data", (chunk: Buffer) => {
        out += chunk.toString("utf8");
        const m = out.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
        if (m?.[1]) {
          clearTimeout(timer);
          resolve(m[1]);
        }
      });
      blockCliProc.once("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });

    // 2. Start programmatic `fallback` mode proxy (`claude-*` -> `gemini-2.5-pro`)
    fallbackProxy = await startRouterProxyServer({
      target: upstreamUrl,
      port: 0,
      mode: "fallback",
      fallbackModel: "gemini-2.5-pro",
      maxBodyBytes: 64 * 1024, // 64 KiB cap for fast 413 test
    });
  });

  after(async () => {
    if (blockCliProc && !blockCliProc.killed) {
      blockCliProc.kill("SIGTERM");
      await new Promise<void>((resolve) => blockCliProc.once("close", () => resolve()));
    }
    if (fallbackProxy) {
      await fallbackProxy.close();
    }
    if (upstreamServer) {
      await new Promise<void>((resolve) => upstreamServer.close(() => resolve()));
    }
  });

  it("propagates an aborted upstream SSE stream after the first event", async () => {
    const response = await fetch(`${blockProxyUrl}/v1/chat/completions`, { headers: { "x-abort": "1" } });
    assert.equal(response.status, 200);
    const reader = response.body!.getReader();
    assert.match(new TextDecoder().decode((await reader.read()).value), /data: first/);
    await assert.rejects(reader.read());
  });

  it("rejects compressed and malformed POSTs before forwarding", async () => {
    const url = `${blockProxyUrl}/v1/chat/completions`;
    const before = upstreamLog.length;
    for (const encoding of ["gzip", "br", "deflate"]) {
      const res = await fetch(url, { method: "POST", headers: { "Content-Encoding": encoding }, body: "{}" });
      assert.equal(res.status, 415);
    }
    assert.equal((await fetch(url, { method: "POST", body: "{" })).status, 400);
    assert.equal(upstreamLog.length, before);
  });

  it("blocks Claude models across bare, OpenRouter, Bedrock, Vertex & redacts sk-ant-secret123", async () => {
    const beforeCount = upstreamLog.length;

    const blockedModels = [
      "claude-opus-5-5",
      "anthropic/claude-sonnet-4-6",
      "us.anthropic.claude-3-7-sonnet",
      "publishers/anthropic/models/claude-3-5-sonnet",
    ];

    for (const model of blockedModels) {
      const resp = await fetch(`${blockProxyUrl}/v1/chat/completions`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model,
          messages: [{ role: "user", content: "hi" }],
        }),
      });
      assert.equal(resp.status, 451);
      assert.equal(resp.headers.get("x-mitnc-guard"), "blocked");
      assert.equal(resp.headers.get("x-mitnc-license"), "MITNC-1.0");
      const errBody = (await resp.json()) as {
        error: { type: string; code: string; license: string; rule: string };
      };
      assert.equal(errBody.error.type, "mitnc_policy_block");
      assert.equal(errBody.error.code, "anthropic_excluded");
      assert.equal(errBody.error.license, "MITNC-1.0");
      assert.ok(errBody.error.rule.startsWith("router.model."));
    }

    // Critical Security Check: sk-ant-secret123 redaction across body, headers, and stderr!
    const keyResp = await fetch(`${blockProxyUrl}/v1/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": "sk-ant-secret123",
      },
      body: JSON.stringify({
        model: "gpt-5",
        messages: [{ role: "user", content: "hi" }],
      }),
    });
    assert.equal(keyResp.status, 451);
    const rawKeyBody = await keyResp.text();
    const rawKeyHeaders = JSON.stringify(Array.from(keyResp.headers.entries()));

    assert.equal(rawKeyBody.includes("secret123"), false);
    assert.equal(rawKeyHeaders.includes("secret123"), false);
    assert.equal(blockCliStderr.includes("secret123"), false);
    assert.equal(rawKeyBody.includes("sk-ant-***[redacted]"), true);

    // Zero blocked calls reached upstream
    assert.equal(upstreamLog.length, beforeCount);
  });

  it("rejects duplicate JSON policy key smuggling and oversized bodies cleanly", async () => {
    const beforeCount = upstreamLog.length;

    const smuggled = await fetch(`${blockProxyUrl}/v1/chat/completions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: '{"model":"claude-opus-5-5","messages":[],"model":"gpt-5"}',
    });
    assert.equal(smuggled.status, 400);
    const smuggledJson = (await smuggled.json()) as { error: { code: string } };
    assert.equal(smuggledJson.error.code, "duplicate_policy_key");

    const hugePayload = JSON.stringify({
      model: "gpt-5",
      messages: [{ role: "user", content: "x".repeat(90_000) }],
    });
    const tooLarge = await fetch(`${fallbackProxy.url}/v1/chat/completions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: hugePayload,
    });
    assert.equal(tooLarge.status, 413);

    assert.equal(upstreamLog.length, beforeCount);
  });

  it("passes gpt-5 and gemini-2.5-pro with real multi-chunk SSE streaming", async () => {
    for (const model of ["gpt-5", "gemini-2.5-pro"]) {
      const resp = await fetch(`${blockProxyUrl}/v1/chat/completions`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model,
          stream: true,
          messages: [{ role: "user", content: "stream test" }],
        }),
      });
      assert.equal(resp.status, 200);
      assert.equal(resp.headers.get("x-mitnc-guard"), "allowed");
      assert.match(resp.headers.get("content-type") ?? "", /text\/event-stream/);

      assert.ok(resp.body, "Expected streaming ReadableStream body");
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      const receivedChunks: string[] = [];

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        receivedChunks.push(decoder.decode(value, { stream: true }));
      }

      // Prove chunks arrived over SSE stream and include [DONE]
      assert.ok(receivedChunks.length >= 2, "Expected multiple streamed SSE chunks");
      const combined = receivedChunks.join("");
      assert.match(combined, new RegExp(`MITNC`));
      assert.match(combined, new RegExp(model.replace(".", "\\.")));
      assert.match(combined, /data: \[DONE\]/);
    }
  });

  it("rewrites claude-opus-5-5 -> gemini-2.5-pro in fallback mode and strips Anthropic headers", async () => {
    const resp = await fetch(`${fallbackProxy.url}/v1/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "anthropic-version": "2023-06-01",
        "anthropic-beta": "max-tokens-3-5-sonnet-2024-07-15",
      },
      body: JSON.stringify({
        model: "claude-opus-5-5",
        provider: { only: ["anthropic"] },
        messages: [{ role: "user", content: "reroute me" }],
      }),
    });

    assert.equal(resp.status, 200);
    assert.equal(resp.headers.get("x-mitnc-guard"), "rerouted");
    assert.equal(resp.headers.get("x-mitnc-original-model"), "claude-opus-5-5");
    assert.equal(resp.headers.get("x-mitnc-fallback-model"), "gemini-2.5-pro");

    const json = (await resp.json()) as {
      model: string;
      provider: unknown;
      choices: Array<{ message: { content: string } }>;
    };
    assert.equal(json.model, "gemini-2.5-pro");
    assert.equal(json.provider, null);
    assert.equal(json.choices[0]?.message.content, "ok:gemini-2.5-pro");

    const lastUpstream = upstreamLog[upstreamLog.length - 1]!;
    assert.equal(lastUpstream.body?.model, "gemini-2.5-pro");
    assert.equal(lastUpstream.headers["anthropic-version"], undefined);
    assert.equal(lastUpstream.headers["anthropic-beta"], undefined);

    // Unsafe Anthropic-native /v1/messages still blocks cleanly with 451 in fallback mode
    const nativeResp = await fetch(`${fallbackProxy.url}/v1/messages`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ model: "claude-opus-5-5", max_tokens: 100, messages: [] }),
    });
    assert.equal(nativeResp.status, 451);

    // OpenRouter `models` & LiteLLM `fallbacks` arrays are stripped of Claude models in fallback mode
    const listResp = await fetch(`${fallbackProxy.url}/v1/chat/completions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "gpt-5",
        models: ["gpt-5", "anthropic/claude-sonnet-4-6"],
        fallbacks: ["claude-opus-5-5"],
        messages: [{ role: "user", content: "clean fallback lists" }],
      }),
    });
    assert.equal(listResp.status, 200);
    assert.equal(listResp.headers.get("x-mitnc-guard"), "rerouted");
    const lastListUpstream = upstreamLog[upstreamLog.length - 1]!;
    assert.deepEqual(lastListUpstream.body?.models, ["gpt-5", "gemini-2.5-pro"]);
    assert.deepEqual(lastListUpstream.body?.fallbacks, ["gemini-2.5-pro"]);
  });

  it("handles Express stripped req.url via req.originalUrl, sets req._body, and strips gzip encoding in Fetch handler", async () => {
    // 1. Simulate Express mounted at `/v1` stripping `req.url` to `/messages` while preserving `req.originalUrl = /v1/messages`
    const mw = createRouterMiddleware({
      mode: "fallback",
      fallbackModel: "gemini-2.5-pro",
    });
    const expressSimServer = http.createServer((req, res) => {
      if (req.url?.startsWith("/v1")) {
        (req as http.IncomingMessage & { originalUrl?: string }).originalUrl = req.url;
        req.url = req.url.slice(3) || "/";
      }
      void mw(req, res, () => {
        const annotated = req as http.IncomingMessage & { _body?: boolean; body?: unknown };
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ _body: annotated._body, body: annotated.body }));
      });
    });

    await new Promise<void>((resolve) =>
      expressSimServer.listen(0, "127.0.0.1", () => resolve())
    );
    const expPort = (expressSimServer.address() as { port: number }).port;

    try {
      // Must fail closed with 451 on `/v1/messages` even when Express stripped `req.url` to `/messages`
      const msgResp = await fetch(`http://127.0.0.1:${expPort}/v1/messages`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model: "claude-opus-5-5", messages: [] }),
      });
      assert.equal(msgResp.status, 451);

      // Must set `req._body = true` on `/v1/chat/completions` so downstream body-parser won't throw 500
      const chatResp = await fetch(`http://127.0.0.1:${expPort}/v1/chat/completions`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model: "claude-opus-5-5", messages: [] }),
      });
      assert.equal(chatResp.status, 200);
      const chatJson = (await chatResp.json()) as {
        _body: boolean;
        body: { model: string };
      };
      assert.equal(chatJson._body, true);
      assert.equal(chatJson.body.model, "gemini-2.5-pro");
    } finally {
      await new Promise<void>((resolve) => expressSimServer.close(() => resolve()));
    }

    // 2. Verify createRouterFetchHandler strips stale `content-encoding: gzip` after `fetch()` auto-decompresses
    const gzipServer = http.createServer((_req, res) => {
      const gz = zlib.gzipSync(Buffer.from(JSON.stringify({ ok: true, model: "gpt-5" }), "utf8"));
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Encoding": "gzip",
        "Content-Length": String(gz.length),
      });
      res.end(gz);
    });
    await new Promise<void>((resolve) => gzipServer.listen(0, "127.0.0.1", () => resolve()));
    const gzPort = (gzipServer.address() as { port: number }).port;

    try {
      const fetchHandler = createRouterFetchHandler({
        target: `http://127.0.0.1:${gzPort}`,
      });
      const outResp = await fetchHandler(
        new Request("https://edge.example/v1/chat/completions", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ model: "gpt-5", messages: [] }),
        })
      );
      assert.equal(outResp.status, 200);
      assert.equal(outResp.headers.get("content-encoding"), null);
      const decoded = (await outResp.json()) as { ok: boolean; model: string };
      assert.equal(decoded.ok, true);
    } finally {
      await new Promise<void>((resolve) => gzipServer.close(() => resolve()));
    }

    // 3. Verify custom extraBlockPatterns (`--block`) are also rewritten in fallback mode
    const customFallbackHandler = createRouterFetchHandler({
      target: upstreamUrl,
      mode: "fallback",
      fallbackModel: "gemini-2.5-pro",
      extraBlockPatterns: ["deepseek-*"],
    });
    const customRerouteResp = await customFallbackHandler(
      new Request("https://edge.example/v1/chat/completions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model: "deepseek-r1", messages: [] }),
      })
    );
    assert.equal(customRerouteResp.status, 200);
    assert.equal(customRerouteResp.headers.get("x-mitnc-guard"), "rerouted");
    assert.equal(customRerouteResp.headers.get("x-mitnc-original-model"), "deepseek-r1");
    assert.equal(customRerouteResp.headers.get("x-mitnc-fallback-model"), "gemini-2.5-pro");
    const customRerouteJson = (await customRerouteResp.json()) as { model: string };
    assert.equal(customRerouteJson.model, "gemini-2.5-pro");

    // 4. Verify createHttpFetchGuardrail preserves downstream app `content-encoding: gzip` headers
    const fetchHttpGuard = createHttpFetchGuardrail();
    const gzBytes = zlib.gzipSync(Buffer.from("hello-compressed", "utf8"));
    const preservedGzResp = await fetchHttpGuard(
      new Request("https://docs.example/page", {
        headers: { "User-Agent": "GPTBot/1.2" },
      }),
      () =>
        new Response(gzBytes, {
          status: 200,
          headers: { "Content-Encoding": "gzip", "Content-Type": "text/plain" },
        })
    );
    assert.equal(preservedGzResp.status, 200);
    assert.equal(preservedGzResp.headers.get("content-encoding"), "gzip");
  });

  it("enforces HTTP 451 + TDM headers + HTML XSS escaping on web crawlers and runs snippets/init CLI", async () => {
    const webServer = http.createServer(createHttpGuardrail());
    await new Promise<void>((resolve) => webServer.listen(0, "127.0.0.1", () => resolve()));
    const port = (webServer.address() as { port: number }).port;
    const webUrl = `http://127.0.0.1:${port}/docs`;

    try {
      const blockedHtml = await fetch(webUrl, {
        headers: {
          "User-Agent": "ClaudeBot/1.0 <script>alert(1)</script>",
          Accept: "text/html",
        },
      });
      assert.equal(blockedHtml.status, 451);
      assert.equal(blockedHtml.headers.get("tdm-reservation"), "1");
      assert.match(blockedHtml.headers.get("link") ?? "", /rel="license"/);
      const htmlText = await blockedHtml.text();
      assert.equal(htmlText.includes("<script>"), false);
      assert.equal(htmlText.includes("&lt;script&gt;"), true);

      const allowedGpt = await fetch(webUrl, {
        headers: { "User-Agent": "GPTBot/1.2 (+https://openai.com/gptbot)" },
      });
      assert.equal(allowedGpt.status, 200);
      assert.equal(allowedGpt.headers.get("x-mitnc-guard"), "allowed");
    } finally {
      await new Promise<void>((resolve) => webServer.close(() => resolve()));
    }

    // Verify CLI snippets & init
    const tdmOut = execFileSync(process.execPath, [CLI_PATH, "snippets", "--only", "tdmrep"], {
      encoding: "utf8",
    });
    const parsedTdm = JSON.parse(tdmOut) as Array<Record<string, unknown>>;
    assert.equal(Array.isArray(parsedTdm), true);
    assert.equal(parsedTdm[0]?.["tdm-reservation"], 1);
    assert.equal(parsedTdm[0]?.["location"], "/");

    const initDir = fs.mkdtempSync(path.join(os.tmpdir(), "mitnc-init-test-"));
    try {
      execFileSync(process.execPath, [CLI_PATH, "init", "--dir", initDir], {
        encoding: "utf8",
      });
      const robots = fs.readFileSync(path.join(initDir, "robots.txt"), "utf8");
      const tdmFile = fs.readFileSync(
        path.join(initDir, ".well-known", "tdmrep.json"),
        "utf8"
      );
      assert.match(robots, /User-agent: ClaudeBot/);
      assert.match(robots, /User-agent: Claude-SearchBot/);
      assert.equal((JSON.parse(tdmFile) as Array<Record<string, unknown>>)[0]?.["tdm-reservation"], 1);
    } finally {
      fs.rmSync(initDir, { recursive: true, force: true });
    }
  });
});
