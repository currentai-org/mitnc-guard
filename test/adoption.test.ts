import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test, type TestContext } from "node:test";
import { createGuardedFetch, createHttpFetchGuardrail, createRouterFetchHandler } from "../src/fetch/index.js";
import { createHttpGuardrail } from "../src/http/index.js";
import { createRouterMiddleware } from "../src/router/index.js";

const cli = resolve("dist/cli.js");
const secret = "sk-ant-test-private";
const audit = { mode: "audit" } as const;

async function listen(t: TestContext, server: Server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => { server.close(); });
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  return "http://127.0.0.1:" + address.port;
}

function checkAudit(response: Response) {
  assert.equal(response.status, 201);
  assert.equal(response.headers.get("x-mitnc-guard"), "would-block");
  assert.equal(response.headers.get("x-mitnc-license"), "MITNC-1.0");
  assert.ok(response.headers.get("x-mitnc-rule"));
  assert.ok(!JSON.stringify([...response.headers]).includes(secret));
}

test("audit forwards original model and authorization while redacting telemetry", async t => {
  const body = '{"model":"claude-opus-5-5"}';
  const authorization = "Bearer " + secret;
  const target = await listen(t, createServer(async (req, res) => {
    let data = "";
    for await (const chunk of req) data += chunk;
    const ok = req.method === "POST" && req.url === "/v1/chat/completions" &&
      req.headers.authorization === authorization && data === body;
    res.writeHead(ok ? 201 : 400).end("received");
  }));
  const events: unknown[] = [];
  const options = { ...audit, onDecision: (v: unknown) => events.push(v) };
  const proxy = await listen(t, createServer(createRouterMiddleware({ target, ...options })));
  const request = (base: string) => new Request(base + "/v1/chat/completions", {
    method: "POST", body, headers: { authorization, "content-type": "application/json" },
  });
  for (const response of [
    await fetch(request(proxy)),
    await createGuardedFetch(options)(request(target)),
    await createRouterFetchHandler({ target, ...options })(request(proxy)),
  ]) {
    checkAudit(response);
    assert.equal(await response.text(), "received");
  }
  assert.equal(events.length, 3);
  assert.match(JSON.stringify(events), /redacted/);
  assert.ok(!JSON.stringify(events).includes(secret));
});

test("HTTP audit retains downstream responses on Node and Fetch", async t => {
  const guard = createHttpGuardrail(audit);
  const base = await listen(t, createServer((req, res) =>
    guard(req, res, () => res.writeHead(201).end())));
  const request = new Request(base, { headers: { "user-agent": "ClaudeBot/1.0" } });
  checkAudit(await fetch(request));
  checkAudit(await createHttpFetchGuardrail(audit)(request, () => new Response(null, { status: 201 })));
});

test("check --mode audit exits zero across surfaces", () => {
  for (const args of [["--model", "claude-3"], ["--surface", "mcp", "--client", "claude-code"],
    ["--surface", "http", "--ua", "ClaudeBot"]]) {
    const out = execFileSync(process.execPath, [cli, "check", "--json", "--mode", "audit", ...args]);
    const verdict = JSON.parse(out.toString());
    assert.equal(verdict.allowed, true);
    assert.equal(verdict.action, "audit");
  }
});

test("action scans tracked references and requires explicit web reservations", t => {
  const cwd = mkdtempSync(join(tmpdir(), "guard-action-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const scan = (env = {}) => spawnSync(process.execPath, [resolve("scripts/check.mjs")],
    { cwd, encoding: "utf8", env: { ...process.env, ...env } });
  execFileSync("git", ["init", "-q"], { cwd });
  writeFileSync(join(cwd, "README.md"), "claude-3");
  writeFileSync(join(cwd, "app.ts"), 'const model = "gpt-5";');
  execFileSync("git", ["add", "."], { cwd });
  writeFileSync(join(cwd, "ignored.ts"), 'import "@anthropic-ai/sdk";');
  assert.equal(scan().status, 0);
  assert.equal(scan({ EXCLUDE_DOCS: "false" }).status, 1);
  const web = { CHECK_WEB_FILES: "true" };
  assert.equal(scan(web).status, 1);
  execFileSync(process.execPath, [cli, "init"], { cwd });
  assert.equal(scan(web).status, 0);
  writeFileSync(join(cwd, "robots.txt"), "User-agent: ClaudeBot\nDisallow: /");
  assert.equal(scan(web).status, 1);
  for (const line of ['import "@anthropic-ai/sdk";', 'const model = "claude-3";']) {
    writeFileSync(join(cwd, "app.ts"), line);
    const result = scan();
    assert.equal(result.status, 1);
    assert.match(result.stderr, /app.ts line 1/);
    assert.equal(scan({ ALLOWLIST: "*.ts" }).status, 0);
  }
});

test("audit proxies log a redacted decision on stderr", { timeout: 15000 }, async t => {
  const target = await listen(t, createServer((req, res) => {
    const ok = req.method === "POST" && req.url === "/endpoint" && req.headers["x-api-key"] === secret;
    req.resume();
    res.writeHead(ok ? 201 : 400).end();
  }));
  for (const command of ["proxy", "mcp-http"]) {
    const child = spawn(process.execPath, [cli, command, "--mode", "audit", "--target", target, "--port", "0"]);
    t.after(() => { child.kill(); });
    const log = once(child.stderr, "data");
    const [ready] = await once(child.stdout, "data");
    const base = ready.toString().match(/http:\/\/127\.0\.0\.1:\d+/)?.[0];
    assert.ok(base);
    checkAudit(await fetch(base + "/endpoint", {
      method: "POST", headers: { "x-api-key": secret, "content-type": "application/json" },
      body: command === "proxy" ? '{"model":"claude-3"}' : '{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
    }));
    const [message] = await log;
    assert.match(message.toString(), /WOULD BLOCK.*redacted/);
    assert.ok(!message.toString().includes(secret));
  }
});
