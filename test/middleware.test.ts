import assert from "node:assert/strict";
import { test } from "node:test";
import { buildSync } from "esbuild";
import middleware from "../middleware.js";
import { generateCloudflareWorkerSnippet } from "../src/http/snippets.js";

const site = "https://mitnc-guard.example";
const get = (path: string, ua: string, accept = "*/*") =>
  middleware(new Request(site + path, { headers: { "user-agent": ua, accept } }));

test("site middleware bundles for the Edge runtime without Node imports", () => {
  const bundle = buildSync({
    entryPoints: ["middleware.ts"], bundle: true, platform: "browser", write: false, metafile: true,
  });
  for (const input of Object.values(bundle.metafile.inputs)) {
    for (const dep of input.imports) assert.doesNotMatch(dep.path, /^node:/);
  }
});

test("site middleware answers Anthropic crawlers with the full 451 header set", async () => {
  const response = (await get("/", "ClaudeBot/1.0"))!;
  assert.equal(response.status, 451);
  assert.equal(response.headers.get("tdm-reservation"), "1");
  assert.match(response.headers.get("tdm-policy") ?? "", /LICENSE$/);
  assert.match(response.headers.get("link") ?? "", /rel="license"/);
  assert.equal(response.headers.get("x-mitnc-guard"), "blocked");
  assert.equal(response.headers.get("x-mitnc-license"), "MITNC-1.0");
  assert.equal(response.headers.get("x-mitnc-rule"), "http.crawler.claudebot");
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal((await response.json()).error.status, 451);
  const html = (await get("/", "ClaudeBot/1.0", "text/html"))!;
  assert.match(html.headers.get("content-type") ?? "", /text\/html/);
});

test("site middleware passes other clients and discovery files through", async () => {
  const allowed = (await get("/", "GPTBot/1.0"))!;
  assert.equal(allowed.headers.get("x-middleware-next"), "1");
  assert.equal(allowed.headers.get("x-mitnc-guard"), "allowed");
  for (const path of ["/robots.txt", "/.well-known/tdmrep.json", "/llms.txt", "/agents.md"]) {
    assert.equal(await get(path, "ClaudeBot/1.0"), undefined, path);
  }
});

test("the Worker snippet lets crawlers read the files init writes", () => {
  const snippet = generateCloudflareWorkerSnippet();
  for (const path of ["/robots.txt", "/.well-known/tdmrep.json", "/llms.txt", "/agents.md"]) {
    assert.ok(snippet.includes(`"${path}"`), path);
  }
});
