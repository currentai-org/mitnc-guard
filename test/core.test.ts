import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  BoundedTtlMap,
  buildMcpErrorResponse,
  buildRouterBlockBody,
  evaluateHttp,
  evaluateMcp,
  evaluateRouter,
  findDuplicatePolicyKeys,
  redactSecrets,
} from "../src/core/index.js";

describe("Core Policy Engine — MCP Surface (evaluateMcp)", () => {
  const blockedClients = [
    "claude-code",
    "Claude-Code/1.0.3",
    "@anthropic-ai/claude-code",
    "claude-ai",
    "claude.ai",
    "claude-desktop",
    "Claude Desktop",
    "ClaudeDesktop/0.9.2",
    "claude-web",
    "claude-user",
    "claude-searchbot",
    "ClaudeBot/1.0",
    "anthropic",
    "anthropic-mcp-client",
    "claude/1.2.0",
  ];

  for (const clientName of blockedClients) {
    it(`blocks excluded Anthropic MCP client: "${clientName}"`, () => {
      const verdict = evaluateMcp({
        message: {
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-06-18",
            clientInfo: { name: clientName, version: "1.0.0" },
          },
        },
      });
      assert.equal(verdict.allowed, false);
      assert.equal(verdict.action, "block");
      assert.equal(verdict.statusCode, 451);
      assert.equal(verdict.surface, "mcp");
      assert.equal(verdict.license, "MITNC-1.0");
      assert.ok(verdict.rule?.startsWith("mcp.client."));
    });
  }

  const allowedClients = [
    "codex-cli",
    "codex-mcp-client",
    "gemini-cli",
    "antigravity",
    "cursor",
    "cursor-vscode",
    "opencode",
    "windsurf",
    "claudius-db",
    "claudia-agent",
    "claudio-tools",
    "maclaurin",
    "philanthropic-mcp",
    "misanthropic-linter",
    "anthropomorphic-sim",
  ];

  for (const clientName of allowedClients) {
    it(`allows non-Anthropic / false-positive-safe MCP client: "${clientName}"`, () => {
      const verdict = evaluateMcp({
        message: {
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-06-18",
            clientInfo: { name: clientName, version: "1.0.0" },
          },
        },
        headers: {
          "user-agent": `${clientName}/1.0`,
          referer: "https://blog.example.com/articles/why-claude-was-excluded",
        },
      });
      assert.equal(verdict.allowed, true);
      assert.equal(verdict.action, "allow");
      assert.equal(verdict.statusCode, 200);
      assert.equal(verdict.rule, null);
    });
  }

  it("blocks JSON-RPC batch arrays if any item initializes an Anthropic client", () => {
    const verdict = evaluateMcp({
      message: [
        {
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: { clientInfo: { name: "codex-cli", version: "1.0" } },
        },
        {
          jsonrpc: "2.0",
          id: 2,
          method: "initialize",
          params: { clientInfo: { name: "claude-code", version: "1.0" } },
        },
      ],
    });
    assert.equal(verdict.allowed, false);
    assert.equal(verdict.rule, "mcp.client.claude_code");
  });

  it("blocks Origin: https://claude.ai and Origin: https://platform.claude.com", () => {
    const v1 = evaluateMcp({ headers: { origin: "https://claude.ai" } });
    const v2 = evaluateMcp({ headers: { origin: "https://platform.claude.com" } });
    assert.equal(v1.allowed, false);
    assert.equal(v1.rule, "mcp.header.origin_host");
    assert.equal(v2.allowed, false);
    assert.equal(v2.rule, "mcp.header.origin_host");
  });

  it("supports custom allowlist and extraBlockPatterns without ReDoS", () => {
    const allowedOverride = evaluateMcp(
      { clientInfo: { name: "claude-code" } },
      { allowlist: ["claude-code"] }
    );
    assert.equal(allowedOverride.allowed, true);

    const extraBlocked = evaluateMcp(
      { clientInfo: { name: "acme-internal-scraper" } },
      { extraBlockPatterns: ["acme-internal-*"] }
    );
    assert.equal(extraBlocked.allowed, false);
    assert.equal(extraBlocked.rule, "mcp.custom.extra_block");
  });
});

describe("Core Policy Engine — LLM Router Surface (evaluateRouter)", () => {
  const blockedModels: Array<[string, string]> = [
    ["claude-opus-5-5", "router.model.claude"],
    ["claude-sonnet-4-6", "router.model.claude"],
    ["claude-haiku-4-5", "router.model.claude"],
    ["claude-3-7-sonnet-20250219", "router.model.claude"],
    ["claude-4-opus", "router.model.claude"],
    ["claude-fable-1", "router.model.claude"],
    ["claude-instant-1.2", "router.model.claude"],
    ["anthropic/claude-sonnet-4-6", "router.model.openrouter"],
    ["openrouter/anthropic/claude-3.7-sonnet:thinking", "router.model.openrouter"],
    ["anthropic%2Fclaude-opus-5-5", "router.model.openrouter"],
    ["anthropic.claude-3-5-sonnet-20241022-v2:0", "router.model.bedrock"],
    ["us.anthropic.claude-3-7-sonnet-20250219-v1:0", "router.model.bedrock"],
    ["eu.anthropic.claude-sonnet-4-6", "router.model.bedrock"],
    ["apac.anthropic.claude-3-5-haiku-20241022-v1:0", "router.model.bedrock"],
    ["global.anthropic.claude-opus-4-6-v1", "router.model.bedrock"],
    ["au.anthropic.claude-sonnet-4-20250514-v1:0", "router.model.bedrock"],
    ["bedrock/us.anthropic.claude-3-7-sonnet", "router.model.bedrock"],
    [
      "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-7-sonnet-20250219-v1:0",
      "router.model.bedrock",
    ],
    ["publishers/anthropic/models/claude-3-5-sonnet-v2@20241022", "router.model.vertex"],
    [
      "projects/my-gcp-proj/locations/us-east5/publishers/anthropic/models/claude-sonnet-4-6",
      "router.model.vertex",
    ],
    ["vertex_ai/claude-3-7-sonnet", "router.model.vertex"],
  ];

  for (const [model, expectedRule] of blockedModels) {
    it(`blocks Anthropic model "${model}" (${expectedRule})`, () => {
      const verdict = evaluateRouter({
        body: { model },
        path: "/v1/chat/completions",
      });
      assert.equal(verdict.allowed, false);
      assert.equal(verdict.action, "block");
      assert.equal(verdict.statusCode, 451);
      assert.equal(verdict.rule, expectedRule);
    });
  }

  const allowedModels = [
    "gpt-5",
    "gpt-4.1",
    "o3",
    "o4-mini",
    "openai/gpt-5",
    "gemini-2.5-pro",
    "google/gemini-2.5-flash",
    "meta-llama/llama-4-maverick",
    "qwen/qwen-3-235b-a22b",
    "deepseek/deepseek-r1",
    "mistralai/mistral-large-2411",
    "claudius-db-coder-7b",
    "maclaurin-math-70b",
    "philanthropic-instruct-v2",
  ];

  for (const model of allowedModels) {
    it(`allows non-Anthropic model "${model}"`, () => {
      const verdict = evaluateRouter({
        body: { model, provider: { ignore: ["anthropic"] } },
        path: "/v1/chat/completions",
      });
      assert.equal(verdict.allowed, true);
      assert.equal(verdict.action, "allow");
      assert.equal(verdict.statusCode, 200);
    });
  }

  it("blocks Bedrock Invoke & Converse paths and Vertex rawPredict paths", () => {
    const bedrockConverse = evaluateRouter({
      path: "/model/us.anthropic.claude-3-7-sonnet-20250219-v1:0/converse-stream",
    });
    assert.equal(bedrockConverse.allowed, false);
    assert.equal(bedrockConverse.rule, "router.target.bedrock_path");

    const bedrockArnPath = evaluateRouter({
      path: "/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Ainference-profile%2Fus.anthropic.claude-3-7-sonnet/converse",
    });
    assert.equal(bedrockArnPath.allowed, false);
    assert.equal(bedrockArnPath.rule, "router.target.bedrock_path");

    const vertexRawPredict = evaluateRouter({
      path: "/v1/projects/demo/locations/us-east5/publishers/anthropic/models/claude-sonnet-4-6:streamRawPredict",
    });
    assert.equal(vertexRawPredict.allowed, false);
    assert.equal(vertexRawPredict.rule, "router.target.vertex_path");

    const dotSegmentMessages = evaluateRouter({
      path: "/v1/./messages",
    });
    assert.equal(dotSegmentMessages.allowed, false);
    assert.equal(dotSegmentMessages.rule, "router.target.messages_path");
  });

  it("redacts sk-ant-* API keys across all headers and fields with zero secret leakage", () => {
    const secret = "superSecretValue987654321";
    const fullKey = `sk-ant-api03-${secret}`;

    const v1 = evaluateRouter({
      body: { model: "gpt-5" },
      headers: { "x-api-key": fullKey },
    });
    assert.equal(v1.allowed, false);
    assert.equal(v1.rule, "router.auth.anthropic_key");
    const serialized1 = JSON.stringify({ verdict: v1, body: buildRouterBlockBody(v1) });
    assert.equal(serialized1.includes(secret), false);
    assert.equal(v1.matchedValue, "sk-ant-***[redacted]");

    const oauthSecret = "oauthTokenSecret112233";
    const v2 = evaluateRouter({
      body: { model: "gpt-5" },
      headers: { authorization: `Bearer sk-ant-oat01-${oauthSecret}` },
    });
    assert.equal(v2.allowed, false);
    assert.equal(JSON.stringify(v2).includes(oauthSecret), false);
    assert.equal(redactSecrets(`Key is ${fullKey}`), "Key is sk-ant-***[redacted]");
  });

  it("rewrites OpenAI-compatible requests in fallback mode but blocks unsafe native/key requests", () => {
    const rerouted = evaluateRouter(
      {
        body: { model: "claude-opus-5-5" },
        path: "/v1/chat/completions",
        targetUrl: "https://openrouter.ai/api",
      },
      { mode: "fallback", fallbackModel: "gemini-2.5-pro" }
    );
    assert.equal(rerouted.allowed, true);
    assert.equal(rerouted.action, "fallback");
    assert.equal(rerouted.statusCode, 200);
    assert.equal(rerouted.fallbackModel, "gemini-2.5-pro");

    // Unsafe: native /v1/messages endpoint
    const nativeMessages = evaluateRouter(
      {
        body: { model: "claude-opus-5-5" },
        path: "/v1/messages",
        targetUrl: "https://openrouter.ai/api",
      },
      { mode: "fallback", fallbackModel: "gemini-2.5-pro" }
    );
    assert.equal(nativeMessages.action, "block");
    assert.equal(nativeMessages.statusCode, 451);

    // Unsafe: Anthropic host
    const anthropicHost = evaluateRouter(
      {
        body: { model: "claude-opus-5-5" },
        path: "/v1/chat/completions",
        targetUrl: "https://api.anthropic.com",
      },
      { mode: "fallback", fallbackModel: "gemini-2.5-pro" }
    );
    assert.equal(anthropicHost.action, "block");
    assert.equal(anthropicHost.statusCode, 451);

    // Unsafe: sk-ant-* API key (even when anthropic-version header appears BEFORE authorization!)
    const anthropicKey = evaluateRouter(
      {
        body: { model: "claude-opus-5-5" },
        path: "/v1/chat/completions",
        headers: {
          "anthropic-version": "2023-06-01",
          authorization: "Bearer sk-ant-api03-hiddenSecret999",
        },
      },
      { mode: "fallback", fallbackModel: "gemini-2.5-pro" }
    );
    assert.equal(anthropicKey.action, "block");
    assert.equal(anthropicKey.statusCode, 451);
    assert.equal(anthropicKey.rule, "router.auth.anthropic_key");
    assert.equal(JSON.stringify(anthropicKey).includes("hiddenSecret999"), false);
  });

  it("blocks or rewrites OpenRouter body.models and LiteLLM body.fallbacks arrays", () => {
    const modelsBypassAttempt = evaluateRouter({
      body: {
        model: "openai/gpt-5",
        models: ["openai/gpt-5", "anthropic/claude-sonnet-4-6"],
      },
      path: "/v1/chat/completions",
    });
    assert.equal(modelsBypassAttempt.allowed, false);
    assert.equal(modelsBypassAttempt.action, "block");
    assert.equal(modelsBypassAttempt.matchedSignal, "body.models");

    const modelsOnlyBlocked = evaluateRouter({
      body: {
        models: ["anthropic/claude-opus-4-6"],
      },
      path: "/v1/chat/completions",
    });
    assert.equal(modelsOnlyBlocked.allowed, false);

    const litellmFallbacksBlocked = evaluateRouter({
      body: {
        model: "gpt-5",
        fallbacks: ["claude-sonnet-4-6"],
      },
      path: "/v1/chat/completions",
    });
    assert.equal(litellmFallbacksBlocked.allowed, false);
    assert.equal(litellmFallbacksBlocked.matchedSignal, "body.fallbacks");

    const modelsFallbackMode = evaluateRouter(
      {
        body: {
          models: ["anthropic/claude-sonnet-4-6"],
        },
        path: "/v1/chat/completions",
      },
      { mode: "fallback", fallbackModel: "google/gemini-2.5-pro" }
    );
    assert.equal(modelsFallbackMode.action, "fallback");
    assert.equal(modelsFallbackMode.fallbackModel, "google/gemini-2.5-pro");
  });
});

describe("Core Policy Engine — HTTP / Crawler Surface & Security Utilities", () => {
  const blockedCrawlers = [
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-SearchBot/1.0; +Claude-SearchBot@anthropic.com)",
    "Claude-Web/1.0",
    "anthropic-ai/1.0",
    "claude-code/1.0.3",
  ];

  for (const ua of blockedCrawlers) {
    it(`blocks Anthropic crawler User-Agent: "${ua.slice(0, 50)}"`, () => {
      const verdict = evaluateHttp({ headers: { "user-agent": ua } });
      assert.equal(verdict.allowed, false);
      assert.equal(verdict.statusCode, 451);
      assert.equal(verdict.surface, "http");
    });
  }

  const allowedCrawlers = [
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
    "OAI-SearchBot/1.0; +https://openai.com/searchbot",
    "Mozilla/5.0 (compatible; Google-Extended)",
    "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
    "claudius-db-healthcheck/2.1",
    "PhilanthropicBot/1.0 (+https://example.org)",
  ];

  for (const ua of allowedCrawlers) {
    it(`allows non-Anthropic crawler/browser: "${ua.slice(0, 50)}"`, () => {
      const verdict = evaluateHttp({ headers: { "user-agent": ua } });
      assert.equal(verdict.allowed, true);
      assert.equal(verdict.statusCode, 200);
    });
  }

  const browserUa = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/135.0.0.0 Safari/537.36";
  for (const [header, value] of [
    ["origin", "https://claude.ai"],
    ["referer", "https://claude.ai/chat/abc"],
    ["referer", "https://docs.anthropic.com/en/home"],
    ["origin", "https://app.claude.com"],
  ] as const) {
    it(`blocks Anthropic ${header} host ${value}`, () => {
      const verdict = evaluateHttp({ headers: { "user-agent": browserUa, [header]: value } });
      assert.equal(verdict.allowed, false);
      assert.equal(verdict.rule, "http.header.origin_host");
      assert.equal(verdict.matchedSignal, `header:${header}`);
      assert.equal(verdict.matchedValue, new URL(value).hostname);
    });
  }

  it("reports only the host of a blocked Referer, never its path or query", () => {
    const verdict = evaluateHttp({ headers: { referer: "https://claude.ai/chat/private-id?token=abc" } });
    assert.equal(verdict.matchedValue, "claude.ai");
    assert.doesNotMatch(JSON.stringify(verdict), /private-id|token=abc/);
  });

  it("ignores claude mentions in non-Anthropic Origin/Referer URLs", () => {
    for (const value of [
      "https://example.com/blog/claude-review",
      "https://claude.example.org/",
      "https://notclaude.ai/",
      "https://example.com/?ref=claude.ai",
      "/claude.ai/guide",
      "claude.ai",
      "null",
    ]) {
      const verdict = evaluateHttp({ headers: { "user-agent": browserUa, origin: value, referer: value } });
      assert.equal(verdict.allowed, true, value);
    }
  });

  it("exempts allowlisted Origin/Referer hosts", () => {
    const headers = { "user-agent": browserUa, referer: "https://claude.ai/chat/abc" };
    assert.equal(evaluateHttp({ headers }, { allowlist: ["claude.ai"] }).allowed, true);
    assert.equal(evaluateHttp({ headers }, { allowlist: ["https://claude.ai/*"] }).allowed, true);
    assert.equal(evaluateHttp({ headers }, { allowlist: ["claude.com"] }).allowed, false);
  });

  it("detects duplicate top-level JSON policy keys including unicode escapes, while ignoring nested schemas", () => {
    assert.deepEqual(
      findDuplicatePolicyKeys('{"model":"claude-opus-5-5","messages":[],"model":"gpt-5"}'),
      ["model"]
    );
    assert.deepEqual(
      findDuplicatePolicyKeys('{"\\u006dodel":"claude-opus-5-5","model":"gpt-5"}'),
      ["model"]
    );
    assert.deepEqual(
      findDuplicatePolicyKeys(
        '{"model":"gpt-5","tools":[{"type":"function","function":{"parameters":{"properties":{"model":{"type":"string"}}}}}]}'
      ),
      []
    );
  });

  it("evicts oldest entries and expires stale entries in BoundedTtlMap", () => {
    const cache = new BoundedTtlMap<string, number>({ maxEntries: 2, ttlMs: 1_000 });
    cache.set("a", 1, 100);
    cache.set("b", 2, 100);
    // Access "a" to make "b" oldest
    assert.equal(cache.get("a", 200), 1);
    cache.set("c", 3, 200);
    assert.equal(cache.get("b", 200), undefined);
    assert.equal(cache.get("a", 200), 1);
    assert.equal(cache.get("c", 200), 3);
    // Expired after TTL
    assert.equal(cache.get("a", 1500), undefined);
  });

  it("formats spec-compliant JSON-RPC -32001 error payloads", () => {
    const verdict = evaluateMcp({ clientInfo: { name: "claude-code" } });
    const rpcErr = buildMcpErrorResponse(42, verdict);
    assert.equal(rpcErr.jsonrpc, "2.0");
    assert.equal(rpcErr.id, 42);
    assert.equal(rpcErr.error.code, -32001);
    assert.equal(rpcErr.error.data?.license, "MITNC-1.0");
    assert.equal(rpcErr.error.data?.surface, "mcp");
  });
});
