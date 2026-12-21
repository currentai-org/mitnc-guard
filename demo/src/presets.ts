import type { RouterMode } from "../../src/core/index.js";

export type Surface = "mcp" | "router" | "http";

/** One editable request. Each surface reads only the fields it needs. */
export interface RequestDraft {
  /** MCP JSON-RPC message or router JSON body. */
  body: string;
  userAgent: string;
  /** MCP `Origin` or website `Referer` header. */
  origin: string;
  path: string;
  target: string;
  apiKey: string;
  mode: RouterMode;
  fallbackModel: string;
}

export interface Scenario {
  id: string;
  name: string;
  who: string;
  request: RequestDraft;
}

export interface SurfaceInfo {
  id: Surface;
  label: string;
  blurb: string;
}

export const SURFACES: SurfaceInfo[] = [
  { id: "mcp", label: "MCP server", blurb: "An AI client connects to your MCP tools." },
  { id: "router", label: "LLM router", blurb: "An app asks your gateway for a model." },
  { id: "http", label: "Website", blurb: "A crawler or visitor requests a page." },
];

const blank: RequestDraft = {
  body: "",
  userAgent: "",
  origin: "",
  path: "/",
  target: "",
  apiKey: "",
  mode: "block",
  fallbackModel: "",
};

const json = (value: unknown) => JSON.stringify(value, null, 2);

const mcp = (id: string, name: string, who: string, client: string, extra: Partial<RequestDraft> = {}): Scenario => ({
  id,
  name,
  who,
  request: {
    ...blank,
    path: "/mcp",
    body: json({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: client, version: "1.0.0" } },
    }),
    ...extra,
  },
});

const router = (id: string, name: string, who: string, model: string, extra: Partial<RequestDraft> = {}): Scenario => ({
  id,
  name,
  who,
  request: {
    ...blank,
    path: "/v1/chat/completions",
    target: "https://openrouter.ai/api",
    fallbackModel: "google/gemini-2.5-pro",
    body: json({ model, messages: [{ role: "user", content: "Summarize this paper." }] }),
    ...extra,
  },
});

const web = (id: string, name: string, who: string, userAgent: string, origin = ""): Scenario => ({
  id,
  name,
  who,
  request: { ...blank, path: "/docs/getting-started", userAgent, origin },
});

export const SCENARIOS: Record<Surface, Scenario[]> = {
  mcp: [
    mcp("claude-code", "Claude Code", "Anthropic", "claude-code", { userAgent: "claude-code/2.1.0" }),
    mcp("claude-ai", "Claude.ai connector", "Anthropic", "claude-ai", { origin: "https://claude.ai" }),
    mcp("codex", "Codex CLI", "OpenAI", "codex-mcp-client", { userAgent: "codex-cli/0.42.0" }),
    mcp("cursor", "Cursor", "Anysphere", "cursor-vscode", { userAgent: "Cursor/1.1.0" }),
    mcp("gemini-cli", "Gemini CLI", "Google", "gemini-cli", { userAgent: "gemini-cli/1.4.0" }),
    mcp("claudius", "claudius-db", "Lookalike name", "claudius-db"),
  ],
  router: [
    router("opus", "Claude Opus", "Anthropic", "claude-opus-5-5"),
    router("reroute", "Claude → Gemini", "Reroute mode", "anthropic/claude-sonnet-4-6", { mode: "fallback" }),
    router("bedrock", "Claude on Bedrock", "Anthropic via AWS", "us.anthropic.claude-sonnet-4-6-v1:0", {
      target: "https://litellm.internal.example",
    }),
    router("key", "Anthropic API key", "Secret in a header", "gpt-5", {
      apiKey: "sk-ant-api03-demoExampleCredentialNeverLeaked99",
    }),
    router("gpt-5", "GPT-5", "OpenAI", "gpt-5"),
    router("llama", "Llama 4 Maverick", "Meta, open weights", "meta-llama/llama-4-maverick"),
  ],
  http: [
    web("claudebot", "ClaudeBot", "Anthropic crawler",
      "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"),
    web("claude-user", "Claude-User", "Claude browsing for a user",
      "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)"),
    web("from-claude", "Request from claude.ai", "Referer header",
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36",
      "https://claude.ai/"),
    web("gptbot", "GPTBot", "OpenAI crawler",
      "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)"),
    web("googlebot", "Googlebot", "Google search",
      "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"),
    web("browser", "A person in Chrome", "Regular visitor",
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36"),
  ],
};
