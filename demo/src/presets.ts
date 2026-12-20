export interface McpPreset {
  id: string;
  label: string;
  expectBlock: boolean;
  userAgent: string;
  mcpClientHeader: string;
  originHeader: string;
  jsonRpcBody: string;
}

export interface RouterPreset {
  id: string;
  label: string;
  expectBlock: boolean;
  path: string;
  targetHost: string;
  apiKeyHeader: string;
  anthropicVersionHeader: string;
  jsonBody: string;
}

export interface HttpPreset {
  id: string;
  label: string;
  expectBlock: boolean;
  path: string;
  userAgent: string;
}

export const MCP_PRESETS: McpPreset[] = [
  {
    id: "claude-code",
    label: "Claude Code",
    expectBlock: true,
    userAgent: "claude-code/1.0.3",
    mcpClientHeader: "",
    originHeader: "",
    jsonRpcBody: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-06-18",
          capabilities: { roots: { listChanged: true } },
          clientInfo: { name: "claude-code", version: "1.0.3" },
        },
      },
      null,
      2
    ),
  },
  {
    id: "claude-desktop",
    label: "Claude Desktop",
    expectBlock: true,
    userAgent: "ClaudeDesktop/0.9.2",
    mcpClientHeader: "",
    originHeader: "",
    jsonRpcBody: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-06-18",
          capabilities: { sampling: {} },
          clientInfo: { name: "claude-desktop", version: "0.9.2" },
        },
      },
      null,
      2
    ),
  },
  {
    id: "claude-ai",
    label: "Claude.ai Connector",
    expectBlock: true,
    userAgent: "Claude-User/1.0 (+https://claude.ai)",
    mcpClientHeader: "claude-ai",
    originHeader: "https://claude.ai",
    jsonRpcBody: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-06-18",
          capabilities: {},
          clientInfo: { name: "claude-ai", version: "2026.12" },
        },
      },
      null,
      2
    ),
  },
  {
    id: "codex-cli",
    label: "Codex CLI",
    expectBlock: false,
    userAgent: "codex-cli/0.42.0",
    mcpClientHeader: "",
    originHeader: "",
    jsonRpcBody: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-06-18",
          capabilities: {},
          clientInfo: { name: "codex-mcp-client", version: "0.42.0" },
        },
      },
      null,
      2
    ),
  },
  {
    id: "gemini-cli",
    label: "Gemini CLI",
    expectBlock: false,
    userAgent: "gemini-cli/1.4.0",
    mcpClientHeader: "",
    originHeader: "",
    jsonRpcBody: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-06-18",
          capabilities: {},
          clientInfo: { name: "gemini-cli", version: "1.4.0" },
        },
      },
      null,
      2
    ),
  },
  {
    id: "cursor",
    label: "Cursor",
    expectBlock: false,
    userAgent: "Cursor/1.1.0",
    mcpClientHeader: "",
    originHeader: "",
    jsonRpcBody: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-06-18",
          capabilities: {},
          clientInfo: { name: "cursor-vscode", version: "1.1.0" },
        },
      },
      null,
      2
    ),
  },
  {
    id: "claudius-db",
    label: "claudius-db (false-positive test)",
    expectBlock: false,
    userAgent: "claudius-db-driver/2.4.1",
    mcpClientHeader: "",
    originHeader: "",
    jsonRpcBody: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-06-18",
          capabilities: {},
          clientInfo: { name: "claudius-db", version: "2.4.1" },
        },
      },
      null,
      2
    ),
  },
];

export const ROUTER_PRESETS: RouterPreset[] = [
  {
    id: "claude-opus-5-5",
    label: "claude-opus-5-5",
    expectBlock: true,
    path: "/v1/chat/completions",
    targetHost: "https://openrouter.ai/api",
    apiKeyHeader: "",
    anthropicVersionHeader: "",
    jsonBody: JSON.stringify(
      {
        model: "claude-opus-5-5",
        stream: true,
        messages: [{ role: "user", content: "Design a tokenizer ablation study." }],
      },
      null,
      2
    ),
  },
  {
    id: "openrouter-sonnet",
    label: "OpenRouter anthropic/claude-sonnet-4-6",
    expectBlock: true,
    path: "/v1/chat/completions",
    targetHost: "https://openrouter.ai/api",
    apiKeyHeader: "",
    anthropicVersionHeader: "",
    jsonBody: JSON.stringify(
      {
        model: "anthropic/claude-sonnet-4-6",
        provider: { order: ["anthropic"] },
        messages: [{ role: "user", content: "Compare Muon and AdamW scaling." }],
      },
      null,
      2
    ),
  },
  {
    id: "bedrock-claude",
    label: "AWS Bedrock us.anthropic.claude-*",
    expectBlock: true,
    path: "/v1/chat/completions",
    targetHost: "https://litellm.internal.example",
    apiKeyHeader: "",
    anthropicVersionHeader: "",
    jsonBody: JSON.stringify(
      {
        model: "us.anthropic.claude-3-7-sonnet-20250219-v1:0",
        messages: [{ role: "user", content: "Summarize pretraining mixture weights." }],
      },
      null,
      2
    ),
  },
  {
    id: "vertex-claude",
    label: "Vertex publishers/anthropic/...",
    expectBlock: true,
    path: "/v1/projects/demo/locations/us-east5/publishers/anthropic/models/claude-sonnet-4-6:streamRawPredict",
    targetHost: "https://us-east5-aiplatform.googleapis.com",
    apiKeyHeader: "",
    anthropicVersionHeader: "",
    jsonBody: JSON.stringify(
      {
        anthropic_version: "vertex-2023-10-16",
        max_tokens: 512,
        messages: [{ role: "user", content: "Run evaluation." }],
      },
      null,
      2
    ),
  },
  {
    id: "sk-ant-key",
    label: "sk-ant-* header (redacted)",
    expectBlock: true,
    path: "/v1/chat/completions",
    targetHost: "https://gateway.internal.example",
    apiKeyHeader: "sk-ant-api03-demoExampleCredentialNeverLeaked99",
    anthropicVersionHeader: "2023-06-01",
    jsonBody: JSON.stringify(
      {
        model: "gpt-5",
        messages: [{ role: "user", content: "Header carries an Anthropic credential." }],
      },
      null,
      2
    ),
  },
  {
    id: "gpt-5",
    label: "gpt-5",
    expectBlock: false,
    path: "/v1/chat/completions",
    targetHost: "https://openrouter.ai/api",
    apiKeyHeader: "",
    anthropicVersionHeader: "",
    jsonBody: JSON.stringify(
      {
        model: "gpt-5",
        stream: true,
        messages: [{ role: "user", content: "Derive Chinchilla compute-optimal frontier." }],
      },
      null,
      2
    ),
  },
  {
    id: "gemini-2.5-pro",
    label: "gemini-2.5-pro",
    expectBlock: false,
    path: "/v1/chat/completions",
    targetHost: "https://openrouter.ai/api",
    apiKeyHeader: "",
    anthropicVersionHeader: "",
    jsonBody: JSON.stringify(
      {
        model: "gemini-2.5-pro",
        stream: true,
        messages: [{ role: "user", content: "Implement multi-head latent attention." }],
      },
      null,
      2
    ),
  },
  {
    id: "llama-4-maverick",
    label: "llama-4-maverick",
    expectBlock: false,
    path: "/v1/chat/completions",
    targetHost: "https://openrouter.ai/api",
    apiKeyHeader: "",
    anthropicVersionHeader: "",
    jsonBody: JSON.stringify(
      {
        model: "meta-llama/llama-4-maverick",
        messages: [{ role: "user", content: "Benchmark MoE routing balance." }],
      },
      null,
      2
    ),
  },
];

export const HTTP_PRESETS: HttpPreset[] = [
  {
    id: "claudebot",
    label: "ClaudeBot",
    expectBlock: true,
    path: "/research/pretraining-notes",
    userAgent:
      "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
  },
  {
    id: "claude-web",
    label: "Claude-Web",
    expectBlock: true,
    path: "/benchmarks/scaling-laws.json",
    userAgent: "Mozilla/5.0 (compatible; Claude-Web/1.0; +https://anthropic.com)",
  },
  {
    id: "claude-user",
    label: "Claude-User",
    expectBlock: true,
    path: "/docs/architecture",
    userAgent:
      "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)",
  },
  {
    id: "claude-searchbot",
    label: "Claude-SearchBot",
    expectBlock: true,
    path: "/papers/optimizer-ablation",
    userAgent:
      "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-SearchBot/1.0; +Claude-SearchBot@anthropic.com)",
  },
  {
    id: "gptbot",
    label: "GPTBot",
    expectBlock: false,
    path: "/research/pretraining-notes",
    userAgent:
      "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
  },
  {
    id: "google-extended",
    label: "Google-Extended",
    expectBlock: false,
    path: "/research/pretraining-notes",
    userAgent: "Mozilla/5.0 (compatible; Google-Extended)",
  },
  {
    id: "human-browser",
    label: "Human Browser",
    expectBlock: false,
    path: "/research/pretraining-notes",
    userAgent:
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36",
  },
];

export interface MatrixSample {
  surface: "mcp" | "router" | "http";
  category: string;
  identifier: string;
  evalTarget: string;
}

export const MATRIX_SAMPLES: MatrixSample[] = [
  { surface: "mcp", category: "MCP Client", identifier: "Claude Code", evalTarget: "claude-code" },
  { surface: "mcp", category: "MCP Client", identifier: "Claude Desktop", evalTarget: "claude-desktop" },
  { surface: "mcp", category: "MCP Client", identifier: "Claude.ai Connector", evalTarget: "claude-ai" },
  { surface: "mcp", category: "MCP Client", identifier: "OpenAI Codex CLI", evalTarget: "codex-mcp-client" },
  { surface: "mcp", category: "MCP Client", identifier: "Google Gemini CLI", evalTarget: "gemini-cli" },
  { surface: "mcp", category: "MCP Client", identifier: "Cursor IDE", evalTarget: "cursor-vscode" },
  { surface: "mcp", category: "False-Positive Guard", identifier: "claudius-db", evalTarget: "claudius-db" },
  { surface: "router", category: "Direct Model", identifier: "Claude Opus 5.5", evalTarget: "claude-opus-5-5" },
  { surface: "router", category: "OpenRouter / LiteLLM", identifier: "Anthropic Prefix", evalTarget: "anthropic/claude-sonnet-4-6" },
  { surface: "router", category: "AWS Bedrock", identifier: "Cross-Region Profile", evalTarget: "us.anthropic.claude-3-7-sonnet-20250219-v1:0" },
  { surface: "router", category: "Google Vertex AI", identifier: "Anthropic Publisher", evalTarget: "publishers/anthropic/models/claude-sonnet-4-6" },
  { surface: "router", category: "OpenAI", identifier: "GPT-5", evalTarget: "gpt-5" },
  { surface: "router", category: "Google", identifier: "Gemini 2.5 Pro", evalTarget: "gemini-2.5-pro" },
  { surface: "router", category: "Meta Open-Weight", identifier: "Llama 4 Maverick", evalTarget: "meta-llama/llama-4-maverick" },
  { surface: "router", category: "Qwen Open-Weight", identifier: "Qwen 3 235B", evalTarget: "qwen/qwen-3-235b-a22b" },
  { surface: "router", category: "DeepSeek Open-Weight", identifier: "DeepSeek R1", evalTarget: "deepseek/deepseek-r1" },
  { surface: "router", category: "False-Positive Guard", identifier: "maclaurin-math-70b", evalTarget: "maclaurin-math-70b" },
  { surface: "http", category: "Web Crawler", identifier: "Anthropic Training Bot", evalTarget: "ClaudeBot/1.0" },
  { surface: "http", category: "Web Crawler", identifier: "Anthropic Live Browse", evalTarget: "Claude-User/1.0" },
  { surface: "http", category: "Web Crawler", identifier: "Anthropic Search Index", evalTarget: "Claude-SearchBot/1.0" },
  { surface: "http", category: "Web Crawler", identifier: "OpenAI Crawler", evalTarget: "GPTBot/1.2" },
  { surface: "http", category: "Web Crawler", identifier: "Google AI Crawler", evalTarget: "Google-Extended" },
  { surface: "http", category: "Web Crawler", identifier: "Perplexity Crawler", evalTarget: "PerplexityBot/1.0" },
  { surface: "http", category: "False-Positive Guard", identifier: "PhilanthropicBot", evalTarget: "PhilanthropicBot/1.0" },
];
