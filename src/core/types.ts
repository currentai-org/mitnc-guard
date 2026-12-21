export type GuardAction = "allow" | "block" | "fallback" | "audit";
export type GuardSurface = "mcp" | "router" | "http";
export type RouterMode = "block" | "fallback" | "audit";

export interface GuardVerdict {
  allowed: boolean;
  action: GuardAction;
  statusCode: 200 | 451;
  code: string;
  rule: string | null;
  surface: GuardSurface;
  matchedSignal: string | null;
  matchedValue: string | null;
  license: "MITNC-1.0";
  fallbackModel?: string;
  reason: string;
}

export type HeaderValue = string | string[] | undefined;
export type HeaderMap = Record<string, HeaderValue> | Iterable<[string, string]>;

export interface PolicyOptions<M extends RouterMode = "block" | "audit"> {
  mode?: M;
  /**
   * Case-insensitive allowlist values or `*`-wildcard patterns (e.g. "claude-allow-test" or "internal-*")
   * that explicitly bypass block rules for operator testing or exemptions.
   */
  allowlist?: string[];
  /**
   * Additional case-insensitive token/wildcard strings or RegExp patterns to block.
   */
  extraBlockPatterns?: Array<string | RegExp>;
}

export interface RouterPolicyOptions extends PolicyOptions<RouterMode> {
  /**
   * Enforcement action when an Anthropic/Claude target is detected.
   * - "audit": report matches and forward unchanged.
   * - "block" (default): reject with HTTP 451 Unavailable For Legal Reasons.
   * - "fallback": rewrite `model` to `fallbackModel` when targeting an OpenAI-compatible router endpoint.
   */
  mode?: RouterMode;
  /**
   * Non-Anthropic replacement model used when `mode === "fallback"` (e.g., "gemini-2.5-pro" or "gpt-5").
   */
  fallbackModel?: string;
}

export interface JsonRpcRequestObject {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown> | unknown[];
  [key: string]: unknown;
}

export type JsonRpcMessage = JsonRpcRequestObject | JsonRpcRequestObject[];

export interface JsonRpcErrorResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  error: {
    code: number;
    message: string;
    data?: Record<string, unknown>;
  };
}

export interface McpEvalInput {
  /** Parsed JSON-RPC message or batch array. */
  message?: unknown;
  /** Direct clientInfo override if already extracted. */
  clientInfo?: {
    name?: string;
    title?: string;
    version?: string;
    websiteUrl?: string;
  } | null;
  /** HTTP or transport metadata headers. */
  headers?: HeaderMap;
}

export interface RouterEvalInput {
  /** Parsed JSON body or model/provider fields. */
  body?: Record<string, unknown> | null;
  /** Explicit model string override. */
  model?: string | null;
  /** Explicit provider field (string or OpenRouter provider routing object). */
  provider?: unknown;
  /** Request path (e.g. "/v1/chat/completions", "/v1/messages"). */
  path?: string | null;
  /** Upstream target URL or host (e.g. "https://api.anthropic.com" or "openrouter.ai"). */
  targetUrl?: string | null;
  /** HTTP request headers. */
  headers?: HeaderMap;
  /** HTTP method (e.g. "POST"). */
  method?: string | null;
}

export interface HttpEvalInput {
  /** Explicit User-Agent string override. */
  userAgent?: string | null;
  /** HTTP request headers. */
  headers?: HeaderMap;
  /** Request path or URL. */
  path?: string | null;
}
