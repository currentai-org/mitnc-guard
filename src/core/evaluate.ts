import {
  isAllowlisted,
  matchAnthropicHost,
  matchExtraBlockPatterns,
  matchHttpCrawler,
  matchMcpClientSignal,
  matchRouterModel,
  matchRouterPath,
  matchRouterProvider,
  normalizeUrlPath,
} from "./matchers.js";
import {
  containsAnthropicApiKey,
  normalizeHeaders,
  REDACTED_ANTHROPIC_KEY,
  REDACTED_GENERIC_SECRET,
  redactSecrets,
  sanitizeHeaderValue,
} from "./redact.js";
import type {
  GuardSurface,
  GuardVerdict,
  HttpEvalInput,
  JsonRpcErrorResponse,
  McpEvalInput,
  PolicyOptions,
  RouterEvalInput,
  RouterPolicyOptions,
} from "./types.js";

export const MITNC_LICENSE_ID = "MITNC-1.0" as const;
export const MITNC_LICENSE_URL = "https://github.com/currentai-org/mitnc-guard/blob/main/LICENSE";
export const MCP_BLOCK_ERROR_CODE = -32001;
export const MCP_BLOCK_ERROR_MESSAGE =
  "Blocked by MITNC-1.0 guardrail: Anthropic/Claude clients are excluded";

function allowVerdict(surface: GuardSurface, reason: string): GuardVerdict {
  return {
    allowed: true,
    action: "allow",
    statusCode: 200,
    code: "allowed",
    rule: null,
    surface,
    matchedSignal: null,
    matchedValue: null,
    license: MITNC_LICENSE_ID,
    reason,
  };
}

function blockVerdict(
  surface: GuardSurface,
  rule: string,
  matchedSignal: string,
  rawMatchedValue: string,
  reason: string,
  forceSecretRedaction = false
): GuardVerdict {
  const matchedValue = forceSecretRedaction
    ? containsAnthropicApiKey(rawMatchedValue)
      ? REDACTED_ANTHROPIC_KEY
      : REDACTED_GENERIC_SECRET
    : redactSecrets(rawMatchedValue);

  return {
    allowed: false,
    action: "block",
    statusCode: 451,
    code: "anthropic_excluded",
    rule,
    surface,
    matchedSignal,
    matchedValue,
    license: MITNC_LICENSE_ID,
    reason,
  };
}

function checkAnthropicHeaderAndAuthSignals(
  headers: Map<string, string[]>,
  surface: GuardSurface
): {
  rule: string;
  signal: string;
  value: string;
  isSecretKey: boolean;
  isAnthropicHeader: boolean;
} | null {
  // Pass 1: Scan ALL headers for Anthropic API keys / credentials first so header order
  // (e.g. `anthropic-version` arriving before `authorization: Bearer sk-ant-...`) can
  // never downgrade a secret key block into a rewritable protocol-header hit.
  for (const [key, values] of headers.entries()) {
    if (key === "anthropic-api-key" || key === "x-anthropic-api-key") {
      return {
        rule: `${surface}.auth.anthropic_header_key`,
        signal: `header:${key}`,
        value: values[0] ?? REDACTED_GENERIC_SECRET,
        isSecretKey: true,
        isAnthropicHeader: true,
      };
    }

    for (const val of values) {
      if (containsAnthropicApiKey(val)) {
        return {
          rule: `${surface}.auth.anthropic_key`,
          signal: `header:${key}`,
          value: REDACTED_ANTHROPIC_KEY,
          isSecretKey: true,
          isAnthropicHeader: false,
        };
      }
    }
  }

  // Pass 2: Scan for Anthropic protocol headers (`anthropic-version`, `anthropic-beta`, etc.)
  for (const [key, values] of headers.entries()) {
    if (key.startsWith("anthropic-") || key.startsWith("x-anthropic-")) {
      return {
        rule: `${surface}.header.anthropic`,
        signal: `header:${key}`,
        value: `${key}: ${redactSecrets(values[0] ?? "")}`,
        isSecretKey: false,
        isAnthropicHeader: true,
      };
    }
  }
  return null;
}

interface ExtractedClientInfo {
  name?: string;
  title?: string;
  websiteUrl?: string;
}

function extractMcpClientInfos(input: McpEvalInput): ExtractedClientInfo[] {
  const results: ExtractedClientInfo[] = [];
  if (input.clientInfo) {
    results.push({
      name: typeof input.clientInfo.name === "string" ? input.clientInfo.name : undefined,
      title: typeof input.clientInfo.title === "string" ? input.clientInfo.title : undefined,
      websiteUrl:
        typeof input.clientInfo.websiteUrl === "string" ? input.clientInfo.websiteUrl : undefined,
    });
  }

  const messages = Array.isArray(input.message)
    ? input.message
    : input.message !== undefined && input.message !== null
      ? [input.message]
      : [];

  for (const item of messages) {
    if (!item || typeof item !== "object") {
      continue;
    }
    const msg = item as Record<string, unknown>;
    const params =
      msg.params && typeof msg.params === "object" && !Array.isArray(msg.params)
        ? (msg.params as Record<string, unknown>)
        : null;
    if (!params) {
      continue;
    }
    const ci =
      params.clientInfo && typeof params.clientInfo === "object" && !Array.isArray(params.clientInfo)
        ? (params.clientInfo as Record<string, unknown>)
        : null;
    if (ci) {
      results.push({
        name: typeof ci.name === "string" ? ci.name : undefined,
        title: typeof ci.title === "string" ? ci.title : undefined,
        websiteUrl: typeof ci.websiteUrl === "string" ? ci.websiteUrl : undefined,
      });
    }
    const meta =
      params._meta && typeof params._meta === "object" && !Array.isArray(params._meta)
        ? (params._meta as Record<string, unknown>)
        : null;
    if (meta && typeof meta.client === "string") {
      results.push({ name: meta.client });
    }
  }

  return results;
}

/**
 * Evaluates MCP JSON-RPC traffic (stdio or Streamable HTTP) against MITNC-1.0.
 */
export function evaluateMcp(input: McpEvalInput, options?: PolicyOptions): GuardVerdict {
  const headers = normalizeHeaders(input.headers);
  const clientInfos = extractMcpClientInfos(input);

  const candidates: Array<{ signal: string; value: string }> = [];
  for (const ci of clientInfos) {
    if (ci.name) {
      candidates.push({ signal: "clientInfo.name", value: ci.name });
    }
    if (ci.title) {
      candidates.push({ signal: "clientInfo.title", value: ci.title });
    }
    if (ci.websiteUrl) {
      candidates.push({ signal: "clientInfo.websiteUrl", value: ci.websiteUrl });
    }
  }

  for (const headerName of ["x-mcp-client", "x-client-name", "user-agent"]) {
    const vals = headers.get(headerName);
    if (vals) {
      for (const v of vals) {
        candidates.push({ signal: `header:${headerName}`, value: v });
      }
    }
  }

  const originHostCandidates: Array<{ signal: string; value: string }> = [];
  for (const headerName of ["origin", "referer"]) {
    const vals = headers.get(headerName);
    if (vals) {
      for (const v of vals) {
        originHostCandidates.push({ signal: `header:${headerName}`, value: v });
      }
    }
  }

  if (
    isAllowlisted(
      candidates.map((c) => c.value),
      options?.allowlist
    )
  ) {
    return allowVerdict("mcp", "Explicitly permitted by operator allowlist.");
  }

  // 1. Check API keys and `anthropic-*` headers
  const headerHit = checkAnthropicHeaderAndAuthSignals(headers, "mcp");
  if (headerHit) {
    return blockVerdict(
      "mcp",
      headerHit.rule,
      headerHit.signal,
      headerHit.value,
      "Anthropic credentials and protocol headers are excluded under MITNC-1.0.",
      headerHit.isSecretKey
    );
  }

  // 2. Check Origin / Referer hostnames (e.g. https://claude.ai) without false-positiving on arbitrary URL paths
  for (const item of originHostCandidates) {
    if (matchAnthropicHost(item.value)) {
      return blockVerdict(
        "mcp",
        "mcp.header.origin_host",
        item.signal,
        item.value,
        `Anthropic web origin (${redactSecrets(item.value)}) is excluded under MITNC-1.0.`
      );
    }
  }

  // 3. Check MCP clientInfo and HTTP client headers
  for (const item of candidates) {
    const match = matchMcpClientSignal(item.value);
    if (match) {
      return blockVerdict(
        "mcp",
        match.rule,
        item.signal,
        item.value,
        `Anthropic/Claude MCP client (${redactSecrets(item.value)}) is excluded under MITNC-1.0.`
      );
    }
  }

  // 3. Check custom extraBlockPatterns
  const extraHit = matchExtraBlockPatterns(candidates, options?.extraBlockPatterns);
  if (extraHit) {
    return blockVerdict(
      "mcp",
      "mcp.custom.extra_block",
      extraHit.signal,
      extraHit.value,
      `MCP client (${redactSecrets(extraHit.value)}) matched custom block policy.`
    );
  }

  return allowVerdict("mcp", "Non-Anthropic MCP client permitted under MITNC-1.0.");
}

function isOpenAiCompatibleFallbackPath(rawPath?: string | null): boolean {
  if (!rawPath) {
    return true;
  }
  const norm = normalizeUrlPath(rawPath);
  if (norm === "/") {
    return true;
  }
  // Native Anthropic, Vertex publisher, and Bedrock model-in-URL endpoints cannot be safely rewritten by changing `body.model` alone.
  if (matchRouterPath(rawPath)?.nativeAnthropicWire) {
    return false;
  }
  return true;
}

function extractRouterListModels(
  body?: Record<string, unknown> | null
): Array<{ signal: string; value: string }> {
  if (!body) {
    return [];
  }
  const items: Array<{ signal: string; value: string }> = [];

  if (Array.isArray(body.models)) {
    for (const entry of body.models) {
      if (typeof entry === "string" && entry.trim()) {
        items.push({ signal: "body.models", value: entry });
      }
    }
  }

  if (Array.isArray(body.fallbacks)) {
    for (const entry of body.fallbacks) {
      if (typeof entry === "string" && entry.trim()) {
        items.push({ signal: "body.fallbacks", value: entry });
      } else if (entry && typeof entry === "object" && !Array.isArray(entry)) {
        const obj = entry as Record<string, unknown>;
        if (typeof obj.model === "string" && obj.model.trim()) {
          items.push({ signal: "body.fallbacks", value: obj.model });
        } else {
          for (const k of Object.keys(obj)) {
            items.push({ signal: "body.fallbacks", value: k });
          }
        }
      }
    }
  }

  return items;
}

/**
 * Evaluates LLM Router / Gateway requests against MITNC-1.0 in either `block` (451)
 * or `fallback` (safe model rewrite) mode.
 */
export function evaluateRouter(
  input: RouterEvalInput,
  options?: RouterPolicyOptions
): GuardVerdict {
  const mode = options?.mode ?? "block";
  const headers = normalizeHeaders(input.headers);

  const rawModel =
    typeof input.model === "string"
      ? input.model
      : input.body && typeof input.body.model === "string"
        ? input.body.model
        : null;

  const listModels = extractRouterListModels(input.body);
  const hasRewritableModelPayload = Boolean(rawModel) || listModels.length > 0;

  const rawProvider =
    input.provider !== undefined
      ? input.provider
      : input.body && "provider" in input.body
        ? input.body.provider
        : undefined;

  const allowCandidates: string[] = [];
  if (rawModel) {
    allowCandidates.push(rawModel);
  }
  for (const lm of listModels) {
    allowCandidates.push(lm.value);
  }
  if (typeof rawProvider === "string") {
    allowCandidates.push(rawProvider);
  }

  const allModelsAllowlisted =
    allowCandidates.length > 0 &&
    (rawModel ? isAllowlisted([rawModel], options?.allowlist) : true) &&
    listModels.every((lm) => isAllowlisted([lm.value], options?.allowlist)) &&
    (typeof rawProvider === "string"
      ? isAllowlisted([rawProvider], options?.allowlist)
      : true);

  if (allModelsAllowlisted && (options?.allowlist?.length ?? 0) > 0) {
    return allowVerdict("router", "Explicitly permitted by operator allowlist.");
  }

  // Validate fallbackModel if fallback mode is active (never allow fallback to another Anthropic model!).
  const configuredFallback = options?.fallbackModel?.trim() || undefined;
  const fallbackIsSafeModel =
    configuredFallback !== undefined &&
    matchRouterModel(configuredFallback) === null &&
    !containsAnthropicApiKey(configuredFallback);

  // 1. Target host check (`api.anthropic.com`, `*.anthropic.com`) — NEVER safe to fallback across Anthropic's own host!
  const hostCandidates: Array<{ signal: string; value: string }> = [];
  if (input.targetUrl) {
    hostCandidates.push({ signal: "targetUrl", value: input.targetUrl });
  }
  const hostHeader = headers.get("host")?.[0] ?? headers.get(":authority")?.[0];
  if (hostHeader) {
    hostCandidates.push({ signal: "header:host", value: hostHeader });
  }
  for (const hc of hostCandidates) {
    const hostMatch = matchAnthropicHost(hc.value);
    if (hostMatch) {
      return blockVerdict(
        "router",
        hostMatch.rule,
        hc.signal,
        hc.value,
        mode === "fallback"
          ? "Cannot auto-fallback when upstream host is Anthropic's own endpoint; blocked with HTTP 451 under MITNC-1.0."
          : "Traffic targeting Anthropic endpoints is excluded under MITNC-1.0."
      );
    }
  }

  // 2. Auth & header checks (`sk-ant-*` keys ALWAYS redact & ALWAYS block even in fallback mode)
  const headerHit = checkAnthropicHeaderAndAuthSignals(headers, "router");
  if (headerHit && headerHit.isSecretKey) {
    return blockVerdict(
      "router",
      headerHit.rule,
      headerHit.signal,
      headerHit.value,
      mode === "fallback"
        ? "Cannot auto-fallback requests authenticating with an Anthropic API key; blocked with HTTP 451 under MITNC-1.0."
        : "Anthropic API credentials are excluded under MITNC-1.0.",
      true
    );
  }

  // 3. URL Path checks (`/v1/messages`, `/publishers/anthropic/...`, Bedrock `/model/anthropic.claude.../invoke`)
  const pathMatch = input.path ? matchRouterPath(input.path) : null;
  if (pathMatch) {
    return blockVerdict(
      "router",
      pathMatch.rule,
      "path",
      input.path ?? "",
      mode === "fallback"
        ? `Anthropic-native endpoint (${redactSecrets(input.path ?? "")}) uses provider-specific wire format and cannot safely cross providers; blocked with HTTP 451 under MITNC-1.0.`
        : `Anthropic endpoint path (${redactSecrets(input.path ?? "")}) is excluded under MITNC-1.0.`
    );
  }

  // Helper to decide block vs fallback for OpenAI-compatible router requests
  const resolveBlockOrFallback = (
    rule: string,
    signal: string,
    matchedVal: string,
    blockReason: string
  ): GuardVerdict => {
    if (mode === "fallback") {
      if (!configuredFallback) {
        return blockVerdict(
          "router",
          rule,
          signal,
          matchedVal,
          "Fallback mode enabled without a configured fallbackModel; blocked with HTTP 451 under MITNC-1.0."
        );
      }
      if (!fallbackIsSafeModel) {
        return blockVerdict(
          "router",
          rule,
          signal,
          matchedVal,
          "Configured fallbackModel also resolves to an excluded Anthropic model; blocked with HTTP 451 under MITNC-1.0."
        );
      }
      if (!hasRewritableModelPayload || !isOpenAiCompatibleFallbackPath(input.path)) {
        return blockVerdict(
          "router",
          rule,
          signal,
          matchedVal,
          "Request does not carry a rewritable OpenAI-compatible JSON model payload; blocked with HTTP 451 under MITNC-1.0."
        );
      }
      return {
        allowed: true,
        action: "fallback",
        statusCode: 200,
        code: "anthropic_rerouted",
        rule,
        surface: "router",
        matchedSignal: signal,
        matchedValue: redactSecrets(matchedVal),
        license: MITNC_LICENSE_ID,
        fallbackModel: configuredFallback,
        reason: `Excluded Anthropic target (${redactSecrets(matchedVal)}) rerouted to ${configuredFallback} under MITNC-1.0.`,
      };
    }

    return blockVerdict("router", rule, signal, matchedVal, blockReason);
  };

  // 4. Model field check (primary `model` plus OpenRouter `models` & LiteLLM `fallbacks` arrays)
  if (rawModel) {
    if (containsAnthropicApiKey(rawModel)) {
      return blockVerdict(
        "router",
        "router.auth.anthropic_key",
        "body.model",
        REDACTED_ANTHROPIC_KEY,
        "Anthropic API credentials are excluded under MITNC-1.0.",
        true
      );
    }
    if (!isAllowlisted([rawModel], options?.allowlist)) {
      const modelMatch = matchRouterModel(rawModel);
      if (modelMatch) {
        return resolveBlockOrFallback(
          modelMatch.rule,
          "body.model",
          rawModel,
          `Anthropic/Claude model (${redactSecrets(rawModel)}) is excluded under MITNC-1.0.`
        );
      }
    }
  }

  for (const item of listModels) {
    if (containsAnthropicApiKey(item.value)) {
      return blockVerdict(
        "router",
        "router.auth.anthropic_key",
        item.signal,
        REDACTED_ANTHROPIC_KEY,
        "Anthropic API credentials are excluded under MITNC-1.0.",
        true
      );
    }
    if (!isAllowlisted([item.value], options?.allowlist)) {
      const listMatch = matchRouterModel(item.value);
      if (listMatch) {
        return resolveBlockOrFallback(
          listMatch.rule,
          item.signal,
          item.value,
          `Anthropic/Claude model (${redactSecrets(item.value)}) in ${item.signal} is excluded under MITNC-1.0.`
        );
      }
    }
  }

  // 5. Provider field check
  const providerMatch = matchRouterProvider(rawProvider);
  if (providerMatch) {
    return resolveBlockOrFallback(
      providerMatch.rule,
      "body.provider",
      providerMatch.value,
      `Anthropic provider routing (${redactSecrets(providerMatch.value)}) is excluded under MITNC-1.0.`
    );
  }

  // 6. Non-key Anthropic protocol headers (e.g. `anthropic-version`, `anthropic-beta`)
  if (headerHit) {
    return resolveBlockOrFallback(
      headerHit.rule,
      headerHit.signal,
      headerHit.value,
      "Anthropic protocol headers are excluded under MITNC-1.0."
    );
  }

  // 7. Custom extraBlockPatterns
  const extraCandidates: Array<{ signal: string; value: string }> = [];
  if (rawModel) {
    extraCandidates.push({ signal: "body.model", value: rawModel });
  }
  for (const lm of listModels) {
    extraCandidates.push(lm);
  }
  if (typeof rawProvider === "string") {
    extraCandidates.push({ signal: "body.provider", value: rawProvider });
  }
  if (input.path) {
    extraCandidates.push({ signal: "path", value: input.path });
  }
  const extraHit = matchExtraBlockPatterns(extraCandidates, options?.extraBlockPatterns);
  if (extraHit) {
    return resolveBlockOrFallback(
      "router.custom.extra_block",
      extraHit.signal,
      extraHit.value,
      `Request (${redactSecrets(extraHit.value)}) matched custom block policy.`
    );
  }

  return allowVerdict("router", "Non-Anthropic model/provider permitted under MITNC-1.0.");
}

/**
 * Evaluates HTTP / Web crawler traffic against MITNC-1.0.
 */
export function evaluateHttp(input: HttpEvalInput, options?: PolicyOptions): GuardVerdict {
  const headers = normalizeHeaders(input.headers);
  const candidates: Array<{ signal: string; value: string }> = [];

  if (typeof input.userAgent === "string" && input.userAgent.trim()) {
    candidates.push({ signal: "userAgent", value: input.userAgent });
  }
  for (const headerName of ["user-agent", "from", "x-crawler", "sec-agent"]) {
    const vals = headers.get(headerName);
    if (vals) {
      for (const v of vals) {
        candidates.push({ signal: `header:${headerName}`, value: v });
      }
    }
  }

  if (
    isAllowlisted(
      candidates.map((c) => c.value),
      options?.allowlist
    )
  ) {
    return allowVerdict("http", "Explicitly permitted by operator allowlist.");
  }

  const headerHit = checkAnthropicHeaderAndAuthSignals(headers, "http");
  if (headerHit) {
    return blockVerdict(
      "http",
      headerHit.rule,
      headerHit.signal,
      headerHit.value,
      "Anthropic credentials and protocol headers are excluded under MITNC-1.0.",
      headerHit.isSecretKey
    );
  }

  for (const item of candidates) {
    const match = matchHttpCrawler(item.value);
    if (match) {
      return blockVerdict(
        "http",
        match.rule,
        item.signal,
        item.value,
        `Anthropic crawler/agent (${redactSecrets(item.value)}) is excluded from accessing or mining this resource under MITNC-1.0.`
      );
    }
  }

  const extraHit = matchExtraBlockPatterns(candidates, options?.extraBlockPatterns);
  if (extraHit) {
    return blockVerdict(
      "http",
      "http.custom.extra_block",
      extraHit.signal,
      extraHit.value,
      `HTTP client (${redactSecrets(extraHit.value)}) matched custom block policy.`
    );
  }

  return allowVerdict("http", "Non-Anthropic client/crawler permitted under MITNC-1.0.");
}

/**
 * Formats a spec-compliant JSON-RPC 2.0 error payload (`code: -32001`) for blocked MCP requests.
 */
export function buildMcpErrorResponse(
  id: string | number | null,
  verdict: GuardVerdict
): JsonRpcErrorResponse {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code: MCP_BLOCK_ERROR_CODE,
      message: MCP_BLOCK_ERROR_MESSAGE,
      data: {
        license: MITNC_LICENSE_ID,
        rule: verdict.rule,
        surface: "mcp",
        client: verdict.matchedValue,
      },
    },
  };
}

/**
 * Formats an OpenAI-compatible HTTP 451 error JSON payload for blocked LLM Router requests.
 */
export function buildRouterBlockBody(verdict: GuardVerdict): {
  error: {
    message: string;
    type: "mitnc_policy_block";
    code: string;
    license: "MITNC-1.0";
    rule: string | null;
    matchedSignal: string | null;
    matchedValue: string | null;
  };
} {
  return {
    error: {
      message: verdict.reason,
      type: "mitnc_policy_block",
      code: verdict.code,
      license: MITNC_LICENSE_ID,
      rule: verdict.rule,
      matchedSignal: verdict.matchedSignal,
      matchedValue: verdict.matchedValue,
    },
  };
}

/**
 * Formats a structured HTTP 451 JSON response body for blocked Web/Crawler requests.
 */
export function buildHttpBlockBody(verdict: GuardVerdict): {
  error: {
    status: 451;
    title: "Unavailable For Legal Reasons";
    license: "MITNC-1.0";
    licenseUrl: string;
    rule: string | null;
    matchedSignal: string | null;
    matchedValue: string | null;
    message: string;
  };
} {
  return {
    error: {
      status: 451,
      title: "Unavailable For Legal Reasons",
      license: MITNC_LICENSE_ID,
      licenseUrl: MITNC_LICENSE_URL,
      rule: verdict.rule,
      matchedSignal: verdict.matchedSignal,
      matchedValue: verdict.matchedValue,
      message: verdict.reason,
    },
  };
}

/**
 * Builds standard `X-MITNC-*` HTTP diagnostic headers for responses.
 */
export function buildGuardHeaders(
  verdict: GuardVerdict,
  extra?: { originalModel?: string }
): Record<string, string> {
  const headers: Record<string, string> = {
    "X-MITNC-License": MITNC_LICENSE_ID,
  };

  if (verdict.action === "block") {
    headers["X-MITNC-Guard"] = "blocked";
    if (verdict.rule) {
      headers["X-MITNC-Rule"] = sanitizeHeaderValue(verdict.rule);
    }
  } else if (verdict.action === "fallback") {
    headers["X-MITNC-Guard"] = "rerouted";
    if (verdict.rule) {
      headers["X-MITNC-Rule"] = sanitizeHeaderValue(verdict.rule);
    }
    if (extra?.originalModel) {
      headers["X-MITNC-Original-Model"] = sanitizeHeaderValue(extra.originalModel);
    }
    if (verdict.fallbackModel) {
      headers["X-MITNC-Fallback-Model"] = sanitizeHeaderValue(verdict.fallbackModel);
    }
  } else {
    headers["X-MITNC-Guard"] = "allowed";
  }

  return headers;
}
