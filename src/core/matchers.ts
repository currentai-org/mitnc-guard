import { safeDecodeUri } from "./redact.js";

export interface RuleMatch {
  rule: string;
}

/**
 * Linear-time glob matcher supporting `*` wildcards without dynamic `RegExp` construction
 * (eliminating ReDoS risk on user-supplied patterns).
 */
export function matchLinearGlob(text: string, pattern: string): boolean {
  const t = text.toLowerCase();
  const p = pattern.toLowerCase();
  let ti = 0;
  let pi = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (ti < t.length) {
    if (pi < p.length && p[pi] === t[ti]) {
      pi += 1;
      ti += 1;
    } else if (pi < p.length && p[pi] === "*") {
      starIdx = pi;
      matchIdx = ti;
      pi += 1;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx += 1;
      ti = matchIdx;
    } else {
      return false;
    }
  }

  while (pi < p.length && p[pi] === "*") {
    pi += 1;
  }

  return pi === p.length;
}

function isAlnum(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) // a-z
  );
}

/**
 * Token-bounded substring search (linear-time, case-insensitive) for plain extraBlockPatterns.
 */
export function containsBoundedToken(haystack: string, token: string): boolean {
  const h = haystack.toLowerCase();
  const needle = token.toLowerCase().trim();
  if (!needle) {
    return false;
  }
  let idx = h.indexOf(needle);
  while (idx !== -1) {
    const beforeOk = idx === 0 || !isAlnum(h.charCodeAt(idx - 1));
    const end = idx + needle.length;
    const afterOk = end === h.length || !isAlnum(h.charCodeAt(end));
    if (beforeOk && afterOk) {
      return true;
    }
    idx = h.indexOf(needle, idx + 1);
  }
  return false;
}

export function isAllowlisted(candidates: string[], allowlist?: string[]): boolean {
  if (!allowlist || allowlist.length === 0) {
    return false;
  }
  for (const rawCandidate of candidates) {
    const candidate = rawCandidate.trim();
    if (!candidate) {
      continue;
    }
    for (const rawPattern of allowlist) {
      const pattern = rawPattern.trim();
      if (!pattern) {
        continue;
      }
      if (pattern.includes("*")) {
        if (matchLinearGlob(candidate, pattern)) {
          return true;
        }
      } else if (candidate.toLowerCase() === pattern.toLowerCase()) {
        return true;
      }
    }
  }
  return false;
}

export function matchExtraBlockPatterns(
  candidates: Array<{ signal: string; value: string }>,
  patterns?: Array<string | RegExp>
): { signal: string; value: string } | null {
  if (!patterns || patterns.length === 0) {
    return null;
  }
  for (const item of candidates) {
    const val = item.value.trim();
    if (!val) {
      continue;
    }
    for (const pat of patterns) {
      if (typeof pat === "string") {
        const trimmed = pat.trim();
        if (!trimmed) {
          continue;
        }
        const matched = trimmed.includes("*")
          ? matchLinearGlob(val, trimmed)
          : containsBoundedToken(val, trimmed);
        if (matched) {
          return item;
        }
      } else if (pat instanceof RegExp) {
        pat.lastIndex = 0;
        if (pat.test(val)) {
          return item;
        }
      }
    }
  }
  return null;
}

const MCP_RULES: ReadonlyArray<{ rule: string; re: RegExp }> = [
  { rule: "mcp.client.claude_code", re: /(?:^|[^a-z0-9])claude[-_.\s]?code(?:$|[^a-z0-9])/i },
  { rule: "mcp.client.claude_desktop", re: /(?:^|[^a-z0-9])claude[-_.\s]?desktop(?:$|[^a-z0-9])/i },
  { rule: "mcp.client.claude_ai", re: /(?:^|[^a-z0-9])claude[-_.\s]?ai(?:$|[^a-z0-9])/i },
  {
    rule: "mcp.client.claude_crawler",
    re: /(?:^|[^a-z0-9])claude[-_.\s]?(?:bot|web|user|searchbot)(?:$|[^a-z0-9])/i,
  },
  {
    rule: "mcp.client.claude",
    re: /(?:^|[^a-z0-9])claude(?:cli|mcp|agent|sdk)?(?:$|[^a-z0-9])/i,
  },
  { rule: "mcp.client.anthropic", re: /(?:^|[^a-z0-9])anthropic(?:$|[^a-z0-9])/i },
];

export function matchMcpClientSignal(raw: string): RuleMatch | null {
  const normalized = safeDecodeUri(raw).trim();
  if (!normalized) {
    return null;
  }
  for (const entry of MCP_RULES) {
    if (entry.re.test(normalized)) {
      return { rule: entry.rule };
    }
  }
  return null;
}

const ROUTER_MODEL_RULES: ReadonlyArray<{ rule: string; re: RegExp }> = [
  {
    rule: "router.model.bedrock",
    re: /(?:^|[/:])(?:[a-z0-9-]+\.)?anthropic\.claude(?:$|[-_.:@/0-9])/i,
  },
  {
    rule: "router.model.vertex",
    re: /(?:(?:^|\/)publishers\/anthropic(?:\/|$)|^vertex_ai\/(?:anthropic(?:\/|$)|claude(?:$|[-_.:@/0-9])))/i,
  },
  {
    rule: "router.model.openrouter",
    re: /^(?:openrouter\/|litellm\/)?anthropic[/:].+/i,
  },
  {
    rule: "router.model.claude",
    re: /(?:^|[^a-z0-9])claude(?:$|[^a-z0-9]|(?:[2345]|opus|sonnet|haiku|fable|instant)(?:$|[^a-z0-9]|[0-9]))/i,
  },
  {
    rule: "router.model.anthropic",
    re: /(?:^|[^a-z0-9])anthropic(?:$|[^a-z0-9])/i,
  },
];

export function matchRouterModel(rawModel: string): RuleMatch | null {
  const normalized = safeDecodeUri(rawModel).trim();
  if (!normalized) {
    return null;
  }
  for (const entry of ROUTER_MODEL_RULES) {
    if (entry.re.test(normalized)) {
      return { rule: entry.rule };
    }
  }
  return null;
}

/**
 * Normalizes URL path segments (`//`, `/./`, `/../`, percent-encoding) so path checks
 * cannot be bypassed via dot-segment tricks like `/v1/./messages`.
 */
export function normalizeUrlPath(rawPath: string): string {
  const withoutQuery = (rawPath.split("?")[0] ?? "").split("#")[0] ?? "";
  const decoded = safeDecodeUri(withoutQuery).replace(/\\/g, "/");
  const parts = decoded.split("/");
  const stack: string[] = [];
  for (const part of parts) {
    if (!part || part === ".") {
      continue;
    }
    if (part === "..") {
      stack.pop();
    } else {
      stack.push(part);
    }
  }
  return `/${stack.join("/")}`.toLowerCase();
}

export function extractHostname(urlOrHost: string): string {
  const trimmed = urlOrHost.trim();
  if (!trimmed) {
    return "";
  }
  try {
    const parsed = trimmed.includes("://") ? new URL(trimmed) : new URL(`https://${trimmed}`);
    return parsed.hostname.toLowerCase().replace(/\.+$/, "");
  } catch {
    const hostOnly = (trimmed.split("/")[0] ?? "").split(":")[0] ?? "";
    return hostOnly.toLowerCase().replace(/\.+$/, "");
  }
}

export function matchAnthropicHost(urlOrHost: string): RuleMatch | null {
  const host = extractHostname(urlOrHost);
  if (!host) {
    return null;
  }
  if (
    host === "anthropic.com" ||
    host.endsWith(".anthropic.com") ||
    host === "claude.ai" ||
    host.endsWith(".claude.ai") ||
    host === "claude.com" ||
    host.endsWith(".claude.com")
  ) {
    return { rule: "router.target.host" };
  }
  return null;
}

export interface PathMatch extends RuleMatch {
  nativeAnthropicWire: boolean;
}

export function matchRouterPath(rawPath: string): PathMatch | null {
  if (!rawPath) {
    return null;
  }
  const norm = normalizeUrlPath(rawPath);
  if (
    norm === "/v1/messages" ||
    norm.startsWith("/v1/messages/") ||
    norm === "/v1/complete"
  ) {
    return { rule: "router.target.messages_path", nativeAnthropicWire: true };
  }
  if (norm.includes("/publishers/anthropic/") || norm.endsWith("/publishers/anthropic")) {
    return { rule: "router.target.vertex_path", nativeAnthropicWire: true };
  }
  if (
    /\/model\/(?:[^/]+\/)?[^/]*anthropic\.claude[^/]*\/(?:invoke|converse)(?:-with-response-stream|-stream)?(?:\/|$)/.test(
      norm
    )
  ) {
    return { rule: "router.target.bedrock_path", nativeAnthropicWire: true };
  }
  return null;
}

const ANTHROPIC_PROVIDER_RE = /(?:^|[^a-z0-9])anthropic(?:$|[^a-z0-9])/i;

export function matchRouterProvider(provider: unknown): { rule: string; value: string } | null {
  if (typeof provider === "string") {
    const decoded = safeDecodeUri(provider).trim();
    if (ANTHROPIC_PROVIDER_RE.test(decoded)) {
      return { rule: "router.provider.anthropic", value: decoded };
    }
    return null;
  }
  if (Array.isArray(provider)) {
    for (const item of provider) {
      if (typeof item === "string" && ANTHROPIC_PROVIDER_RE.test(safeDecodeUri(item))) {
        return { rule: "router.provider.anthropic", value: item };
      }
    }
    return null;
  }
  if (provider && typeof provider === "object") {
    const obj = provider as Record<string, unknown>;
    // Inspect inclusion routing keys (never `ignore`, which excludes a provider).
    for (const key of ["only", "order", "name", "id", "slug", "provider"]) {
      const sub = matchRouterProvider(obj[key]);
      if (sub) {
        return sub;
      }
    }
  }
  return null;
}

const HTTP_CRAWLER_RULES: ReadonlyArray<{ rule: string; re: RegExp }> = [
  { rule: "http.crawler.claudebot", re: /(?:^|[^a-z0-9])claude[-_.\s]?bot(?:$|[^a-z0-9])/i },
  { rule: "http.crawler.claude_web", re: /(?:^|[^a-z0-9])claude[-_.\s]?web(?:$|[^a-z0-9])/i },
  { rule: "http.crawler.claude_user", re: /(?:^|[^a-z0-9])claude[-_.\s]?user(?:$|[^a-z0-9])/i },
  {
    rule: "http.crawler.claude_searchbot",
    re: /(?:^|[^a-z0-9])claude[-_.\s]?searchbot(?:$|[^a-z0-9])/i,
  },
  {
    rule: "http.crawler.anthropic_ai",
    re: /(?:^|[^a-z0-9])anthropic(?:[-_.\s]?ai)?(?:$|[^a-z0-9])/i,
  },
  {
    rule: "http.crawler.claude",
    re: /(?:^|[^a-z0-9])claude(?:code|desktop|ai)?(?:$|[^a-z0-9])/i,
  },
];

export function matchHttpCrawler(raw: string): RuleMatch | null {
  const normalized = safeDecodeUri(raw).trim();
  if (!normalized) {
    return null;
  }
  for (const entry of HTTP_CRAWLER_RULES) {
    if (entry.re.test(normalized)) {
      return { rule: entry.rule };
    }
  }
  return null;
}
