import type { HeaderMap, HeaderValue } from "./types.js";

const ANTHROPIC_KEY_GLOBAL_RE = /sk-ant-[A-Za-z0-9_-]*|\bsk-ant\b/gi;
const ANTHROPIC_KEY_DETECT_RE = /(?:^|[^A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]*/i;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]+/g;
const MAX_MATCHED_VALUE_LEN = 120;

export const REDACTED_ANTHROPIC_KEY = "sk-ant-***[redacted]";
export const REDACTED_GENERIC_SECRET = "***[redacted]";

/**
 * Returns true if the input string contains an Anthropic `sk-ant-*` API key token.
 */
export function containsAnthropicApiKey(value: string): boolean {
  return ANTHROPIC_KEY_DETECT_RE.test(value);
}

/**
 * Scrubs any `sk-ant-*` credentials, strips control/CRLF characters, and caps length
 * so secrets and oversized payloads never leak into error bodies, headers, or logs.
 */
export function redactSecrets(value: string): string {
  const scrubbed = value
    .replace(ANTHROPIC_KEY_GLOBAL_RE, REDACTED_ANTHROPIC_KEY)
    .replace(CONTROL_CHARS_RE, " ")
    .trim();
  if (scrubbed.length <= MAX_MATCHED_VALUE_LEN) {
    return scrubbed;
  }
  return `${scrubbed.slice(0, MAX_MATCHED_VALUE_LEN)}...`;
}

/**
 * Sanitizes a value for safe reflection in an HTTP header (prevents CRLF injection & secret leaks).
 */
export function sanitizeHeaderValue(value: string): string {
  return redactSecrets(value).replace(/[^\x20-\x7e]/g, "");
}

/**
 * Safely URL-decodes up to 2 passes (defeating `%61nthropic` or double-encoded paths)
 * without throwing `URIError` on malformed percent sequences.
 */
export function safeDecodeUri(input: string): string {
  let current = input;
  for (let i = 0; i < 2; i += 1) {
    if (!current.includes("%")) {
      break;
    }
    try {
      const next = decodeURIComponent(current);
      if (next === current) {
        break;
      }
      current = next;
    } catch {
      // Decode valid %XX triplets individually if a stray % exists elsewhere.
      current = current.replace(/%[0-9A-Fa-f]{2}/g, (seq) => {
        try {
          return decodeURIComponent(seq);
        } catch {
          return seq;
        }
      });
      break;
    }
  }
  return current;
}

/**
 * Normalizes Node IncomingHttpHeaders, Fetch Headers, or plain objects into a lowercase map
 * of string arrays so multi-valued headers cannot hide policy signals.
 */
export function normalizeHeaders(headers?: HeaderMap): Map<string, string[]> {
  const map = new Map<string, string[]>();
  if (!headers) {
    return map;
  }

  const pushValue = (rawKey: string, rawVal: HeaderValue): void => {
    if (rawVal === undefined) {
      return;
    }
    const key = rawKey.toLowerCase().trim();
    if (!key) {
      return;
    }
    const list = map.get(key) ?? [];
    if (Array.isArray(rawVal)) {
      for (const item of rawVal) {
        if (typeof item === "string") {
          list.push(item);
        }
      }
    } else if (typeof rawVal === "string") {
      list.push(rawVal);
    }
    if (list.length > 0) {
      map.set(key, list);
    }
  };

  if (Symbol.iterator in Object(headers) && typeof (headers as Iterable<[string, string]>)[Symbol.iterator] === "function") {
    for (const entry of headers as Iterable<[string, string]>) {
      if (Array.isArray(entry) && entry.length >= 2) {
        pushValue(String(entry[0]), String(entry[1]));
      }
    }
    return map;
  }

  for (const [k, v] of Object.entries(headers as Record<string, HeaderValue>)) {
    pushValue(k, v);
  }
  return map;
}

/**
 * Scans raw JSON text for duplicate top-level policy keys (`model`, `provider`) to prevent
 * parser-differential smuggling (e.g. `{"model":"claude-opus-5-5","model":"gpt-5"}`).
 * Handles escaped quotes and `\uXXXX` unicode escapes in keys.
 */
export function findDuplicatePolicyKeys(
  rawJson: string,
  watchedKeys: ReadonlySet<string> = new Set(["model", "models", "fallbacks", "provider"])
): string[] {
  const seen = new Set<string>();
  const duplicates = new Set<string>();

  let i = 0;
  const len = rawJson.length;
  // Skip leading BOM/whitespace
  while (i < len && (rawJson.charCodeAt(i) <= 32 || rawJson.charCodeAt(i) === 0xfeff)) {
    i += 1;
  }
  if (i >= len || rawJson[i] !== "{") {
    return [];
  }

  let depth = 0;
  let expectingKeyAtDepth1 = false;

  while (i < len) {
    const ch = rawJson[i];
    if (ch === "{") {
      depth += 1;
      if (depth === 1) {
        expectingKeyAtDepth1 = true;
      }
      i += 1;
      continue;
    }
    if (ch === "}") {
      if (depth === 1) {
        expectingKeyAtDepth1 = false;
      }
      depth -= 1;
      i += 1;
      continue;
    }
    if (ch === "[") {
      depth += 1;
      i += 1;
      continue;
    }
    if (ch === "]") {
      depth -= 1;
      i += 1;
      continue;
    }
    if (ch === "," && depth === 1) {
      expectingKeyAtDepth1 = true;
      i += 1;
      continue;
    }
    if (ch === '"') {
      const start = i;
      i += 1;
      while (i < len) {
        const c = rawJson[i];
        if (c === "\\") {
          i += 2;
          continue;
        }
        if (c === '"') {
          i += 1;
          break;
        }
        i += 1;
      }
      const token = rawJson.slice(start, i);
      if (depth === 1 && expectingKeyAtDepth1) {
        let j = i;
        while (j < len && rawJson.charCodeAt(j) <= 32) {
          j += 1;
        }
        if (rawJson[j] === ":") {
          expectingKeyAtDepth1 = false;
          try {
            const decodedKey = JSON.parse(token) as string;
            if (watchedKeys.has(decodedKey)) {
              if (seen.has(decodedKey)) {
                duplicates.add(decodedKey);
              } else {
                seen.add(decodedKey);
              }
            }
          } catch {
            // Invalid JSON token will fail JSON.parse separately.
          }
          i = j + 1;
          continue;
        }
      }
      continue;
    }
    i += 1;
  }

  return Array.from(duplicates);
}
