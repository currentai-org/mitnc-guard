import { findDuplicatePolicyKeys } from "../core/redact.js";

// Preserve the configured authority. Join on the longest whole-segment overlap.
export function resolveTargetUrl(target: string, incoming = "/"): URL {
  const url = new URL(target);
  const [path, ...query] = incoming.split("?");
  if (query.length) url.search = query.join("?");
  const suffix = (path ?? "").replace(/^\/+/, "");
  if (!suffix) return url;
  const base = url.pathname.replace(/\/+$/, "");
  let overlap = base.slice(1);
  while (overlap && suffix !== overlap && !suffix.startsWith(overlap + "/")) {
    const slash = overlap.indexOf("/");
    overlap = slash < 0 ? "" : overlap.slice(slash + 1);
  }
  url.pathname = base + (overlap ? suffix.slice(overlap.length) : "/" + suffix);
  return url;
}

export class BodyError extends Error {
  constructor(readonly status: number, message: string, readonly code = "invalid_json") {
    super(message);
  }
}

export function checkEncoding(encoding?: string | null): void {
  if (encoding && encoding.toLowerCase() !== "identity") {
    throw new BodyError(415, "Expected uncompressed JSON.", "unsupported_encoding");
  }
}

export function checkSize(size: number, limit: number): void {
  if (size > limit) throw new BodyError(413, "Payload too large.", "payload_too_large");
}

export function parseBody(text: string, mcp: boolean) {
  const value = JSON.parse(text);
  if (!value || typeof value !== "object" || (!mcp && Array.isArray(value))) {
    throw new BodyError(400, "Expected a JSON object.");
  }
  if (!mcp && findDuplicatePolicyKeys(text).length) {
    throw new BodyError(400, "Duplicate policy key.", "duplicate_policy_key");
  }
  return value as Record<string, unknown> | unknown[];
}

export function bodyError(error: unknown) {
  return error instanceof BodyError ? error : new BodyError(400, "Invalid JSON body.");
}

export function routerError(error: BodyError) {
  return { error: { message: error.message, code: error.code, type: "invalid_request_error" } };
}

// Consume once, without clone() buffering a second unbounded stream.
export async function readFetchBody(request: Request, limit: number, mcp: boolean) {
  const reader = request.body?.getReader();
  try {
    checkEncoding(request.headers.get("content-encoding"));
    checkSize(Number(request.headers.get("content-length")), limit);
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let total = 0;
    let text = "";
    while (reader) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      checkSize(total, limit);
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
    return { text, value: parseBody(text, mcp) };
  } catch (error) {
    void reader?.cancel().catch(() => {});
    throw bodyError(error);
  }
}
