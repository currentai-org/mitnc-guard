import { BodyError, checkEncoding, checkSize, parseBody } from "./web.js";
import type { IncomingHttpHeaders, IncomingMessage, OutgoingHttpHeaders } from "node:http";
import { Readable } from "node:stream";

/**
 * Standard RFC 9110 / RFC 7230 hop-by-hop headers that proxies must strip
 * in both directions, in addition to any header names listed in `Connection`.
 */
const STATIC_HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

export function extractConnectionHopHeaders(
  headers: IncomingHttpHeaders | Record<string, string | string[] | undefined>
): Set<string> {
  const dynamicHops = new Set<string>(STATIC_HOP_BY_HOP_HEADERS);
  const conn = headers["connection"] ?? headers["Connection"];
  const rawList = Array.isArray(conn) ? conn.join(",") : typeof conn === "string" ? conn : "";
  if (rawList) {
    for (const token of rawList.split(",")) {
      const name = token.trim().toLowerCase();
      if (name) {
        dynamicHops.add(name);
      }
    }
  }
  return dynamicHops;
}

export function buildUpstreamRequestHeaders(
  incoming: IncomingHttpHeaders,
  options?: {
    stripAnthropicHeaders?: boolean;
    bodyLength?: number;
    targetHost?: string;
  }
): OutgoingHttpHeaders {
  const hopHeaders = extractConnectionHopHeaders(incoming);
  const out: OutgoingHttpHeaders = {};

  for (const [rawKey, val] of Object.entries(incoming)) {
    if (val === undefined) {
      continue;
    }
    const key = rawKey.toLowerCase();
    if (hopHeaders.has(key) || key === "host" || key === "content-length") {
      continue;
    }
    if (
      options?.stripAnthropicHeaders &&
      (key.startsWith("anthropic-") || key.startsWith("x-anthropic-"))
    ) {
      continue;
    }
    out[rawKey] = val;
  }

  if (options?.targetHost) {
    out["host"] = options.targetHost;
  }
  if (typeof options?.bodyLength === "number") {
    out["content-length"] = String(options.bodyLength);
  }
  return out;
}

export function filterUpstreamResponseHeaders(
  upstreamHeaders: IncomingHttpHeaders
): Record<string, string | string[]> {
  const hopHeaders = extractConnectionHopHeaders(upstreamHeaders);
  const out: Record<string, string | string[]> = {};

  for (const [rawKey, val] of Object.entries(upstreamHeaders)) {
    if (val === undefined) {
      continue;
    }
    const key = rawKey.toLowerCase();
    if (hopHeaders.has(key)) {
      continue;
    }
    out[rawKey] = val;
  }
  return out;
}

/**
 * Reads an IncomingMessage body up to `maxBytes`, rejecting immediately on oversized
 * `Content-Length` or streaming chunk overflow so untrusted callers cannot exhaust memory.
 */
export async function readBodyWithCap(
  req: IncomingMessage,
  maxBytes: number
): Promise<Buffer> {
  const contentLengthHeader = req.headers["content-length"];
  if (typeof contentLengthHeader === "string" && contentLengthHeader.trim() !== "") {
    const declared = Number(contentLengthHeader);
    if (!Number.isNaN(declared) && declared > maxBytes) {
      req.resume();
      throw new BodyError(413, "Payload too large.", "payload_too_large");
    }
  }

  return new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const onData = (chunk: Buffer | string): void => {
      if (settled) {
        return;
      }
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBytes) {
        settled = true;
        cleanup();
        // Drain remaining bytes safely without crashing socket before HTTP 413 response is sent
        req.resume();
        reject(new BodyError(413, "Payload too large.", "payload_too_large"));
        return;
      }
      chunks.push(buf);
    };

    const onEnd = (): void => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      resolve(chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, total));
    };

    const onError = (err: Error): void => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      reject(err);
    };

    const cleanup = (): void => {
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
  });
}

/**
 * Wraps an already-buffered `IncomingMessage` in a replayable `Readable` stream carrying
 * all request metadata (`headers`, `method`, `url`, `socket`, `body`, `rawBody`) so downstream
 * Node / Express / MCP SDK handlers can either read `req.body` or stream chunks from `req`.
 */
export function createReplayableRequest(
  originalReq: IncomingMessage,
  rawBody: Buffer,
  parsedBody?: unknown
): IncomingMessage {
  const replay = Readable.from(rawBody.length > 0 ? [rawBody] : [], { autoDestroy: false });
  const proxyReq = Object.assign(replay, {
    headers: originalReq.headers,
    rawHeaders: originalReq.rawHeaders,
    method: originalReq.method,
    url: originalReq.url,
    httpVersion: originalReq.httpVersion,
    httpVersionMajor: originalReq.httpVersionMajor,
    httpVersionMinor: originalReq.httpVersionMinor,
    socket: originalReq.socket,
    connection: originalReq.socket,
    aborted: originalReq.aborted,
    complete: true,
    rawBody,
    ...(parsedBody !== undefined ? { body: parsedBody } : {}),
  });
  return proxyReq as unknown as IncomingMessage;
}

export async function readNodeBody(req: IncomingMessage, limit: number, mcp: boolean) {
  checkEncoding(req.headers["content-encoding"]);
  const body = (req as IncomingMessage & { body?: unknown }).body;
  const raw = body === undefined ? await readBodyWithCap(req, limit)
    : Buffer.isBuffer(body) ? body
    : Buffer.from(typeof body === "string" ? body : JSON.stringify(body));
  checkSize(raw.length, limit);
  const text = new TextDecoder("utf-8", { fatal: true }).decode(raw);
  return { raw, value: parseBody(text, mcp) };
}
