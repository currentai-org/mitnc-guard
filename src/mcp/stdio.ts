import { spawn, type ChildProcess } from "node:child_process";
import type { Readable, Writable } from "node:stream";
import { evaluateMcp } from "../core/evaluate.js";
import type { GuardVerdict, PolicyOptions } from "../core/types.js";
import {
  buildJsonRpcOversizedError,
  buildJsonRpcParseError,
  buildUninitializedVerdict,
  formatJsonRpcBlockPayload,
  initialization,
} from "./jsonrpc.js";

export interface McpStdioProxyOptions extends PolicyOptions {
  /** Upstream executable to launch (e.g., "node", "npx", "python3"). */
  command: string;
  /** Arguments passed to the upstream MCP stdio server. */
  args?: string[];
  /** Environment variables for the upstream server (defaults to `process.env`). */
  env?: NodeJS.ProcessEnv;
  /** Working directory for the upstream server. */
  cwd?: string;
  /**
   * Fail-closed mode: reject any requests arriving before a valid `initialize`
   * handshake completes. Defaults to `false`.
   */
  requireInitialize?: boolean;
  /** Maximum byte size for a single newline-delimited JSON-RPC frame (default: 10 MiB). */
  maxLineBytes?: number;
  /** Optional policy decision hook for telemetry/logging. */
  onDecision?: (verdict: GuardVerdict) => void;
  /** Custom input stream (defaults to `process.stdin`). */
  input?: Readable;
  /** Custom output stream (defaults to `process.stdout`). */
  output?: Writable;
  /** Custom error stream for upstream stderr (defaults to `process.stderr`). */
  errorOutput?: Writable;
}

export interface McpStdioProxyHandle {
  readonly child: ChildProcess;
  readonly close: () => void;
  readonly waitForExit: () => Promise<number>;
}

const DEFAULT_MAX_LINE_BYTES = 10 * 1024 * 1024; // 10 MiB

/**
 * Starts a zero-code stdio MCP guardrail proxy in front of an upstream MCP server process.
 *
 * Inspects JSON-RPC 2.0 `initialize` `params.clientInfo` (and client metadata):
 * - Blocked clients receive a spec-compliant JSON-RPC `-32001` error immediately;
 *   `initialize` and ALL subsequent requests (`tools/list`, `tools/call`, etc.) are
 *   quarantined and NEVER forwarded to the upstream process.
 * - Allowed clients pass through transparently with zero protocol corruption.
 */
export function startMcpStdioProxy(options: McpStdioProxyOptions): McpStdioProxyHandle {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const maxLineBytes = options.maxLineBytes ?? DEFAULT_MAX_LINE_BYTES;
  const useInheritedStderr = !options.errorOutput || options.errorOutput === process.stderr;

  const child = spawn(options.command, options.args ?? [], {
    cwd: options.cwd,
    env: options.env ?? process.env,
    stdio: ["pipe", "pipe", useInheritedStderr ? "inherit" : "pipe"],
  });

  if (!useInheritedStderr && child.stderr && options.errorOutput) {
    child.stderr.pipe(options.errorOutput);
  }

  let sessionInitialized = false;
  let blockedVerdict: GuardVerdict | null = null;
  let closed = false;

  // Pipe upstream responses to host stdout ONLY when session is not blocked.
  child.stdout?.on("data", (chunk: Buffer) => {
    if (!blockedVerdict && !closed) {
      output.write(chunk);
    }
  });

  const writeClientLine = (payload: unknown): void => {
    if (closed) {
      return;
    }
    output.write(`${JSON.stringify(payload)}\n`);
  };

  const forwardLineToUpstream = (rawLine: string): void => {
    if (closed || blockedVerdict || !child.stdin || child.stdin.destroyed) {
      return;
    }
    const ok = child.stdin.write(`${rawLine}\n`);
    if (!ok) {
      input.pause();
      child.stdin.once("drain", () => {
        if (!closed) {
          input.resume();
        }
      });
    }
  };

  const handleLine = (rawLineWithCr: string): void => {
    const line = rawLineWithCr.endsWith("\r")
      ? rawLineWithCr.slice(0, -1)
      : rawLineWithCr;

    if (line.trim() === "") {
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      writeClientLine(buildJsonRpcParseError());
      return;
    }

    // 1. If session was already blocked on `initialize`, quarantine ALL subsequent traffic.
    if (blockedVerdict) {
      const errPayload = formatJsonRpcBlockPayload(parsed, blockedVerdict);
      if (errPayload !== null) {
        writeClientLine(errPayload);
      }
      return;
    }

    // 2. Evaluate current message against MITNC-1.0 MCP policy.
    const verdict = evaluateMcp(
      { message: parsed },
      {
        allowlist: options.allowlist,
        extraBlockPatterns: options.extraBlockPatterns,
      }
    );

    const init = initialization(parsed);

    if (!verdict.allowed) {
      blockedVerdict = verdict;
      options.onDecision?.(verdict);
      const errPayload = formatJsonRpcBlockPayload(parsed, verdict);
      if (errPayload !== null) {
        writeClientLine(errPayload);
      }
      return;
    }

    if (init === "valid" || (init === "invalid" && !options.requireInitialize)) {
      sessionInitialized = true;
      options.onDecision?.(verdict);
      forwardLineToUpstream(line);
      return;
    }

    // 3. Enforce optional strict `--require-initialize` gate before any non-initialize traffic.
    if (options.requireInitialize && (!sessionInitialized || init === "invalid")) {
      const uninitVerdict = buildUninitializedVerdict();
      options.onDecision?.(uninitVerdict);
      const errPayload = formatJsonRpcBlockPayload(
        parsed,
        uninitVerdict,
        uninitVerdict.reason
      );
      if (errPayload !== null) {
        writeClientLine(errPayload);
      }
      return;
    }

    forwardLineToUpstream(line);
  };

  // Chunk-safe, byte-capped newline-delimited JSON-RPC framing reader
  let pendingChunks: Buffer[] = [];
  let pendingBytes = 0;
  let discardingOversized = false;

  const consumeInputChunk = (rawChunk: Buffer | string): void => {
    let buf = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk, "utf8");

    while (buf.length > 0) {
      const nlIdx = buf.indexOf(0x0a); // '\n'

      if (discardingOversized) {
        if (nlIdx === -1) {
          return;
        }
        discardingOversized = false;
        buf = buf.subarray(nlIdx + 1);
        continue;
      }

      if (nlIdx === -1) {
        if (pendingBytes + buf.length > maxLineBytes) {
          pendingChunks = [];
          pendingBytes = 0;
          discardingOversized = true;
          writeClientLine(buildJsonRpcOversizedError(maxLineBytes));
          return;
        }
        pendingChunks.push(buf);
        pendingBytes += buf.length;
        return;
      }

      const sliceBeforeNl = buf.subarray(0, nlIdx);
      buf = buf.subarray(nlIdx + 1);

      if (pendingBytes + sliceBeforeNl.length > maxLineBytes) {
        pendingChunks = [];
        pendingBytes = 0;
        writeClientLine(buildJsonRpcOversizedError(maxLineBytes));
        continue;
      }

      const fullLineBuf =
        pendingChunks.length === 0
          ? sliceBeforeNl
          : Buffer.concat([...pendingChunks, sliceBeforeNl], pendingBytes + sliceBeforeNl.length);
      pendingChunks = [];
      pendingBytes = 0;

      handleLine(fullLineBuf.toString("utf8"));
    }
  };

  const onInputEnd = (): void => {
    if (!discardingOversized && pendingBytes > 0) {
      const trailing = Buffer.concat(pendingChunks, pendingBytes).toString("utf8");
      pendingChunks = [];
      pendingBytes = 0;
      handleLine(trailing);
    }
    if (child.stdin && !child.stdin.destroyed) {
      child.stdin.end();
    }
  };

  input.on("data", consumeInputChunk);
  input.on("end", onInputEnd);

  const forwardSigInt = (): void => {
    if (!child.killed) {
      child.kill("SIGINT");
    }
  };
  const forwardSigTerm = (): void => {
    if (!child.killed) {
      child.kill("SIGTERM");
    }
  };

  const attachProcessSignals = input === process.stdin;
  if (attachProcessSignals) {
    process.on("SIGINT", forwardSigInt);
    process.on("SIGTERM", forwardSigTerm);
  }

  const cleanup = (): void => {
    if (closed) {
      return;
    }
    closed = true;
    input.off("data", consumeInputChunk);
    input.off("end", onInputEnd);
    if (attachProcessSignals) {
      process.off("SIGINT", forwardSigInt);
      process.off("SIGTERM", forwardSigTerm);
    }
  };

  const exitPromise = new Promise<number>((resolve, reject) => {
    child.once("error", (err) => {
      cleanup();
      reject(err);
    });
    child.once("close", (code, signal) => {
      cleanup();
      if (typeof code === "number") {
        resolve(code);
      } else if (signal) {
        resolve(1);
      } else {
        resolve(0);
      }
    });
  });

  const close = (): void => {
    cleanup();
    if (child.stdin && !child.stdin.destroyed) {
      child.stdin.end();
    }
    if (!child.killed) {
      child.kill("SIGTERM");
    }
  };

  return {
    child,
    close,
    waitForExit: () => exitPromise,
  };
}
