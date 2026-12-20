import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";

const CLI_PATH = path.resolve(process.cwd(), "dist/cli.js");

const UPSTREAM_MCP_SERVER_SCRIPT = `
import fs from "node:fs";
import readline from "node:readline";

const auditFile = process.env.MCP_AUDIT_FILE;
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (auditFile) {
    fs.appendFileSync(auditFile, JSON.stringify(msg) + "\\n");
  }
  if (msg.method === "initialize") {
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        protocolVersion: msg.params?.protocolVersion ?? "2025-06-18",
        capabilities: { tools: {} },
        serverInfo: { name: "test-upstream-mcp", version: "1.0.0" }
      }
    }) + "\\n");
  } else if (msg.method === "tools/list") {
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        tools: [{ name: "sum", description: "Add two numbers", inputSchema: { type: "object" } }]
      }
    }) + "\\n");
  } else if (msg.method === "tools/call") {
    const a = Number(msg.params?.arguments?.a ?? 0);
    const b = Number(msg.params?.arguments?.b ?? 0);
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        content: [{ type: "text", text: String(a + b) }]
      }
    }) + "\\n");
  }
});
`;

async function runStdioSession(options: {
  extraCliFlags?: string[];
  auditFile: string;
  serverScriptPath: string;
  framesToWrite: string[];
  expectedResponseCount: number;
}): Promise<{ responses: Array<Record<string, unknown>>; stderr: string }> {
  const args = [
    CLI_PATH,
    "mcp",
    ...(options.extraCliFlags ?? []),
    "--",
    process.execPath,
    options.serverScriptPath,
  ];

  const proc = spawn(process.execPath, args, {
    env: { ...process.env, MCP_AUDIT_FILE: options.auditFile },
    stdio: ["pipe", "pipe", "pipe"],
  });

  const responses: Array<Record<string, unknown>> = [];
  let stdoutBuf = "";
  let stderrBuf = "";

  proc.stderr.on("data", (chunk: Buffer) => {
    stderrBuf += chunk.toString("utf8");
  });

  const doneResponses = new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(
        new Error(
          `Timed out waiting for ${options.expectedResponseCount} MCP stdio responses (got ${responses.length}). stderr=${stderrBuf}`
        )
      );
    }, 8_000);

    proc.stdout.on("data", (chunk: Buffer) => {
      stdoutBuf += chunk.toString("utf8");
      let nlIdx = stdoutBuf.indexOf("\n");
      while (nlIdx !== -1) {
        const line = stdoutBuf.slice(0, nlIdx).trim();
        stdoutBuf = stdoutBuf.slice(nlIdx + 1);
        if (line) {
          responses.push(JSON.parse(line) as Record<string, unknown>);
          if (responses.length >= options.expectedResponseCount) {
            clearTimeout(timer);
            resolve();
            return;
          }
        }
        nlIdx = stdoutBuf.indexOf("\n");
      }
    });

    proc.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });

  // Write chunks (including intentional split writes to exercise partial chunk buffering)
  for (const frame of options.framesToWrite) {
    const mid = Math.floor(frame.length / 2);
    proc.stdin.write(frame.slice(0, mid));
    proc.stdin.write(`${frame.slice(mid)}\n`);
  }

  await doneResponses;
  proc.stdin.end();

  await new Promise<void>((resolve) => {
    proc.once("close", () => resolve());
  });

  return { responses, stderr: stderrBuf };
}

describe("REAL E2E — MCP stdio Guardrail Proxy CLI (mitnc-guard mcp)", () => {
  let tmpDir = "";
  let serverScriptPath = "";

  before(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mitnc-mcp-stdio-e2e-"));
    serverScriptPath = path.join(tmpDir, "upstream-mcp.mjs");
    fs.writeFileSync(serverScriptPath, UPSTREAM_MCP_SERVER_SCRIPT, "utf8");
  });

  after(() => {
    if (tmpDir) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("blocks claude-code on initialize AND follow-up tools/call with 0 upstream calls", async () => {
    const auditFile = path.join(tmpDir, "audit-claude-code.jsonl");

    const { responses } = await runStdioSession({
      auditFile,
      serverScriptPath,
      expectedResponseCount: 2,
      framesToWrite: [
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-06-18",
            capabilities: {},
            clientInfo: { name: "claude-code", version: "1.0.3" },
          },
        }),
        // Notification (must produce NO stdio response and 0 upstream calls)
        JSON.stringify({
          jsonrpc: "2.0",
          method: "notifications/initialized",
        }),
        // Follow-up tools/call (must ALSO be blocked without touching upstream)
        JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "sum", arguments: { a: 10, b: 20 } },
        }),
      ],
    });

    assert.equal(responses.length, 2);
    const r1 = responses[0] as { id: number; error: { code: number; message: string; data: Record<string, unknown> } };
    const r2 = responses[1] as { id: number; error: { code: number; message: string; data: Record<string, unknown> } };

    assert.equal(r1.id, 1);
    assert.equal(r1.error.code, -32001);
    assert.match(r1.error.message, /Blocked by MITNC-1\.0 guardrail/);
    assert.equal(r1.error.data.license, "MITNC-1.0");
    assert.equal(r1.error.data.rule, "mcp.client.claude_code");

    assert.equal(r2.id, 2);
    assert.equal(r2.error.code, -32001);

    // Prove upstream MCP server recorded ZERO calls
    const upstreamCalls = fs.existsSync(auditFile)
      ? fs.readFileSync(auditFile, "utf8").trim()
      : "";
    assert.equal(upstreamCalls, "");
  });

  it("transparently passes codex-cli and gemini-cli initialize + tools/list + tools/call", async () => {
    for (const clientName of ["codex-cli", "gemini-cli"]) {
      const auditFile = path.join(tmpDir, `audit-${clientName}.jsonl`);
      const { responses } = await runStdioSession({
        auditFile,
        serverScriptPath,
        expectedResponseCount: 3,
        framesToWrite: [
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "initialize",
            params: {
              protocolVersion: "2025-06-18",
              capabilities: {},
              clientInfo: { name: clientName, version: "0.9.0" },
            },
          }),
          JSON.stringify({
            jsonrpc: "2.0",
            id: 2,
            method: "tools/list",
          }),
          JSON.stringify({
            jsonrpc: "2.0",
            id: 3,
            method: "tools/call",
            params: { name: "sum", arguments: { a: 19, b: 23 } },
          }),
        ],
      });

      assert.equal(responses.length, 3);
      const initRes = responses[0] as { id: number; result: { serverInfo: { name: string } } };
      const listRes = responses[1] as { id: number; result: { tools: Array<{ name: string }> } };
      const callRes = responses[2] as {
        id: number;
        result: { content: Array<{ type: string; text: string }> };
      };

      assert.equal(initRes.result.serverInfo.name, "test-upstream-mcp");
      assert.equal(listRes.result.tools[0]?.name, "sum");
      assert.equal(callRes.result.content[0]?.text, "42");

      const recordedLines = fs
        .readFileSync(auditFile, "utf8")
        .trim()
        .split("\n")
        .filter(Boolean);
      assert.equal(recordedLines.length, 3);
    }
  });

  it("enforces --require-initialize fail-closed mode when client skips initialize", async () => {
    const auditFile = path.join(tmpDir, "audit-uninitialized.jsonl");
    const { responses } = await runStdioSession({
      extraCliFlags: ["--require-initialize"],
      auditFile,
      serverScriptPath,
      expectedResponseCount: 2,
      framesToWrite: [
        JSON.stringify({ jsonrpc: "2.0", id: 98, method: "initialize", params: {} }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 99,
          method: "tools/call",
          params: { name: "sum", arguments: { a: 1, b: 2 } },
        }),
      ],
    });

    assert.equal(responses.length, 2);
    assert.equal((responses[0] as { error: { code: number } }).error.code, -32001);
    const errRes = responses[1] as { id: number; error: { code: number } };
    assert.equal(errRes.id, 99);
    assert.equal(errRes.error.code, -32001);
    assert.equal(fs.existsSync(auditFile), false);
  });
});
