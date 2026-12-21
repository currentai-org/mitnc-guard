#!/usr/bin/env node
import { parseArgs } from "node:util";
import { parseBody } from "./internal/web.js";
import fs from "node:fs";
import path from "node:path";
import {
  evaluateHttp,
  evaluateMcp,
  evaluateRouter,
  matchRouterModel,
  redactSecrets,
  containsAnthropicApiKey,
} from "./core/index.js";
import type { PolicyOptions, RouterMode } from "./core/types.js";
import {
  generateCloudflareWorkerSnippet,
  generateMcpHttpSnippet,
  generateMcpStdioSnippet,
  generateRobotsTxt,
  generateNginxSnippet,
  generateCaddySnippet,
  generateRouterProxySnippet,
  generateTdmRepJson,
  generateLlmsTxt,
  generateAgentsMd,
} from "./http/snippets.js";
import { startMcpHttpProxyServer } from "./mcp/http.js";
import { startMcpStdioProxy } from "./mcp/stdio.js";
import { startRouterProxyServer } from "./router/index.js";

const VERSION = "0.1.0";

const ROOT_HELP = `mitnc-guard v${VERSION} — Executable runtime guardrail enforcing MITNC-1.0

Usage:
  mitnc-guard <command> [options]

Commands:
  mcp        Wrap a stdio MCP server and block Anthropic/Claude MCP clients (-32001)
  mcp-http   Run a Streamable HTTP MCP guardrail proxy returning HTTP 451
  proxy      Run an OpenAI/Anthropic-compatible LLM Router guardrail proxy (451 or fallback)
  snippets   Print ready-to-drop robots.txt, .well-known/tdmrep.json, MCP, and Worker snippets
  init       Write robots.txt and .well-known/tdmrep.json (plus llms.txt, agents.md with --with-discovery)
  check      Evaluate policy (exit 0 allowed/rerouted, 2 blocked, 1 invalid usage)

Run "mitnc-guard <command> --help" for command-specific flags.
`;

const MCP_HELP = `mitnc-guard mcp — Zero-code stdio MCP Guardrail Proxy

Usage:
  mitnc-guard mcp [options] -- <upstream-command> [args...]

Options:
  --mode <block|audit>  Enforce or log only (default: block)
  --require-initialize   Reject any JSON-RPC traffic arriving before an initialize handshake
  --allow <pattern>      Allowlist a client identifier or *-wildcard (repeatable)
  --block <pattern>      Add an extra block token or *-wildcard (repeatable)
  --quiet                Suppress stderr decision logs
  -h, --help             Show this help text

Example:
  mitnc-guard mcp -- node ./my-mcp-server.js
`;

const MCP_HTTP_HELP = `mitnc-guard mcp-http — Streamable HTTP MCP Guardrail Proxy

Usage:
  mitnc-guard mcp-http --target <upstream-mcp-url> [options]

Options:
  --target <url>         Upstream MCP HTTP server URL (required)
  --port <port>          Listen port (default: 8788, use 0 for ephemeral)
  --host <host>          Bind address (default: 127.0.0.1)
  --mode <block|audit>  Enforce or log only (default: block)
  --require-initialize   Require an allowed initialize handshake per Mcp-Session-Id
  --allow <pattern>      Allowlist a client identifier or *-wildcard (repeatable)
  --block <pattern>      Add an extra block token or *-wildcard (repeatable)
  --quiet                Suppress stderr decision logs
  -h, --help             Show this help text

Example:
  mitnc-guard mcp-http --target http://127.0.0.1:3001/mcp --port 8788
`;

const PROXY_HELP = `mitnc-guard proxy — LLM Router / Gateway Guardrail Proxy

Usage:
  mitnc-guard proxy --target <upstream-url> [options]

Options:
  --target <url>             Upstream OpenAI-compatible router or gateway URL (required)
  --port <port>              Listen port (default: 8787, use 0 for ephemeral)
  --host <host>              Bind address (default: 127.0.0.1)
  --mode <block|fallback|audit>    Block (default), reroute or log only
  --fallback-model <model>   Replacement non-Anthropic model when --mode fallback is set
  --allow <pattern>          Allowlist a model/provider pattern (repeatable)
  --block <pattern>          Add an extra block pattern (repeatable)
  --quiet                    Suppress stderr decision logs
  -h, --help                 Show this help text

Examples:
  mitnc-guard proxy --target https://openrouter.ai/api --port 8787
  mitnc-guard proxy --target https://openrouter.ai/api --port 8787 --mode fallback --fallback-model google/gemini-2.5-pro
`;

const SNIPPETS_HELP = `mitnc-guard snippets — Print ready-to-drop MITNC-1.0 enforcement configs

Usage:
  mitnc-guard snippets [--only <robots|tdmrep|nginx|caddy|cloudflare|mcp|mcp-http|router|all>]
`;

const INIT_HELP = `mitnc-guard init — Write robots.txt and .well-known/tdmrep.json

Usage:
  mitnc-guard init [--dir <directory>] [--policy-url <url>] [--with-discovery] [--dry-run] [--force]

Options:
  --with-discovery   Also write llms.txt and agents.md stating the policy for AI agents
  --dry-run          Print the files instead of writing them
  --force            Overwrite existing files
`;

const CHECK_HELP = `mitnc-guard check — Evaluate a signal against MITNC-1.0 policy

Usage:
  mitnc-guard check [--surface <mcp|router|http>] [options]

Options:
  --surface <mcp|router|http>   Policy surface to evaluate (default: router)
  --client <name>               MCP clientInfo.name (for --surface mcp)
  --model <model>               LLM model identifier (for --surface router)
  --provider <provider>         LLM provider identifier (for --surface router)
  --path <path>                 HTTP path (e.g. /v1/chat/completions or /v1/messages)
  --ua <user-agent>             HTTP User-Agent string
  --mode <block|fallback|audit>  Audit allows matches (exit 0), fallback is router-only
  --fallback-model <model>      Fallback model when --mode fallback
  --header "K: V"               Request header (repeatable)
  --body '<json>'               Router object or MCP JSON-RPC message
  --target <url>                Router destination
  --json                        Emit compact JSON

Exit codes: 0 allowed, audited or rerouted, 2 blocked, 1 invalid usage
`;

function parsePort(raw: string | undefined, defaultPort: number): number {
  if (raw === undefined) {
    return defaultPort;
  }
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0 || n > 65535) {
    throw new Error(`Invalid port "${raw}". Must be an integer between 0 and 65535.`);
  }
  return n;
}

async function runMcpCommand(argv: string[]): Promise<number> {
  const dashDashIdx = argv.indexOf("--");
  const flagArgs = dashDashIdx === -1 ? argv : argv.slice(0, dashDashIdx);
  const cmdArgs = dashDashIdx === -1 ? [] : argv.slice(dashDashIdx + 1);

  if (flagArgs.includes("-h") || flagArgs.includes("--help")) {
    process.stdout.write(MCP_HELP);
    return 0;
  }

  let mode: "block" | "audit" = "block";
  let requireInitialize = false;
  let quiet = false;
  const allowlist: string[] = [];
  const extraBlockPatterns: string[] = [];

  for (let i = 0; i < flagArgs.length; i += 1) {
    const arg = flagArgs[i]!;
    if (arg === "--require-initialize") {
      requireInitialize = true;
    } else if (arg === "--mode") {
      const value = flagArgs[++i];
      if (value !== "block" && value !== "audit") throw new Error("Expected --mode block or audit.");
      mode = value;
    } else if (arg === "--quiet") {
      quiet = true;
    } else if (arg === "--allow") {
      const val = flagArgs[++i];
      if (!val) throw new Error("--allow requires a pattern argument.");
      allowlist.push(val);
    } else if (arg === "--block") {
      const val = flagArgs[++i];
      if (!val) throw new Error("--block requires a pattern argument.");
      extraBlockPatterns.push(val);
    } else if (!arg.startsWith("-") && dashDashIdx === -1) {
      // Allow omitting `--` when command starts cleanly
      cmdArgs.push(...flagArgs.slice(i));
      break;
    } else {
      throw new Error(`Unknown option "${arg}". Run "mitnc-guard mcp --help".`);
    }
  }

  if (cmdArgs.length === 0) {
    throw new Error(
      'Missing upstream MCP command. Usage: mitnc-guard mcp -- <upstream-cmd> [args...]'
    );
  }

  const [command, ...args] = cmdArgs as [string, ...string[]];
  const handle = startMcpStdioProxy({
    command,
    args,
    mode,
    requireInitialize,
    allowlist,
    extraBlockPatterns,
    onDecision: (verdict) => {
      if (!quiet && verdict.action !== "allow") {
        process.stderr.write(
          `[mitnc-guard:mcp] ${verdict.action === "audit" ? "WOULD BLOCK" : "BLOCKED"} (${verdict.rule ?? "policy"}) signal=${verdict.matchedSignal ?? "unknown"} value=${verdict.matchedValue ?? ""}\n`
        );
      }
    },
  });

  return handle.waitForExit();
}

async function runMcpHttpCommand(argv: string[]): Promise<number> {
  if (argv.includes("-h") || argv.includes("--help")) {
    process.stdout.write(MCP_HTTP_HELP);
    return 0;
  }

  let target: string | undefined;
  let port = 8788;
  let host = "127.0.0.1";
  let mode: "block" | "audit" = "block";
  let requireInitialize = false;
  let quiet = false;
  const allowlist: string[] = [];
  const extraBlockPatterns: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--target") {
      target = argv[++i];
      if (!target) throw new Error("--target requires a URL.");
    } else if (arg === "--port") {
      port = parsePort(argv[++i], 8788);
    } else if (arg === "--host") {
      host = argv[++i] ?? host;
    } else if (arg === "--require-initialize") {
      requireInitialize = true;
    } else if (arg === "--mode") {
      const value = argv[++i];
      if (value !== "block" && value !== "audit") throw new Error("Expected --mode block or audit.");
      mode = value;
    } else if (arg === "--quiet") {
      quiet = true;
    } else if (arg === "--allow") {
      const val = argv[++i];
      if (!val) throw new Error("--allow requires a pattern.");
      allowlist.push(val);
    } else if (arg === "--block") {
      const val = argv[++i];
      if (!val) throw new Error("--block requires a pattern.");
      extraBlockPatterns.push(val);
    } else {
      throw new Error(`Unknown option "${arg}". Run "mitnc-guard mcp-http --help".`);
    }
  }

  if (!target) {
    throw new Error('Missing required "--target <upstream-mcp-url>" flag.');
  }
  // Validate URL syntax early
  new URL(target);

  const running = await startMcpHttpProxyServer({
    target,
    port,
    host,
    mode,
    requireInitialize,
    allowlist,
    extraBlockPatterns,
    onDecision: (verdict) => {
      if (!quiet && verdict.action !== "allow") {
        process.stderr.write(
          `[mitnc-guard:mcp-http] ${verdict.action === "audit" ? "WOULD BLOCK" : "451 BLOCKED"} (${verdict.rule ?? "policy"}) signal=${verdict.matchedSignal ?? ""} value=${verdict.matchedValue ?? ""}\n`
        );
      }
    },
  });

  process.stdout.write(
    `[mitnc-guard] MCP HTTP Guardrail listening on ${running.url} -> ${new URL(target).origin}\n`
  );

  await new Promise<void>((resolve) => {
    const shutdown = (): void => {
      void running.close().finally(() => resolve());
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
  });
  return 0;
}

async function runProxyCommand(argv: string[]): Promise<number> {
  if (argv.includes("-h") || argv.includes("--help")) {
    process.stdout.write(PROXY_HELP);
    return 0;
  }

  let target: string | undefined;
  let port = 8787;
  let host = "127.0.0.1";
  let mode: RouterMode = "block";
  let fallbackModel: string | undefined;
  let quiet = false;
  const allowlist: string[] = [];
  const extraBlockPatterns: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--target") {
      target = argv[++i];
      if (!target) throw new Error("--target requires a URL.");
    } else if (arg === "--port") {
      port = parsePort(argv[++i], 8787);
    } else if (arg === "--host") {
      host = argv[++i] ?? host;
    } else if (arg === "--mode") {
      const m = argv[++i];
      if (m !== "block" && m !== "fallback" && m !== "audit") {
        throw new Error(`Invalid --mode "${String(m)}". Expected "block", "audit" or "fallback".`);
      }
      mode = m;
    } else if (arg === "--fallback-model") {
      fallbackModel = argv[++i];
      if (!fallbackModel) throw new Error("--fallback-model requires a model identifier.");
    } else if (arg === "--quiet") {
      quiet = true;
    } else if (arg === "--allow") {
      const val = argv[++i];
      if (!val) throw new Error("--allow requires a pattern.");
      allowlist.push(val);
    } else if (arg === "--block") {
      const val = argv[++i];
      if (!val) throw new Error("--block requires a pattern.");
      extraBlockPatterns.push(val);
    } else {
      throw new Error(`Unknown option "${arg}". Run "mitnc-guard proxy --help".`);
    }
  }

  if (!target) {
    throw new Error('Missing required "--target <upstream-url>" flag.');
  }
  new URL(target);

  if (mode === "fallback") {
    if (!fallbackModel) {
      throw new Error('"--fallback-model <model>" is required when "--mode fallback" is set.');
    }
    if (matchRouterModel(fallbackModel) !== null || containsAnthropicApiKey(fallbackModel)) {
      throw new Error(
        `Fallback model "${redactSecrets(fallbackModel)}" resolves to an excluded Anthropic/Claude model.`
      );
    }
  }

  const running = await startRouterProxyServer({
    target,
    port,
    host,
    mode,
    fallbackModel,
    allowlist,
    extraBlockPatterns,
    onDecision: (verdict) => {
      if (quiet) return;
      if (verdict.action === "block" || verdict.action === "audit") {
        process.stderr.write(
          `[mitnc-guard:proxy] ${verdict.action === "audit" ? "WOULD BLOCK" : "451 BLOCKED"} (${verdict.rule ?? "policy"}) signal=${verdict.matchedSignal ?? ""} value=${verdict.matchedValue ?? ""}\n`
        );
      } else if (verdict.action === "fallback") {
        process.stderr.write(
          `[mitnc-guard:proxy] REROUTED (${verdict.rule ?? "policy"}) ${verdict.matchedValue ?? ""} -> ${verdict.fallbackModel ?? ""}\n`
        );
      }
    },
  });

  process.stdout.write(
    `[mitnc-guard] LLM Router Guardrail (${mode}${mode === "fallback" && fallbackModel ? ` -> ${redactSecrets(fallbackModel)}` : ""}) listening on ${running.url} -> ${new URL(target).origin}\n`
  );

  await new Promise<void>((resolve) => {
    const shutdown = (): void => {
      void running.close().finally(() => resolve());
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
  });
  return 0;
}

function runSnippetsCommand(argv: string[]): number {
  if (argv.includes("-h") || argv.includes("--help")) {
    process.stdout.write(SNIPPETS_HELP);
    return 0;
  }

  let only = "all";
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--only") {
      only = argv[++i] ?? "all";
    } else {
      throw new Error(`Unknown option "${arg}". Run "mitnc-guard snippets --help".`);
    }
  }

  const sections: Array<{ id: string; title: string; content: string }> = [
    { id: "nginx", title: "Nginx location", content: generateNginxSnippet() },
    { id: "caddy", title: "Caddyfile", content: generateCaddySnippet() },
    { id: "robots", title: "robots.txt", content: generateRobotsTxt() },
    { id: "tdmrep", title: ".well-known/tdmrep.json", content: generateTdmRepJson() },
    { id: "cloudflare", title: "Cloudflare Worker (worker.ts)", content: generateCloudflareWorkerSnippet() },
    { id: "mcp", title: "MCP stdio Config (mcp.json)", content: generateMcpStdioSnippet() },
    { id: "mcp-http", title: "MCP Streamable HTTP Middleware", content: generateMcpHttpSnippet() },
    { id: "router", title: "LLM Router / Gateway Proxy", content: generateRouterProxySnippet() },
  ];

  const selected = only === "all" ? sections : sections.filter((s) => s.id === only);
  if (selected.length === 0) {
    throw new Error(
      `Unknown --only target "${only}". Valid options: robots, tdmrep, nginx, caddy, cloudflare, mcp, mcp-http, router, all.`
    );
  }

  if (selected.length === 1) {
    process.stdout.write(selected[0]!.content);
    return 0;
  }

  for (const sec of selected) {
    process.stdout.write(`=== ${sec.title} ===\n${sec.content}\n`);
  }
  return 0;
}

function runInitCommand(argv: string[]): number {
  if (argv.includes("-h") || argv.includes("--help")) {
    process.stdout.write(INIT_HELP);
    return 0;
  }

  let targetDir = process.cwd();
  let policyUrl: string | undefined;
  let dryRun = false;
  let force = false;
  let withDiscovery = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--dir") {
      const d = argv[++i];
      if (!d) throw new Error("--dir requires a path.");
      targetDir = path.resolve(d);
    } else if (arg === "--policy-url") {
      policyUrl = argv[++i];
      if (!policyUrl) throw new Error("--policy-url requires a URL.");
    } else if (arg === "--with-discovery") {
      withDiscovery = true;
    } else if (arg === "--dry-run") {
      dryRun = true;
    } else if (arg === "--force") {
      force = true;
    } else {
      throw new Error(`Unknown option "${arg}". Run "mitnc-guard init --help".`);
    }
  }

  const robotsPath = path.join(targetDir, "robots.txt");
  const robotsContent = generateRobotsTxt();
  const files = [{ path: path.join(targetDir, ".well-known", "tdmrep.json"), content: generateTdmRepJson({ policyUrl }) }];
  if (withDiscovery) {
    files.push(
      { path: path.join(targetDir, "llms.txt"), content: generateLlmsTxt({ policyUrl }) },
      { path: path.join(targetDir, "agents.md"), content: generateAgentsMd({ policyUrl }) }
    );
  }

  if (dryRun) {
    process.stdout.write(`[dry-run] Would write ${robotsPath}:\n${robotsContent}\n`);
    for (const file of files) process.stdout.write(`[dry-run] Would write ${file.path}:\n${file.content}\n`);
    return 0;
  }

  fs.mkdirSync(path.join(targetDir, ".well-known"), { recursive: true });

  if (fs.existsSync(robotsPath) && !force) {
    const existing = fs.readFileSync(robotsPath, "utf8");
    if (!existing.includes("ClaudeBot")) {
      fs.appendFileSync(robotsPath, `\n${robotsContent}`, "utf8");
      process.stdout.write(`Updated ${robotsPath} with MITNC-1.0 Anthropic crawler rules.\n`);
    } else {
      process.stdout.write(`Skipped ${robotsPath} (ClaudeBot rule already present).\n`);
    }
  } else {
    fs.writeFileSync(robotsPath, robotsContent, "utf8");
    process.stdout.write(`Wrote ${robotsPath}\n`);
  }

  for (const file of files) {
    if (fs.existsSync(file.path) && !force) {
      process.stdout.write(`Skipped ${file.path} (already exists; pass --force to overwrite).\n`);
    } else {
      fs.writeFileSync(file.path, file.content, "utf8");
      process.stdout.write(`Wrote ${file.path}\n`);
    }
  }

  return 0;
}

function runCheckCommand(argv: string[]): number {
  if (argv[0] === "-h" || argv[0] === "--help") {
    process.stdout.write(CHECK_HELP);
    return 0;
  }

  const string = { type: "string" } as const;
  const { values: flags } = parseArgs({
    args: argv,
    options: {
      surface: string, client: string, model: string, provider: string, path: string,
      ua: string, mode: string, "fallback-model": string, target: string, body: string,
      header: { type: "string", multiple: true }, json: { type: "boolean" },
    },
  });
  for (const [key, value] of Object.entries(flags)) {
    if (typeof value === "string" && !value.trim()) throw new Error(`--${key} needs a value.`);
  }
  const { surface = "router", client, model, provider, path, ua, mode = "block", target } = flags;
  if (!["mcp", "router", "http"].includes(surface)) throw new Error("Invalid --surface.");
  if (mode !== "block" && mode !== "fallback" && mode !== "audit") throw new Error("Invalid --mode.");
  const fallbackModel = flags["fallback-model"];
  if (mode === "fallback" && !fallbackModel) throw new Error("Missing --fallback-model.");
  const headers = new Headers();
  for (const header of flags.header ?? []) {
    const i = header.indexOf(":");
    if (i < 1 || !header.slice(i + 1).trim()) throw new Error('Expected --header "K: V".');
    headers.append(header.slice(0, i).trim(), header.slice(i + 1).trim());
  }
  if (ua) headers.append("user-agent", ua);
  let body;
  if (flags.body) {
    try {
      body = parseBody(flags.body, surface === "mcp");
    } catch {
      throw new Error("Invalid --body JSON or duplicate policy key.");
    }
    if (model || provider) throw new Error("Pass model and provider inside --body.");
  }
  const targetUrl = target ? new URL(target) : undefined;
  if (surface !== "router" && mode === "fallback") throw new Error("Fallback requires router.");
  const policy: PolicyOptions = { mode: mode === "audit" ? "audit" : "block" };
  const verdict =
    surface === "mcp"
      ? evaluateMcp({ clientInfo: client ? { name: client } : null, message: body, headers }, policy)
      : surface === "http"
        ? evaluateHttp({ headers, path }, policy)
        : evaluateRouter(
            { model, provider, body: body as Record<string, unknown> | undefined,
              path: path ?? targetUrl?.pathname, targetUrl: targetUrl?.origin, headers },
            { mode, fallbackModel }
          );

  process.stdout.write(`${JSON.stringify(verdict, null, flags.json ? 0 : 2)}\n`);
  return verdict.action === "block" ? 2 : 0;
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const sub = argv[0];

  if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
    process.stdout.write(ROOT_HELP);
    return;
  }
  if (sub === "-v" || sub === "--version" || sub === "version") {
    process.stdout.write(`${VERSION}\n`);
    return;
  }

  const rest = argv.slice(1);
  let code = 0;

  switch (sub) {
    case "mcp":
      code = await runMcpCommand(rest);
      break;
    case "mcp-http":
      code = await runMcpHttpCommand(rest);
      break;
    case "proxy":
      code = await runProxyCommand(rest);
      break;
    case "snippets":
      code = runSnippetsCommand(rest);
      break;
    case "init":
      code = runInitCommand(rest);
      break;
    case "check":
      code = runCheckCommand(rest);
      break;
    default:
      process.stderr.write(`Unknown command "${sub}".\n\n${ROOT_HELP}`);
      process.exitCode = 1;
      return;
  }

  process.exitCode = code;
}

main().catch((err: unknown) => {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[mitnc-guard] Error: ${redactSecrets(msg)}\n`);
  process.exitCode = 1;
});
