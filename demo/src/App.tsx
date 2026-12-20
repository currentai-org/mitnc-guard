import React, { useMemo, useState } from "react";
import {
  buildGuardHeaders,
  buildHttpBlockBody,
  buildMcpErrorResponse,
  buildRouterBlockBody,
  evaluateHttp,
  evaluateMcp,
  evaluateRouter,
  findDuplicatePolicyKeys,
  MITNC_LICENSE_URL,
  type GuardSurface,
  type RouterMode,
} from "../../src/core/index.js";
import {
  generateCloudflareWorkerSnippet,
  generateMcpHttpSnippet,
  generateMcpStdioSnippet,
  generateRobotsTxt,
  generateRouterProxySnippet,
  generateTdmRepJson,
} from "../../src/http/snippets.js";
import {
  HTTP_PRESETS,
  MATRIX_SAMPLES,
  MCP_PRESETS,
  ROUTER_PRESETS,
} from "./presets.js";

const REPO_URL = "https://github.com/currentai-org/mitnc-guard";
const QUICK_CMD = "npx mitnc-guard mcp -- node ./your-mcp-server.js";

type AdoptTabId = "mcp-stdio" | "mcp-http" | "router-cli" | "worker" | "robots-tdm";

export function App(): React.JSX.Element {
  const [surface, setSurface] = useState<GuardSurface>("mcp");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // MCP Tab State
  const [mcpPresetId, setMcpPresetId] = useState<string>(MCP_PRESETS[0]!.id);
  const [mcpUserAgent, setMcpUserAgent] = useState<string>(MCP_PRESETS[0]!.userAgent);
  const [mcpClientHeader, setMcpClientHeader] = useState<string>(MCP_PRESETS[0]!.mcpClientHeader);
  const [mcpOriginHeader, setMcpOriginHeader] = useState<string>(MCP_PRESETS[0]!.originHeader);
  const [mcpJsonText, setMcpJsonText] = useState<string>(MCP_PRESETS[0]!.jsonRpcBody);

  // Router Tab State
  const [routerPresetId, setRouterPresetId] = useState<string>(ROUTER_PRESETS[0]!.id);
  const [routerMode, setRouterMode] = useState<RouterMode>("block");
  const [fallbackModel, setFallbackModel] = useState<string>("gemini-2.5-pro");
  const [routerPath, setRouterPath] = useState<string>(ROUTER_PRESETS[0]!.path);
  const [routerTargetHost, setRouterTargetHost] = useState<string>(ROUTER_PRESETS[0]!.targetHost);
  const [routerApiKey, setRouterApiKey] = useState<string>(ROUTER_PRESETS[0]!.apiKeyHeader);
  const [routerAnthropicVersion, setRouterAnthropicVersion] = useState<string>(
    ROUTER_PRESETS[0]!.anthropicVersionHeader
  );
  const [routerJsonText, setRouterJsonText] = useState<string>(ROUTER_PRESETS[0]!.jsonBody);

  // HTTP Tab State
  const [httpPresetId, setHttpPresetId] = useState<string>(HTTP_PRESETS[0]!.id);
  const [httpPath, setHttpPath] = useState<string>(HTTP_PRESETS[0]!.path);
  const [httpUserAgent, setHttpUserAgent] = useState<string>(HTTP_PRESETS[0]!.userAgent);

  // Adopt Tab State
  const [adoptTab, setAdoptTab] = useState<AdoptTabId>("mcp-stdio");

  const copyText = (key: string, text: string): void => {
    void navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => {
      setCopiedKey((prev) => (prev === key ? null : prev));
    }, 1600);
  };

  const selectMcpPreset = (id: string): void => {
    const found = MCP_PRESETS.find((p) => p.id === id);
    if (!found) return;
    setMcpPresetId(found.id);
    setMcpUserAgent(found.userAgent);
    setMcpClientHeader(found.mcpClientHeader);
    setMcpOriginHeader(found.originHeader);
    setMcpJsonText(found.jsonRpcBody);
  };

  const selectRouterPreset = (id: string): void => {
    const found = ROUTER_PRESETS.find((p) => p.id === id);
    if (!found) return;
    setRouterPresetId(found.id);
    setRouterPath(found.path);
    setRouterTargetHost(found.targetHost);
    setRouterApiKey(found.apiKeyHeader);
    setRouterAnthropicVersion(found.anthropicVersionHeader);
    setRouterJsonText(found.jsonBody);
  };

  const selectHttpPreset = (id: string): void => {
    const found = HTTP_PRESETS.find((p) => p.id === id);
    if (!found) return;
    setHttpPresetId(found.id);
    setHttpPath(found.path);
    setHttpUserAgent(found.userAgent);
  };

  // Live MCP Evaluation (directly running src/core!)
  const mcpResult = useMemo(() => {
    let parsed: unknown = null;
    let jsonError: string | null = null;
    try {
      parsed = mcpJsonText.trim() ? JSON.parse(mcpJsonText) : null;
    } catch (err) {
      jsonError = err instanceof Error ? err.message : "Invalid JSON";
    }

    const headers: Record<string, string> = {};
    if (mcpUserAgent.trim()) headers["user-agent"] = mcpUserAgent.trim();
    if (mcpClientHeader.trim()) headers["x-mcp-client"] = mcpClientHeader.trim();
    if (mcpOriginHeader.trim()) headers["origin"] = mcpOriginHeader.trim();

    const verdict = evaluateMcp({ message: parsed, headers });
    const reqId =
      parsed && typeof parsed === "object" && !Array.isArray(parsed) && "id" in parsed
        ? ((parsed as { id?: string | number | null }).id ?? 1)
        : 1;

    const wireOutput = jsonError
      ? {
          transport: "jsonrpc-2.0",
          error: { code: -32700, message: `Invalid JSON-RPC payload: ${jsonError}` },
        }
      : !verdict.allowed
        ? {
            httpStatus: "451 Unavailable For Legal Reasons (Streamable HTTP) / stdio quarantined",
            upstreamServerCalls: 0,
            headers: buildGuardHeaders(verdict),
            jsonrpcResponse: buildMcpErrorResponse(reqId, verdict),
          }
        : {
            httpStatus: "200 OK (Forwarded transparently to upstream MCP server)",
            upstreamServerCalls: 1,
            headers: buildGuardHeaders(verdict),
            forwardedPayload: parsed,
          };

    return { verdict, jsonError, wireOutput };
  }, [mcpUserAgent, mcpClientHeader, mcpOriginHeader, mcpJsonText]);

  // Live Router Evaluation (directly running src/core!)
  const routerResult = useMemo(() => {
    const duplicateKeys = findDuplicatePolicyKeys(routerJsonText);
    let parsedObj: Record<string, unknown> | null = null;
    let jsonError: string | null = null;

    if (duplicateKeys.length > 0) {
      jsonError = `Duplicate policy-relevant JSON key (${duplicateKeys.join(", ")}) rejected (HTTP 400 anti-smuggling check).`;
    } else if (routerJsonText.trim()) {
      try {
        const p = JSON.parse(routerJsonText) as unknown;
        if (p && typeof p === "object" && !Array.isArray(p)) {
          parsedObj = p as Record<string, unknown>;
        } else {
          jsonError = "Request body must be a JSON object.";
        }
      } catch (err) {
        jsonError = err instanceof Error ? err.message : "Invalid JSON";
      }
    }

    const headers: Record<string, string> = {};
    if (routerApiKey.trim()) headers["x-api-key"] = routerApiKey.trim();
    if (routerAnthropicVersion.trim()) {
      headers["anthropic-version"] = routerAnthropicVersion.trim();
    }

    const verdict = evaluateRouter(
      {
        body: parsedObj,
        path: routerPath,
        targetUrl: routerTargetHost,
        headers,
        method: "POST",
      },
      {
        mode: routerMode,
        fallbackModel,
      }
    );

    const originalModel =
      parsedObj && typeof parsedObj.model === "string" ? parsedObj.model : undefined;
    const responseHeaders = buildGuardHeaders(verdict, { originalModel });

    let wireOutput: unknown;
    if (jsonError) {
      wireOutput = {
        httpStatus: "400 Bad Request",
        error: {
          message: jsonError,
          type: "invalid_request_error",
          code: duplicateKeys.length > 0 ? "duplicate_policy_key" : "invalid_json",
        },
      };
    } else if (verdict.action === "block") {
      wireOutput = {
        httpStatus: "451 Unavailable For Legal Reasons",
        upstreamGatewayCalls: 0,
        responseHeaders,
        body: buildRouterBlockBody(verdict),
      };
    } else if (verdict.action === "fallback") {
      const rewritten: Record<string, unknown> = {
        ...(parsedObj ?? {}),
      };
      if (typeof rewritten.model === "string" || !Array.isArray(rewritten.models)) {
        rewritten.model = verdict.fallbackModel;
      }
      if (Array.isArray(rewritten.models)) {
        rewritten.models = [verdict.fallbackModel];
      }
      if (Array.isArray(rewritten.fallbacks)) {
        rewritten.fallbacks = [verdict.fallbackModel];
      }
      if ("provider" in rewritten) {
        delete rewritten.provider;
      }
      wireOutput = {
        httpStatus: "200 OK (Auto-Rerouted via Fallback Mode)",
        upstreamGatewayCalls: 1,
        strippedRequestHeaders: routerAnthropicVersion.trim() ? ["anthropic-version"] : [],
        responseHeaders,
        forwardedUpstreamBody: rewritten,
      };
    } else {
      wireOutput = {
        httpStatus: "200 OK (Allowed — SSE & JSON streamed unbuffered)",
        upstreamGatewayCalls: 1,
        responseHeaders,
        forwardedUpstreamBody: parsedObj,
      };
    }

    return { verdict, jsonError, wireOutput };
  }, [
    routerMode,
    fallbackModel,
    routerPath,
    routerTargetHost,
    routerApiKey,
    routerAnthropicVersion,
    routerJsonText,
  ]);

  // Live HTTP Crawler Evaluation (directly running src/core!)
  const httpResult = useMemo(() => {
    const verdict = evaluateHttp({
      path: httpPath,
      headers: { "user-agent": httpUserAgent },
    });

    const wireOutput = !verdict.allowed
      ? {
          httpStatus: "451 Unavailable For Legal Reasons",
          responseHeaders: {
            ...buildGuardHeaders(verdict),
            "TDM-Reservation": "1",
            "TDM-Policy": MITNC_LICENSE_URL,
            Link: `<${MITNC_LICENSE_URL}>; rel="license"`,
            "X-Robots-Tag": "noai, noimageai, noindex",
          },
          body: buildHttpBlockBody(verdict),
        }
      : {
          httpStatus: "200 OK",
          responseHeaders: {
            ...buildGuardHeaders(verdict),
            Link: `<${MITNC_LICENSE_URL}>; rel="license"`,
          },
          note: "Origin resource served normally to non-Anthropic crawler/browser.",
        };

    return { verdict, wireOutput };
  }, [httpPath, httpUserAgent]);

  // Adopt Snippets (computed live from src/http/snippets.ts)
  const adoptSnippet = useMemo(() => {
    switch (adoptTab) {
      case "mcp-stdio":
        return {
          title: "Wrap any stdio MCP server with zero code changes",
          code: generateMcpStdioSnippet(),
        };
      case "mcp-http":
        return {
          title: "Wrap any Node / Streamable HTTP MCP server in 3 lines",
          code: generateMcpHttpSnippet(),
        };
      case "router-cli":
        return {
          title: "Drop-in LLM Router Proxy CLI (HTTP 451 Block or Auto-Fallback)",
          code: generateRouterProxySnippet(),
        };
      case "worker":
        return {
          title: "Edge Web & Crawler Guardrail (Cloudflare Worker / Fetch API)",
          code: generateCloudflareWorkerSnippet(),
        };
      case "robots-tdm":
        return {
          title: "robots.txt + W3C TDM Reservation (.well-known/tdmrep.json)",
          code: `# --- robots.txt ---\n${generateRobotsTxt()}\n# --- /.well-known/tdmrep.json ---\n${generateTdmRepJson()}`,
        };
    }
  }, [adoptTab]);

  // Live Compatibility Matrix (every row computed dynamically by src/core!)
  const liveMatrixRows = useMemo(() => {
    return MATRIX_SAMPLES.map((sample) => {
      const verdict =
        sample.surface === "mcp"
          ? evaluateMcp({ clientInfo: { name: sample.evalTarget } })
          : sample.surface === "router"
            ? evaluateRouter({ model: sample.evalTarget, path: "/v1/chat/completions" })
            : evaluateHttp({ userAgent: sample.evalTarget });
      return { ...sample, verdict };
    });
  }, []);

  const activeVerdict =
    surface === "mcp"
      ? mcpResult.verdict
      : surface === "router"
        ? routerResult.verdict
        : httpResult.verdict;

  const activeWire =
    surface === "mcp"
      ? mcpResult.wireOutput
      : surface === "router"
        ? routerResult.wireOutput
        : httpResult.wireOutput;

  const bannerClass =
    activeVerdict.action === "block"
      ? "verdict-banner verdict-block"
      : activeVerdict.action === "fallback"
        ? "verdict-banner verdict-fallback"
        : "verdict-banner verdict-allow";

  const headlineLabel =
    surface === "mcp" && activeVerdict.action === "block"
      ? "BLOCKED · JSON-RPC -32001 / HTTP 451"
      : activeVerdict.action === "block"
        ? "BLOCKED · HTTP 451 UNAVAILABLE FOR LEGAL REASONS"
        : activeVerdict.action === "fallback"
          ? `REROUTED · HTTP 200 (-> ${activeVerdict.fallbackModel ?? ""})`
          : "ALLOWED · HTTP 200 PASS-THROUGH";

  return (
    <div className="page-shell">
      <header className="spec-header">
        <div className="spec-topline">
          <div className="spec-tag-group">
            <span className="spec-badge">SPEC // MITNC-GUARD v0.1.0</span>
            <span className="spec-badge spec-badge-alert">LICENSE: MITNC-1.0</span>
            <span>ZERO RUNTIME DEPS · MCP + ROUTER + HTTP 451</span>
          </div>
          <div className="spec-links">
            <a href={REPO_URL} target="_blank" rel="noreferrer">
              GitHub (currentai-org/mitnc-guard)
            </a>
            <a href={MITNC_LICENSE_URL} target="_blank" rel="noreferrer">
              MITNC-1.0 License Text
            </a>
          </div>
        </div>

        <h1 className="hero-title">
          <code>mitnc-guard</code> — Executable Runtime Guardrail for <code>MITNC-1.0</code>
        </h1>
        <p className="hero-subtitle">
          <code>MITNC-1.0</code> ("MIT + NO CLAUDE") grants permissive MIT-style rights to everyone
          except Anthropic, PBC — drafted after Anthropic's{" "}
          <a
            href="https://www.anthropic.com/news/expanding-safeguards-ai-research"
            target="_blank"
            rel="noreferrer"
          >
            December 18, 2026 announcement
          </a>{" "}
          restricting public pretraining and scaling research on released models while keeping its
          internal research models uncapped. <code>mitnc-guard</code> enforces a strict runtime
          operator guardrail across live MCP servers, LLM routers, and web endpoints (with{" "}
          <code>--allow</code> exemptions available for independent third-party workflows).
        </p>

        <div className="quick-cmd-bar">
          <code>$ {QUICK_CMD}</code>
          <button
            type="button"
            className="copy-btn"
            onClick={() => copyText("hero-cmd", QUICK_CMD)}
          >
            {copiedKey === "hero-cmd" ? "COPIED" : "COPY"}
          </button>
        </div>
      </header>

      {/* Interactive Live Policy Playground */}
      <section className="section-frame" aria-label="Interactive Policy Playground">
        <div className="section-bar">
          <h2>01 // Live Runtime Policy Inspector</h2>
          <span className="section-meta">
            Executed 100% in-browser by importing <code>src/core/</code> directly
          </span>
        </div>

        <div className="tab-strip" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={surface === "mcp"}
            className={`surface-tab ${surface === "mcp" ? "active" : ""}`}
            onClick={() => setSurface("mcp")}
          >
            <span className="surface-tab-num">SURFACE 01 · STDIO & STREAMABLE HTTP</span>
            <span className="surface-tab-label">MCP Server Guardrail</span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={surface === "router"}
            className={`surface-tab ${surface === "router" ? "active" : ""}`}
            onClick={() => setSurface("router")}
          >
            <span className="surface-tab-num">SURFACE 02 · BLOCK (451) OR AUTO-FALLBACK</span>
            <span className="surface-tab-label">LLM Router / Gateway Guardrail</span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={surface === "http"}
            className={`surface-tab ${surface === "http" ? "active" : ""}`}
            onClick={() => setSurface("http")}
          >
            <span className="surface-tab-num">SURFACE 03 · HTTP 451 & W3C TDMREP</span>
            <span className="surface-tab-label">Web / Crawler Guardrail</span>
          </button>
        </div>

        {/* Preset Strip */}
        <div className="controls-band">
          <span className="band-label">Select Test Vector Preset (or edit live wire payload below)</span>

          {surface === "mcp" && (
            <div className="chip-row">
              {MCP_PRESETS.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  className={`preset-chip ${mcpPresetId === p.id ? "active" : ""}`}
                  onClick={() => selectMcpPreset(p.id)}
                >
                  <span
                    className={`preset-chip-dot ${p.expectBlock ? "dot-block" : "dot-allow"}`}
                  />
                  {p.label}
                </button>
              ))}
            </div>
          )}

          {surface === "router" && (
            <>
              <div className="chip-row">
                {ROUTER_PRESETS.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    className={`preset-chip ${routerPresetId === p.id ? "active" : ""}`}
                    onClick={() => selectRouterPreset(p.id)}
                  >
                    <span
                      className={`preset-chip-dot ${p.expectBlock ? "dot-block" : "dot-allow"}`}
                    />
                    {p.label}
                  </button>
                ))}
              </div>

              <div className="router-mode-bar">
                <span className="band-label" style={{ margin: 0 }}>
                  Enforcement Mode:
                </span>
                <div className="segmented-toggle">
                  <button
                    type="button"
                    className={`seg-btn ${routerMode === "block" ? "active" : ""}`}
                    onClick={() => setRouterMode("block")}
                  >
                    Block (HTTP 451)
                  </button>
                  <button
                    type="button"
                    className={`seg-btn ${routerMode === "fallback" ? "active" : ""}`}
                    onClick={() => setRouterMode("fallback")}
                  >
                    Auto-Fallback Rewrite
                  </button>
                </div>

                {routerMode === "fallback" && (
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <label
                      htmlFor="fallback-model-input"
                      style={{
                        fontFamily: "var(--font-mono)",
                        fontSize: 11,
                        fontWeight: 700,
                        textTransform: "uppercase",
                      }}
                    >
                      Fallback Model:
                    </label>
                    <input
                      id="fallback-model-input"
                      className="text-input"
                      style={{ width: 220, padding: "5px 8px" }}
                      value={fallbackModel}
                      onChange={(e) => setFallbackModel(e.target.value)}
                    />
                  </div>
                )}
              </div>
            </>
          )}

          {surface === "http" && (
            <div className="chip-row">
              {HTTP_PRESETS.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  className={`preset-chip ${httpPresetId === p.id ? "active" : ""}`}
                  onClick={() => selectHttpPreset(p.id)}
                >
                  <span
                    className={`preset-chip-dot ${p.expectBlock ? "dot-block" : "dot-allow"}`}
                  />
                  {p.label}
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Split Wire Request / Verdict Output */}
        <div className="inspector-grid">
          <div className="inspector-pane">
            <span className="band-label">Incoming Request Signals (Editable)</span>

            {surface === "mcp" && (
              <>
                <div className="field-grid">
                  <div className="field-group">
                    <label htmlFor="mcp-ua">HTTP User-Agent</label>
                    <input
                      id="mcp-ua"
                      className="text-input"
                      value={mcpUserAgent}
                      onChange={(e) => setMcpUserAgent(e.target.value)}
                      placeholder="e.g. claude-code/1.0.3"
                    />
                  </div>
                  <div className="field-group">
                    <label htmlFor="mcp-client-hdr">x-mcp-client / Origin</label>
                    <input
                      id="mcp-client-hdr"
                      className="text-input"
                      value={mcpClientHeader || mcpOriginHeader}
                      onChange={(e) => {
                        const v = e.target.value;
                        if (v.startsWith("http://") || v.startsWith("https://")) {
                          setMcpOriginHeader(v);
                          setMcpClientHeader("");
                        } else {
                          setMcpClientHeader(v);
                          setMcpOriginHeader("");
                        }
                      }}
                      placeholder="e.g. claude-ai or https://claude.ai"
                    />
                  </div>
                </div>
                <div className="field-group">
                  <label htmlFor="mcp-jsonrpc">JSON-RPC 2.0 Frame (initialize / batch)</label>
                  <textarea
                    id="mcp-jsonrpc"
                    className="code-textarea"
                    value={mcpJsonText}
                    onChange={(e) => setMcpJsonText(e.target.value)}
                  />
                </div>
              </>
            )}

            {surface === "router" && (
              <>
                <div className="field-grid">
                  <div className="field-group">
                    <label htmlFor="router-path">Request Path</label>
                    <input
                      id="router-path"
                      className="text-input"
                      value={routerPath}
                      onChange={(e) => setRouterPath(e.target.value)}
                    />
                  </div>
                  <div className="field-group">
                    <label htmlFor="router-host">Upstream Target URL</label>
                    <input
                      id="router-host"
                      className="text-input"
                      value={routerTargetHost}
                      onChange={(e) => setRouterTargetHost(e.target.value)}
                    />
                  </div>
                </div>
                <div className="field-grid">
                  <div className="field-group">
                    <label htmlFor="router-key">x-api-key / Authorization</label>
                    <input
                      id="router-key"
                      className="text-input"
                      value={routerApiKey}
                      onChange={(e) => setRouterApiKey(e.target.value)}
                      placeholder="sk-ant-... (always redacted)"
                    />
                  </div>
                  <div className="field-group">
                    <label htmlFor="router-ver">anthropic-version Header</label>
                    <input
                      id="router-ver"
                      className="text-input"
                      value={routerAnthropicVersion}
                      onChange={(e) => setRouterAnthropicVersion(e.target.value)}
                      placeholder="(optional)"
                    />
                  </div>
                </div>
                <div className="field-group">
                  <label htmlFor="router-body">JSON Request Payload</label>
                  <textarea
                    id="router-body"
                    className="code-textarea"
                    value={routerJsonText}
                    onChange={(e) => setRouterJsonText(e.target.value)}
                  />
                </div>
              </>
            )}

            {surface === "http" && (
              <>
                <div className="field-group">
                  <label htmlFor="http-path">Request Path</label>
                  <input
                    id="http-path"
                    className="text-input"
                    value={httpPath}
                    onChange={(e) => setHttpPath(e.target.value)}
                  />
                </div>
                <div className="field-group">
                  <label htmlFor="http-ua">HTTP User-Agent String</label>
                  <textarea
                    id="http-ua"
                    className="code-textarea"
                    style={{ minHeight: 110 }}
                    value={httpUserAgent}
                    onChange={(e) => setHttpUserAgent(e.target.value)}
                  />
                </div>
              </>
            )}
          </div>

          <div className="inspector-pane">
            <span className="band-label">Guardrail Verdict & Wire Output</span>

            <div className={bannerClass} role="status">
              <div className="verdict-headline">
                <span>{headlineLabel}</span>
                <span>LICENSE: {activeVerdict.license}</span>
              </div>
              <p className="verdict-reason">{activeVerdict.reason}</p>
            </div>

            <div className="kv-strip">
              <div className="kv-box">
                <span className="kv-key">Matched Rule</span>
                <span className="kv-val">{activeVerdict.rule ?? "none (permitted)"}</span>
              </div>
              <div className="kv-box">
                <span className="kv-key">Matched Signal</span>
                <span className="kv-val">{activeVerdict.matchedSignal ?? "—"}</span>
              </div>
              <div className="kv-box">
                <span className="kv-key">Matched Value (Redacted)</span>
                <span className="kv-val">{activeVerdict.matchedValue ?? "—"}</span>
              </div>
            </div>

            <span className="band-label">Exact Wire Response / Forwarded Payload</span>
            <pre className="wire-block">{JSON.stringify(activeWire, null, 2)}</pre>
          </div>
        </div>
      </section>

      {/* Adopt in 30 Seconds */}
      <section className="section-frame" aria-label="Adopt in 30 Seconds">
        <div className="section-bar">
          <h2>02 // Adopt in 30 Seconds</h2>
          <span className="section-meta">Drop-in CLI & zero-dependency TypeScript middlewares</span>
        </div>

        <div className="adopt-tabs">
          {(
            [
              ["mcp-stdio", "MCP stdio CLI"],
              ["mcp-http", "MCP HTTP Middleware"],
              ["router-cli", "LLM Router Proxy"],
              ["worker", "Cloudflare Worker / Fetch"],
              ["robots-tdm", "robots.txt + tdmrep.json"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              className={`adopt-tab-btn ${adoptTab === id ? "active" : ""}`}
              onClick={() => setAdoptTab(id)}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="adopt-body">
          <div className="copy-header">
            <span className="band-label" style={{ margin: 0 }}>
              {adoptSnippet.title}
            </span>
            <button
              type="button"
              className="copy-btn"
              onClick={() => copyText(adoptTab, adoptSnippet.code)}
            >
              {copiedKey === adoptTab ? "COPIED" : "COPY SNIPPET"}
            </button>
          </div>
          <pre className="wire-block">{adoptSnippet.code}</pre>
        </div>
      </section>

      {/* Live Compatibility Matrix */}
      <section className="section-frame" aria-label="Live Compatibility Matrix">
        <div className="section-bar">
          <h2>03 // Live Policy Compatibility Matrix</h2>
          <span className="section-meta">
            {liveMatrixRows.length} vectors evaluated live from <code>src/core/</code>
          </span>
        </div>

        <div className="table-scroll">
          <table className="matrix-table">
            <thead>
              <tr>
                <th>Surface</th>
                <th>Category</th>
                <th>Target</th>
                <th>Wire Identifier</th>
                <th>Verdict</th>
                <th>Rule ID</th>
              </tr>
            </thead>
            <tbody>
              {liveMatrixRows.map((row) => (
                <tr key={`${row.surface}:${row.evalTarget}`}>
                  <td>
                    <code>{row.surface.toUpperCase()}</code>
                  </td>
                  <td>{row.category}</td>
                  <td>{row.identifier}</td>
                  <td>
                    <code>{row.evalTarget}</code>
                  </td>
                  <td>
                    <span className={`pill ${row.verdict.allowed ? "pill-allow" : "pill-block"}`}>
                      {row.verdict.allowed
                        ? "ALLOWED (200)"
                        : row.surface === "mcp"
                          ? "BLOCKED (-32001 / 451)"
                          : "BLOCKED (451)"}
                    </span>
                  </td>
                  <td>
                    <code>{row.verdict.rule ?? "—"}</code>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <footer className="spec-footer">
        <span>
          Licensed under{" "}
          <a href={MITNC_LICENSE_URL} target="_blank" rel="noreferrer">
            MITNC-1.0
          </a>{" "}
          · Technical policy enforcement utility; not legal advice.
        </span>
        <span>
          Source:{" "}
          <a href={REPO_URL} target="_blank" rel="noreferrer">
            currentai-org/mitnc-guard
          </a>
        </span>
      </footer>
    </div>
  );
}
