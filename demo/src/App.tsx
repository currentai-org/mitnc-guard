import React, { useId, useMemo, useRef, useState } from "react";
import type { GuardVerdict } from "../../src/core/index.js";
import { generateCloudflareWorkerSnippet } from "../../src/http/snippets.js";
import { SCENARIOS, SURFACES, type RequestDraft, type Surface } from "./presets.js";
import { simulate, type Simulation } from "./simulate.js";

const REPO_URL = "https://github.com/currentai-org/mitnc-guard";
const LICENSE_URL = `${REPO_URL}/blob/main/LICENSE`;
const INSTALL = "npm install github:currentai-org/mitnc-guard";
const NPX = "npx github:currentai-org/mitnc-guard";

interface Snippet {
  caption: string;
  code: string;
}

const SNIPPETS: Record<Surface, Snippet[]> = {
  mcp: [
    { caption: "Wrap a stdio MCP server", code: `${NPX} mcp --require-initialize -- node ./server.js` },
    {
      caption: "Or guard a Streamable HTTP server",
      code: `${NPX} mcp-http --target http://127.0.0.1:3001/mcp --port 8788 --require-initialize`,
    },
  ],
  router: [
    { caption: "Block Claude models with HTTP 451", code: `${NPX} proxy --target https://openrouter.ai/api --port 8787` },
    {
      caption: "Or reroute them to another model",
      code: `${NPX} proxy --target https://openrouter.ai/api --port 8787 \\\n  --mode fallback --fallback-model google/gemini-2.5-pro`,
    },
  ],
  http: [
    {
      caption: "Add robots.txt, tdmrep.json, llms.txt and agents.md",
      code: `${NPX} init --dir public --with-discovery`,
    },
    { caption: "Answer Claude crawlers with HTTP 451 at the edge", code: generateCloudflareWorkerSnippet() },
  ],
};

const OUTCOME_TEXT: Record<Surface, { block: string; allow: string }> = {
  mcp: {
    block: "The guard answers with JSON-RPC error -32001. Your MCP server never sees the request.",
    allow: "The request passes through to your MCP server unchanged.",
  },
  router: {
    block: "The guard answers with HTTP 451. The model provider is never called.",
    allow: "The request goes to the model provider unchanged.",
  },
  http: {
    block: "The guard answers with HTTP 451 and a TDM reservation. Your page is never served.",
    allow: "The page is served as usual.",
  },
};

function useCopy(): [string | null, (key: string, text: string) => void] {
  const [copied, setCopied] = useState<string | null>(null);
  const timer = useRef<number>();
  const copy = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).then(
      () => setCopied(key),
      () => setCopied(null)
    );
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setCopied(null), 1600);
  };
  return [copied, copy];
}

function CopyButton({ id, text, what, copied, onCopy }: {
  id: string;
  text: string;
  what: string;
  copied: string | null;
  onCopy: (key: string, text: string) => void;
}) {
  const done = copied === id;
  return (
    <button type="button" className="copy" onClick={() => onCopy(id, text)}>
      {done ? "Copied" : "Copy"}
      <span className="sr-only"> {what}</span>
      <span role="status" className="sr-only">{done ? "Copied to clipboard" : ""}</span>
    </button>
  );
}

/** Accessible tab row: arrow keys move between tabs, as in the WAI-ARIA tabs pattern. */
function TabRow<T extends string>({ label, tabs, value, onChange, idPrefix }: {
  label: string;
  tabs: Array<{ id: T; label: string; blurb?: string }>;
  value: T;
  onChange: (id: T) => void;
  idPrefix: string;
}) {
  const refs = useRef<Array<HTMLButtonElement | null>>([]);
  const onKeyDown = (event: React.KeyboardEvent, index: number) => {
    const step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    if (!step) return;
    event.preventDefault();
    const next = (index + step + tabs.length) % tabs.length;
    onChange(tabs[next]!.id);
    refs.current[next]?.focus();
  };
  return (
    <div role="tablist" aria-label={label} className="tabs">
      {tabs.map((tab, index) => (
        <button
          key={tab.id}
          ref={(el) => {
            refs.current[index] = el;
          }}
          type="button"
          role="tab"
          id={`${idPrefix}-tab-${tab.id}`}
          aria-controls={`${idPrefix}-panel`}
          aria-selected={tab.id === value}
          tabIndex={tab.id === value ? 0 : -1}
          className="tab"
          onClick={() => onChange(tab.id)}
          onKeyDown={(event) => onKeyDown(event, index)}
        >
          <span className="tab-label">{tab.label}</span>
          {tab.blurb && <span className="tab-blurb">{tab.blurb}</span>}
        </button>
      ))}
    </div>
  );
}

function verdictSummary(surface: Surface, name: string, sim: Simulation) {
  const verdict = sim.verdict;
  if (!verdict) return { tone: "error", code: "400", title: "This request can't be read", text: sim.error ?? "" };
  if (verdict.action === "block") {
    return { tone: "block", code: "451", title: `${name} is blocked`, text: OUTCOME_TEXT[surface].block };
  }
  if (verdict.action === "fallback") {
    return {
      tone: "reroute",
      code: "200",
      title: `${name} is rerouted`,
      text: `The guard rewrites the excluded Claude model to ${verdict.fallbackModel} and forwards the request.`,
    };
  }
  return { tone: "allow", code: "200", title: `${name} gets through`, text: OUTCOME_TEXT[surface].allow };
}

function VerdictCard({ surface, name, sim }: { surface: Surface; name: string; sim: Simulation }) {
  const summary = verdictSummary(surface, name, sim);
  const verdict: GuardVerdict | null = sim.verdict;
  const label = { block: "Blocked", allow: "Allowed", reroute: "Rerouted", error: "Invalid" }[summary.tone];
  return (
    <section className={`verdict verdict-${summary.tone}`} aria-live="polite" aria-label="Verdict">
      <div className="verdict-status">
        <span className="verdict-label">{label}</span>
        <span className="verdict-code">{summary.code}</span>
      </div>
      <div className="verdict-body">
        <h3>{summary.title}</h3>
        <p>{summary.text}</p>
        {verdict && (
          <dl className="facts">
            <div>
              <dt>Why</dt>
              <dd>{verdict.reason}</dd>
            </div>
            {verdict.rule && (
              <div>
                <dt>Rule</dt>
                <dd>
                  <code>{verdict.rule}</code>
                </dd>
              </div>
            )}
            {verdict.matchedSignal && (
              <div>
                <dt>Matched</dt>
                <dd>
                  <code>{verdict.matchedSignal}</code> {verdict.matchedValue && <>= <code>{verdict.matchedValue}</code></>}
                  {verdict.matchedValue?.includes("[redacted]") && <span className="badge">Secret redacted</span>}
                </dd>
              </div>
            )}
          </dl>
        )}
      </div>
    </section>
  );
}

function Field({ label, hint, children }: {
  label: string;
  hint?: string;
  children: (props: { id: string; "aria-describedby"?: string }) => React.ReactNode;
}) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children({ id, "aria-describedby": hint ? `${id}-hint` : undefined })}
      {hint && (
        <p className="hint" id={`${id}-hint`}>
          {hint}
        </p>
      )}
    </div>
  );
}

function CustomizeForm({ surface, draft, onChange }: {
  surface: Surface;
  draft: RequestDraft;
  onChange: (patch: Partial<RequestDraft>) => void;
}) {
  const text = (key: keyof RequestDraft, label: string, hint?: string, type = "text") => (
    <Field label={label} hint={hint}>
      {(props) => (
        <input
          {...props}
          type={type}
          autoComplete="off"
          value={draft[key]}
          spellCheck={false}
          onChange={(e) => onChange({ [key]: e.target.value })}
        />
      )}
    </Field>
  );
  return (
    <div className="form">
      {surface === "router" && (
        <fieldset className="mode">
          <legend>When a Claude model is requested</legend>
          {(["block", "fallback"] as const).map((mode) => (
            <label key={mode}>
              <input type="radio" name="mode" checked={draft.mode === mode} onChange={() => onChange({ mode })} />
              {mode === "block" ? "Block it (451)" : "Reroute it"}
            </label>
          ))}
        </fieldset>
      )}
      {surface === "router" && draft.mode === "fallback" && text("fallbackModel", "Reroute to model")}
      {surface !== "router" && text("userAgent", "User-Agent header")}
      {surface === "mcp" && text("origin", "Origin header", "Browsers send this. Anthropic hosts such as https://claude.ai are blocked.")}
      {surface === "http" && text("origin", "Referer header", "Only the host counts, so https://example.com/claude-review passes.")}
      {surface === "http" && text("path", "Path", "Sites usually serve /robots.txt and other discovery files before the guard runs.")}
      {surface === "router" && text("target", "Upstream URL")}
      {surface === "router" && text("path", "Path")}
      {surface === "router" &&
        text("apiKey", "x-api-key header", "Uses a fake key. Anthropic keys (sk-ant-…) are blocked and never echoed back.", "password")}
      {surface !== "http" && (
        <Field
          label={surface === "mcp" ? "JSON-RPC message" : "Request body (JSON)"}
          hint={surface === "mcp" ? "With --require-initialize the guard also rejects any message sent before an allowed initialize." : undefined}
        >
          {(props) => (
            <textarea
              {...props}
              rows={9}
              value={draft.body}
              spellCheck={false}
              onChange={(e) => onChange({ body: e.target.value })}
            />
          )}
        </Field>
      )}
    </div>
  );
}

function WireView({ sim }: { sim: Simulation }) {
  const { status, headers, body, bodyLabel } = sim.wire;
  const lines = Object.entries(headers).map(([k, v]) => `${k}: ${v}`);
  const head = status ? [`HTTP/1.1 ${status}`, ...lines].join("\n") : lines.join("\n");
  const headLabel = status ? "Response the guard sends" : "Headers the guard adds to the upstream response";
  const shown = typeof body === "string" ? body : JSON.stringify(body, null, 2);
  return (
    <div className="wire">
      <p className="wire-label">{headLabel}</p>
      <pre className="code" tabIndex={0} aria-label={headLabel}>{head}</pre>
      <p className="wire-label">{bodyLabel}</p>
      <pre className="code" tabIndex={0} aria-label={bodyLabel}>{shown}</pre>
    </div>
  );
}

export function App(): React.JSX.Element {
  const [surface, setSurface] = useState<Surface>("mcp");
  const [selected, setSelected] = useState<Record<Surface, string | null>>({
    mcp: SCENARIOS.mcp[0]!.id,
    router: SCENARIOS.router[0]!.id,
    http: SCENARIOS.http[0]!.id,
  });
  const [drafts, setDrafts] = useState<Record<Surface, RequestDraft>>({
    mcp: SCENARIOS.mcp[0]!.request,
    router: SCENARIOS.router[0]!.request,
    http: SCENARIOS.http[0]!.request,
  });
  const [snippetTab, setSnippetTab] = useState<Surface>("mcp");
  const [copied, copy] = useCopy();

  const draft = drafts[surface];
  const sim = useMemo(() => simulate(surface, draft), [surface, draft]);
  const scenario = SCENARIOS[surface].find((s) => s.id === selected[surface]);

  const pick = (id: string) => {
    const next = SCENARIOS[surface].find((s) => s.id === id);
    if (!next) return;
    setSelected((prev) => ({ ...prev, [surface]: id }));
    setDrafts((prev) => ({ ...prev, [surface]: next.request }));
  };
  const edit = (patch: Partial<RequestDraft>) => {
    setSelected((prev) => ({ ...prev, [surface]: null }));
    setDrafts((prev) => ({ ...prev, [surface]: { ...prev[surface], ...patch } }));
  };

  return (
    <div className="page">
      <header className="topbar">
        <a className="brand" href="#top">
          mitnc-guard
        </a>
        <nav aria-label="Project links">
          <a href={REPO_URL}>GitHub</a>
          <a href={LICENSE_URL}>License</a>
        </nav>
      </header>

      <main id="top">
        <section className="hero">
          <h1>Keep Claude out. Let everyone else in.</h1>
          <p className="lede">
            <strong>mitnc-guard</strong> enforces the MITNC-1.0 license (MIT + NO CLAUDE) while your service runs. It
            turns away Anthropic and Claude clients on your <strong>MCP servers</strong>, <strong>LLM routers</strong>{" "}
            and <strong>websites</strong>, and lets every other agent, model and browser through.
          </p>
          <div className="command">
            <code>{INSTALL}</code>
            <CopyButton id="install" text={INSTALL} what="install command" copied={copied} onCopy={copy} />
          </div>
          <p className="hero-links">
            <a href={REPO_URL}>Read the docs on GitHub</a>
            <span aria-hidden="true">·</span>
            <a href={LICENSE_URL}>Read the MITNC-1.0 license</a>
          </p>
        </section>

        <section className="panel" aria-labelledby="try-heading">
          <h2 id="try-heading">Test a request</h2>
          <p className="section-lede">Pick where the guard sits, then pick who is knocking.</p>

          <TabRow label="Where the guard sits" tabs={SURFACES} value={surface} onChange={setSurface} idPrefix="surface" />

          <div id="surface-panel" role="tabpanel" aria-labelledby={`surface-tab-${surface}`} className="surface">
            <div className="scenarios" role="group" aria-label="Who is knocking">
              {SCENARIOS[surface].map((s) => {
                const verdict = simulate(surface, s.request).verdict;
                const tone = verdict?.action === "block" ? "block" : verdict?.action === "fallback" ? "reroute" : "allow";
                return (
                  <button
                    key={s.id}
                    type="button"
                    className={`scenario scenario-${tone}`}
                    aria-pressed={s.id === selected[surface]}
                    onClick={() => pick(s.id)}
                  >
                    <span className="scenario-name">{s.name}</span>
                    <span className="scenario-who">{s.who}</span>
                    <span className="scenario-outcome">{{ block: "Blocked", reroute: "Rerouted", allow: "Allowed" }[tone]}</span>
                  </button>
                );
              })}
            </div>

            <VerdictCard surface={surface} name={scenario?.name ?? "Your request"} sim={sim} />

            <details className="disclosure">
              <summary>Customize request</summary>
              <CustomizeForm surface={surface} draft={draft} onChange={edit} />
            </details>
            <details className="disclosure">
              <summary>Inspect wire response</summary>
              <WireView sim={sim} />
            </details>
          </div>
        </section>

        <section className="panel" aria-labelledby="install-heading">
          <h2 id="install-heading">Drop it in</h2>
          <p className="section-lede">One command in front of what you already run. No code changes to your server.</p>
          <TabRow
            label="Integration"
            tabs={SURFACES.map(({ id, label }) => ({ id, label }))}
            value={snippetTab}
            onChange={setSnippetTab}
            idPrefix="snippet"
          />
          <div id="snippet-panel" role="tabpanel" aria-labelledby={`snippet-tab-${snippetTab}`} className="snippets">
            {SNIPPETS[snippetTab].map((snippet, i) => (
              <figure key={snippet.caption} className="snippet">
                <figcaption>
                  <span>{snippet.caption}</span>
                  <CopyButton id={`${snippetTab}-${i}`} text={snippet.code} what={snippet.caption} copied={copied} onCopy={copy} />
                </figcaption>
                <pre className="code" tabIndex={0}>{snippet.code}</pre>
              </figure>
            ))}
          </div>
        </section>
      </main>

      <footer className="footer">
        <p>
          Every verdict on this page comes from the same policy engine the package ships, running in your browser. This
          site is guarded by it too: <code>curl -sI -A ClaudeBot/1.0 {window.location.origin}/</code>{" "}
          returns 451.
        </p>
      </footer>
    </div>
  );
}
