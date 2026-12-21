# MITNC Guard for Python

Install from the repository root with Python 3.10 or newer. The policy and ASGI middleware use only the standard library.

```sh
python -m pip install ./python
```

```python
from mitnc_guard import evaluate_http, evaluate_mcp, evaluate_router

assert evaluate_router({"model": "claude-opus-5-5"}).status_code == 451
assert evaluate_http(user_agent="ClaudeBot/1.0", mode="audit").action == "audit"
assert evaluate_mcp(client_info={"name": "claude-code"}).rule == "mcp.client.claude_code"
```

Verdicts expose `action`, `allowed`, `status_code`, `rule`, `matched_signal`, `matched_value`, and `reason`. Block mode rejects matches. Audit mode records the same match and passes the request through. Router fallback mode uses a configured `fallback_model` for rewritable requests. Anthropic hosts, credentials, and native endpoint paths still produce a block verdict in fallback mode.

The evaluators accept `allowlist` values or `*` patterns and `extra_block_patterns` containing token strings, `*` patterns, or compiled Python regular expressions. The allowlist applies to client, model, and string provider signals. Transport credentials, native router paths, and excluded hosts remain subject to policy.

## FastAPI and Starlette

```python
from fastapi import FastAPI
from mitnc_guard import MitncAsgiMiddleware

app = FastAPI()
app.add_middleware(MitncAsgiMiddleware, mode="block")

@app.get("/")
async def index():
    return {"ok": True}
```

```sh
uvicorn app:app
curl -i -A ClaudeBot/1.0 http://127.0.0.1:8000/
curl -i -A GPTBot http://127.0.0.1:8000/
```

Expect HTTP 451 and `X-MITNC-Guard: blocked` for ClaudeBot, and HTTP 200 for GPTBot. Set `mode="audit"` to receive the app's normal response with `X-MITNC-Guard: would-block` on a match. Both outcomes carry `X-MITNC-License`, `X-MITNC-Rule`, and `TDM-Reservation: 1`. An optional synchronous `on_decision` callback receives each verdict.

The default `surface="http"` checks headers. Use `surface="router"` on uncompressed JSON gateway endpoints (optionally with `mode="fallback", fallback_model="gpt-5"`) or `surface="mcp"` on MCP HTTP endpoints. These modes buffer up to `max_body_bytes` (10 MiB by default). Mount them separately from file uploads. MCP client identity is self-reported and evaluated per request.

## LiteLLM Proxy

Install this package into the environment running LiteLLM Proxy. The `litellm` extra installs the LiteLLM library for direct hook use.

```sh
python -m pip install './python[litellm]' 'litellm[proxy]'
```

Add the guardrail to the proxy configuration.

```yaml
guardrails:
  - guardrail_name: mitnc
    litellm_params:
      guardrail: mitnc_guard.MitncLiteLLMGuardrail
      mode: pre_call
      default_on: true
      policy_mode: block
```

For LiteLLM versions that load custom guardrail classes from the config directory, create `mitnc_policy.py` beside the config with `from mitnc_guard import MitncLiteLLMGuardrail` and set `guardrail: mitnc_policy.MitncLiteLLMGuardrail`.

Use `policy_mode: audit` to log potential blocks or `policy_mode: fallback` with `fallback_model` set to an allowed gateway model. The hook evaluates the model name and routing signals available before provider dispatch. Configure the gateway's model aliases and deployment routes to enforce the same policy.

For direct use, call `MitncLiteLLMGuardrail().pre_call_hook(data)`. It returns the original or rewritten request dictionary and raises `MitncBlockedError` on a block. The async proxy hook returns HTTP 451 via a FastAPI exception when FastAPI is installed.

## Verify the package

```sh
python -m pip install ./python
python -m unittest discover -s python/tests -v
python -m pip install './python[litellm]' fastapi uvicorn httpx
LITELLM_LOCAL_MODEL_COST_MAP=True python -m unittest discover -s python/tests -v
```

The last command runs the live loopback ASGI tests and checks the hooks against LiteLLM without calling a model provider.
