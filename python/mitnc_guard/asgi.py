import json

from .policy import evaluate_http, evaluate_mcp, evaluate_router, rewrite_fallback, validate_mode


def guard_headers(verdict):
    headers = {
        "x-mitnc-license": verdict.license,
        "x-mitnc-guard": {"allow": "allowed", "block": "blocked", "audit": "would-block",
                          "fallback": "rerouted"}[verdict.action],
    }
    if verdict.rule:
        headers["x-mitnc-rule"] = verdict.rule
    if verdict.action in {"block", "audit"}:
        headers["tdm-reservation"] = "1"
    return headers


def block_error(verdict):
    return {
        "message": verdict.reason,
        "type": "mitnc_policy_block",
        "code": verdict.code,
        "license": verdict.license,
        "rule": verdict.rule,
        "matchedSignal": verdict.matched_signal,
        "matchedValue": verdict.matched_value,
    }


async def _respond(send, status, payload, headers=None):
    body = json.dumps(payload).encode()
    fields = {"content-type": "application/json", "content-length": str(len(body)),
              "cache-control": "no-store", **(headers or {})}
    await send({"type": "http.response.start", "status": status,
                "headers": [(key.encode(), value.encode()) for key, value in fields.items()]})
    await send({"type": "http.response.body", "body": body})


class _JSONObject(dict):
    def __init__(self, pairs):
        super().__init__(pairs)
        policy_keys = [key for key, _ in pairs if key in {"model", "models", "fallbacks", "provider"}]
        self.duplicate_policy_keys = len(policy_keys) != len(set(policy_keys))


def _invalid_constant(token):
    raise ValueError(f"Invalid JSON constant: {token}")


def _mcp_error(message, verdict):
    request_id = message.get("id") if isinstance(message, dict) else None
    if type(request_id) not in (str, int, float):
        request_id = None
    return {"jsonrpc": "2.0", "id": request_id, "error": {
        "code": -32001,
        "message": "Blocked by MITNC-1.0 guardrail: Anthropic/Claude clients are excluded",
        "data": {"license": verdict.license, "rule": verdict.rule, "surface": "mcp",
                 "client": verdict.matched_value},
    }}


class MitncAsgiMiddleware:
    """Pure ASGI request guard for HTTP or uncompressed router/MCP JSON endpoints."""

    def __init__(self, app, *, surface="http", mode="block", fallback_model=None,
                 allowlist=(), extra_block_patterns=(), on_decision=None, max_body_bytes=10 * 1024 * 1024):
        if surface not in {"http", "router", "mcp"}:
            raise ValueError(f"Unsupported surface {surface!r}")
        validate_mode(mode, surface)
        if max_body_bytes <= 0:
            raise ValueError("max_body_bytes must be positive")
        self.app = app
        self.surface = surface
        self.fallback_model = fallback_model
        self.on_decision = on_decision
        self.max_body_bytes = max_body_bytes
        self.policy = {"mode": mode, "allowlist": tuple(allowlist),
                       "extra_block_patterns": tuple(extra_block_patterns)}

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        raw_headers = list(scope.get("headers", ()))
        headers = [(key.decode("latin-1").lower(), value.decode("latin-1")) for key, value in raw_headers]
        body = None
        replay = receive
        if self.surface == "http":
            verdict = evaluate_http(headers=headers, **self.policy)
        else:
            if any(key == "content-encoding" and value.strip().lower() not in {"", "identity"}
                   for key, value in headers):
                await _respond(send, 415, {"error": "Expected uncompressed JSON."})
                return
            data = bytearray()
            while True:
                event = await receive()
                if event["type"] == "http.disconnect":
                    return
                chunk = event.get("body", b"")
                if len(data) + len(chunk) > self.max_body_bytes:
                    await _respond(send, 413, {"error": "Payload too large."})
                    return
                data.extend(chunk)
                if not event.get("more_body", False):
                    break
            if data:
                try:
                    body = json.loads(data.decode("utf-8"), object_pairs_hook=_JSONObject,
                                      parse_constant=_invalid_constant)
                    if self.surface == "router" and not isinstance(body, dict):
                        raise ValueError("Expected a JSON object.")
                    if self.surface == "mcp" and not isinstance(body, (dict, list)):
                        raise ValueError("Expected a JSON object or batch.")
                    if self.surface == "router" and body.duplicate_policy_keys:
                        raise ValueError("Duplicate JSON policy key.")
                except (ValueError, RecursionError):
                    await _respond(send, 400, {"error": "Expected valid UTF-8 JSON with unambiguous keys."})
                    return
            if self.surface == "router":
                path = (scope.get("raw_path") or b"").decode("latin-1") or scope.get("path", "")
                verdict = evaluate_router(body, path=path, headers=headers, fallback_model=self.fallback_model,
                                          **self.policy)
            else:
                verdict = evaluate_mcp(body, headers=headers, **self.policy)
            if verdict.fallback_model:
                rewritten = rewrite_fallback(body, verdict, self.policy["allowlist"], self.policy["extra_block_patterns"])
                data = json.dumps(rewritten).encode()
                forwarded = [(key, value) for key, value in raw_headers
                             if key.lower() not in {b"content-length", b"transfer-encoding"}
                             and not key.lower().startswith((b"anthropic-", b"x-anthropic-"))]
                forwarded.append((b"content-length", str(len(data)).encode()))
                scope = {**scope, "headers": forwarded}

            replayed = False

            async def replay():
                nonlocal replayed
                if replayed:
                    return await receive()
                replayed = True
                return {"type": "http.request", "body": bytes(data), "more_body": False}

        if self.on_decision:
            self.on_decision(verdict)
        fields = guard_headers(verdict)
        if not verdict.allowed:
            payload = _mcp_error(body, verdict) if self.surface == "mcp" else {"error": block_error(verdict)}
            await _respond(send, verdict.status_code, payload, fields)
            return
        outgoing = [(name.encode(), value.encode()) for name, value in fields.items()]
        replaced = {name for name, _ in outgoing} | {b"x-mitnc-rule"}

        async def send_guarded(message):
            if message["type"] == "http.response.start":
                forwarded = [(key, value) for key, value in message.get("headers", ()) if key.lower() not in replaced]
                message = {**message, "headers": forwarded + outgoing}
            await send(message)

        await self.app(scope, replay, send_guarded)
