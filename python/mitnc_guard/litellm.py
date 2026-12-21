import logging
from collections.abc import Mapping
from urllib.parse import urlsplit

from .asgi import block_error, guard_headers
from .policy import contains_key, evaluate_router, match_provider, rewrite_fallback, validate_mode

try:
    from litellm.integrations.custom_guardrail import CustomGuardrail as _CustomGuardrail
except ModuleNotFoundError as error:
    if error.name != "litellm":
        raise

    class _CustomGuardrail:
        def __init__(self, **kwargs):
            pass


_logger = logging.getLogger(__name__)


class MitncBlockedError(Exception):
    status_code = 451

    def __init__(self, verdict):
        super().__init__(verdict.reason)
        self.verdict = verdict


class MitncLiteLLMGuardrail(_CustomGuardrail):
    """LiteLLM Proxy pre-call guardrail with a directly callable synchronous hook."""

    def __init__(self, *, mode="block", policy_mode=None, fallback_model=None,
                 allowlist=(), extra_block_patterns=(), on_decision=None, **kwargs):
        mode = policy_mode if policy_mode is not None else mode
        validate_mode(mode, "router")
        super().__init__(**kwargs)
        self._policy = {"mode": mode, "fallback_model": fallback_model,
                        "allowlist": tuple(allowlist), "extra_block_patterns": tuple(extra_block_patterns)}
        self._on_decision = on_decision

    def pre_call_hook(self, data):
        proxy_request = data.get("proxy_server_request") or {}
        path = proxy_request.get("url_path")
        if not path and isinstance(proxy_request.get("url"), str):
            path = urlsplit(proxy_request["url"]).path
        request_headers = []
        for headers in (proxy_request.get("headers"), data.get("headers"), data.get("extra_headers")):
            if isinstance(headers, Mapping):
                for key, values in headers.items():
                    values = [values] if isinstance(values, str) else values or ()
                    request_headers.extend((key, value) for value in values if isinstance(value, str))
        direct_key = data.get("api_key")
        if isinstance(direct_key, str) and contains_key(direct_key):
            request_headers.append(("api-key", direct_key))
        provider = data.get("custom_llm_provider")
        overrides = {"provider": provider} if match_provider(provider) else {}
        verdict = evaluate_router(data, headers=request_headers, path=path,
                                  target_url=data.get("api_base") or data.get("base_url"), **overrides, **self._policy)
        if self._on_decision:
            self._on_decision(verdict)
        if not verdict.allowed:
            raise MitncBlockedError(verdict)
        if verdict.action == "audit":
            _logger.warning("MITNC-1.0 would block LiteLLM request (%s, %s)", verdict.rule, verdict.matched_signal)
        if not verdict.fallback_model:
            return data
        rewritten = rewrite_fallback(data, verdict, self._policy["allowlist"], self._policy["extra_block_patterns"])
        if match_provider(provider):
            rewritten.pop("custom_llm_provider", None)
        for field in ("headers", "extra_headers"):
            if isinstance(data.get(field), Mapping):
                rewritten[field] = {key: value for key, value in data[field].items()
                                    if not key.lower().startswith(("anthropic-", "x-anthropic-"))}
        return rewritten

    async def async_pre_call_hook(self, user_api_key_dict, cache, data, call_type):
        try:
            return self.pre_call_hook(data)
        except MitncBlockedError as error:
            try:
                from fastapi import HTTPException
            except ModuleNotFoundError as missing:
                if missing.name != "fastapi":
                    raise
            else:
                raise HTTPException(status_code=error.status_code, detail=block_error(error.verdict),
                                    headers=guard_headers(error.verdict)) from error
            raise
