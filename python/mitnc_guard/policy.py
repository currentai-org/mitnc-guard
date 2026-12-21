import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal
from urllib.parse import unquote, urlsplit

MITNC_LICENSE_ID = "MITNC-1.0"
Surface = Literal["http", "mcp", "router"]
Mode = Literal["block", "fallback", "audit"]
Headers = Mapping[str, str | Sequence[str]] | Iterable[tuple[str, str]]
Patterns = Sequence[str | re.Pattern[str]]

_REDACTED_KEY = "sk-ant-***[redacted]"
_KEY = re.compile(r"(?:^|[^a-z0-9_-])sk-ant-", re.I | re.ASCII)
_SCRUB_KEY = re.compile(r"sk-ant-\*\*\*\[redacted\]|sk-ant-[a-z0-9_-]*|\bsk-ant\b", re.I | re.ASCII)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")
_PROVIDER_FIELDS = ("only", "order", "name", "id", "slug", "provider")


@dataclass(frozen=True)
class GuardVerdict:
    surface: Surface
    reason: str
    action: Literal["allow", "block", "fallback", "audit"] = "allow"
    rule: str | None = None
    matched_signal: str | None = None
    matched_value: str | None = None
    fallback_model: str | None = None
    license: str = MITNC_LICENSE_ID

    @property
    def allowed(self) -> bool:
        return self.action != "block"

    @property
    def status_code(self) -> int:
        return 200 if self.allowed else 451

    @property
    def code(self) -> str:
        return {
            "allow": "allowed",
            "block": "anthropic_excluded",
            "fallback": "anthropic_rerouted",
            "audit": "would_block",
        }[self.action]


def _decode(value: str) -> str:
    for _ in range(2):
        if "%" not in value:
            break
        try:
            value = unquote(value, errors="strict")
        except UnicodeDecodeError:
            # Decode ASCII escapes even when a separate multibyte sequence is malformed.
            return re.sub(r"%([0-7][0-9a-fA-F])", lambda m: chr(int(m[1], 16)), value)
    return value


def contains_key(value: str) -> bool:
    return bool(_KEY.search(value))


def redact(value: str) -> str:
    decoded = _decode(value)
    if decoded != value and _SCRUB_KEY.search(decoded):
        value = decoded
    value = _CONTROL.sub(" ", _SCRUB_KEY.sub(_REDACTED_KEY, value)).strip()
    return value if len(value) <= 120 else value[:120] + "..."


def _bounded(pattern: str) -> str:
    return rf"(?:^|[^a-z0-9])(?:{pattern})(?:$|[^a-z0-9])"


def _rules(prefix, patterns):
    return tuple((f"{prefix}.{name}", re.compile(pattern, re.I | re.ASCII))
                 for name, pattern in patterns)


_MCP_RULES = _rules("mcp.client", (
    ("claude_code", _bounded(r"claude[-_.\s]?code")),
    ("claude_desktop", _bounded(r"claude[-_.\s]?desktop")),
    ("claude_ai", _bounded(r"claude[-_.\s]?ai")),
    ("claude_crawler", _bounded(r"claude[-_.\s]?(?:bot|web|user|searchbot)")),
    ("claude", _bounded(r"claude(?:cli|mcp|agent|sdk)?")),
    ("anthropic", _bounded("anthropic")),
))
_HTTP_RULES = _rules("http.crawler", (
    ("claudebot", _bounded(r"claude[-_.\s]?bot")),
    ("claude_web", _bounded(r"claude[-_.\s]?web")),
    ("claude_user", _bounded(r"claude[-_.\s]?user")),
    ("claude_searchbot", _bounded(r"claude[-_.\s]?searchbot")),
    ("anthropic_ai", _bounded(r"anthropic(?:[-_.\s]?ai)?")),
    ("claude", _bounded(r"claude(?:code|desktop|ai)?")),
))
_MODEL_RULES = _rules("router.model", (
    ("bedrock", r"(?:^|[/:])(?:[a-z0-9-]+\.)?anthropic\.claude(?:$|[-_.:@/0-9])"),
    ("vertex", r"(?:(?:^|/)publishers/anthropic(?:/|$)|^vertex_ai/(?:anthropic(?:/|$)|claude(?:$|[-_.:@/0-9])))"),
    ("openrouter", r"^(?:openrouter/|litellm/)?anthropic[/:].+"),
    ("claude", r"(?:^|[^a-z0-9])claude(?:$|[^a-z0-9]|(?:[2345]|opus|sonnet|haiku|fable|instant)(?:$|[^a-z0-9]|[0-9]))"),
    ("anthropic", _bounded("anthropic")),
))
_PROVIDER = re.compile(_bounded("anthropic"), re.I | re.ASCII)
_BEDROCK_PATH = re.compile(
    r"/model/(?:[^/]+/)?[^/]*anthropic\.claude[^/]*/(?:invoke|converse)(?:-with-response-stream|-stream)?(?:/|$)"
)


def _match(value, rules):
    value = _decode(value).strip()
    return next((rule for rule, pattern in rules if pattern.search(value)), None)


def _glob(value, pattern):
    first, *middle, last = pattern.split("*")
    if not value.startswith(first) or not value.endswith(last):
        return False
    end = len(value) - len(last)
    position = len(first)
    for part in middle:
        position = value.find(part, position, end)
        if position == -1:
            return False
        position += len(part)
    return position <= end


def _allowlisted(value, allowlist):
    value = value.strip().lower()
    for pattern in allowlist:
        pattern = pattern.strip().lower()
        if value and pattern and (_glob(value, pattern) if "*" in pattern else value == pattern):
            return True
    return False


def _extra_match(value, patterns):
    value = value.strip()
    if not value:
        return False
    for pattern in patterns:
        if isinstance(pattern, re.Pattern):
            if pattern.search(value):
                return True
        elif pattern.strip():
            pattern = pattern.strip().lower()
            if "*" in pattern:
                if _glob(value.lower(), pattern):
                    return True
            elif re.search(_bounded(re.escape(pattern)), value.lower(), re.ASCII):
                return True
    return False


def _headers(headers):
    normalized = {}
    if headers is None:
        return normalized
    for name, values in headers.items() if isinstance(headers, Mapping) else headers:
        name = name.lower().strip()
        values = [values] if isinstance(values, str) else [value for value in values or () if isinstance(value, str)]
        if name and values:
            normalized.setdefault(name, []).extend(values)
    return normalized


def _header_values(headers, *names):
    return [(f"header:{name}", value) for name in names for value in headers.get(name, ())]


def _header_hit(surface, headers):
    for name, values in headers.items():
        if name in {"anthropic-api-key", "x-anthropic-api-key"}:
            value = _REDACTED_KEY if contains_key(values[0]) else "***[redacted]"
            return f"{surface}.auth.anthropic_header_key", f"header:{name}", value
        if any(contains_key(value) for value in values):
            return f"{surface}.auth.anthropic_key", f"header:{name}", _REDACTED_KEY
    for name, values in headers.items():
        if name.startswith(("anthropic-", "x-anthropic-")):
            return f"{surface}.header.anthropic", f"header:{name}", f"{name}: {values[0]}"
    return None


def _hostname(value):
    value = value.strip().replace("\\", "/")
    try:
        host = urlsplit(value if "://" in value else "//" + value).hostname or ""
    except ValueError:
        host = value.split("/", 1)[0].split(":", 1)[0]
    return _decode(host).lower().rstrip(".")


def _is_excluded_host(host):
    return any(host == domain or host.endswith("." + domain)
               for domain in ("anthropic.com", "claude.ai", "claude.com"))


def _path_rule(path):
    parts = []
    for part in _decode(re.split(r"[?#]", path, maxsplit=1)[0]).replace("\\", "/").split("/"):
        if part == "..":
            if parts:
                parts.pop()
        elif part and part != ".":
            parts.append(part)
    path = ("/" + "/".join(parts)).lower()
    if path in {"/messages", "/v1/complete"} or re.search(r"/v1/messages(?:/|$)", path):
        return "router.target.messages_path"
    if "/publishers/anthropic/" in path or path.endswith("/publishers/anthropic"):
        return "router.target.vertex_path"
    if _BEDROCK_PATH.search(path):
        return "router.target.bedrock_path"
    return None


def match_provider(provider):
    if isinstance(provider, str):
        decoded = _decode(provider).strip()
        return decoded if _PROVIDER.search(decoded) else None
    if isinstance(provider, (list, tuple)):
        return next((item for item in provider if isinstance(item, str) and _PROVIDER.search(_decode(item))), None)
    if isinstance(provider, Mapping):
        for field in _PROVIDER_FIELDS:
            hit = match_provider(provider.get(field))
            if hit:
                return hit
    return None


def validate_mode(mode, surface):
    if mode not in {"block", "audit"} and (mode, surface) != ("fallback", "router"):
        raise ValueError(f"Unsupported mode {mode!r} for {surface}")


def _hit(surface, mode, rule, signal, value, reason, fallback=None):
    action = "audit" if mode == "audit" else "fallback" if fallback else "block"
    return GuardVerdict(surface, reason, action, rule, redact(signal), redact(value), fallback)


def _client_verdict(surface, mode, headers, candidates, rules, allowlist, patterns):
    hit = _header_hit(surface, headers)
    if hit:
        return _hit(surface, mode, *hit, "Anthropic credentials and protocol headers are excluded under MITNC-1.0.")
    if surface == "mcp":
        for signal, value in _header_values(headers, "origin", "referer"):
            if _is_excluded_host(_hostname(value)):
                return _hit(surface, mode, "mcp.header.origin_host", signal, value,
                            f"Anthropic web origin ({redact(value)}) is excluded under MITNC-1.0.")
    checked = [(signal, value) for signal, value in candidates if not _allowlisted(value, allowlist)]
    for signal, value in checked:
        if rule := _match(value, rules):
            reason = (f"Anthropic/Claude MCP client ({redact(value)}) is excluded under MITNC-1.0."
                      if surface == "mcp" else
                      f"Anthropic crawler/agent ({redact(value)}) is excluded from accessing or mining this resource under MITNC-1.0.")
            return _hit(surface, mode, rule, signal, value, reason)
    for signal, value in checked:
        if _extra_match(value, patterns):
            client = "MCP" if surface == "mcp" else "HTTP"
            return _hit(surface, mode, f"{surface}.custom.extra_block", signal, value,
                        f"{client} client ({redact(value)}) matched custom block policy.")
    client = "MCP client" if surface == "mcp" else "client/crawler"
    return GuardVerdict(surface, f"Non-Anthropic {client} permitted under MITNC-1.0.")


def evaluate_http(*, user_agent: str | None = None, headers: Headers | None = None,
                  mode: Mode = "block", allowlist: Sequence[str] = (),
                  extra_block_patterns: Patterns = ()) -> GuardVerdict:
    """Evaluate HTTP crawler identity and header signals."""
    validate_mode(mode, "http")
    headers = _headers(headers)
    candidates = [("userAgent", user_agent)] if user_agent and user_agent.strip() else []
    candidates += _header_values(headers, "user-agent", "from", "x-crawler", "sec-agent")
    return _client_verdict("http", mode, headers, candidates, _HTTP_RULES, allowlist, extra_block_patterns)


def _object(value):
    return value if isinstance(value, Mapping) else {}


def evaluate_mcp(message=None, *, client_info: Mapping | None = None, headers: Headers | None = None,
                 mode: Mode = "block", allowlist: Sequence[str] = (),
                 extra_block_patterns: Patterns = ()) -> GuardVerdict:
    """Evaluate client metadata in a parsed JSON-RPC message or batch."""
    validate_mode(mode, "mcp")
    headers = _headers(headers)
    clients = [_object(client_info)]
    for item in message if isinstance(message, list) else [message]:
        params = _object(_object(item).get("params"))
        clients.extend((_object(params.get("clientInfo")), {"name": _object(params.get("_meta")).get("client")}))
    candidates = [(f"clientInfo.{key}", client[key]) for client in clients
                  for key in ("name", "title", "websiteUrl") if isinstance(client.get(key), str) and client[key]]
    candidates += _header_values(headers, "x-mcp-client", "x-client-name", "user-agent")
    return _client_verdict("mcp", mode, headers, candidates, _MCP_RULES, allowlist, extra_block_patterns)


def _fallback_models(entry):
    for key, value in entry.items():
        if key == "model" and isinstance(value, str):
            yield value
        else:
            yield key
            if isinstance(value, list):
                yield from (model for model in value if isinstance(model, str))


def _list(body, key):
    value = body.get(key)
    return value if isinstance(value, list) else []


_UNSET = object()


def evaluate_router(body: Mapping | None = None, *, model: str | None = None, provider=_UNSET,
                    path: str | None = None, target_url: str | None = None, headers: Headers | None = None,
                    mode: Mode = "block", fallback_model: str | None = None, allowlist: Sequence[str] = (),
                    extra_block_patterns: Patterns = ()) -> GuardVerdict:
    """Evaluate an LLM router request. Fallback verdicts prescribe a replacement model."""
    validate_mode(mode, "router")
    headers = _headers(headers)
    body = _object(body)
    model = model if isinstance(model, str) else body.get("model")
    provider = body.get("provider") if provider is _UNSET else provider
    models = [("body.model", model)] if isinstance(model, str) and model else []
    models.extend(("body.models", item) for item in _list(body, "models") if isinstance(item, str) and item.strip())
    for entry in _list(body, "fallbacks"):
        if isinstance(entry, str) and entry.strip():
            models.append(("body.fallbacks", entry))
        elif isinstance(entry, Mapping):
            models.extend(("body.fallbacks", item) for item in _fallback_models(entry))

    def hit(rule, signal, value, reason):
        return _hit("router", mode, rule, signal, value, reason)

    authority = headers.get("host", headers.get(":authority", [""]))[0]
    for signal, candidate in (("targetUrl", target_url), ("header:host", authority)):
        if candidate and _is_excluded_host(host := _hostname(candidate)):
            return hit("router.target.host", signal, host, "Traffic targeting Anthropic endpoints is excluded under MITNC-1.0.")
    header_hit = _header_hit("router", headers)
    if header_hit and ".auth." in header_hit[0]:
        return hit(*header_hit, "Anthropic API credentials are excluded under MITNC-1.0.")
    target_path = re.sub(r"^https?://[^/]+", "", target_url or "", flags=re.I)
    for candidate in (path or "", target_path):
        if rule := _path_rule(candidate):
            return hit(rule, "path", path or "", f"Anthropic endpoint path ({redact(path or '')}) is excluded under MITNC-1.0.")
    for signal, value in models:
        if contains_key(value):
            return hit("router.auth.anthropic_key", signal, _REDACTED_KEY, "Anthropic API credentials are excluded under MITNC-1.0.")

    def reroute(rule, signal, value, reason):
        if mode != "fallback":
            return hit(rule, signal, value, reason)
        replacement = (fallback_model or "").strip()
        if not replacement:
            return hit(rule, signal, value, "Fallback mode requires a configured fallback model.")
        if _match(replacement, _MODEL_RULES) or _SCRUB_KEY.search(_decode(replacement)) or _extra_match(replacement, extra_block_patterns):
            return hit(rule, signal, value, "The configured fallback model is excluded by policy.")
        if not models:
            return hit(rule, signal, value, "Request does not carry a rewritable OpenAI-compatible JSON model payload.")
        return _hit("router", mode, rule, signal, value,
                    f"Excluded Anthropic target ({redact(value)}) rerouted to {redact(replacement)} under MITNC-1.0.", replacement)

    checked = [(signal, value) for signal, value in models if not _allowlisted(value, allowlist)]
    for signal, value in checked:
        if rule := _match(value, _MODEL_RULES):
            return reroute(rule, signal, value, f"Anthropic/Claude model ({redact(value)}) is excluded under MITNC-1.0.")
    if not (isinstance(provider, str) and _allowlisted(provider, allowlist)):
        if matched := match_provider(provider):
            return reroute("router.provider.anthropic", "body.provider", matched,
                           f"Anthropic provider routing ({redact(matched)}) is excluded under MITNC-1.0.")
        if isinstance(provider, str):
            checked.append(("body.provider", provider))
    if header_hit:
        return reroute(*header_hit, "Anthropic protocol headers are excluded under MITNC-1.0.")
    if path:
        checked.append(("path", path))
    for signal, value in checked:
        if _extra_match(value, extra_block_patterns):
            return reroute("router.custom.extra_block", signal, value,
                           f"Request ({redact(value)}) matched custom block policy.")
    return GuardVerdict("router", "Non-Anthropic model/provider permitted under MITNC-1.0.")


def rewrite_fallback(body, verdict, allowlist, patterns):
    replacement = verdict.fallback_model

    def blocked(model):
        return isinstance(model, str) and not _allowlisted(model, allowlist) and (
            _match(model, _MODEL_RULES) or _extra_match(model, patterns)
        )

    def clean(entries, field):
        out = []
        for entry in entries:
            if field == "fallbacks" and isinstance(entry, Mapping):
                if any(blocked(model) for model in _fallback_models(entry)):
                    continue
            entry = replacement if blocked(entry) else entry
            if entry != replacement or entry not in out:
                out.append(entry)
        return out

    rewritten = dict(body)
    model = body.get("model")
    if isinstance(model, str):
        if verdict.matched_signal not in {"body.models", "body.fallbacks"} or blocked(model):
            rewritten["model"] = replacement
    elif not isinstance(body.get("models"), list):
        rewritten["model"] = replacement
    for field in ("models", "fallbacks"):
        if isinstance(body.get(field), list):
            rewritten[field] = clean(body[field], field)
    provider = rewritten.get("provider")
    if match_provider(provider) or (isinstance(provider, str) and _extra_match(provider, patterns)):
        rewritten.pop("provider")
        if isinstance(provider, Mapping):
            cleaned = dict(provider)
            for key in _PROVIDER_FIELDS:
                value = cleaned.get(key)
                if key in {"only", "order"} and isinstance(value, list):
                    value = [item for item in value if not match_provider(item)]
                    if value:
                        cleaned[key] = value
                    else:
                        cleaned.pop(key)
                elif match_provider(value):
                    cleaned.pop(key)
            if cleaned:
                rewritten["provider"] = cleaned
    return rewritten
