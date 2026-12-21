from .asgi import MitncAsgiMiddleware
from .policy import MITNC_LICENSE_ID, GuardVerdict, evaluate_http, evaluate_mcp, evaluate_router

__all__ = [
    "MITNC_LICENSE_ID",
    "GuardVerdict",
    "MitncAsgiMiddleware",
    "MitncBlockedError",
    "MitncLiteLLMGuardrail",
    "evaluate_http",
    "evaluate_mcp",
    "evaluate_router",
]


def __getattr__(name):
    if name in {"MitncBlockedError", "MitncLiteLLMGuardrail"}:
        from . import litellm

        return getattr(litellm, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
