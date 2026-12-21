import asyncio
import importlib.util
import socket
import unittest

from mitnc_guard import MitncAsgiMiddleware, MitncBlockedError, MitncLiteLLMGuardrail


class LiteLLMHookTests(unittest.IsolatedAsyncioTestCase):
    async def test_hook_blocks_before_forwarding(self):
        guard = MitncLiteLLMGuardrail()
        data = {"model": "gpt-5", "api_key": "sk-ant-example123"}
        with self.assertRaises(MitncBlockedError) as raised:
            guard.pre_call_hook(data)
        self.assertEqual(raised.exception.status_code, 451)
        self.assertNotIn("example123", str(raised.exception.verdict))

        if importlib.util.find_spec("litellm"):
            from litellm.integrations.custom_guardrail import CustomGuardrail

            self.assertIsInstance(guard, CustomGuardrail)
        expected_error = MitncBlockedError
        if importlib.util.find_spec("fastapi"):
            from fastapi import HTTPException

            expected_error = HTTPException
        with self.assertRaises(expected_error) as raised:
            await guard.async_pre_call_hook(None, None, data, "completion")
        self.assertEqual(raised.exception.status_code, 451)

    async def test_hook_audit_and_rewrites(self):
        decisions = []
        data = {"model": "gpt-5", "fallbacks": [{"gpt-5": ["claude-haiku"]}],
                "provider": {"only": ["anthropic", "openai"], "ignore": ["anthropic"]},
                "extra_headers": {"Anthropic-Version": "test", "X-Trace-Id": "test"}}
        audit = MitncLiteLLMGuardrail(policy_mode="audit", on_decision=decisions.append)
        with self.assertLogs("mitnc_guard.litellm", level="WARNING"):
            self.assertIs(await audit.async_pre_call_hook(None, None, data, "completion"), data)
        self.assertEqual(decisions[0].action, "audit")
        fallback = MitncLiteLLMGuardrail(mode="fallback", fallback_model="gemini")
        result = await fallback.async_pre_call_hook(None, None, data, "completion")
        self.assertEqual(result, {"model": "gpt-5", "fallbacks": [],
                                  "provider": {"only": ["openai"], "ignore": ["anthropic"]},
                                  "extra_headers": {"X-Trace-Id": "test"}})
        self.assertEqual(data["provider"]["only"], ["anthropic", "openai"])
        with self.assertRaises(MitncBlockedError):
            fallback.pre_call_hook({"model": "claude-haiku", "proxy_server_request": {
                "url": "https://gateway.example/v1/messages"}})


@unittest.skipUnless(all(importlib.util.find_spec(name) for name in ("fastapi", "uvicorn", "httpx")),
                     "live ASGI check requires FastAPI, Uvicorn and HTTPX")
class LiveASGITests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        from fastapi import FastAPI, Request
        from starlette.responses import JSONResponse
        import httpx
        import uvicorn

        self.deliveries = []
        app = FastAPI()

        @app.get("/")
        async def index():
            self.deliveries.append("index")
            return JSONResponse({"ok": True}, status_code=202, headers={"X-App": "retained"})

        @app.post("/v1/chat/completions")
        async def completion(request: Request):
            raw = await request.body()
            self.deliveries.append((request.method, request.url.path, raw, dict(request.headers)))
            return await request.json()

        root = FastAPI()
        root.mount("/block", MitncAsgiMiddleware(app))
        root.mount("/audit", MitncAsgiMiddleware(app, mode="audit"))
        root.mount("/router", MitncAsgiMiddleware(app, surface="router", mode="fallback", fallback_model="gpt-5"))
        root.mount("/mcp", MitncAsgiMiddleware(app, surface="mcp"))
        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        self.client = httpx.AsyncClient(base_url=f"http://127.0.0.1:{listener.getsockname()[1]}", trust_env=False)
        self.addAsyncCleanup(self.client.aclose)
        server = uvicorn.Server(uvicorn.Config(root, log_level="error", access_log=False, ws="none"))
        task = asyncio.create_task(server.serve(sockets=[listener]))

        async def stop():
            server.should_exit = True
            await asyncio.wait_for(task, timeout=5)

        self.addAsyncCleanup(stop)

        async def ready():
            while not server.started:
                if task.done():
                    await task
                    self.fail("Uvicorn stopped before serving requests")
                await asyncio.sleep(0.01)

        await asyncio.wait_for(ready(), timeout=5)

    async def test_block_audit_and_allow_on_live_http(self):
        blocked = await self.client.get("/block/", headers={"User-Agent": "ClaudeBot/1.0"})
        self.assertEqual(blocked.status_code, 451)
        self.assertEqual(blocked.headers["X-MITNC-Guard"], "blocked")
        self.assertEqual(blocked.headers["X-MITNC-License"], "MITNC-1.0")
        self.assertEqual(blocked.headers["X-MITNC-Rule"], "http.crawler.claudebot")
        self.assertEqual(blocked.headers["TDM-Reservation"], "1")
        self.assertEqual(self.deliveries, [])
        audit = await self.client.get("/audit/", headers={"User-Agent": "ClaudeBot/1.0"})
        self.assertEqual((audit.status_code, audit.json(), audit.headers["X-App"]), (202, {"ok": True}, "retained"))
        self.assertEqual(audit.headers["X-MITNC-Guard"], "would-block")
        for field in ("X-MITNC-License", "X-MITNC-Rule", "TDM-Reservation"):
            self.assertEqual(audit.headers[field], blocked.headers[field])
        allowed = await self.client.get("/block/", headers={"User-Agent": "GPTBot"})
        self.assertEqual((allowed.status_code, allowed.headers["X-MITNC-Guard"]), (202, "allowed"))
        self.assertEqual(self.deliveries, ["index", "index"])

    async def test_live_json_replay_rewrite_and_mcp_block(self):
        async def chunks():
            yield b'{"model":'
            yield b'"claude-haiku", "messages": []}'

        sent = await self.client.post("/router/v1/chat/completions", content=chunks(),
                                      headers={"Content-Type": "application/json", "Anthropic-Version": "test"})
        self.assertEqual((sent.status_code, sent.json(), sent.headers["X-MITNC-Guard"]),
                         (200, {"model": "gpt-5", "messages": []}, "rerouted"))
        method, path, body, headers = self.deliveries[0]
        self.assertEqual((method, path, headers["content-length"]),
                         ("POST", "/router/v1/chat/completions", str(len(body))))
        self.assertNotIn("anthropic-version", headers)
        self.assertNotIn("transfer-encoding", headers)
        blocked = await self.client.post("/mcp/", json={"jsonrpc": "2.0", "id": 8, "method": "initialize",
                                         "params": {"clientInfo": {"name": "claude-code"}}})
        self.assertEqual((blocked.status_code, blocked.json()["id"], blocked.json()["error"]["code"]), (451, 8, -32001))
        malformed = await self.client.post("/router/v1/chat/completions",
                                           content=b'{"model":"claude-haiku","model":"gpt-5"}')
        self.assertEqual(malformed.status_code, 400)
        self.assertEqual(len(self.deliveries), 1)
