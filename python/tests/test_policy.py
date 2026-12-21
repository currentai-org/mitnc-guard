import re
import unittest

from mitnc_guard import evaluate_http, evaluate_mcp, evaluate_router


class PolicyTests(unittest.TestCase):
    def test_router_models_and_routes(self):
        for model, rule in (
            ("bedrock/us.anthropic.claude-sonnet-4", "bedrock"),
            ("projects/x/publishers/anthropic/models/x", "vertex"),
            ("vertex_ai/%2563laude-sonnet", "vertex"),
            ("openrouter/anthropic/anything", "openrouter"),
            ("claude-opus-5-5", "claude"),
            ("vendor/anthropic", "anthropic"),
        ):
            with self.subTest(model=model):
                verdict = evaluate_router(model=model)
                self.assertEqual((verdict.status_code, verdict.rule, verdict.matched_signal),
                                 (451, f"router.model.{rule}", "body.model"))
        for path, rule in (
            ("/prefixed/v1/%252e/messages?ignored=1", "messages_path"),
            ("/projects/x/publishers/anthropic/models/x", "vertex_path"),
            ("/model/us.anthropic.claude-sonnet-4/converse-stream", "bedrock_path"),
        ):
            with self.subTest(path=path):
                verdict = evaluate_router(model="gpt-5", path=path, mode="fallback", fallback_model="gemini")
                self.assertEqual((verdict.action, verdict.rule), ("block", f"router.target.{rule}"))
        for model in ("gpt-5", "notclaude", "sanclaudette", "claudette", "anthropically"):
            self.assertTrue(evaluate_router(model=model).allowed)

    def test_router_target_and_provider_rules(self):
        self.assertEqual(evaluate_router(target_url="https://API.ANTHROPIC.COM.:443/v1/chat").rule,
                         "router.target.host")
        self.assertEqual(evaluate_router(headers={":authority": "api.claude.com:443"}).matched_signal,
                         "header:host")
        self.assertEqual(evaluate_router(target_url="https://gateway.example/v1/messages").rule,
                         "router.target.messages_path")
        self.assertTrue(evaluate_router(target_url="https://claude.ai.example/anthropic.com").allowed)
        self.assertEqual(evaluate_router({"provider": {"order": ["openai", "ANTHROPIC"]}}).rule,
                         "router.provider.anthropic")
        self.assertTrue(evaluate_router(provider={"ignore": ["anthropic"]}).allowed)

    def test_fallback_lists_and_safe_replacement(self):
        for body, signal in (
            ({"model": "claude-haiku"}, "body.model"),
            ({"models": ["gpt-5", "claude-haiku"]}, "body.models"),
            ({"model": "gpt-5", "fallbacks": [{"gpt-5": ["claude-haiku"]}]}, "body.fallbacks"),
        ):
            with self.subTest(body=body):
                verdict = evaluate_router(body, mode="fallback", fallback_model=" gemini-2.5-pro ")
                self.assertEqual((verdict.action, verdict.matched_signal, verdict.fallback_model),
                                 ("fallback", signal, "gemini-2.5-pro"))
        for model in (None, "claude-haiku", "sk-ant-example", "retired-model"):
            with self.subTest(fallback=model):
                verdict = evaluate_router(model="claude-haiku", mode="fallback", fallback_model=model,
                                          extra_block_patterns=["retired-model"])
                self.assertFalse(verdict.allowed)
        self.assertFalse(evaluate_router(provider="anthropic", mode="fallback", fallback_model="gpt-5").allowed)

    def test_credentials_and_redaction_precede_fallback_and_allowlist(self):
        secret = "sk-ant-example123"
        headers = [("Anthropic-Version", "x"), ("Authorization", "benign"),
                   ("AUTHORIZATION", f"Bearer {secret}")]
        verdict = evaluate_router(model="gpt-5", headers=headers, mode="fallback", fallback_model="gemini",
                                  allowlist=["*"])
        self.assertEqual((verdict.rule, verdict.matched_value, verdict.status_code),
                         ("router.auth.anthropic_key", "sk-ant-***[redacted]", 451))
        verdict = evaluate_http(headers={"Anthropic-Api-Key": "opaque"}, mode="audit")
        self.assertEqual((verdict.matched_value, verdict.code, verdict.allowed), ("***[redacted]", "would_block", True))
        verdict = evaluate_router({"model": "claude-sonnet", "fallbacks": [secret]}, mode="fallback",
                                  fallback_model="gpt-5")
        self.assertEqual((verdict.rule, verdict.matched_signal), ("router.auth.anthropic_key", "body.fallbacks"))
        verdict = evaluate_http(headers={f"anthropic-x{secret}": f"v{secret}"}, mode="audit")
        self.assertNotIn(secret, str(verdict))
        verdict = evaluate_http(user_agent=f"ClaudeBot\r\ntag{secret}")
        self.assertNotIn(secret, str(verdict))
        self.assertNotIn("\r", verdict.matched_value)
        self.assertNotIn("\n", verdict.matched_value)

    def test_http_and_mcp_only_match_their_policy_signals(self):
        self.assertEqual(evaluate_http(headers={"Sec-Agent": "Claude_SearchBot/1.0"}).rule,
                         "http.crawler.claude_searchbot")
        self.assertTrue(evaluate_http(user_agent="GPTBot").allowed)
        self.assertTrue(evaluate_http(user_agent="unclaudebot").allowed)
        self.assertEqual(evaluate_mcp([{"params": {"clientInfo": {"title": "Claude Desktop"}}}]).rule,
                         "mcp.client.claude_desktop")
        self.assertEqual(evaluate_mcp({"params": {"_meta": {"client": "Claude Code"}}}).matched_signal,
                         "clientInfo.name")
        self.assertEqual(evaluate_mcp(headers={"Origin": "https://app.claude.ai"}, allowlist=["*"]).rule,
                         "mcp.header.origin_host")
        self.assertTrue(evaluate_mcp(headers={"Referer": "https://example.test/claude.ai"}).allowed)

    def test_allowlist_and_custom_patterns(self):
        self.assertTrue(evaluate_mcp(client_info={"name": "Claude Code/1"}, allowlist=["claude*code/*"]).allowed)
        for pattern in ("vendor", "*vendor*", re.compile("VENDOR", re.I)):
            self.assertEqual(evaluate_http(user_agent="Vendor/1", extra_block_patterns=[pattern]).rule,
                             "http.custom.extra_block")
        self.assertTrue(evaluate_http(user_agent="VendoredClient", extra_block_patterns=["vendor"]).allowed)
        self.assertEqual(evaluate_router(path="/vendor", allowlist=["*"], extra_block_patterns=["vendor"]).rule,
                         "router.custom.extra_block")
