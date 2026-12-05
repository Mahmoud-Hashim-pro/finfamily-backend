"""
Unit & Integration tests for GeminiProvider and GEMINI_API_KEY auto-selection in services.ai_coach.
All HTTP calls are intercepted via httpx.MockTransport (hermetic, zero real network traffic).
"""

import json
import httpx
import pytest

import services.ai_coach as ai_coach
from services.ai_coach import ChatMessage, get_ai_chat_response, get_provider, set_provider
from services.ai_provider import GeminiProvider, OpenAIProvider


@pytest.fixture(autouse=True)
def _restore_provider():
    orig = ai_coach._provider
    yield
    set_provider(orig)


def test_get_provider_selects_gemini_when_env_set(monkeypatch):
    set_provider(None)
    monkeypatch.setenv("GEMINI_API_KEY", "gem-test-key-123")
    monkeypatch.delenv("AI_PROVIDER", raising=False)

    prov = get_provider()
    assert isinstance(prov, GeminiProvider)
    assert prov.api_key == "gem-test-key-123"


def test_get_provider_respects_ai_provider_openai_override(monkeypatch):
    set_provider(None)
    monkeypatch.setenv("GEMINI_API_KEY", "gem-test-key-123")
    monkeypatch.setenv("AI_PROVIDER", "openai")
    monkeypatch.setattr(ai_coach, "client", object())

    prov = get_provider()
    assert isinstance(prov, OpenAIProvider)


def test_gemini_provider_unconfigured_returns_fallback():
    prov = GeminiProvider(api_key=None)
    res = prov.generate_completion(messages=[{"role": "user", "content": "مرحبا"}], mode="child")
    assert res["status"] == "provider_not_configured"
    assert res["provider"] == "gemini"
    assert "FinBuddy" in res["reply"]


def test_gemini_provider_success_payload_and_usage():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["header_key"] = request.headers.get("x-goog-api-key")
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [{"text": "أهلاً يا بطل! وفر 20% من مصروفك كل أسبوع 💡"}]
                        },
                        "finishReason": "STOP",
                    }
                ],
                "usageMetadata": {
                    "promptTokenCount": 42,
                    "candidatesTokenCount": 18,
                },
            },
        )

    mock_http = httpx.Client(transport=httpx.MockTransport(handler))
    prov = GeminiProvider(api_key="gem-secret-key", http_client=mock_http, model="gemini-2.5-flash")
    set_provider(prov)

    res = get_ai_chat_response(
        ChatMessage(
            message="أدخر إزاي؟",
            mode="child",
            history=[{"role": "assistant", "content": "إزيك يا بطل؟"}],
        ),
        context="Balance: 100 EGP",
        child_name="Ziad",
        skip_quota_check=True,
    )

    assert res.status == "success"
    assert res.provider == "gemini"
    assert "20%" in res.reply
    assert "gem-secret-key" not in captured["url"]
    assert captured["header_key"] == "gem-secret-key"
    assert "systemInstruction" in captured["body"]
    assert captured["body"]["contents"][0]["role"] == "model"
    assert captured["body"]["contents"][-1]["role"] == "user"


def test_gemini_provider_handles_429_and_timeout():
    client_429 = httpx.Client(
        transport=httpx.MockTransport(lambda req: httpx.Response(429, json={"error": {"code": 429}}))
    )
    res_429 = GeminiProvider(api_key="k", http_client=client_429).generate_completion(
        messages=[{"role": "user", "content": "hi"}], mode="parent"
    )
    assert res_429["status"] == "rate_limited"
    assert res_429["provider"] == "gemini"

    def raise_timeout(req):
        raise httpx.ReadTimeout("timed out")

    client_to = httpx.Client(transport=httpx.MockTransport(raise_timeout))
    res_to = GeminiProvider(api_key="k", http_client=client_to).generate_completion(
        messages=[{"role": "user", "content": "hi"}], mode="child"
    )
    assert res_to["status"] == "timeout"
    assert res_to["provider"] == "gemini"


def test_gemini_provider_falls_back_on_404_and_disables_thinking_for_25():
    seen_models = []
    seen_thinking = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_models.append(str(request.url))
        body = json.loads(request.content.decode("utf-8"))
        seen_thinking.append(body.get("generationConfig", {}).get("thinkingConfig"))
        if "gemini-2.5-flash" in str(request.url):
            return httpx.Response(404, json={"error": {"message": "Model not found"}})
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {"content": {"parts": [{"text": "أهلاً بك! أنا معاك في تخطيط ميزانية العيلة."}]}, "finishReason": "STOP"}
                ],
                "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 12},
            },
        )

    mock_http = httpx.Client(transport=httpx.MockTransport(handler))
    res = GeminiProvider(api_key="k", http_client=mock_http, model="gemini-2.5-flash").generate_completion(
        messages=[{"role": "user", "content": "مرحبا"}], mode="parent"
    )
    assert res["status"] == "success"
    assert len(seen_models) == 2
    assert "gemini-2.5-flash" in seen_models[0]
    assert "gemini-2.0-flash" in seen_models[1]
    assert seen_thinking[0] == {"thinkingBudget": 0}
    assert seen_thinking[1] is None


def test_gemini_provider_maps_api_key_invalid_to_not_configured():
    client_bad_key = httpx.Client(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(400, json={"error": {"message": "API key not valid. Please pass a valid API key."}})
        )
    )
    res = GeminiProvider(api_key="bad", http_client=client_bad_key).generate_completion(
        messages=[{"role": "user", "content": "hi"}], mode="parent"
    )
    assert res["status"] == "provider_not_configured"
    assert res["provider"] == "gemini"

