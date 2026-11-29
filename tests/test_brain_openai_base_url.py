"""OPENAI_BASE_URL lets the `openai` provider target a self-hosted gateway.

vLLM, LiteLLM, LocalAI and Ollama's `/v1` endpoint all speak the OpenAI wire
format but live on a private URL. The default must stay api.openai.com, and an
explicit override must be used for both chat completions and model discovery.
"""

import importlib
import json
import os
import sys

import pytest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)

_ENV = (
    "BRAIN_PROVIDER", "BRAIN_MODEL", "OPENAI_API_KEY",
    "OPENAI_BASE_URL", "OPENAI_API_BASE",
)


@pytest.fixture
def brain_module(monkeypatch):
    for env in _ENV:
        monkeypatch.delenv(env, raising=False)
    import brain
    importlib.reload(brain)
    return brain


class _Response:
    status_code = 200

    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self._payload


class _HTTP:
    def __init__(self):
        self.posted: list[str] = []
        self.getted: list[str] = []
        self.bodies: list[dict] = []

    def post(self, url, data=None, timeout=None):
        self.posted.append(url)
        self.bodies.append(json.loads(data))
        return _Response({"choices": [{"message": {"content": "OK"}}]})

    def get(self, url, timeout=None):
        self.getted.append(url)
        return _Response({"data": [{"id": "local-model"}, {"id": "other"}]})


def test_default_openai_base_is_unchanged(brain_module, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")

    client = brain_module.LLMClient("openai")

    assert client.available
    assert client._api_base == "https://api.openai.com/v1"
    assert client._custom_openai_base is False
    assert client.description == "OpenAI API"


def test_openai_base_url_override_strips_trailing_slash(brain_module, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("OPENAI_BASE_URL", "http://10.0.0.5:8080/v1/")

    client = brain_module.LLMClient("openai")

    assert client._api_base == "http://10.0.0.5:8080/v1"
    assert client._custom_openai_base is True
    assert "self-hosted" in client.description


def test_openai_api_base_alias(brain_module, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("OPENAI_API_BASE", "http://gateway.local/v1")

    assert brain_module.LLMClient("openai")._api_base == "http://gateway.local/v1"


def test_chat_posts_to_custom_base(brain_module, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("OPENAI_BASE_URL", "http://gateway.local/v1")
    client = brain_module.LLMClient("openai")
    fake = _HTTP()
    client._http = fake

    reply = client.chat("my-model", "system", "user")

    assert reply == "OK"
    assert fake.posted == ["http://gateway.local/v1/chat/completions"]
    # Routers that default to streaming return SSE chunks when this is
    # omitted, which then fails the JSON parse.
    assert fake.bodies[0]["stream"] is False


def test_list_models_uses_custom_endpoint(brain_module, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("OPENAI_BASE_URL", "http://gateway.local/v1")
    client = brain_module.LLMClient("openai")
    fake = _HTTP()
    client._http = fake

    assert client.list_models() == ["local-model", "other"]
    assert fake.getted == ["http://gateway.local/v1/models"]
