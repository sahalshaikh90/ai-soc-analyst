"""LLM provider interface with a rule-based fallback.

Every LLM call in the platform goes through ChatProvider.chat(). Two
implementations ship:

- OpenAICompatibleProvider: any OpenAI-style /chat/completions endpoint,
  configured entirely through .env (base URL, key, model). Plain HTTP via
  httpx with a short timeout; no SDK dependency.
- FallbackProvider: returns a signal that no LLM is available, so callers
  use their deterministic template path.

get_provider() picks based on configuration; an empty/missing configuration
or an unreachable endpoint BOTH end in the fallback path, which is why the
platform needs no paid API access for full functionality.
"""
from __future__ import annotations

import json
import re
from typing import Optional, Protocol

import httpx

from app.config import get_settings


class LLMUnavailable(Exception):
    """Raised when no provider is configured or the endpoint fails."""


class ChatProvider(Protocol):
    name: str

    def chat_json(self, system: str, user: str) -> dict:
        """Return a parsed JSON object. Raises LLMUnavailable on failure."""
        ...


class FallbackProvider:
    """No-LLM provider: always raises so callers use deterministic templates."""

    name = "fallback"

    def chat_json(self, system: str, user: str) -> dict:  # pragma: no cover
        raise LLMUnavailable("No LLM provider configured (rule-based mode).")


class OpenAICompatibleProvider:
    """Minimal client for any OpenAI-compatible chat completions endpoint."""

    name = "openai-compatible"

    def __init__(self, base_url: str, api_key: str, model: str, timeout: float):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout

    def chat_json(self, system: str, user: str) -> dict:
        settings = get_settings()
        url = f"{self.base_url}/chat/completions"
        payload = {
            "model": self.model,
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        headers = {"Authorization": f"Bearer {self.api_key}"}
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(url, json=payload, headers=headers)
                resp.raise_for_status()
                body = resp.json()
        except (httpx.HTTPError, json.JSONDecodeError, KeyError) as exc:
            raise LLMUnavailable(f"LLM endpoint error: {exc.__class__.__name__}") from exc
        try:
            content = body["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMUnavailable("Malformed LLM response") from exc
        return _extract_json(content)


def _extract_json(content: str) -> dict:
    """Extract the first JSON object from a model reply, tolerating
    markdown fences."""
    text = content.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S)
    if fence:
        text = fence.group(1)
    else:
        brace = re.search(r"\{.*\}", text, re.S)
        if brace:
            text = brace.group(0)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LLMUnavailable("LLM reply was not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise LLMUnavailable("LLM reply was not a JSON object")
    return parsed


def get_provider() -> ChatProvider:
    """Return the configured provider or the fallback."""
    settings = get_settings()
    if (
        settings.llm_provider == "openai-compatible"
        and settings.llm_base_url
        and settings.llm_api_key
    ):
        return OpenAICompatibleProvider(
            settings.llm_base_url,
            settings.llm_api_key,
            settings.llm_model,
            settings.llm_timeout_seconds,
        )
    return FallbackProvider()
