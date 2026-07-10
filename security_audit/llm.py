"""Thin OpenAI client wrapper (new v1+ SDK).

The original tool called ``openai.ChatCompletion.create`` and set
``openai.api_key`` directly. Both were removed in openai>=1.0, so on the
installed SDK (2.x) every AI call silently failed. This wrapper uses the
current ``OpenAI`` client and degrades gracefully when no key is present.
"""

from __future__ import annotations

import json
from typing import Any


class LLMClient:
    def __init__(self, api_key: str, model: str = "gpt-4o-mini") -> None:
        self.model = model
        self._client = None
        self._disabled_reason = ""
        if not api_key or api_key == "your-api-key-here":
            self._disabled_reason = "No OPENAI_API_KEY configured"
            return
        try:
            from openai import OpenAI

            self._client = OpenAI(api_key=api_key)
        except Exception as exc:  # pragma: no cover - import/init guard
            self._disabled_reason = f"OpenAI client init failed: {exc}"

    @property
    def available(self) -> bool:
        return self._client is not None

    @property
    def disabled_reason(self) -> str:
        return self._disabled_reason

    def chat(
        self,
        prompt: str,
        *,
        system: str | None = None,
        max_tokens: int = 700,
        temperature: float = 0.4,
    ) -> str:
        """Return the model's text reply, or an empty string on failure."""
        if not self._client:
            return ""
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        try:
            resp = self._client.chat.completions.create(
                model=self.model,
                messages=messages,  # type: ignore[arg-type]
                max_tokens=max_tokens,
                temperature=temperature,
            )
            return (resp.choices[0].message.content or "").strip()
        except Exception as exc:
            return f"[LLM error: {exc}]"

    def chat_json(
        self,
        prompt: str,
        *,
        system: str | None = None,
        max_tokens: int = 700,
        temperature: float = 0.2,
    ) -> dict[str, Any]:
        """Ask for JSON and parse it, tolerating code fences and stray prose."""
        if not self._client:
            return {}
        raw = self.chat(
            prompt
            + "\n\nRespond with ONLY a single valid JSON object, no prose, no code fences.",
            system=system,
            max_tokens=max_tokens,
            temperature=temperature,
        )
        return _extract_json(raw)


def _extract_json(text: str) -> dict[str, Any]:
    if not text:
        return {}
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        # Drop an optional leading "json" language tag.
        if text[:4].lower() == "json":
            text = text[4:]
    # Grab the outermost brace-balanced object.
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return {}
    snippet = text[start : end + 1]
    try:
        return json.loads(snippet)
    except json.JSONDecodeError:
        return {}
