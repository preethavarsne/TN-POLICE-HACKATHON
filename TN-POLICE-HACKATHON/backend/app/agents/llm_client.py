"""Provider-Agnostic LLM Router with DLP Redaction Proxy & Sovereign Local Mode."""
from __future__ import annotations

from typing import Optional

import httpx

from ..config import Settings
from ..crypto_vault import DLPRedactor


class LLMClient:
    """Supports Gemini, OpenAI, Sovereign Local Ollama, or deterministic offline mode."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.provider = settings.LLM_PROVIDER.lower().strip()
        self.mode = settings.AI_PROCESSING_MODE.upper().strip()

    async def generate(self, system_prompt: str, user_prompt: str, temperature: float = 0.4) -> Optional[str]:
        if self.mode == "RULE_BASED_FALLBACK" or self.provider == "offline":
            return None

        # Enforce Sovereign Local mode (zero external egress!)
        if self.mode == "SOVEREIGN_LOCAL" or self.provider == "ollama":
            return await self._call_ollama(system_prompt, user_prompt, temperature)

        # Redact sensitive police identifiers before any cloud LLM call
        mapping = {}
        clean_user = user_prompt
        if self.mode == "CLOUD_REDACTED":
            clean_user, mapping = DLPRedactor.redact(user_prompt)

        reply: Optional[str] = None
        if self.provider == "gemini" and self.settings.GEMINI_API_KEY:
            reply = await self._call_gemini(system_prompt, clean_user, temperature)
        elif self.provider == "openai" and self.settings.OPENAI_API_KEY:
            reply = await self._call_openai(system_prompt, clean_user, temperature)

        if reply and mapping:
            reply = DLPRedactor.restore(reply, mapping)
        return reply

    async def _call_gemini(self, system_prompt: str, user_prompt: str, temperature: float) -> Optional[str]:
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self.settings.GEMINI_MODEL}:generateContent"
        )
        payload = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {"temperature": temperature, "maxOutputTokens": 450},
        }
        try:
            async with httpx.AsyncClient(timeout=18.0) as client:
                resp = await client.post(url, params={"key": self.settings.GEMINI_API_KEY}, json=payload)
                data = resp.json()
            return data["candidates"][0]["content"]["parts"][0]["text"].strip()
        except Exception:
            return None

    async def _call_openai(self, system_prompt: str, user_prompt: str, temperature: float) -> Optional[str]:
        payload = {
            "model": self.settings.OPENAI_MODEL,
            "temperature": temperature,
            "max_tokens": 450,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        try:
            async with httpx.AsyncClient(timeout=18.0) as client:
                resp = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {self.settings.OPENAI_API_KEY}"},
                    json=payload,
                )
                data = resp.json()
            return data["choices"][0]["message"]["content"].strip()
        except Exception:
            return None

    async def _call_ollama(self, system_prompt: str, user_prompt: str, temperature: float) -> Optional[str]:
        payload = {
            "model": self.settings.OLLAMA_MODEL,
            "stream": False,
            "options": {"temperature": temperature},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        try:
            async with httpx.AsyncClient(timeout=25.0) as client:
                resp = await client.post(f"{self.settings.OLLAMA_BASE_URL.rstrip('/')}/api/chat", json=payload)
                data = resp.json()
            return data["message"]["content"].strip()
        except Exception:
            return None
