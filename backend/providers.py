"""Cyber7 LLM providers. Plain REST via httpx so there are no vendor SDK dependencies.

API keys are supplied per request (bring-your-own-key) or from server environment variables.
Keys are never logged or persisted by this module.
"""
from __future__ import annotations

import asyncio
import os
from typing import Any, Dict, List, Optional

import httpx

from local_llm import LocalModelError, LocalModelManager
from security import check_base_url

_LOCAL: Optional[LocalModelManager] = None


def attach_local(mgr: Optional[LocalModelManager]) -> None:
    """Called once by app.py so the 'local' provider can reach the GGUF model manager."""
    global _LOCAL
    _LOCAL = mgr


class ProviderError(Exception):
    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.status = status


PROVIDERS: Dict[str, Dict[str, Any]] = {
    "openai": {
        "label": "OpenAI",
        "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-4o-mini",
        "needs_key": True,
        "env": "OPENAI_API_KEY",
        "custom_base": False,
    },
    "gemini": {
        "label": "Google Gemini",
        "base_url": "https://generativelanguage.googleapis.com/v1beta",
        "default_model": "gemini-2.0-flash",
        "needs_key": True,
        "env": "GEMINI_API_KEY",
        "custom_base": False,
    },
    "anthropic": {
        "label": "Anthropic Claude",
        "base_url": "https://api.anthropic.com/v1",
        "default_model": "claude-sonnet-5-5",
        "needs_key": True,
        "env": "ANTHROPIC_API_KEY",
        "custom_base": False,
    },
    "openai_compatible": {
        "label": "OpenAI-compatible (Groq, OpenRouter, Mistral, DeepSeek, xAI, LM Studio…)",
        "base_url": "https://api.groq.com/openai/v1",
        "default_model": "",
        "needs_key": True,
        "env": "OPENAI_COMPAT_API_KEY",
        "custom_base": True,
    },
    "ollama": {
        "label": "Ollama (local)",
        "base_url": "http://localhost:11434",
        "default_model": "mistral",
        "needs_key": False,
        "env": "",
        "custom_base": True,
    },
    "local": {
        "label": "Local GGUF model (runs on the Cyber7 machine, works offline)",
        "base_url": "",
        "default_model": "",
        "needs_key": False,
        "env": "",
        "custom_base": False,
        "local": True,
    },
}

TIMEOUT = httpx.Timeout(90.0, connect=15.0)


def public_catalog() -> List[Dict[str, Any]]:
    out = []
    for pid, p in PROVIDERS.items():
        out.append(
            {
                "id": pid,
                "label": p["label"],
                "base_url": p["base_url"],
                "default_model": p["default_model"],
                "needs_key": p["needs_key"],
                "custom_base": p["custom_base"],
                "local": bool(p.get("local")),
                "server_key": bool(STORED_KEYS.get(pid) or (p["env"] and (os.getenv(f"CYBER7_{p['env']}") or os.getenv(p["env"])))),
            }
        )
    return out


STORED_KEYS: Dict[str, str] = {}      # keys the user chose to remember on this PC (loaded by app.py)


def resolve_key(provider: str, client_key: Optional[str]) -> str:
    if client_key:
        return client_key.strip()
    if STORED_KEYS.get(provider):
        return STORED_KEYS[provider]
    env = PROVIDERS[provider]["env"]
    if env:
        return os.getenv(f"CYBER7_{env}") or os.getenv(env) or ""
    return ""


def resolve_base(provider: str, base_url: Optional[str]) -> str:
    p = PROVIDERS[provider]
    if p["custom_base"] and base_url:
        return check_base_url(base_url)
    if p["custom_base"]:
        return check_base_url(p["base_url"])
    return p["base_url"]  # fixed vendor endpoints are not user-controllable


def _err_text(r: httpx.Response) -> str:
    try:
        j = r.json()
        if isinstance(j, dict):
            e = j.get("error", j)
            if isinstance(e, dict):
                return str(e.get("message") or e)[:400]
            return str(e)[:400]
    except Exception:
        pass
    return r.text[:400]


async def _post(client: httpx.AsyncClient, url: str, headers: Dict[str, str], body: Dict[str, Any], params=None) -> Dict[str, Any]:
    try:
        r = await client.post(url, headers=headers, json=body, params=params)
    except httpx.TimeoutException:
        raise ProviderError("The model provider timed out.", 504)
    except httpx.HTTPError as e:
        raise ProviderError(f"Could not reach the model provider: {type(e).__name__}", 502)
    if r.status_code == 401 or r.status_code == 403:
        raise ProviderError(f"Provider rejected the API key ({r.status_code}): {_err_text(r)}", 401)
    if r.status_code == 429:
        raise ProviderError(f"Provider rate limit or quota reached: {_err_text(r)}", 429)
    if r.status_code >= 400:
        raise ProviderError(f"Provider error {r.status_code}: {_err_text(r)}", 502)
    try:
        return r.json()
    except Exception:
        raise ProviderError("Provider returned a non-JSON response.")


async def _complete_local(system: str, messages: List[Dict[str, str]], temperature: float, max_tokens: int) -> str:
    """Runs on the active GGUF model (chosen in the Local models tab; the request's model name is ignored)."""
    if _LOCAL is None:
        raise ProviderError("Local models are not enabled on this server.", 501)
    try:
        return await asyncio.to_thread(_LOCAL.chat, system, messages, temperature, max_tokens)
    except LocalModelError as e:
        raise ProviderError(str(e), e.status if e.status >= 400 else 502)


async def complete(
    provider: str,
    model: str,
    api_key: str,
    base_url: Optional[str],
    system: str,
    messages: List[Dict[str, str]],
    temperature: float = 0.2,
    max_tokens: int = 1800,
) -> str:
    """messages: [{'role': 'user'|'assistant', 'content': str}, ...] (last one is the new user turn)."""
    if provider not in PROVIDERS:
        raise ProviderError(f"Unknown provider '{provider}'.", 400)
    spec = PROVIDERS[provider]
    if provider == "local":
        return await _complete_local(system, messages, temperature, max_tokens)
    model = (model or spec["default_model"]).strip()
    if not model:
        raise ProviderError("Choose a model name for this provider.", 400)
    if spec["needs_key"] and not api_key:
        raise ProviderError(f"No API key for {spec['label']}. Add one in the Models tab (Online API).", 401)
    base = resolve_base(provider, base_url)

    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False) as client:
        if provider in ("openai", "openai_compatible"):
            body: Dict[str, Any] = {
                "model": model,
                "messages": [{"role": "system", "content": system}] + messages,
                "temperature": temperature,
            }
            # newer OpenAI models reject max_tokens; they accept max_completion_tokens
            body["max_completion_tokens" if provider == "openai" else "max_tokens"] = max_tokens
            headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
            j = await _post(client, f"{base}/chat/completions", headers, body)
            try:
                return (j["choices"][0]["message"]["content"] or "").strip()
            except Exception:
                raise ProviderError("Unexpected response shape from provider.")

        if provider == "anthropic":
            body = {
                "model": model,
                "system": system,
                "messages": messages,
                "max_tokens": max_tokens,
                "temperature": temperature,
            }
            headers = {"x-api-key": api_key, "anthropic-version": "2023-06-01"}
            j = await _post(client, f"{base}/messages", headers, body)
            try:
                return "".join(b.get("text", "") for b in j["content"] if b.get("type") == "text").strip()
            except Exception:
                raise ProviderError("Unexpected response shape from provider.")

        if provider == "gemini":
            contents = [
                {"role": "model" if m["role"] == "assistant" else "user", "parts": [{"text": m["content"]}]}
                for m in messages
            ]
            body = {
                "systemInstruction": {"parts": [{"text": system}]},
                "contents": contents,
                "generationConfig": {"temperature": temperature, "maxOutputTokens": max_tokens},
            }
            mid = model if model.startswith("models/") else f"models/{model}"
            j = await _post(client, f"{base}/{mid}:generateContent", {"x-goog-api-key": api_key}, body)
            try:
                cand = j["candidates"][0]
                text = "".join(p.get("text", "") for p in cand.get("content", {}).get("parts", []))
                if not text and cand.get("finishReason"):
                    raise ProviderError(f"Gemini returned no text (finishReason={cand['finishReason']}).")
                return text.strip()
            except ProviderError:
                raise
            except Exception:
                fb = j.get("promptFeedback", {})
                raise ProviderError(f"Gemini returned no answer. {fb}" if fb else "Unexpected response shape from provider.")

        if provider == "ollama":
            body = {
                "model": model,
                "stream": False,
                "messages": [{"role": "system", "content": system}] + messages,
                "options": {"temperature": temperature, "num_ctx": 4096},
            }
            j = await _post(client, f"{base}/api/chat", {}, body)
            try:
                return (j["message"]["content"] or "").strip()
            except Exception:
                raise ProviderError("Unexpected response shape from Ollama.")

    raise ProviderError("Unsupported provider.", 400)


async def list_models(provider: str, api_key: str, base_url: Optional[str]) -> List[str]:
    if provider not in PROVIDERS:
        raise ProviderError("Unknown provider.", 400)
    spec = PROVIDERS[provider]
    if provider == "local":
        return [m["name"] for m in _LOCAL.list()] if _LOCAL else []
    if spec["needs_key"] and not api_key:
        raise ProviderError("Add an API key first.", 401)
    base = resolve_base(provider, base_url)
    async with httpx.AsyncClient(timeout=httpx.Timeout(20.0), follow_redirects=False) as client:
        try:
            if provider in ("openai", "openai_compatible"):
                r = await client.get(f"{base}/models", headers={"Authorization": f"Bearer {api_key}"} if api_key else {})
            elif provider == "anthropic":
                r = await client.get(f"{base}/models", headers={"x-api-key": api_key, "anthropic-version": "2023-06-01"}, params={"limit": 100})
            elif provider == "gemini":
                r = await client.get(f"{base}/models", headers={"x-goog-api-key": api_key}, params={"pageSize": 100})
            else:
                r = await client.get(f"{base}/api/tags")
        except httpx.HTTPError as e:
            raise ProviderError(f"Could not reach provider: {type(e).__name__}")
    if r.status_code >= 400:
        raise ProviderError(f"Provider error {r.status_code}: {_err_text(r)}", 401 if r.status_code in (401, 403) else 502)
    j = r.json()
    if provider in ("openai", "openai_compatible"):
        names = [m["id"] for m in j.get("data", [])]
        if provider == "openai":
            names = [n for n in names if n.startswith(("gpt", "o1", "o3", "o4", "chatgpt")) and "embed" not in n and "tts" not in n and "whisper" not in n and "image" not in n]
    elif provider == "anthropic":
        names = [m["id"] for m in j.get("data", [])]
    elif provider == "gemini":
        names = [m["name"].replace("models/", "") for m in j.get("models", []) if "generateContent" in m.get("supportedGenerationMethods", [])]
    else:
        names = [m["name"] for m in j.get("models", [])]
    return sorted(set(names))
