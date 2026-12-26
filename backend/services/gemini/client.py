"""
Kali AI - Multi-Provider AI Client
====================================
Supports: Google Gemini, OpenAI, Anthropic Claude, Ollama (local/no rate limits)

Provider selection priority:
  1. ACTIVE_PROVIDER env var  (set by setup wizard or mid-session switch)
  2. Auto-detect from which API keys are present in .env
  3. Fallback to Demo Mode (no key needed)
"""

from __future__ import annotations

import logging
import os
import re
from typing import Any

from backend.core.config import get_settings
from backend.models.schemas import ToolDefinition

logger = logging.getLogger(__name__)


def _build_function_declarations(tools: list[ToolDefinition]) -> list[dict[str, Any]]:
    declarations = []
    for tool in tools:
        declarations.append({
            "name": tool.id,
            "description": tool.description,
            "parameters": tool.input_schema,
        })
    return declarations


class AIResponse:
    def __init__(
        self,
        text: str = "",
        function_call: dict[str, Any] | None = None,
        finish_reason: str = "stop",
        demo: bool = False,
        plan_text: str | None = None,
        provider: str = "",
        raw_parts: list[dict[str, Any]] | None = None,
    ):
        self.text = text or ""   # always str, never None
        self.function_call = function_call
        self.finish_reason = finish_reason
        self.demo = demo
        self.plan_text = plan_text
        self.provider = provider
        self.raw_parts = raw_parts

    @property
    def has_function_call(self) -> bool:
        return self.function_call is not None

    def __repr__(self) -> str:
        if self.has_function_call:
            return f"AIResponse(fc={self.function_call['name']}, provider={self.provider})"
        return f"AIResponse(text={self.text[:60]}..., provider={self.provider})"


# ── GEMINI CLIENT ─────────────────────────────────────────────────────

# Working Gemini models (in preference order: stable free-tier models first, then preview/experimental)
# gemini-2.0-flash and gemini-2.0-flash-lite work on ALL free AI Studio keys.
# Preview/experimental models (gemini-3-*, gemini-2.5-*) may not be available on free-tier keys.
GEMINI_MODELS_FALLBACK = [
    "gemini-2.0-flash",           # ✅ Stable, works on most free AI Studio keys
    "gemini-flash-lite-latest",   # ✅ Stable lite, confirmed working via live discovery
    "gemini-2.0-flash-lite",      # ✅ Stable lightweight alias
    "gemini-pro-latest",          # ✅ Stable pro alias
    "gemini-2.5-flash",           # ⚡ Latest stable Flash (may need API key access)
    "gemini-2.5-flash-lite",      # ⚡ Lightweight 2.5 (may need API key access)
    "gemini-2.5-pro",             # 🔑 Pro tier (quota restricted)
    "gemini-3-flash-preview",     # 🔬 Preview — not available on all keys
    "gemini-3.1-pro-preview",     # 🔬 Preview — not available on all keys
]


def list_gemini_models(api_key: str = "") -> list[str]:
    """Query Gemini v1beta /models for live generateContent models available to this API key."""
    import json
    import urllib.request

    key = (api_key or os.environ.get("GEMINI_API_KEY", "")).strip()
    if not key or key == "your_key_here":
        return []
    try:
        req = urllib.request.Request(
            "https://generativelanguage.googleapis.com/v1beta/models",
            headers={"x-goog-api-key": key},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        skip_terms = (
            "embedding", "imagen", "veo", "tts", "aqa", "robotics",
            "native-audio", "computer-use", "deep-research", "customtools",
        )
        candidates: list[str] = []
        for entry in data.get("models") or []:
            if not isinstance(entry, dict):
                continue
            methods = entry.get("supportedGenerationMethods") or []
            if "generateContent" not in methods:
                continue
            name = str(entry.get("name", "")).removeprefix("models/").strip()
            if not name or not name.startswith("gemini-"):
                continue
            lower_name = name.lower()
            if any(term in lower_name for term in skip_terms):
                continue
            candidates.append(name)

        def _sort_key(m: str) -> tuple[int, int, str]:
            ml = m.lower()
            ver = 0 if "gemini-3" in ml else (1 if "gemini-2.5" in ml else (2 if "gemini-2.0" in ml else 3))
            tier = 0 if "flash" in ml and "lite" not in ml else (1 if "flash" in ml else (2 if "pro" in ml else 3))
            return (ver, tier, ml)

        return sorted(dict.fromkeys(candidates), key=_sort_key)
    except Exception:
        return []


class GeminiClient:
    """Google Gemini API client with automatic model fallback, dead-model cache, and REST fallback."""

    def __init__(self, api_key: str = "", model: str = "") -> None:
        settings = get_settings()
        self._api_key = api_key or settings.GEMINI_API_KEY
        self._model_name = model or settings.GEMINI_MODEL or "gemini-2.0-flash"
        self._discovered_models: list[str] | None = None
        self._dead_models: set[str] = set()
        self._cooldown_until: dict[str, float] = {}
        self._genai = None
        self._client = None

        try:
            from google import genai
            # v1beta required for system_instruction support
            self._client = genai.Client(
                api_key=self._api_key,
                http_options={"api_version": "v1beta"},
            )
            self._genai = genai
            logger.info("GeminiClient initialized (SDK) — model=%s", self._model_name)
        except ImportError as exc:
            # Prevents crash when running outside venv or when Kali system
            # `google` namespace package shadows/lacks `google-genai`.
            logger.warning(
                "google-genai SDK unavailable (%s); using built-in Gemini v1beta REST transport. "
                "(For native SDK run: source venv/bin/activate && pip install -r backend/requirements.txt)",
                exc,
            )

    def _next_model(self) -> str | None:
        """Return next model in fallback list, or None if exhausted."""
        try:
            idx = GEMINI_MODELS_FALLBACK.index(self._model_name)
            if idx + 1 < len(GEMINI_MODELS_FALLBACK):
                return GEMINI_MODELS_FALLBACK[idx + 1]
        except ValueError:
            pass
        return None

    @staticmethod
    def _build_rest_payload(
        messages: list[dict[str, Any]],
        func_decls: list[dict[str, Any]],
        system_prompt: str = "",
        temperature: float = 0.2,
        strip_thought_signatures: bool = False,
    ) -> dict[str, Any]:
        """Build JSON request payload for Gemini v1beta generateContent REST API."""
        contents: list[dict[str, Any]] = []
        for msg in messages:
            role = msg.get("role", "user")
            if role == "system":
                continue
            if role == "function_result":
                raw_content = msg.get("content", {})
                resp_obj = raw_content if isinstance(raw_content, dict) else {"result": raw_content}
                contents.append({
                    "role": "user",
                    "parts": [{
                        "functionResponse": {
                            "name": msg["name"],
                            "response": resp_obj,
                        }
                    }],
                })
            elif role == "model_function_call":
                raw_parts = msg.get("raw_parts")
                # Use raw_parts (which carry thought_signature) ONLY when NOT switching models.
                # Thought signatures are model-specific — sending model A's signature to model B
                # always returns HTTP 400 "missing thought_signature" on every fallback attempt.
                if isinstance(raw_parts, list) and raw_parts and not strip_thought_signatures:
                    # Preserve thought_signature / thoughtSignature when continuing on the same model;
                    # stripping them triggers HTTP 400 on multi-turn thinking-model tool calls.
                    call_parts = [dict(part) if isinstance(part, dict) else part for part in raw_parts]
                elif isinstance(raw_parts, list) and raw_parts and strip_thought_signatures:
                    # When switching models, strip model-specific thought signatures.
                    call_parts = [
                        {k: v for k, v in part.items() if k not in ("thought_signature", "thoughtSignature")}
                        if isinstance(part, dict)
                        else part
                        for part in raw_parts
                    ]
                else:
                    call_parts = [{
                        "functionCall": {
                            "name": msg["name"],
                            "args": msg.get("args") or {},
                        }
                    }]
                contents.append({
                    "role": "model",
                    "parts": call_parts,
                })
            else:
                gemini_role = "user" if role == "user" else "model"
                contents.append({
                    "role": gemini_role,
                    "parts": [{"text": str(msg.get("content", ""))}],
                })

        payload: dict[str, Any] = {
            "contents": contents,
            "generationConfig": {"temperature": temperature},
        }
        if system_prompt:
            payload["systemInstruction"] = {"parts": [{"text": system_prompt}]}
        if func_decls:
            payload["tools"] = [{"functionDeclarations": func_decls}]
        return payload

    def _generate_via_rest(self, model_name: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Call Gemini v1beta REST endpoint using Python stdlib (zero SDK deps)."""
        import json
        import urllib.error
        import urllib.request

        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent"
        body = json.dumps(payload, default=str).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": self._api_key,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as he:
            err_body = he.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {he.code}: {err_body}") from he

    def _stream_via_rest(self, model_name: str, payload: dict[str, Any]):
        """Yield incremental text chunks from Gemini SSE streamGenerateContent."""
        import json
        import urllib.error
        import urllib.request

        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:streamGenerateContent?alt=sse"
        body = json.dumps(payload, default=str).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": self._api_key,
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line.startswith("data:"):
                    continue
                chunk_str = line[5:].strip()
                if not chunk_str or chunk_str == "[DONE]":
                    continue
                try:
                    chunk = json.loads(chunk_str)
                except json.JSONDecodeError:
                    continue
                for cand in chunk.get("candidates") or []:
                    for part in (cand.get("content") or {}).get("parts") or []:
                        text = part.get("text") if isinstance(part, dict) else None
                        if text:
                            yield text

    @staticmethod
    def _parse_rest_response(resp_json: dict[str, Any]) -> AIResponse:
        candidates = resp_json.get("candidates") or []
        if not candidates:
            return AIResponse(text="No response generated.", provider="gemini")
        first = candidates[0] if isinstance(candidates[0], dict) else {}
        content = first.get("content") or {}
        parts = content.get("parts") or []
        finish_reason = str(first.get("finishReason") or "stop")
        text_parts = [p["text"] for p in parts if isinstance(p, dict) and p.get("text")]
        for part in parts:
            if isinstance(part, dict) and part.get("functionCall"):
                fc = part["functionCall"]
                return AIResponse(
                    text="\n".join(text_parts) if text_parts else "",
                    function_call={
                        "name": fc.get("name", ""),
                        "args": fc.get("args") if isinstance(fc.get("args"), dict) else {},
                    },
                    finish_reason="function_call",
                    provider="gemini",
                    raw_parts=parts,
                )
        return AIResponse(
            text="\n".join(text_parts) if text_parts else "",
            finish_reason=finish_reason,
            provider="gemini",
        )

    async def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[ToolDefinition],
        system_prompt: str = "",
        temperature: float = 0.2,
        _allow_empty_tool_retry: bool = True,
    ) -> AIResponse:
        import asyncio
        import time

        func_decls = _build_function_declarations(tools)
        now = time.monotonic()
        raw_candidates = [self._model_name] + [m for m in GEMINI_MODELS_FALLBACK if m != self._model_name]
        # Skip models already known to 404 or currently in 429 cooldown.
        candidate_models = [
            m for m in raw_candidates
            if m not in self._dead_models and self._cooldown_until.get(m, 0.0) <= now
        ] or [self._model_name]

        # ── Path A: Official google-genai SDK ──────────────────────────
        sdk_config = None
        sdk_contents = None
        sdk_supports_thought_sig = False
        if self._client is not None:
            try:
                from google.genai import types
                sdk_supports_thought_sig = "thought_signature" in getattr(types.Part, "model_fields", {})
                gemini_tools = [types.Tool(function_declarations=[
                    types.FunctionDeclaration(
                        name=fd["name"],
                        description=fd["description"],
                        parameters=fd["parameters"],
                    )
                    for fd in func_decls
                ])] if func_decls else []

                sdk_contents = []
                for msg in messages:
                    role = msg["role"]
                    if role == "system":
                        continue
                    if role == "function_result":
                        raw_resp = msg["content"]
                        resp_dict = raw_resp if isinstance(raw_resp, dict) else {"result": raw_resp}
                        sdk_contents.append(types.Content(
                            role="user",
                            parts=[types.Part.from_function_response(
                                name=msg["name"], response=resp_dict,
                            )],
                        ))
                    elif role == "model_function_call":
                        sdk_contents.append(types.Content(
                            role="model",
                            parts=[types.Part.from_function_call(
                                name=msg["name"], args=msg["args"],
                            )],
                        ))
                    else:
                        gemini_role = "user" if role == "user" else "model"
                        sdk_contents.append(types.Content(
                            role=gemini_role,
                            parts=[types.Part.from_text(text=str(msg.get("content") or ""))],
                        ))

                sdk_config = types.GenerateContentConfig(
                    system_instruction=system_prompt if system_prompt else None,
                    tools=gemini_tools if gemini_tools else None,
                    temperature=temperature,
                )
            except ImportError:
                self._client = None

        has_raw_parts = any(isinstance(m.get("raw_parts"), list) and m.get("raw_parts") for m in messages)
        rest_payload: dict[str, Any] | None = None
        rest_payload_stripped: dict[str, Any] | None = None

        def _get_rest_payload(strip_sigs: bool = False) -> dict[str, Any]:
            nonlocal rest_payload, rest_payload_stripped
            if strip_sigs:
                if rest_payload_stripped is None:
                    rest_payload_stripped = self._build_rest_payload(
                        messages, func_decls, system_prompt, temperature=temperature,
                        strip_thought_signatures=True,
                    )
                return rest_payload_stripped
            if rest_payload is None:
                rest_payload = self._build_rest_payload(
                    messages, func_decls, system_prompt, temperature=temperature,
                )
            return rest_payload

        sdk_response = None
        rest_response = None
        last_error = ""
        tried: set[str] = set()
        queue = list(candidate_models)
        discovered_added = False
        is_fallback = False  # True once we've moved past the primary model

        while queue and len(tried) < 5:
            attempt_model = queue.pop(0)
            if attempt_model in tried or attempt_model in self._dead_models:
                continue
            tried.add(attempt_model)
            # Always use v1beta REST when tools are involved — REST preserves thought_signature
            # across multi-turn tool calls for ALL models (not just gemini-3).
            # SDK path stores raw_parts as types.Part objects which can't be serialised back
            # into REST payloads, causing "thought_signature missing" errors on step 2+.
            use_rest = (
                self._client is None
                or has_raw_parts
                or bool(func_decls)   # <-- force REST whenever tools are active
            )
            # When falling back to a different model, strip thought_signatures from the payload.
            # Thought signatures are model-specific — sending model A's signature to model B
            # always causes HTTP 400 "Function call is missing a thought_signature" errors.
            strip_sigs = is_fallback and has_raw_parts
            try:
                if not use_rest:
                    sdk_response = await asyncio.wait_for(
                        asyncio.to_thread(
                            self._client.models.generate_content,
                            model=attempt_model,
                            contents=sdk_contents,
                            config=sdk_config,
                        ),
                        timeout=30.0,
                    )
                else:
                    rest_response = await asyncio.wait_for(
                        asyncio.to_thread(
                            self._generate_via_rest, attempt_model,
                            _get_rest_payload(strip_sigs=strip_sigs),
                        ),
                        timeout=30.0,
                    )
                if attempt_model != self._model_name:
                    logger.warning("Switched to working model: %s", attempt_model)
                    self._model_name = attempt_model
                break

            except Exception as e:
                err = str(e)
                last_error = err
                is_fallback = True  # Every subsequent attempt is a fallback
                if "404" in err or "no longer available" in err or "NOT_FOUND" in err:
                    self._dead_models.add(attempt_model)
                    logger.debug("Model %s not found (404), cached as unavailable...", attempt_model)
                    if not discovered_added:
                        discovered_added = True
                        if self._discovered_models is None:
                            self._discovered_models = await asyncio.to_thread(
                                list_gemini_models, self._api_key
                            )
                        for m in self._discovered_models:
                            if m not in tried and m not in queue and m not in self._dead_models:
                                queue.insert(0, m)
                    continue
                elif "RESOURCE_EXHAUSTED" in err or "429" in err:
                    self._cooldown_until[attempt_model] = time.monotonic() + 60.0
                    logger.debug("Rate limit on %s (429), cooling down 60s...", attempt_model)
                    continue
                elif "INVALID_ARGUMENT" in err and "thought_signature" in err:
                    # thought_signature errors: strip sigs and retry the SAME model once
                    if not strip_sigs and has_raw_parts:
                        logger.debug("thought_signature error on %s — retrying with stripped sigs...", attempt_model)
                        try:
                            rest_response = await asyncio.wait_for(
                                asyncio.to_thread(
                                    self._generate_via_rest, attempt_model,
                                    _get_rest_payload(strip_sigs=True),
                                ),
                                timeout=30.0,
                            )
                            if attempt_model != self._model_name:
                                logger.warning("Switched to working model: %s", attempt_model)
                                self._model_name = attempt_model
                            break
                        except Exception:
                            pass
                    logger.debug("thought_signature error on %s, trying next...", attempt_model)
                    continue
                elif "INVALID_ARGUMENT" in err and "v1beta" not in err:
                    logger.debug("Gemini API error on %s: %s", attempt_model, err)
                    continue
                else:
                    logger.debug("Gemini error on %s: %s, trying next...", attempt_model, err[:150])
                    continue
        else:
            logger.warning("All Gemini models failed (%s).", last_error[:150])
            installed_ollama = list_ollama_models()
            ollama_hint = (
                f"\n\nDetected Ollama models: {', '.join(m['name'] for m in installed_ollama[:5])}\n"
                f"Run `/ollama {installed_ollama[0]['name']}` to switch immediately!"
                if installed_ollama
                else "\nType `/ollama` or `provider` to switch to Local Ollama, OpenAI, or Claude."
            )
            return AIResponse(
                text=(
                    "⚠️ **All Gemini models failed or returned 404 / rate limit.**\n\n"
                    f"Last error: `{last_error[:240]}`"
                    f"{ollama_hint}"
                ),
                finish_reason="error",
                provider="gemini",
            )

        if rest_response is not None:
            parsed = self._parse_rest_response(rest_response)
            if (
                not parsed.text
                and not parsed.function_call
                and tools
                and _allow_empty_tool_retry
            ):
                logger.info(
                    "Gemini returned empty/malformed tool response (%s); retrying with JSON tool prompt.",
                    parsed.finish_reason,
                )
                json_sys = _build_json_tools_prompt(tools, system_prompt)
                return await self.chat(
                    messages,
                    [],
                    system_prompt=json_sys,
                    temperature=temperature,
                    _allow_empty_tool_retry=False,
                )
            return parsed

        candidates = getattr(sdk_response, "candidates", None) or []
        if not sdk_response or not candidates:
            return AIResponse(text="No response generated.", provider="gemini")

        candidate = candidates[0]
        content_obj = getattr(candidate, "content", None)
        parts = (getattr(content_obj, "parts", None) if content_obj is not None else None) or []

        for part in parts:
            fc = getattr(part, "function_call", None)
            if fc:
                text_parts = [p.text for p in parts if getattr(p, "text", None)]
                return AIResponse(
                    text="\n".join(text_parts) if text_parts else "",
                    function_call={"name": fc.name, "args": dict(fc.args) if fc.args else {}},
                    finish_reason="function_call",
                    provider="gemini",
                )

        text_parts = [p.text for p in parts if getattr(p, "text", None)]
        if not text_parts and tools and _allow_empty_tool_retry:
            finish_reason = str(getattr(candidate, "finish_reason", "") or "")
            logger.info(
                "Gemini SDK returned empty parts (%s); retrying with JSON tool prompt.",
                finish_reason,
            )
            json_sys = _build_json_tools_prompt(tools, system_prompt)
            return await self.chat(
                messages,
                [],
                system_prompt=json_sys,
                temperature=temperature,
                _allow_empty_tool_retry=False,
            )
        return AIResponse(text="\n".join(text_parts) if text_parts else "", provider="gemini")

    async def stream_chat(
        self,
        messages: list[dict[str, Any]],
        system_prompt: str = "",
        temperature: float = 0.5,
    ):
        """Yield text chunks truly live via SSE using a worker thread + asyncio.Queue."""
        import asyncio
        import threading
        import time

        now = time.monotonic()
        raw_candidates = [self._model_name] + [m for m in GEMINI_MODELS_FALLBACK if m != self._model_name]
        candidates = [
            m for m in raw_candidates
            if m not in self._dead_models and self._cooldown_until.get(m, 0.0) <= now
        ] or [self._model_name]

        payload = self._build_rest_payload(messages, [], system_prompt=system_prompt, temperature=temperature)
        loop = asyncio.get_running_loop()
        for attempt_model in candidates[:3]:
            queue: asyncio.Queue[tuple[str, Any]] = asyncio.Queue()

            def _worker(model_name: str = attempt_model) -> None:
                try:
                    for ch in self._stream_via_rest(model_name, payload):
                        loop.call_soon_threadsafe(queue.put_nowait, ("chunk", ch))
                    loop.call_soon_threadsafe(queue.put_nowait, ("done", None))
                except Exception as exc:
                    loop.call_soon_threadsafe(queue.put_nowait, ("error", exc))

            threading.Thread(target=_worker, daemon=True).start()
            emitted = False
            errored: Exception | None = None
            while True:
                kind, value = await queue.get()
                if kind == "chunk":
                    emitted = True
                    yield value
                elif kind == "done":
                    if emitted and attempt_model != self._model_name:
                        self._model_name = attempt_model
                    break
                else:
                    errored = value
                    break
            if emitted:
                return
            if errored is not None:
                err = str(errored)
                if "404" in err or "NOT_FOUND" in err:
                    self._dead_models.add(attempt_model)
                elif "429" in err or "RESOURCE_EXHAUSTED" in err:
                    self._cooldown_until[attempt_model] = time.monotonic() + 60.0
                continue
        resp = await self.chat(messages, [], system_prompt=system_prompt, temperature=temperature)
        if resp.text:
            yield resp.text

    async def simple_chat(self, message: str, history: list[dict] | None = None, system_prompt: str = "") -> str:
        """Simple conversational chat without tools (SDK or REST)."""
        messages = []
        for h in (history or [])[-20:]:
            content = h.get("content", "")
            if not content:
                continue
            role = h.get("role", "user")
            messages.append({"role": role if role == "user" else "model", "content": content})
        messages.append({"role": "user", "content": message})
        result = await self.chat(
            messages,
            [],
            system_prompt=system_prompt or "You are Kali AI, an expert cybersecurity assistant.",
            temperature=0.7,
        )
        return result.text


# ── SHARED TEXT TOOL-CALL PARSERS ─────────────────────────────────────

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_TOOL_CALL_TAG_RE = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.DOTALL | re.IGNORECASE)
_EXEC_BASH_TAG_RE = re.compile(
    r"<(?:execute_bash|bash|shell|command)>\s*(.*?)\s*</(?:execute_bash|bash|shell|command)>",
    re.DOTALL | re.IGNORECASE,
)


def strip_think_blocks(text: str) -> str:
    """Remove <think>...</think> reasoning blocks if non-empty output remains."""
    if not text:
        return ""
    cleaned = _THINK_BLOCK_RE.sub("", text).strip()
    return cleaned if cleaned else text.strip()


def _parse_json_candidates(text: str) -> list[dict[str, Any]]:
    """Extract JSON objects from fenced blocks, <tool_call> tags, or balanced braces."""
    import json

    results: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _try_add(raw_str: str) -> None:
        s = raw_str.strip()
        if not s or s in seen:
            return
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            return
        if isinstance(obj, dict):
            seen.add(s)
            results.append(obj)

    for raw in _TOOL_CALL_TAG_RE.findall(text):
        _try_add(raw)

    for raw in re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL):
        _try_add(raw)

    decoder = json.JSONDecoder()
    idx = 0
    while idx < len(text):
        brace_pos = text.find("{", idx)
        if brace_pos == -1:
            break
        try:
            obj, end_pos = decoder.raw_decode(text, brace_pos)
            if isinstance(obj, dict):
                snippet = text[brace_pos:end_pos].strip()
                if snippet not in seen:
                    seen.add(snippet)
                    results.append(obj)
            idx = max(end_pos, brace_pos + 1)
        except json.JSONDecodeError:
            idx = brace_pos + 1

    return results


def extract_tool_call_from_text(text: str, valid_names: set[str]) -> dict[str, Any] | None:
    """
    Extract a structured tool call from model text output.
    Supports:
      - <tool_call>{"name": ..., "arguments": ...}</tool_call>
      - JSON blocks: {"tool_call": {"name": ..., "arguments": ...}} or {"name": ..., "args": ...}
      - XML bash tags: <execute_bash>cmd</execute_bash> -> mapped to execute_command
    """
    import json

    if not text or not valid_names:
        return None

    cleaned = _THINK_BLOCK_RE.sub("", text).strip() or text

    for data in _parse_json_candidates(cleaned):
        fc = data.get("tool_call") if isinstance(data.get("tool_call"), dict) else data
        name = fc.get("name") or fc.get("tool") or fc.get("tool_id")
        args = fc.get("args") if fc.get("args") is not None else fc.get("arguments")
        if args is None:
            args = {}
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except json.JSONDecodeError:
                args = {}
        if isinstance(name, str) and name in valid_names and isinstance(args, dict):
            return {"name": name, "args": args}

    if "execute_command" in valid_names:
        bash_match = _EXEC_BASH_TAG_RE.search(cleaned)
        if bash_match:
            cmd = bash_match.group(1).strip()
            if cmd:
                return {"name": "execute_command", "args": {"command": cmd}}

    return None


def _build_json_tools_prompt(tools: list[ToolDefinition], effective_system: str = "") -> str:
    """Append structured JSON tool-calling instructions to a system prompt."""
    import json

    if not tools:
        return effective_system
    tool_specs = "\n".join(
        f"- {t.id}: {t.description} (params: {json.dumps(t.input_schema.get('properties', {}))})"
        for t in tools
    )
    example_json = (
        '{"tool_call": {"name": "execute_command", "arguments": {"command": "ollama list"}}}'
        if any(t.id == "execute_command" for t in tools) and len(tools) <= 5
        else '{"tool_call": {"name": "<tool_id>", "arguments": {"target": "<target>"}}}'
    )
    return (
        f"{effective_system}\n\n"
        "TOOL EXECUTION INSTRUCTIONS:\n"
        "To execute a tool, reply ONLY with a JSON block in this exact format (never use <execute_bash> XML):\n"
        f"```json\n{example_json}\n```\n"
        f"Available tools:\n{tool_specs}\n"
        "Only after all needed tools have returned real results, write your final answer."
    ).strip()


def list_ollama_models(host: str = "") -> list[dict[str, Any]]:
    """Query local Ollama server (/api/tags) and return installed model metadata."""
    import json
    import urllib.request

    base = (host or os.environ.get("OLLAMA_HOST", "") or "http://localhost:11434").rstrip("/")
    try:
        req = urllib.request.Request(f"{base}/api/tags", method="GET")
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        models: list[dict[str, Any]] = []
        for entry in data.get("models") or []:
            if not isinstance(entry, dict) or not entry.get("name"):
                continue
            size_bytes = int(entry.get("size") or 0)
            models.append({
                "name": entry["name"],
                "size": size_bytes,
                "size_gb": round(size_bytes / (1024 ** 3), 1) if size_bytes else 0.0,
            })
        return models
    except Exception:
        return []


def _pick_default_ollama_model(installed: list[dict[str, Any]]) -> str:
    """Choose the best installed Ollama model (prefer lighter responsive models first)."""
    names = [m["name"] for m in installed]
    if "kali-cyber" in names:
        return "kali-cyber"
    # Prefer smaller/faster models (< 12 GB) over huge 27B+ models when auto-selecting
    compact = [m for m in installed if 0 < m.get("size_gb", 0) < 12.0]
    if compact:
        return compact[0]["name"]
    return names[0]


# ── OLLAMA CLIENT (local, no rate limits) ────────────────────────────

class OllamaClient:
    """Local Ollama LLM client — supports native tool calling + JSON/XML fallback for cyber models."""

    def __init__(self, model: str = "kali-cyber", host: str = "http://localhost:11434") -> None:
        self._model = model
        self._host = host.rstrip("/")
        self._supports_native_tools: bool | None = None
        try:
            self._num_ctx = int(os.environ.get("OLLAMA_NUM_CTX", "16384") or "16384")
        except ValueError:
            self._num_ctx = 16384
        logger.info("OllamaClient initialized — model=%s host=%s num_ctx=%d", model, host, self._num_ctx)

    @staticmethod
    def _extract_json_tool_call(text: str, valid_names: set[str]) -> dict[str, Any] | None:
        """Extract a JSON or XML tool call emitted in text when model lacks native tool_calls."""
        return extract_tool_call_from_text(text, valid_names)

    def _build_ollama_messages(
        self,
        messages: list[dict[str, Any]],
        system_prompt: str,
        use_native_tools: bool,
        tools: list[ToolDefinition],
    ) -> list[dict[str, Any]]:
        import json

        ollama_messages: list[dict[str, Any]] = []
        effective_system = system_prompt or ""

        if not use_native_tools and tools:
            effective_system = _build_json_tools_prompt(tools, effective_system)

        if effective_system:
            ollama_messages.append({"role": "system", "content": effective_system})

        for msg in messages:
            role = msg.get("role", "user")
            content = msg.get("content", "")
            if role in ("user", "assistant", "model"):
                ollama_role = "assistant" if role in ("assistant", "model") else "user"
                ollama_messages.append({"role": ollama_role, "content": str(content)})
            elif role == "model_function_call":
                fc_name = msg.get("name", "")
                fc_args = msg.get("args", {})
                if use_native_tools:
                    ollama_messages.append({
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [{
                            "type": "function",
                            "function": {"name": fc_name, "arguments": fc_args},
                        }],
                    })
                else:
                    ollama_messages.append({
                        "role": "assistant",
                        "content": json.dumps({"tool_call": {"name": fc_name, "arguments": fc_args}}),
                    })
            elif role == "function_result":
                fc_name = msg.get("name", "tool")
                serialized = json.dumps(content, default=str)[:4000]
                if use_native_tools:
                    ollama_messages.append({
                        "role": "tool",
                        "content": serialized,
                        "tool_name": fc_name,
                    })
                else:
                    ollama_messages.append({
                        "role": "user",
                        "content": f"Tool result for `{fc_name}`:\n```json\n{serialized}\n```",
                    })
        return ollama_messages

    async def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[ToolDefinition],
        system_prompt: str = "",
        temperature: float = 0.2,
    ) -> AIResponse:
        import asyncio
        import json
        import urllib.error
        import urllib.request

        func_decls = _build_function_declarations(tools)
        ollama_tools = [
            {
                "type": "function",
                "function": {
                    "name": fd["name"],
                    "description": fd["description"],
                    "parameters": fd["parameters"],
                },
            }
            for fd in func_decls
        ]
        valid_names = {t.id for t in tools}

        def _post(payload_dict: dict[str, Any]) -> dict[str, Any]:
            payload = json.dumps(payload_dict).encode("utf-8")
            req = urllib.request.Request(
                f"{self._host}/api/chat",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=120) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as he:
                body = he.read().decode("utf-8", errors="replace")
                raise RuntimeError(f"HTTP {he.code}: {body}") from he

        use_native = bool(ollama_tools) and (self._supports_native_tools is not False)
        ollama_messages = self._build_ollama_messages(messages, system_prompt, use_native, tools)
        ollama_options = {"temperature": temperature, "num_ctx": self._num_ctx}

        payload_dict: dict[str, Any] = {
            "model": self._model,
            "messages": ollama_messages,
            "stream": False,
            "options": ollama_options,
        }
        if use_native and ollama_tools:
            payload_dict["tools"] = ollama_tools

        try:
            try:
                result = await asyncio.wait_for(asyncio.to_thread(_post, payload_dict), timeout=180.0)
                if use_native and ollama_tools:
                    self._supports_native_tools = True
            except RuntimeError as rt_err:
                err_lower = str(rt_err).lower()
                if use_native and ("does not support tools" in err_lower or "tool" in err_lower and "400" in err_lower):
                    logger.info("Model %s lacks native Ollama tool support; using JSON tool fallback.", self._model)
                    self._supports_native_tools = False
                    fallback_msgs = self._build_ollama_messages(messages, system_prompt, False, tools)
                    result = await asyncio.wait_for(
                        asyncio.to_thread(
                            _post,
                            {
                                "model": self._model,
                                "messages": fallback_msgs,
                                "stream": False,
                                "options": ollama_options,
                            },
                        ),
                        timeout=180.0,
                    )
                else:
                    raise

            msg_obj = result.get("message", {}) or {}
            raw_text = msg_obj.get("content", "") or ""
            text = strip_think_blocks(raw_text)
            raw_tool_calls = msg_obj.get("tool_calls") or []

            # 1. Native Ollama tool_calls
            if raw_tool_calls and isinstance(raw_tool_calls, list):
                first_call = raw_tool_calls[0].get("function", {}) if isinstance(raw_tool_calls[0], dict) else {}
                fc_name = first_call.get("name", "")
                fc_args = first_call.get("arguments", {})
                if isinstance(fc_args, str):
                    try:
                        fc_args = json.loads(fc_args)
                    except json.JSONDecodeError:
                        fc_args = {}
                if fc_name:
                    return AIResponse(
                        text=text,
                        function_call={"name": fc_name, "args": fc_args if isinstance(fc_args, dict) else {}},
                        finish_reason="function_call",
                        provider=f"ollama/{self._model}",
                    )

            # 2. Fallback JSON / XML (<tool_call>, <execute_bash>) extraction
            if valid_names:
                parsed_fc = self._extract_json_tool_call(raw_text, valid_names)
                if parsed_fc:
                    return AIResponse(
                        text="",
                        function_call=parsed_fc,
                        finish_reason="function_call",
                        provider=f"ollama/{self._model}",
                    )

            return AIResponse(
                text=text or "No response from Ollama.",
                provider=f"ollama/{self._model}",
            )

        except Exception as e:
            err = str(e)
            if "Connection refused" in err or "connection refused" in err.lower() or "10061" in err:
                return AIResponse(
                    text=(
                        "❌ **Ollama is not running.**\n\n"
                        "Start it on Kali Linux with:\n```bash\nollama serve\n```\n"
                        f"Then make sure your model is pulled:\n```bash\nollama pull {self._model}\n```"
                    ),
                    provider="ollama",
                )
            if "not found" in err.lower() and "404" in err:
                installed = list_ollama_models(self._host)
                if installed:
                    model_lines = "\n".join(
                        f"- `{m['name']}` ({m['size_gb']} GB) → run `/ollama {m['name']}`"
                        for m in installed
                    )
                    return AIResponse(
                        text=(
                            f"❌ **Ollama model `{self._model}` is not installed.**\n\n"
                            f"**Installed local models on this machine:**\n{model_lines}"
                        ),
                        provider="ollama",
                    )
                return AIResponse(
                    text=(
                        f"❌ **Ollama model `{self._model}` is not installed yet.**\n\n"
                        f"Pull or create it first:\n```bash\nollama pull {self._model}\n```"
                    ),
                    provider="ollama",
                )
            return AIResponse(text=f"Ollama error: {err[:300]}", provider="ollama")

    async def simple_chat(self, message: str, history: list[dict] | None = None) -> str:
        """Simple conversational chat without tools."""
        messages = []
        for h in (history or [])[-20:]:
            role = h.get("role", "user")
            if role in ("user", "assistant"):
                messages.append({"role": role, "content": h.get("content", "")})
        messages.append({"role": "user", "content": message})
        result = await self.chat(messages, [], system_prompt="You are Kali AI, an expert cybersecurity assistant.")
        return result.text


# ── SHARED RETRY HELPER ──────────────────────────────────────────────

async def _call_with_backoff(coro_factory, timeout: float = 60.0, max_retries: int = 2):
    """Retry transient rate-limit / 5xx / timeout errors with exponential backoff."""
    import asyncio

    delay = 1.0
    last_exc: Exception | None = None
    for attempt in range(max_retries + 1):
        try:
            return await asyncio.wait_for(coro_factory(), timeout=timeout)
        except Exception as exc:
            last_exc = exc
            msg = str(exc).lower()
            transient = (
                isinstance(exc, asyncio.TimeoutError)
                or any(tok in msg for tok in ("429", "rate", "quota", "timeout", "502", "503", "504", "overloaded"))
            )
            if not transient or attempt >= max_retries:
                raise
            await asyncio.sleep(delay)
            delay *= 2.0
    assert last_exc is not None
    raise last_exc


# ── OPENAI CLIENT ─────────────────────────────────────────────────────

class OpenAIClient:
    """OpenAI GPT client with native function calling and transient retries."""

    def __init__(self, api_key: str = "", model: str = "gpt-4o-mini") -> None:
        self._model = model
        self._api_key = api_key
        logger.info("OpenAIClient initialized — model=%s", model)

    @staticmethod
    def _build_openai_tools(tools: list[ToolDefinition]) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": t.id,
                    "description": t.description,
                    "parameters": t.input_schema or {"type": "object", "properties": {}},
                },
            }
            for t in tools
        ]

    @staticmethod
    def _build_openai_messages(
        messages: list[dict[str, Any]],
        system_prompt: str,
    ) -> list[dict[str, Any]]:
        import json

        oai_messages: list[dict[str, Any]] = []
        if system_prompt:
            oai_messages.append({"role": "system", "content": system_prompt})

        pending_call_ids: dict[str, list[str]] = {}
        call_counter = 0

        for msg in messages:
            role = msg["role"]
            content = msg.get("content", "")
            if role == "user":
                oai_messages.append({"role": "user", "content": str(content)})
            elif role in ("model", "assistant"):
                oai_messages.append({"role": "assistant", "content": str(content)})
            elif role == "model_function_call":
                call_counter += 1
                name = str(msg.get("name", "tool"))
                call_id = str(msg.get("tool_call_id") or f"call_{call_counter}")
                pending_call_ids.setdefault(name, []).append(call_id)
                oai_messages.append({
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [{
                        "id": call_id,
                        "type": "function",
                        "function": {
                            "name": name,
                            "arguments": json.dumps(msg.get("args") or {}, default=str),
                        },
                    }],
                })
            elif role == "function_result":
                name = str(msg.get("name", "tool"))
                serialized = json.dumps(content, default=str)[:4000]
                ids = pending_call_ids.get(name) or []
                if ids:
                    oai_messages.append({
                        "role": "tool",
                        "tool_call_id": ids.pop(0),
                        "content": serialized,
                    })
                else:
                    oai_messages.append({
                        "role": "user",
                        "content": f"Tool result for `{name}`:\n```json\n{serialized}\n```",
                    })
        return oai_messages

    async def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[ToolDefinition],
        system_prompt: str = "",
        temperature: float = 0.2,
    ) -> AIResponse:
        import json
        try:
            from openai import AsyncOpenAI
        except ImportError:
            return AIResponse(text="OpenAI package not installed. Run: pip install openai", provider="openai")

        client = AsyncOpenAI(api_key=self._api_key)
        oai_messages = self._build_openai_messages(messages, system_prompt or "")
        kwargs: dict[str, Any] = {
            "model": self._model,
            "messages": oai_messages,
            "temperature": temperature,
        }
        if tools:
            kwargs["tools"] = self._build_openai_tools(tools)

        try:
            resp = await _call_with_backoff(
                lambda: client.chat.completions.create(**kwargs),
                timeout=60.0,
            )
            message = resp.choices[0].message
            text = message.content or ""
            tool_calls = getattr(message, "tool_calls", None) or []
            if tool_calls:
                tc = tool_calls[0]
                fn = getattr(tc, "function", None)
                fc_name = getattr(fn, "name", "") if fn is not None else ""
                raw_args = getattr(fn, "arguments", "{}") if fn is not None else "{}"
                if isinstance(raw_args, str):
                    try:
                        fc_args = json.loads(raw_args)
                    except json.JSONDecodeError:
                        fc_args = {}
                elif isinstance(raw_args, dict):
                    fc_args = raw_args
                else:
                    fc_args = {}
                if fc_name:
                    return AIResponse(
                        text=text,
                        function_call={"name": fc_name, "args": fc_args},
                        finish_reason="function_call",
                        provider=f"openai/{self._model}",
                    )

            valid_names = {t.id for t in tools}
            if valid_names:
                parsed_fc = extract_tool_call_from_text(text, valid_names)
                if parsed_fc:
                    return AIResponse(
                        text="",
                        function_call=parsed_fc,
                        finish_reason="function_call",
                        provider=f"openai/{self._model}",
                    )
            return AIResponse(text=text, provider=f"openai/{self._model}")
        except Exception as e:
            return AIResponse(text=f"OpenAI error: {str(e)[:200]}", provider="openai")

    async def simple_chat(self, message: str, history: list[dict] | None = None) -> str:
        messages = []
        for h in (history or [])[-20:]:
            role = h.get("role", "user")
            messages.append({"role": role if role != "assistant" else "assistant",
                             "content": h.get("content", "")})
        messages.append({"role": "user", "content": message})
        result = await self.chat(messages, [])
        return result.text


# ── ANTHROPIC CLIENT ──────────────────────────────────────────────────

class AnthropicClient:
    """Anthropic Claude client with native tool_use calling and transient retries."""

    def __init__(self, api_key: str = "", model: str = "claude-3-5-haiku-20241022") -> None:
        self._model = model
        self._api_key = api_key
        logger.info("AnthropicClient initialized — model=%s", model)

    @staticmethod
    def _build_anthropic_tools(tools: list[ToolDefinition]) -> list[dict[str, Any]]:
        return [
            {
                "name": t.id,
                "description": t.description,
                "input_schema": t.input_schema or {"type": "object", "properties": {}},
            }
            for t in tools
        ]

    @staticmethod
    def _build_anthropic_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        import json

        ant_messages: list[dict[str, Any]] = []
        pending_call_ids: dict[str, list[str]] = {}
        call_counter = 0

        for msg in messages:
            role = msg["role"]
            content = msg.get("content", "")
            if role == "user":
                ant_messages.append({"role": "user", "content": str(content)})
            elif role in ("model", "assistant"):
                ant_messages.append({"role": "assistant", "content": str(content)})
            elif role == "model_function_call":
                call_counter += 1
                name = str(msg.get("name", "tool"))
                call_id = str(msg.get("tool_call_id") or f"toolu_{call_counter}")
                pending_call_ids.setdefault(name, []).append(call_id)
                ant_messages.append({
                    "role": "assistant",
                    "content": [{
                        "type": "tool_use",
                        "id": call_id,
                        "name": name,
                        "input": msg.get("args") or {},
                    }],
                })
            elif role == "function_result":
                name = str(msg.get("name", "tool"))
                serialized = json.dumps(content, default=str)[:4000]
                ids = pending_call_ids.get(name) or []
                if ids:
                    ant_messages.append({
                        "role": "user",
                        "content": [{
                            "type": "tool_result",
                            "tool_use_id": ids.pop(0),
                            "content": serialized,
                        }],
                    })
                else:
                    ant_messages.append({
                        "role": "user",
                        "content": f"Tool result for `{name}`:\n```json\n{serialized}\n```",
                    })
        return ant_messages

    async def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[ToolDefinition],
        system_prompt: str = "",
        temperature: float = 0.2,
    ) -> AIResponse:
        try:
            import anthropic
        except ImportError:
            return AIResponse(text="Anthropic package not installed. Run: pip install anthropic", provider="anthropic")

        client = anthropic.AsyncAnthropic(api_key=self._api_key)
        base_system = system_prompt or "You are Kali AI, an expert cybersecurity assistant."
        ant_messages = self._build_anthropic_messages(messages)
        kwargs: dict[str, Any] = {
            "model": self._model,
            "max_tokens": 4096,
            "temperature": temperature,
            "system": base_system,
            "messages": ant_messages,
        }
        if tools:
            kwargs["tools"] = self._build_anthropic_tools(tools)

        try:
            resp = await _call_with_backoff(
                lambda: client.messages.create(**kwargs),
                timeout=60.0,
            )
            blocks = getattr(resp, "content", None) or []
            text_parts: list[str] = []
            for block in blocks:
                block_type = getattr(block, "type", "")
                if block_type == "text" and getattr(block, "text", None):
                    text_parts.append(block.text)
                elif block_type == "tool_use":
                    fc_name = getattr(block, "name", "")
                    fc_input = getattr(block, "input", {})
                    if fc_name:
                        return AIResponse(
                            text="\n".join(text_parts),
                            function_call={
                                "name": fc_name,
                                "args": fc_input if isinstance(fc_input, dict) else {},
                            },
                            finish_reason="function_call",
                            provider=f"anthropic/{self._model}",
                        )

            text = "\n".join(text_parts)
            valid_names = {t.id for t in tools}
            if valid_names:
                parsed_fc = extract_tool_call_from_text(text, valid_names)
                if parsed_fc:
                    return AIResponse(
                        text="",
                        function_call=parsed_fc,
                        finish_reason="function_call",
                        provider=f"anthropic/{self._model}",
                    )
            return AIResponse(text=text, provider=f"anthropic/{self._model}")
        except Exception as e:
            return AIResponse(text=f"Anthropic error: {str(e)[:200]}", provider="anthropic")

    async def simple_chat(self, message: str, history: list[dict] | None = None) -> str:
        messages = []
        for h in (history or [])[-20:]:
            role = h.get("role", "user")
            messages.append({"role": role, "content": h.get("content", "")})
        messages.append({"role": "user", "content": message})
        result = await self.chat(messages, [])
        return result.text


# ── DEMO CLIENT ───────────────────────────────────────────────────────

class DemoClient:
    """Offline demo client — no API key needed."""

    def __init__(self) -> None:
        logger.info("DemoClient initialized — DEMO MODE")

    async def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[ToolDefinition],
        system_prompt: str = "",
    ) -> AIResponse:
        user_objective = ""
        target = "localhost"
        for m in messages:
            if m.get("role") == "user":
                content = m.get("content", "")
                for line in content.splitlines():
                    if line.startswith("Objective:"):
                        user_objective = line.split(":", 1)[1].strip()
                    elif line.startswith("Authorized target:"):
                        target = line.split(":", 1)[1].strip()
                if not user_objective:
                    user_objective = content

        obj_lower = user_objective.lower()
        func_results = [m for m in messages if m.get("role") == "function_result"]
        has_plan = any(
            m.get("role") == "model" and "assessment plan" in m.get("content", "").lower()
            for m in messages
        )

        is_greeting = obj_lower in ["hi", "hello", "hey", "test"]
        info_keywords = ["capabilities", "what can you do", "who are you", "help", "tools"]
        is_info = any(k in obj_lower for k in info_keywords) or is_greeting

        if is_info and not any(kw in obj_lower for kw in ["scan", "assess", "check"]):
            return AIResponse(
                text=(
                    "### 🛡️ Kali AI — DEMO MODE\n\n"
                    "Running without API key. Configure a provider with the `provider` command.\n\n"
                    "**Supported providers:**\n"
                    "- Google Gemini (free tier)\n"
                    "- OpenAI GPT\n"
                    "- Anthropic Claude\n"
                    "- 🟢 Ollama (local — no rate limits!)\n"
                ),
                demo=True, provider="demo",
            )

        tool_mappings = [
            ("nmap_scan", ["nmap", "port", "open port", "service"], "Port Discovery", {"target": target}),
            ("whatweb_scan", ["whatweb", "tech", "cms", "identify"], "Tech Profiling", {"target": target}),
            ("nuclei_scan", ["nuclei", "vuln", "cve"], "Vuln Scan", {"target": target, "templates": "default"}),
            ("gobuster_scan", ["gobuster", "directory", "dir"], "Dir Brute", {"target": target}),
        ]

        for tid, kws, title, args in tool_mappings:
            if any(kw in obj_lower for kw in kws):
                if not func_results:
                    return AIResponse(
                        text=f"[DEMO] Running {tid} against {target}",
                        function_call={"name": tid, "args": args},
                        finish_reason="function_call", demo=True, provider="demo",
                    )
                return AIResponse(
                    text=f"[DEMO] {title} complete on {target}.",
                    finish_reason="stop", demo=True, provider="demo",
                )

        if not has_plan and not func_results:
            return AIResponse(
                text=f"[DEMO] Assessment plan for {target}: WhatWeb → Nmap → Nuclei",
                demo=True, provider="demo",
            )
        if not func_results:
            return AIResponse(
                text="[DEMO] Running WhatWeb...",
                function_call={"name": "whatweb_scan", "args": {"target": target}},
                finish_reason="function_call", demo=True, provider="demo",
            )
        if len(func_results) == 1:
            return AIResponse(
                text="[DEMO] Running Nmap...",
                function_call={"name": "nmap_scan", "args": {"target": target}},
                finish_reason="function_call", demo=True, provider="demo",
            )
        return AIResponse(
            text="[DEMO] Assessment complete. See findings panel.",
            finish_reason="stop", demo=True, provider="demo",
        )

    async def simple_chat(self, message: str, history: list[dict] | None = None) -> str:
        return (
            "⚠️ **Running in Demo Mode** — no AI provider configured.\n\n"
            "Type `provider` to set up Gemini, OpenAI, Anthropic, or Ollama."
        )


# ── FACTORY ───────────────────────────────────────────────────────────

def create_ai_client(
    provider: str = "",
    api_key: str = "",
    model: str = "",
) -> GeminiClient | OllamaClient | OpenAIClient | AnthropicClient | DemoClient:
    """
    Create the right AI client.
    Priority: explicit provider arg → env ACTIVE_PROVIDER → auto-detect from keys → demo
    """
    settings = get_settings()

    # Determine provider
    p = (
        provider
        or os.environ.get("ACTIVE_PROVIDER", "")
        or settings.ACTIVE_PROVIDER
    ).lower()

    # Auto-detect if not set
    if not p:
        if settings.GEMINI_API_KEY and settings.GEMINI_API_KEY not in ("", "your_key_here"):
            p = "gemini"
        elif settings.OPENAI_API_KEY or os.environ.get("OPENAI_API_KEY", ""):
            p = "openai"
        elif settings.ANTHROPIC_API_KEY or os.environ.get("ANTHROPIC_API_KEY", ""):
            p = "anthropic"
        elif os.environ.get("OLLAMA_HOST", "") or _ollama_running():
            p = "ollama"
        else:
            p = "demo"

    logger.info("AI provider selected: %s", p)

    if p == "gemini":
        key = api_key or settings.GEMINI_API_KEY
        if not key or key in ("", "your_key_here"):
            logger.warning("GEMINI_API_KEY not set — falling back to DemoClient.")
            return DemoClient()
        m = model or settings.GEMINI_MODEL or "gemini-2.0-flash"
        return GeminiClient(api_key=key, model=m)
    elif p == "ollama":
        host = settings.OLLAMA_HOST or os.environ.get("OLLAMA_HOST", "http://localhost:11434")
        m = model or settings.OLLAMA_MODEL or os.environ.get("OLLAMA_MODEL", "") or "kali-cyber"
        # If configured with the unpulled placeholder 'kali-cyber', auto-select an installed local model when Ollama is up
        if not model and m == "kali-cyber":
            installed = list_ollama_models(host)
            if installed and not any(entry["name"] == "kali-cyber" for entry in installed):
                m = _pick_default_ollama_model(installed)
                logger.info("Auto-selected installed Ollama model: %s", m)
        return OllamaClient(model=m, host=host)
    elif p == "openai":
        key = api_key or settings.OPENAI_API_KEY or os.environ.get("OPENAI_API_KEY", "")
        if not key:
            logger.warning("OPENAI_API_KEY not set — falling back to DemoClient.")
            return DemoClient()
        m = model or settings.OPENAI_MODEL or os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
        return OpenAIClient(api_key=key, model=m)
    elif p == "anthropic":
        key = api_key or settings.ANTHROPIC_API_KEY or os.environ.get("ANTHROPIC_API_KEY", "")
        if not key:
            logger.warning("ANTHROPIC_API_KEY not set — falling back to DemoClient.")
            return DemoClient()
        m = model or settings.ANTHROPIC_MODEL or os.environ.get("ANTHROPIC_MODEL", "claude-3-5-haiku-20241022")
        return AnthropicClient(api_key=key, model=m)
    else:
        return DemoClient()


def _ollama_running() -> bool:
    """Quick check if Ollama is listening on default port."""
    import socket
    try:
        s = socket.create_connection(("localhost", 11434), timeout=1)
        s.close()
        return True
    except Exception:
        return False
