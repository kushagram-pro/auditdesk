"""The language model behind the agents' notes.

The model only adds notes: a question per function and the story of an attack. It
never decides a finding, a verdict or a payment, so text hidden in a client's
code cannot talk an agent into paying for anything.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any

import httpx

from .config import DATA_DIR

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
PREFERRED = ("qwen2.5:7b-instruct", "llama3.1:8b", "phi4-mini", "qwen2.5:3b", "llama3.2:3b")
MAX_FIELD = 600


class Brain:
    """Mock mode: every caller uses its own rule-based text."""

    name = "rule-based text (mock mode, no language model)"

    def write(self, system: str, prompt: str, fields: list[str]) -> dict[str, str] | None:
        """Text for each of `fields`, or None when the caller should use its fallback."""
        return None


class OllamaBrain(Brain):
    def __init__(self, model: str) -> None:
        self.model = model
        self.name = f"{model} through Ollama"
        self._cache = DATA_DIR / "llm_cache"

    def write(self, system: str, prompt: str, fields: list[str]) -> dict[str, str] | None:
        key = hashlib.sha256(json.dumps([self.model, system, prompt, fields]).encode()).hexdigest()
        cached = self._cache / f"{key}.json"
        if cached.exists():
            return dict(json.loads(cached.read_text(encoding="utf-8")))
        answer = self._ask(system, prompt, fields)
        if answer:
            self._cache.mkdir(parents=True, exist_ok=True)
            cached.write_text(json.dumps(answer), encoding="utf-8")
        return answer

    def _ask(self, system: str, prompt: str, fields: list[str]) -> dict[str, str] | None:
        schema = {
            "type": "object",
            "properties": {f: {"type": "string"} for f in fields},
            "required": fields,
        }
        body = {
            "model": self.model,
            "stream": False,
            "format": schema,
            "options": {"temperature": 0, "seed": 7, "num_predict": 700},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
        }
        try:
            reply = httpx.post(f"{OLLAMA_URL}/api/chat", json=body, timeout=300)
            reply.raise_for_status()
            return clean(json.loads(reply.json()["message"]["content"]), fields)
        except (httpx.HTTPError, KeyError, ValueError):
            return None


def clean(answer: Any, fields: list[str]) -> dict[str, str] | None:
    """Keeps an answer only if every field holds usable text."""
    if not isinstance(answer, dict):
        return None
    out = {}
    for field in fields:
        text = " ".join(str(answer.get(field) or "").split())
        if len(text) < 3:
            return None
        out[field] = text[:MAX_FIELD]
    return out


def choose(mode: str) -> Brain:
    """`mock`, `ollama`, or `auto`: Ollama when it is running, otherwise mock."""
    if mode == "mock":
        return Brain()
    try:
        tags = httpx.get(f"{OLLAMA_URL}/api/tags", timeout=3).json()["models"]
        installed = [m["name"] for m in tags]
    except (httpx.HTTPError, KeyError, ValueError):
        installed = []
    wanted = os.environ.get("AUDITDESK_MODEL")
    for model in (wanted,) if wanted else PREFERRED:
        match = next((i for i in installed if i in (model, f"{model}:latest")), None)
        if match:
            return OllamaBrain(match)
    if mode == "ollama":
        raise RuntimeError(
            f"no usable model at {OLLAMA_URL}. Start Ollama and run: ollama pull {PREFERRED[0]}"
        )
    return Brain()
