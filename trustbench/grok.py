"""Grok (xAI) adapter — a preset of the generic OpenAI-compatible adapter.

Kept as its own module for backwards compatibility; the implementation
lives in models.py so Grok and other providers run through exactly the
same code path. Reads the API key only from XAI_API_KEY (model from
XAI_MODEL, default grok-4.7). UNTESTED LIVE.
"""
from __future__ import annotations

import os

from .models import PRESETS, OpenAICompatibleAgent

_BASE_URL, _DEFAULT_MODEL, _KEY_ENV, _MODEL_ENV, _REASONING = PRESETS["grok"]


class GrokAgent(OpenAICompatibleAgent):
    name = "grok"

    def __init__(self, api_key: str | None = None, model: str | None = None):
        super().__init__(
            name="grok",
            base_url=_BASE_URL,
            model=model or os.environ.get(_MODEL_ENV, _DEFAULT_MODEL),
            api_key_env=_KEY_ENV,
            api_key=api_key,
            reasoning_effort=_REASONING,
        )
