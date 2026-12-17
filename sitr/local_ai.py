"""Optional local-AI suggestions via a llama.cpp server on localhost.

The model is never bundled or downloaded by Sitr. If the user runs
llama.cpp's server locally, Sitr can ask it to *suggest* possibly-sensitive
spans the deterministic detectors may have missed. Suggestions are shown for
human review and are never applied automatically. Only loopback URLs are
accepted, so text cannot be sent to a remote endpoint through this path.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_URL = "http://127.0.0.1:8080"


class LocalAIUnavailable(Exception):
    pass


def _base_url() -> str:
    url = os.environ.get("SITR_LLAMACPP_URL", DEFAULT_URL).rstrip("/")
    host = urllib.parse.urlparse(url).hostname
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise LocalAIUnavailable("Local AI URL must be loopback (127.0.0.1/localhost).")
    return url


def status(timeout: float = 1.5) -> dict:
    try:
        url = _base_url()
    except LocalAIUnavailable as exc:
        return {"configured": False, "reachable": False, "error": str(exc)}
    try:
        with urllib.request.urlopen(url + "/health", timeout=timeout) as resp:
            return {"configured": True, "reachable": resp.status == 200, "url": url}
    except (urllib.error.URLError, OSError):
        return {"configured": True, "reachable": False, "url": url}


_PROMPT = """You review text for sensitive personal data that regex detectors may miss
(names, addresses, employers, medical details, identifiers in unusual formats).
Reply with ONLY a JSON array. Each item: {"text": "<exact span>", "type": "<LABEL>", "reason": "<short>"}.
If nothing is sensitive, reply [].
Text:
---
{text}
---"""


def suggest(text: str, timeout: float = 120.0) -> list[dict]:
    url = _base_url()
    if not status()["reachable"]:
        raise LocalAIUnavailable(
            "No local llama.cpp server reachable. Start llama-server locally or set "
            "SITR_LLAMACPP_URL to a loopback address. Deterministic detection still works.")
    payload = json.dumps({
        "prompt": _PROMPT.format(text=text[:12000]),
        "temperature": 0.0,
        "n_predict": 512,
    }).encode("utf-8")
    req = urllib.request.Request(url + "/completion", data=payload,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
        raise LocalAIUnavailable(f"Local AI request failed: {exc}") from exc
    return _parse(body.get("content", ""), text)


def _parse(content: str, source: str) -> list[dict]:
    start, end = content.find("["), content.rfind("]")
    if start < 0 or end <= start:
        return []
    try:
        items = json.loads(content[start:end + 1])
    except json.JSONDecodeError:
        return []
    out = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        span = str(item.get("text", "")).strip()
        # Only keep spans that literally occur in the source: no invented entities.
        if span and span in source:
            out.append({"text": span, "type": str(item.get("type", "SUGGESTED"))[:40],
                        "reason": str(item.get("reason", ""))[:200]})
    return out
