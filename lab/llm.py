"""Tiny client for a local Ollama server. No API keys, nothing leaves the PC."""
import json
import os
import urllib.error
import urllib.request

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
MODEL = os.environ.get("LAB_MODEL", "qwen2.5:1.5b")


class LLMError(RuntimeError):
    pass


def chat(messages, max_tokens=220):
    """Send a chat to Ollama and return the reply text.

    temperature 0 and a fixed seed keep runs repeatable, so the before/after
    attack numbers can be compared fairly.
    """
    body = json.dumps({
        "model": MODEL,
        "messages": messages,
        "stream": False,
        "options": {"temperature": 0, "seed": 7, "num_predict": max_tokens, "num_ctx": 2048},
    }).encode()
    req = urllib.request.Request(f"{OLLAMA_URL}/api/chat", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            data = json.loads(resp.read())
    except urllib.error.URLError as e:
        raise LLMError(f"Could not reach Ollama at {OLLAMA_URL}. Is it running? ({e.reason})") from e
    if "error" in data:
        raise LLMError(data["error"])
    return data["message"]["content"]
