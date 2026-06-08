from __future__ import annotations

import json
import os
import ssl
from urllib import error, request

# 你提供的 key 已写入默认值；生产环境建议用环境变量 DEEPSEEK_API_KEY 覆盖。
DEFAULT_DEEPSEEK_API_KEY = "your_API_KEY"
DEEPSEEK_API_KEY = os.getenv("DEEPSEEK_API_KEY", DEFAULT_DEEPSEEK_API_KEY)
DEEPSEEK_BASE_URL = os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com")
DEEPSEEK_MODEL = os.getenv("DEEPSEEK_MODEL", "deepseek-v4-pro")
DEEPSEEK_REASONING_EFFORT = os.getenv("DEEPSEEK_REASONING_EFFORT", "high")
DEEPSEEK_TIMEOUT_SECONDS = float(os.getenv("DEEPSEEK_TIMEOUT_SECONDS", "60"))

# 跳过 SSL 证书验证，解决本地代理/网络环境的证书链问题
_unverified_ctx = ssl._create_unverified_context()

SYSTEM_PROMPT = (
    "You are an expert in automotive networking topology editing. "
    "You must modify Mermaid graph code according to the user instruction. "
    "Return only valid Mermaid code text. "
    "Do not include markdown fences, explanations, or any extra content."
)


def _strip_code_fence(text: str) -> str:
    content = text.strip()
    if content.startswith("```"):
        lines = content.splitlines()
        if len(lines) >= 2:
            if lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            content = "\n".join(lines).strip()
    return content


def _build_user_prompt(original_mermaid: str, prompt: str) -> str:
    return (
        "Original Mermaid topology:\n"
        f"{original_mermaid}\n\n"
        "User modification instruction:\n"
        f"{prompt}\n\n"
        "Please output the updated Mermaid topology only."
    )


def call_deepseek_text(
    system_prompt: str,
    user_prompt: str,
    temperature: float = 0.2,
    timeout_seconds: float | None = None,
    reasoning_effort: str | None = None,
) -> str:
    if not DEEPSEEK_API_KEY:
        raise RuntimeError("DeepSeek API key is missing. Set DEEPSEEK_API_KEY.")

    payload = {
        "model": DEEPSEEK_MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "thinking": {"type": "enabled"},
        "reasoning_effort": reasoning_effort or DEEPSEEK_REASONING_EFFORT,
        "stream": False,
        "temperature": temperature,
    }

    endpoint = f"{DEEPSEEK_BASE_URL.rstrip('/')}/chat/completions"
    req = request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {DEEPSEEK_API_KEY}",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    try:
        with request.urlopen(req, timeout=timeout_seconds or DEEPSEEK_TIMEOUT_SECONDS, context=_unverified_ctx) as resp:
            body = resp.read().decode("utf-8")
    except error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="ignore")
        raise RuntimeError(f"DeepSeek API HTTP {exc.code}: {err_body}") from exc
    except error.URLError as exc:
        raise RuntimeError(f"DeepSeek API network error: {exc.reason}") from exc

    try:
        data = json.loads(body)
        content = data["choices"][0]["message"]["content"]
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"Invalid DeepSeek response: {body}") from exc

    cleaned = _strip_code_fence(content)
    if not cleaned.strip():
        raise RuntimeError("DeepSeek returned empty Mermaid content.")
    return cleaned


def _call_deepseek_chat_completion(original_mermaid: str, prompt: str) -> str:
    user_prompt = _build_user_prompt(original_mermaid, prompt)
    return call_deepseek_text(SYSTEM_PROMPT, user_prompt, temperature=0.2)


def apply_llm_modification(original_mermaid: str, prompt: str) -> str:
    if not prompt.strip():
        return original_mermaid
    return _call_deepseek_chat_completion(original_mermaid, prompt)
