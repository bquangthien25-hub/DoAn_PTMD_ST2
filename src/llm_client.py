"""llm_client.py - Client tối giản cho Ollama REST API (chạy trên Windows Host)."""
from __future__ import annotations

import time
from typing import Any

import requests

from . import config


class OllamaError(RuntimeError):
    pass


class OllamaClient:
    def __init__(self, base_url: str = config.OLLAMA_URL, model: str = config.OLLAMA_MODEL,
                 timeout: int = config.OLLAMA_TIMEOUT, num_ctx: int = config.OLLAMA_NUM_CTX):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.num_ctx = num_ctx

    # ------------------------------------------------------------------ #
    def chat(self, messages: list[dict], *, fmt: dict | str | None = None,
             tools: list[dict] | None = None, temperature: float = 0.0,
             seed: int = 42) -> dict[str, Any]:
        """Gọi /api/chat (không stream). Trả về message + số liệu hiệu năng."""
        body: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": temperature, "seed": seed, "num_ctx": self.num_ctx},
            "keep_alive": "30m",
        }
        if fmt is not None:
            body["format"] = fmt
        if tools:
            body["tools"] = tools
        t0 = time.perf_counter()
        try:
            r = requests.post(f"{self.base_url}/api/chat", json=body, timeout=self.timeout)
        except requests.RequestException as e:
            raise OllamaError(f"Không kết nối được Ollama tại {self.base_url}: {e}") from e
        wall = time.perf_counter() - t0
        if r.status_code != 200:
            raise OllamaError(f"Ollama HTTP {r.status_code}: {r.text[:300]}")
        j = r.json()
        ns = 1e9
        eval_count = j.get("eval_count", 0)
        eval_dur = j.get("eval_duration", 0) / ns
        return {
            "message": j.get("message", {}),
            "metrics": {
                "wall_time_s": round(wall, 3),
                "total_duration_s": round(j.get("total_duration", 0) / ns, 3),
                "load_duration_s": round(j.get("load_duration", 0) / ns, 3),
                "prompt_tokens": j.get("prompt_eval_count", 0),
                "prompt_eval_s": round(j.get("prompt_eval_duration", 0) / ns, 3),
                "output_tokens": eval_count,
                "eval_s": round(eval_dur, 3),
                "tokens_per_s": round(eval_count / eval_dur, 2) if eval_dur else 0.0,
            },
        }

    def ps(self) -> list[dict]:
        """/api/ps: mô hình đang nạp, kích thước tổng và phần nằm trên VRAM."""
        try:
            r = requests.get(f"{self.base_url}/api/ps", timeout=10)
            r.raise_for_status()
            return r.json().get("models", [])
        except requests.RequestException:
            return []

    def memory_usage(self) -> dict[str, Any]:
        """Ước lượng chia tải: VRAM (size_vram) và RAM hệ thống (size - size_vram)."""
        for m in self.ps():
            if m.get("name") == self.model or m.get("model") == self.model:
                size, vram = m.get("size", 0), m.get("size_vram", 0)
                return {"model_size_mb": round(size / 2**20, 1), "vram_mb": round(vram / 2**20, 1),
                        "ram_mb": round((size - vram) / 2**20, 1),
                        "gpu_offload_pct": round(100 * vram / size, 1) if size else 0.0}
        return {}

    def available_models(self) -> list[str]:
        try:
            r = requests.get(f"{self.base_url}/api/tags", timeout=10)
            r.raise_for_status()
            return [m["name"] for m in r.json().get("models", [])]
        except requests.RequestException:
            return []
