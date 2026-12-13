"""Cấu hình chung của hệ thống (đọc từ biến môi trường hoặc tệp .env)."""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"


def _load_dotenv(path: Path = ROOT / ".env") -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())


_load_dotenv()

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://192.168.56.1:11434").rstrip("/")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:7b-instruct-q4_K_M")
OLLAMA_TIMEOUT = int(os.getenv("OLLAMA_TIMEOUT", "300"))
OLLAMA_NUM_CTX = int(os.getenv("OLLAMA_NUM_CTX", "8192"))

# Ba mô hình đối chiếu theo đề cương (tên tag trên thư viện Ollama)
MODELS = {
    "qwen2.5-7b": "qwen2.5:7b-instruct-q4_K_M",
    "llama3.1-8b": "llama3.1:8b-instruct-q4_K_M",
    "qwen2.5-3b": "qwen2.5:3b-instruct-q4_K_M",
}

# Ngưỡng luật cứng (Guardrail) phát hiện điểm mù do đóng gói
ENTROPY_PACKED = float(os.getenv("ENTROPY_PACKED", "7.2"))
LOW_IMPORT_COUNT = int(os.getenv("LOW_IMPORT_COUNT", "10"))

# Giới hạn kích thước đầu vào cho SLM (tránh tràn cửa sổ ngữ cảnh)
MAX_STRINGS_TO_LLM = 60
MAX_IOCS_PER_TYPE = 15
MAX_APIS_PER_CATEGORY = 12
MAX_EXPORTS_TO_LLM = 25

MALAPI_PATH = SRC / "malapi_dict.json"
MITRE_KB_PATH = SRC / "mitre_kb.json"
YARA_RULES_DIR = SRC / "rules"
