"""schema.py - Pydantic JSON Schema ép khuôn báo cáo Triage đầu ra của AI Agent."""
from __future__ import annotations

from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, Field, field_validator


class Verdict(str, Enum):
    BENIGN = "Benign"
    SUSPICIOUS = "Suspicious"
    MALICIOUS = "Malicious"
    PACKED = "Packed"


class EvidenceSource(str, Enum):
    IAT = "IAT"
    EAT = "EAT"
    STRINGS = "Strings"
    DOTNET = "DotNet"
    STRUCTURE = "Structure"
    YARA = "YARA"


class MitreTechnique(BaseModel):
    technique_id: str = Field(..., description="Mã kỹ thuật MITRE ATT&CK, ví dụ T1055 hoặc T1055.012",
                              pattern=r"^T\d{4}(\.\d{3})?$")
    technique_name: str = Field(..., description="Tên kỹ thuật")
    evidence: List[str] = Field(..., min_length=1,
                                description="Bằng chứng cụ thể lấy NGUYÊN VĂN từ dữ liệu đầu vào (tên API, chuỗi, section)")
    source: EvidenceSource = Field(..., description="Nguồn bằng chứng")


class IOCs(BaseModel):
    urls: List[str] = Field(default_factory=list)
    ips: List[str] = Field(default_factory=list)
    domains: List[str] = Field(default_factory=list)
    registry_keys: List[str] = Field(default_factory=list)
    file_paths: List[str] = Field(default_factory=list)
    other: List[str] = Field(default_factory=list)


class TriageReport(BaseModel):
    """Báo cáo phân loại sơ bộ do SLM sinh ra (được ràng buộc bằng JSON Schema)."""
    verdict: Verdict = Field(..., description="Phân loại sơ bộ")
    confidence: float = Field(..., ge=0.0, le=1.0, description="Độ tin cậy 0..1")
    malware_family: Optional[str] = Field(None, description="Dự đoán họ mã độc, null nếu không đủ căn cứ")
    capabilities: List[str] = Field(default_factory=list, description="Năng lực/hành vi chính suy ra từ đặc trưng")
    mitre_techniques: List[MitreTechnique] = Field(default_factory=list)
    iocs: IOCs = Field(default_factory=IOCs)
    static_analysis_blind_spot: bool = Field(..., description="True nếu đóng gói/làm rối khiến phân tích tĩnh không đủ tin cậy")
    reasoning: str = Field(..., max_length=1500, description="Lập luận ngắn gọn dẫn tới kết luận")
    recommended_next_steps: List[str] = Field(default_factory=list, description="Khuyến nghị bước xử lý tiếp theo")

    @field_validator("malware_family")
    @classmethod
    def _norm_family(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        v = v.strip()
        return None if v.lower() in ("", "none", "null", "unknown", "n/a", "không xác định") else v


def llm_json_schema() -> dict:
    """JSON Schema truyền cho tham số `format` của Ollama (structured outputs)."""
    return TriageReport.model_json_schema()
