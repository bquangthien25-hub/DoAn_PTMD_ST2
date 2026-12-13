"""Kiểm thử đơn vị (không cần Ollama, không cần mẫu độc hại).

Dùng tệp PE sạch tự sinh: pytest -q   (cần tệp PE mẫu: đặt biến TEST_PE=/đường/dẫn/tệp.exe
hoặc để mặc định dùng /usr/lib/... nếu không có thì các test PE sẽ bị skip)
"""
import json
import os
from pathlib import Path

import pytest

from src import static_tools as st
from src.agent import guardrail, validate_report
from src.schema import TriageReport, llm_json_schema


def test_entropy_bounds():
    assert st.shannon_entropy(b"") == 0
    assert st.shannon_entropy(b"A" * 100) == 0
    assert abs(st.shannon_entropy(bytes(range(256)) * 4) - 8.0) < 1e-9


def test_iocs_filtering():
    s = ["connect to http://evil-c2.top/gate.php now", "10.0.0.5", "8.8.8.8:443", "6.1.7600.16385",
         "http://www.microsoft.com/pki", "Software\\Microsoft\\Windows\\CurrentVersion\\Run"]
    i = st.extract_iocs(s)
    assert "http://evil-c2.top/gate.php" in i["urls"]
    assert "8.8.8.8:443" in i["ipv4"] and "10.0.0.5" not in i["ipv4"]
    assert not any("microsoft.com" in u for u in i["urls"])
    assert i["registry"]


def test_malapi_mapping():
    m = st.map_malapi(["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "GetAsyncKeyState", "lstrlenA"])
    assert "Injection" in m["categories"] and "Spying" in m["categories"]
    assert "T1055" in m["candidate_techniques"] and "T1056.001" in m["candidate_techniques"]


def test_schema_and_grounding():
    rep = TriageReport.model_validate({
        "verdict": "Malicious", "confidence": 0.9, "malware_family": "unknown",
        "mitre_techniques": [
            {"technique_id": "T1055", "technique_name": "x", "evidence": ["WriteProcessMemory"], "source": "IAT"},
            {"technique_id": "T1999", "technique_name": "fake", "evidence": ["WriteProcessMemory"], "source": "IAT"},
            {"technique_id": "T1113", "technique_name": "x", "evidence": ["BitBlt"], "source": "IAT"}],
        "static_analysis_blind_spot": False, "reasoning": "r"})
    assert rep.malware_family is None
    v = validate_report(rep, {"malapi_categories": {"Injection": ["WriteProcessMemory"]}})
    assert v["invalid_ids"] == ["T1999"]
    assert set(v["ungrounded"]) == {"T1999", "T1113"}
    assert "properties" in llm_json_schema()


def test_schema_rejects_bad_id():
    with pytest.raises(Exception):
        TriageReport.model_validate({"verdict": "Benign", "confidence": 0.5, "static_analysis_blind_spot": False,
                                     "reasoning": "r", "mitre_techniques": [
                                         {"technique_id": "1055", "technique_name": "x", "evidence": ["a"], "source": "IAT"}]})


PE = os.getenv("TEST_PE")


@pytest.mark.skipif(not PE or not Path(PE).exists(), reason="đặt TEST_PE=<tệp PE sạch> để chạy")
def test_extract_features_real_pe():
    f = st.extract_features(PE, use_floss=False)
    assert f["is_pe"] and f["sections"] and f["sha256"]
    view = st.build_llm_view(f)
    json.dumps(view)
    g = guardrail(f)
    assert "triggered" in g
