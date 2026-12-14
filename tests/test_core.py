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


def test_iocs_skip_versions_and_dotnet_namespaces():
    i = st.extract_iocs(["4.0.0.0", "2.4.3.0", "Version=1.2.3.4, Culture=neutral", "System.IO", "Microsoft.Win32.Registry",
                         "beacon to 45.137.21.9:7707", "http://45.137.21.9/v2/gate.php", "evil-c2.io"])
    assert i["ipv4"] == ["45.137.21.9", "45.137.21.9:7707"]
    assert "evil-c2.io" in i["domains"]
    assert not any(d.startswith(("System", "Microsoft")) for d in i["domains"])


def test_revoked_mitre_ids_are_remapped_not_hallucinations():
    rep = TriageReport.model_validate({
        "verdict": "Malicious", "confidence": 0.8, "static_analysis_blind_spot": False, "reasoning": "r",
        "mitre_techniques": [
            # mã cũ trước khi ATT&CK tách Defense Evasion: T1562.001 -> T1685, T1070.001 -> T1685.005
            {"technique_id": "T1562.001", "technique_name": "x", "evidence": ["Set-MpPreference"], "source": "Strings"},
            {"technique_id": "T1070.001", "technique_name": "x", "evidence": ["wevtutil cl"], "source": "Strings"}]})
    v = validate_report(rep, {"suspicious_strings": ["Set-MpPreference", "wevtutil cl System"]})
    assert v["invalid_ids"] == [] and v["ungrounded"] == []
    assert v["remapped_ids"] == ["T1562.001->T1685", "T1070.001->T1685.005"]
    assert [t.technique_id for t in rep.mitre_techniques] == ["T1685", "T1685.005"]


def test_reproducible_build_timestamp_not_anomaly():
    from types import SimpleNamespace as NS
    repro = NS(DIRECTORY_ENTRY_DEBUG=[NS(struct=NS(Type=2)), NS(struct=NS(Type=16))])
    assert st._is_reproducible(repro)
    assert not st._is_reproducible(NS(DIRECTORY_ENTRY_DEBUG=[NS(struct=NS(Type=2))]))
    assert not st._is_reproducible(NS())
