"""
agent.py - Lõi điều phối AI Agent phân tích tĩnh & phân loại sơ bộ tệp PE.

Luồng xử lý (xem Chương 2.3 của báo cáo):

  [1] Tool: static_tools.extract_features  (pefile, entropy, IAT/EAT, MalAPI,
      strings/FLOSS + Regex IOCs, YARA, tự động `upx -d`)
  [2] Guardrail (luật cứng, không dùng LLM): phát hiện điểm mù phân tích tĩnh
      - Entropy > 7.2 và số Import thấp / IAT chỉ có LoadLibrary+GetProcAddress
      - Hoặc phát hiện packer thương mại (Themida, VMProtect, ...)
      - Nếu UPX đã unpack thành công thì đánh giá lại trên bản đã unpack.
  [3] (Tùy chọn --react) Vòng ReAct/Tool Calling: SLM được gọi tối đa N công cụ
      tra cứu bổ sung (search_strings, get_exports, lookup_mitre).
  [4] Suy luận SLM với Few-shot + Structured Output (Pydantic JSON Schema),
      tự sửa lỗi 1 lần nếu JSON không hợp lệ.
  [5] Hậu kiểm: ép verdict theo Guardrail, kiểm tra mã MITRE theo tri thức cục bộ
      và đối chiếu bằng chứng (evidence grounding) để đo/giảm ảo giác.

Dùng:  python -m src.agent <tệp.exe|dll> [--model qwen2.5:7b-instruct-q4_K_M] [--react] [--out report.json]
"""
from __future__ import annotations

import argparse
import json
import re
import time
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from . import config
from .llm_client import OllamaClient, OllamaError
from .schema import TriageReport, Verdict, llm_json_schema
from .static_tools import build_llm_view, extract_features

HARD_PACKERS = {"Themida", "WinLicense", "VMProtect", "Enigma", "Themida_WinLicense"}

SYSTEM_PROMPT = """Bạn là chuyên viên phân tích mã độc SOC cấp 1, thực hiện PHÂN LOẠI SƠ BỘ (triage) tệp PE Windows
CHỈ dựa trên đặc trưng TĨNH đã được công cụ trích xuất (bạn không có kết quả chạy động).

Quy tắc bắt buộc:
1. Chỉ dùng dữ liệu trong JSON đầu vào. Mỗi kỹ thuật MITRE ATT&CK phải kèm bằng chứng là tên API, chuỗi,
   tên export hoặc tên section XUẤT HIỆN NGUYÊN VĂN trong đầu vào. Không có bằng chứng thì KHÔNG liệt kê.
2. Chỉ dùng mã kỹ thuật ATT&CK Enterprise có thật (dạng T1234 hoặc T1234.001). Ưu tiên các mã trong
   "candidate_techniques_from_apis". Không bịa mã.
3. Nhiều tệp hệ thống/phần mềm hợp pháp vẫn import API nhạy cảm (VirtualAlloc, CreateProcess, RegSetValueEx,
   socket...). Bản thân một API không đủ kết luận độc hại; cần TỔ HỢP hành vi (ví dụ chèn mã: OpenProcess +
   VirtualAllocEx + WriteProcessMemory + CreateRemoteThread), IOC đáng ngờ, chuỗi lệnh nguy hiểm, cấu trúc bất thường.
   Chữ ký số của nhà phát hành uy tín, tên/ phiên bản sản phẩm rõ ràng là tín hiệu lành tính.
4. verdict:
   - "Benign": không có tổ hợp hành vi độc hại rõ ràng.
   - "Suspicious": có vài dấu hiệu đáng ngờ nhưng chưa đủ kết luận.
   - "Malicious": có tổ hợp năng lực độc hại rõ (đánh cắp thông tin, keylog, chèn mã, RAT/C2, mã hóa tống tiền...).
   - "Packed": tệp bị đóng gói/làm rối khiến phân tích tĩnh không đủ tin cậy (khi GUARDRAIL yêu cầu).
5. malware_family: chỉ điền khi có chuỗi/đặc trưng đặc thù của họ mã độc; nếu không, để null.
6. Trả lời DUY NHẤT một đối tượng JSON đúng schema, reasoning viết tiếng Việt, ngắn gọn (<= 6 câu)."""

FEW_SHOT = [
    {
        "input": {
            "file": {"name": "svchost.exe", "type": "EXE", "signed": True, "signer_hints": ["Microsoft Corporation"]},
            "packing": {"high_entropy": False, "low_imports": False},
            "malapi_categories": {"Persistence": ["RegSetValueExW", "StartServiceCtrlDispatcherW"],
                                  "Execution": ["CreateProcessW"], "Evasion": ["GetProcAddress", "LoadLibraryExW"]},
            "iocs": {}, "suspicious_strings": [],
        },
        "output": {
            "verdict": "Benign", "confidence": 0.85, "malware_family": None,
            "capabilities": ["Dịch vụ Windows host chung"],
            "mitre_techniques": [], "iocs": {"urls": [], "ips": [], "domains": [], "registry_keys": [],
                                              "file_paths": [], "other": []},
            "static_analysis_blind_spot": False,
            "reasoning": "Tệp ký số Microsoft, API dịch vụ/registry phù hợp chức năng service host, không có IOC hay tổ hợp chèn mã/đánh cắp.",
            "recommended_next_steps": ["Xác minh chữ ký bằng signtool", "Đóng ticket nếu đường dẫn là System32"],
        },
    },
    {
        "input": {
            "file": {"name": "invoice.exe", "type": "EXE", "signed": False},
            "packing": {"high_entropy": False, "low_imports": False},
            "malapi_categories": {"Injection": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
                                  "Spying": ["GetAsyncKeyState"], "Internet": ["InternetOpenA", "HttpSendRequestA"]},
            "iocs": {"urls": ["http://185.0.2.10/gate.php"]},
            "suspicious_strings": ["Software\\Microsoft\\Windows\\CurrentVersion\\Run", "[ENTER]"],
        },
        "output": {
            "verdict": "Malicious", "confidence": 0.9, "malware_family": None,
            "capabilities": ["Chèn mã tiến trình", "Ghi phím", "Gửi dữ liệu qua HTTP", "Tự khởi động"],
            "mitre_techniques": [
                {"technique_id": "T1055", "technique_name": "Process Injection",
                 "evidence": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"], "source": "IAT"},
                {"technique_id": "T1056.001", "technique_name": "Input Capture: Keylogging",
                 "evidence": ["GetAsyncKeyState", "[ENTER]"], "source": "IAT"},
                {"technique_id": "T1071.001", "technique_name": "Application Layer Protocol: Web Protocols",
                 "evidence": ["HttpSendRequestA", "http://185.0.2.10/gate.php"], "source": "Strings"},
                {"technique_id": "T1547.001", "technique_name": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
                 "evidence": ["Software\\Microsoft\\Windows\\CurrentVersion\\Run"], "source": "Strings"}],
            "iocs": {"urls": ["http://185.0.2.10/gate.php"], "ips": [], "domains": [], "registry_keys":
                     ["Software\\Microsoft\\Windows\\CurrentVersion\\Run"], "file_paths": [], "other": []},
            "static_analysis_blind_spot": False,
            "reasoning": "Tổ hợp chèn mã + ghi phím + HTTP tới IP với đường dẫn gate.php + khóa Run là đặc trưng của InfoStealer/RAT.",
            "recommended_next_steps": ["Chặn IOC trên proxy/firewall", "Phân tích động trong sandbox", "Tìm kiếm tệp trên các máy khác (EDR)"],
        },
    },
]

# --------------------------------------------------------------------------- #
# Tri thức cục bộ MITRE
# --------------------------------------------------------------------------- #

_KB: dict[str, str] | None = None
_KB_FULL: set[str] | None = None
_REVOKED: dict[str, str] | None = None


def mitre_kb() -> dict[str, str]:
    global _KB
    if _KB is None:
        _KB = json.loads(config.MITRE_KB_PATH.read_text(encoding="utf-8"))["techniques"]
    return _KB


def mitre_valid_ids() -> set[str]:
    """Tập mã hợp lệ: ưu tiên danh sách đầy đủ ATT&CK (nếu đã tải bằng bench/update_mitre_kb.py)."""
    global _KB_FULL
    if _KB_FULL is None:
        full = config.SRC / "mitre_enterprise_ids.json"
        _KB_FULL = set(json.loads(full.read_text())) if full.exists() else set(mitre_kb())
        _KB_FULL |= set(mitre_kb())
    return _KB_FULL


def mitre_revoked() -> dict[str, str]:
    """Mã đã bị ATT&CK thu hồi -> mã hiện hành (vd T1562.001 -> T1685). Tạo bởi bench/update_mitre_kb.py."""
    global _REVOKED
    if _REVOKED is None:
        p = config.SRC / "mitre_revoked.json"
        _REVOKED = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
    return _REVOKED


# --------------------------------------------------------------------------- #
# Guardrail
# --------------------------------------------------------------------------- #

def guardrail(feats: dict[str, Any]) -> dict[str, Any]:
    """Luật cứng kiểm tra điểm mù phân tích tĩnh (chạy TRƯỚC khi gọi SLM)."""
    if not feats.get("is_pe"):
        return {"triggered": False, "reasons": ["không phải PE"], "forced_verdict": None}
    outer = feats["packing"]
    unpack_ok = feats.get("unpacking", {}).get("success", False)
    p = feats["unpacked"]["packing"] if unpack_ok else outer
    reasons = []
    hard = sorted(set(outer["packers_detected"]) & HARD_PACKERS)
    if hard:
        reasons.append(f"phát hiện trình bảo vệ/đóng gói mạnh: {', '.join(hard)}")
    if p["high_entropy"] and (p["low_imports"] or p["only_loadlibrary_getprocaddress"]):
        reasons.append(f"entropy cao ({p['max_section_entropy']}) > {config.ENTROPY_PACKED} và bảng import tối thiểu "
                       f"({p['import_count']} hàm)")
    if not unpack_ok and outer["packers_detected"] and not hard and outer["high_entropy"]:
        reasons.append(f"đóng gói {', '.join(outer['packers_detected'])} chưa giải nén được")
    triggered = bool(reasons)
    return {
        "triggered": triggered,
        "reasons": reasons or ["không phát hiện điểm mù"],
        "unpacked_with_upx": unpack_ok,
        "forced_verdict": Verdict.PACKED.value if triggered else None,
        "packers": outer["packers_detected"],
    }


# --------------------------------------------------------------------------- #
# Hậu kiểm: MITRE + grounding
# --------------------------------------------------------------------------- #

def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s.replace("\\\\", "\\")).strip().lower()


def validate_report(report: TriageReport, llm_view: dict[str, Any]) -> dict[str, Any]:
    """Đánh giá ảo giác: mã không tồn tại trong ATT&CK & bằng chứng không xuất hiện trong đầu vào."""
    corpus = _norm(json.dumps(llm_view, ensure_ascii=False))
    valid_ids = mitre_valid_ids()
    revoked = mitre_revoked()
    rows, remapped = [], []
    for t in report.mitre_techniques:
        # Mã cũ đã bị thu hồi (SLM học trên ATT&CK cũ): đổi sang mã hiện hành, KHÔNG tính là mã bịa
        if t.technique_id not in valid_ids and revoked.get(t.technique_id) in valid_ids:
            remapped.append(f"{t.technique_id}->{revoked[t.technique_id]}")
            t.technique_id = revoked[t.technique_id]
        id_ok = t.technique_id in valid_ids
        grounded = [e for e in t.evidence if e and _norm(e) in corpus]
        rows.append({"technique_id": t.technique_id, "id_exists": id_ok,
                     "evidence_total": len(t.evidence), "evidence_grounded": len(grounded),
                     "grounded": id_ok and len(grounded) > 0})
    n = len(rows)
    return {
        "techniques_total": n,
        "invalid_ids": [r["technique_id"] for r in rows if not r["id_exists"]],
        "remapped_ids": remapped,
        "ungrounded": [r["technique_id"] for r in rows if not r["grounded"]],
        "hallucination_rate": round(sum(not r["grounded"] for r in rows) / n, 3) if n else 0.0,
        "details": rows,
    }


# --------------------------------------------------------------------------- #
# ReAct / Tool calling (tùy chọn)
# --------------------------------------------------------------------------- #

REACT_TOOLS = [
    {"type": "function", "function": {
        "name": "search_strings", "description": "Tìm các chuỗi trong tệp chứa từ khóa (không phân biệt hoa thường)",
        "parameters": {"type": "object", "properties": {"keyword": {"type": "string"}}, "required": ["keyword"]}}},
    {"type": "function", "function": {
        "name": "get_exports", "description": "Liệt kê toàn bộ hàm xuất (EAT) của DLL", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "lookup_mitre", "description": "Tra tên kỹ thuật MITRE ATT&CK theo mã trong tri thức cục bộ",
        "parameters": {"type": "object", "properties": {"technique_id": {"type": "string"}}, "required": ["technique_id"]}}},
    {"type": "function", "function": {
        "name": "get_imports_of", "description": "Liệt kê hàm nhập từ một DLL cụ thể, ví dụ wininet.dll",
        "parameters": {"type": "object", "properties": {"dll": {"type": "string"}}, "required": ["dll"]}}},
]


def _run_tool(name: str, args: dict, feats: dict[str, Any], path: Path) -> str:
    src = feats.get("unpacked") or feats
    if name == "search_strings":
        from .static_tools import extract_strings
        kw = str(args.get("keyword", "")).lower()[:64]
        strs, _ = extract_strings(path.read_bytes(), use_floss=False)
        hits = sorted({s[:160] for s in strs if kw and kw in s.lower()})[:30]
        return json.dumps(hits, ensure_ascii=False)
    if name == "get_exports":
        return json.dumps(src["exports"]["names"][:200])
    if name == "lookup_mitre":
        tid = str(args.get("technique_id", "")).upper()
        new = mitre_revoked().get(tid)
        if new and tid not in mitre_valid_ids():
            return json.dumps({"technique_id": tid, "exists": False, "revoked_by": new, "name": mitre_kb().get(new)})
        return json.dumps({"technique_id": tid, "name": mitre_kb().get(tid), "exists": tid in mitre_valid_ids()})
    if name == "get_imports_of":
        dll = str(args.get("dll", "")).lower()
        return json.dumps(src["imports"]["libraries"].get(dll, []))
    return json.dumps({"error": f"công cụ không tồn tại: {name}"})


# --------------------------------------------------------------------------- #
# Agent
# --------------------------------------------------------------------------- #

class TriageAgent:
    def __init__(self, model: str = config.OLLAMA_MODEL, base_url: str = config.OLLAMA_URL,
                 react: bool = False, max_tool_steps: int = 3, use_floss: bool = True,
                 few_shot: bool = True, guardrail_mode: str = "constrain"):
        self.llm = OllamaClient(base_url=base_url, model=model)
        self.react = react
        self.max_tool_steps = max_tool_steps
        self.use_floss = use_floss
        self.few_shot = few_shot
        assert guardrail_mode in ("constrain", "skip", "off")
        self.guardrail_mode = guardrail_mode

    def _messages(self, view: dict, guard: dict) -> list[dict]:
        msgs = [{"role": "system", "content": SYSTEM_PROMPT}]
        if self.few_shot:
            for ex in FEW_SHOT:
                msgs.append({"role": "user", "content": json.dumps(ex["input"], ensure_ascii=False)})
                msgs.append({"role": "assistant", "content": json.dumps(ex["output"], ensure_ascii=False)})
        note = ""
        if guard["triggered"] and self.guardrail_mode == "constrain":
            note = ("\n\nGUARDRAIL: Luật cứng xác định tệp bị đóng gói/làm rối ("
                    + "; ".join(guard["reasons"]) + "). BẮT BUỘC verdict = \"Packed\", "
                    "static_analysis_blind_spot = true, chỉ liệt kê kỹ thuật có bằng chứng trực tiếp "
                    "(thường chỉ T1027.002), khuyến nghị phân tích động/unpack thủ công.")
        msgs.append({"role": "user", "content": "Phân tích tệp sau:\n" + json.dumps(view, ensure_ascii=False) + note})
        return msgs

    def _react_loop(self, msgs: list[dict], feats: dict, path: Path, metrics: list) -> list[dict]:
        """Cho phép SLM tự gọi công cụ tra cứu trước khi kết luận."""
        msgs = msgs + [{"role": "user", "content": "Nếu cần thêm thông tin, hãy gọi công cụ. Khi đủ, trả lời 'DONE'."}]
        calls_log = []
        for _ in range(self.max_tool_steps):
            res = self.llm.chat(msgs, tools=REACT_TOOLS)
            metrics.append(res["metrics"])
            m = res["message"]
            tcs = m.get("tool_calls") or []
            msgs.append({"role": "assistant", "content": m.get("content", ""), "tool_calls": tcs} if tcs
                        else {"role": "assistant", "content": m.get("content", "")})
            if not tcs:
                break
            for tc in tcs:
                fn = tc.get("function", {})
                args = fn.get("arguments") or {}
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except json.JSONDecodeError:
                        args = {}
                out = _run_tool(fn.get("name", ""), args, feats, path)
                calls_log.append({"tool": fn.get("name"), "args": args})
                msgs.append({"role": "tool", "content": out, "tool_name": fn.get("name", "")})
        msgs.append({"role": "user", "content": "Bây giờ trả về báo cáo JSON cuối cùng đúng schema."})
        self._last_tool_calls = calls_log
        return msgs

    def analyze(self, path: str | Path) -> dict[str, Any]:
        path = Path(path)
        t0 = time.perf_counter()
        feats = extract_features(path, use_floss=self.use_floss)
        t_static = time.perf_counter() - t0
        result: dict[str, Any] = {"file": str(path.name), "sha256": feats.get("sha256"),
                                  "model": self.llm.model, "static_time_s": round(t_static, 3)}
        if not feats.get("is_pe"):
            result.update({"error": feats.get("error"), "report": None})
            return result

        guard = guardrail(feats) if self.guardrail_mode != "off" else {"triggered": False, "reasons": [], "forced_verdict": None}
        view = build_llm_view(feats)
        result["guardrail"] = guard
        result["features"] = view

        if guard["triggered"] and self.guardrail_mode == "skip":
            rep = TriageReport(verdict=Verdict.PACKED, confidence=0.6, malware_family=None,
                               capabilities=[], mitre_techniques=[], static_analysis_blind_spot=True,
                               reasoning="Guardrail: " + "; ".join(guard["reasons"]),
                               recommended_next_steps=["Unpack thủ công / phân tích động trong sandbox"])
            result.update({"report": rep.model_dump(mode="json"), "json_valid": True, "json_valid_first_try": True,
                           "llm_called": False, "validation": validate_report(rep, view),
                           "total_time_s": round(time.perf_counter() - t0, 3)})
            return result

        metrics: list[dict] = []
        self._last_tool_calls = []
        msgs = self._messages(view, guard)
        schema = llm_json_schema()
        report, raw, err, first_ok = None, "", None, False
        try:
            if self.react:
                msgs = self._react_loop(msgs, feats, path, metrics)
            for attempt in range(2):
                res = self.llm.chat(msgs, fmt=schema)
                metrics.append(res["metrics"])
                raw = res["message"].get("content", "")
                try:
                    report = TriageReport.model_validate_json(raw)
                    first_ok = attempt == 0
                    break
                except ValidationError as e:
                    err = str(e)[:800]
                    msgs = msgs + [{"role": "assistant", "content": raw},
                                   {"role": "user", "content": f"JSON không hợp lệ theo schema: {err}\nHãy sửa và trả lại JSON đúng schema."}]
        except OllamaError as e:
            result.update({"error": str(e), "report": None, "json_valid": False, "llm_called": True,
                           "total_time_s": round(time.perf_counter() - t0, 3)})
            return result

        result["llm_called"] = True
        result["llm_metrics"] = _sum_metrics(metrics)
        result["memory"] = self.llm.memory_usage()
        result["tool_calls"] = self._last_tool_calls
        result["json_valid"] = report is not None
        result["json_valid_first_try"] = first_ok
        if report is None:
            result.update({"report": None, "raw_output": raw[:4000], "validation_error": err,
                           "total_time_s": round(time.perf_counter() - t0, 3)})
            return result

        result["llm_verdict"] = report.verdict.value
        # Ép kết luận theo Guardrail (tránh suy đoán sai trên mẫu đóng gói)
        if guard["triggered"]:
            report.verdict = Verdict.PACKED
            report.static_analysis_blind_spot = True
        result["validation"] = validate_report(report, view)
        # Loại bỏ kỹ thuật không có căn cứ khỏi báo cáo cuối (vẫn lưu trong validation để đo ảo giác)
        bad = set(result["validation"]["ungrounded"])
        result["report_raw_techniques"] = [t.technique_id for t in report.mitre_techniques]
        report.mitre_techniques = [t for t in report.mitre_techniques if t.technique_id not in bad]
        for t in report.mitre_techniques:  # chuẩn hóa tên theo tri thức cục bộ
            t.technique_name = mitre_kb().get(t.technique_id, t.technique_name)
        result["report"] = report.model_dump(mode="json")
        result["total_time_s"] = round(time.perf_counter() - t0, 3)
        return result


def _sum_metrics(ms: list[dict]) -> dict[str, Any]:
    if not ms:
        return {}
    keys = ("wall_time_s", "total_duration_s", "load_duration_s", "prompt_tokens", "prompt_eval_s",
            "output_tokens", "eval_s")
    s = {k: round(sum(m.get(k, 0) for m in ms), 3) for k in keys}
    s["tokens_per_s"] = round(s["output_tokens"] / s["eval_s"], 2) if s["eval_s"] else 0.0
    s["llm_calls"] = len(ms)
    return s


def main() -> None:
    ap = argparse.ArgumentParser(description="AI Agent phân loại sơ bộ tệp PE (phân tích tĩnh + SLM cục bộ)")
    ap.add_argument("file")
    ap.add_argument("--model", default=config.OLLAMA_MODEL)
    ap.add_argument("--url", default=config.OLLAMA_URL)
    ap.add_argument("--react", action="store_true", help="bật vòng ReAct/Tool Calling")
    ap.add_argument("--no-floss", action="store_true")
    ap.add_argument("--no-few-shot", action="store_true")
    ap.add_argument("--guardrail", choices=["constrain", "skip", "off"], default="constrain")
    ap.add_argument("--out", help="lưu kết quả JSON")
    a = ap.parse_args()
    agent = TriageAgent(model=a.model, base_url=a.url, react=a.react, use_floss=not a.no_floss,
                        few_shot=not a.no_few_shot, guardrail_mode=a.guardrail)
    res = agent.analyze(a.file)
    txt = json.dumps(res, ensure_ascii=False, indent=2)
    if a.out:
        Path(a.out).write_text(txt, encoding="utf-8")
    print(txt)


if __name__ == "__main__":
    main()
