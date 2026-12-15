"""update_mitre_kb.py - Tải danh sách đầy đủ mã kỹ thuật ATT&CK Enterprise (từ repo MITRE CTI)
để bộ hậu kiểm phát hiện mã bịa chính xác hơn. Chạy MỘT LẦN khi có Internet (máy Host hoặc
REMnux ở chế độ NAT), kết quả: src/mitre_enterprise_ids.json + src/mitre_revoked.json

mitre_revoked.json ánh xạ mã đã bị thu hồi -> mã hiện hành (relationship "revoked-by"), ví dụ
T1562.001 -> T1685 sau khi ATT&CK tách Defense Evasion thành Stealth / Defense Impairment.
SLM học trên ATT&CK cũ sẽ sinh mã cũ: đó là mã lỗi thời, không phải mã bịa.

    python -m bench.update_mitre_kb
"""
import json
import sys
from pathlib import Path

import requests

URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
OUT = Path(__file__).resolve().parent.parent / "src" / "mitre_enterprise_ids.json"
OUT_REVOKED = OUT.with_name("mitre_revoked.json")


def main() -> None:
    print("Đang tải", URL)
    j = requests.get(URL, timeout=300).json()
    ids = set()
    for o in j["objects"]:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        for ref in o.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id", "").startswith("T"):
                ids.add(ref["external_id"])
    OUT.write_text(json.dumps(sorted(ids)), encoding="utf-8")
    print(f"Đã lưu {len(ids)} mã kỹ thuật vào {OUT}")

    ext = {o["id"]: r["external_id"] for o in j["objects"] if o.get("type") == "attack-pattern"
           for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"}
    revoked = {}
    for o in j["objects"]:
        if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by":
            old, new = ext.get(o["source_ref"]), ext.get(o["target_ref"])
            if old and new and old not in ids and new in ids:
                revoked[old] = new
    OUT_REVOKED.write_text(json.dumps(dict(sorted(revoked.items())), indent=1) + "\n", encoding="utf-8")
    print(f"Đã lưu {len(revoked)} ánh xạ mã thu hồi -> mã hiện hành vào {OUT_REVOKED}")


if __name__ == "__main__":
    sys.exit(main())
