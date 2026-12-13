"""update_mitre_kb.py - Tải danh sách đầy đủ mã kỹ thuật ATT&CK Enterprise (từ repo MITRE CTI)
để bộ hậu kiểm phát hiện mã bịa chính xác hơn. Chạy MỘT LẦN khi có Internet (máy Host hoặc
REMnux ở chế độ NAT), kết quả: src/mitre_enterprise_ids.json

    python -m bench.update_mitre_kb
"""
import json
import sys
from pathlib import Path

import requests

URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
OUT = Path(__file__).resolve().parent.parent / "src" / "mitre_enterprise_ids.json"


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


if __name__ == "__main__":
    sys.exit(main())
