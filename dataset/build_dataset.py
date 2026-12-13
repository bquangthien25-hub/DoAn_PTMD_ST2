"""
build_dataset.py - Tuần 1, Ngày 6-7: chuẩn hóa tên theo SHA-256 và lập ground_truth.csv.

- Giải nén zip MalwareBazaar (AES, mật khẩu "infected") bằng pyzipper vào dataset/samples/
- Nhập mẫu sạch từ benign_bundle (đã tạo bằng setup/collect_benign.ps1)
- Kiểm tra tĩnh từng mẫu (pefile + guardrail) để xác nhận nhóm 3 thực sự "unpacked" và
  nhóm 4 thực sự "packed"; loại mẫu lỗi/sai loại; cắt theo đúng hạn ngạch exe/dll.
- Tệp lưu dạng <sha256>.<exe|dll>, bỏ quyền thực thi (chmod 0444). KHÔNG chạy trên Windows.

Dùng:
    python -m dataset.build_dataset --benign-dir /path/benign_bundle --zips dataset/raw_zips --out dataset
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
import shutil
import stat
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src.agent import guardrail  # noqa: E402
from src.static_tools import extract_features  # noqa: E402

FIELDS = ["sha256", "file_name", "file_ext", "label", "group", "group_name", "family", "packed_expected",
          "source", "original_name", "tags", "signer"]


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def lock(p: Path) -> None:
    os.chmod(p, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)


def unzip_sample(zp: Path, dest_dir: Path) -> Path | None:
    import pyzipper
    with pyzipper.AESZipFile(zp) as z:
        z.setpassword(b"infected")
        names = [n for n in z.namelist() if not n.endswith("/")]
        if not names:
            return None
        data = z.read(names[0])
    tmp = dest_dir / (zp.stem + ".tmp")
    tmp.write_bytes(data)
    return tmp


def main() -> None:
    if platform.system() == "Windows":
        sys.exit("Từ chối chạy trên Windows (bước này giải nén mẫu độc hại). Hãy chạy trong REMnux.")
    ap = argparse.ArgumentParser()
    ap.add_argument("--benign-dir", required=True, help="thư mục chứa files/ và benign_manifest.csv")
    ap.add_argument("--zips", default="dataset/raw_zips")
    ap.add_argument("--out", default="dataset")
    ap.add_argument("--plan", default=str(Path(__file__).with_name("plan.json")))
    a = ap.parse_args()

    out = Path(a.out)
    samples = out / "samples"
    samples.mkdir(parents=True, exist_ok=True)
    plan = json.loads(Path(a.plan).read_text(encoding="utf-8"))
    rows: list[dict] = []
    rejected: list[dict] = []

    # ---------- mẫu sạch ----------
    bdir = Path(a.benign_dir)
    with (bdir / "benign_manifest.csv").open(encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            src = bdir / "files" / f"{r['sha256']}.{r['file_ext']}"
            if not src.exists():
                continue
            h = sha256(src)
            dst = samples / f"{h}.{r['file_ext']}"
            if not dst.exists():
                shutil.copyfile(src, dst)
                lock(dst)
            rows.append({"sha256": h, "file_name": dst.name, "file_ext": r["file_ext"], "label": "benign",
                         "group": int(r["group"]), "group_name": r["group_name"], "family": "",
                         "packed_expected": 0, "source": r["source_path"], "original_name": r["original_name"],
                         "tags": r.get("product", ""), "signer": r.get("signer", "")})
    print(f"Mẫu sạch: {len(rows)}")

    # ---------- mẫu độc hại ----------
    meta = {}
    mf = Path(a.zips) / "malicious_candidates.jsonl"
    for line in mf.open(encoding="utf-8"):
        m = json.loads(line)
        meta[m["sha256"]] = m
    quota = {(int(g), ft): plan["groups"][g][ft] for g in plan["groups"] for ft in ("exe", "dll")}
    taken = {k: 0 for k in quota}
    for sha, m in meta.items():
        gid, ft = m["group"], m["file_type"]
        if taken[(gid, ft)] >= quota[(gid, ft)]:
            continue
        zp = Path(a.zips) / f"group{gid}" / f"{sha}.zip"
        if not zp.exists():
            continue
        tmp = unzip_sample(zp, samples)
        if tmp is None:
            continue
        h = sha256(tmp)
        feats = extract_features(tmp, use_floss=False, auto_unpack=False)
        reason = None
        if h != sha:
            reason = "sha256 không khớp"
        elif not feats.get("is_pe"):
            reason = "không phải PE"
        elif feats["headers"]["file_type"].lower() != ft:
            reason = f"loại thực tế {feats['headers']['file_type']} != {ft}"
        else:
            g = guardrail(feats)
            packed = g["triggered"] or bool(feats["packers_detected"])
            grp = plan["groups"][str(gid)]
            if grp.get("require_unpacked") and packed:
                reason = "nhóm unpacked nhưng phát hiện đóng gói"
            if grp.get("require_packed") and not packed:
                reason = "nhóm packed nhưng không phát hiện đóng gói"
        if reason:
            rejected.append({"sha256": sha, "group": gid, "reason": reason})
            tmp.unlink()
            continue
        dst = samples / f"{sha}.{ft}"
        tmp.replace(dst)
        lock(dst)
        taken[(gid, ft)] += 1
        rows.append({"sha256": sha, "file_name": dst.name, "file_ext": ft, "label": "malicious", "group": gid,
                     "group_name": m["group_name"], "family": m.get("signature") or "",
                     "packed_expected": int(gid == 4), "source": "MalwareBazaar", "original_name": m.get("file_name", ""),
                     "tags": ";".join(m.get("tags", [])), "signer": ""})

    with (out / "ground_truth.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(sorted(rows, key=lambda r: (r["group"], r["file_ext"], r["sha256"])))
    with (out / "rejected.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["sha256", "group", "reason"])
        w.writeheader()
        w.writerows(rejected)

    print("== Thống kê ==")
    from collections import Counter
    c = Counter((r["group"], r["file_ext"]) for r in rows)
    for k in sorted(c):
        q = quota.get(k)
        print(f"  nhóm {k[0]} {k[1]}: {c[k]}" + (f" / {q}" if q is not None else ""))
    print(f"  tổng: {len(rows)}  (loại bỏ: {len(rejected)}, xem rejected.csv)")
    short = {k: quota[k] - taken[k] for k in quota if taken[k] < quota[k]}
    if short:
        print(f"  [!] thiếu mẫu: {short} -> tăng oversample/limit trong plan.json rồi chạy lại bước tải.")


if __name__ == "__main__":
    main()
