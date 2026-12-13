"""
mitre_crosscheck.py - Tuần 3, Ngày 20-21: kiểm tra chéo MITRE ATT&CK trên 30 mẫu ngẫu nhiên.

Bước 1 - tạo phiếu:   python -m bench.mitre_crosscheck make --results results --gt dataset/ground_truth.csv
   -> results/crosscheck_30.csv: mỗi dòng 1 mẫu độc hại, kèm mã MITRE do từng mô hình dự đoán và
      cột reference_techniques để TRỐNG.
Bước 2 - người phân tích tra ANY.RUN / MalwareBazaar (tab ATT&CK/Vendor Intel) theo SHA-256 và điền
      reference_techniques (cách nhau bằng dấu ;). Có thể ghi chú cột notes.
Bước 3 - chấm điểm:   python -m bench.mitre_crosscheck score --sheet results/crosscheck_30.csv
   -> MITRE Mapping Accuracy (precision theo tham chiếu), recall, tỷ lệ ảo giác (mã dự đoán không có
      trong tham chiếu và không có bằng chứng), so khớp cả mức kỹ thuật cha (T1055.012 ~ T1055).
"""
from __future__ import annotations

import argparse
import csv
import json
import random
from pathlib import Path


def make(a) -> None:
    gts = [g for g in csv.DictReader(open(a.gt, encoding="utf-8")) if g["label"] == "malicious"]
    random.Random(a.seed).shuffle(gts)
    pick = gts[: a.n]
    models = sorted(p.name for p in Path(a.results).iterdir() if (p / "summary.csv").exists())
    rows = []
    for g in pick:
        row = {"sha256": g["sha256"], "group": g["group"], "family_true": g["family"],
               "anyrun_url": f"https://app.any.run/submissions/#filehash:{g['sha256']}",
               "bazaar_url": f"https://bazaar.abuse.ch/sample/{g['sha256']}/"}
        for m in models:
            jf = Path(a.results) / m / f"{g['sha256']}.json"
            techs = []
            if jf.exists():
                r = json.loads(jf.read_text(encoding="utf-8"))
                techs = r.get("report_raw_techniques", [])
            row[f"pred_{m}"] = ";".join(techs)
        row["reference_techniques"] = ""
        row["notes"] = ""
        rows.append(row)
    out = Path(a.results) / "crosscheck_30.csv"
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"Đã tạo {out} ({len(rows)} mẫu). Điền cột reference_techniques rồi chạy lệnh score.")


def _match(t: str, ref: set[str]) -> bool:
    return t in ref or t.split(".")[0] in {r.split(".")[0] for r in ref}


def score(a) -> None:
    rows = list(csv.DictReader(open(a.sheet, encoding="utf-8")))
    rows = [r for r in rows if r["reference_techniques"].strip()]
    if not rows:
        raise SystemExit("Chưa có dòng nào được điền reference_techniques.")
    models = [k[5:] for k in rows[0] if k.startswith("pred_")]
    res = {}
    for m in models:
        tp = fp = fn = 0
        for r in rows:
            ref = {x.strip().upper() for x in r["reference_techniques"].split(";") if x.strip()}
            pred = {x.strip().upper() for x in r[f"pred_{m}"].split(";") if x.strip()}
            tp += sum(_match(p, ref) for p in pred)
            fp += sum(not _match(p, ref) for p in pred)
            fn += sum(not _match(x, pred) for x in ref)
        res[m] = {"samples": len(rows), "predicted": tp + fp,
                  "mitre_mapping_accuracy(precision)": round(tp / (tp + fp), 4) if tp + fp else 0,
                  "recall": round(tp / (tp + fn), 4) if tp + fn else 0,
                  "hallucination_rate": round(fp / (tp + fp), 4) if tp + fp else 0}
    print(json.dumps(res, ensure_ascii=False, indent=1))
    Path(a.sheet).with_suffix(".score.json").write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("make")
    p.add_argument("--results", default="results")
    p.add_argument("--gt", default="dataset/ground_truth.csv")
    p.add_argument("--n", type=int, default=30)
    p.add_argument("--seed", type=int, default=2026)
    p.set_defaults(fn=make)
    p = sp.add_parser("score")
    p.add_argument("--sheet", default="results/crosscheck_30.csv")
    p.set_defaults(fn=score)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
