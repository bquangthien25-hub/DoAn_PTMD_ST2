"""
evaluate.py - Tuần 3, Ngày 18-19: tính chỉ số đánh giá (Phần IV đề cương) và vẽ biểu đồ.

Chỉ số:
  - Nhị phân Benign vs Malicious: Accuracy, Precision, Recall, F1, FPR (+ ma trận nhầm lẫn)
    * Chế độ "triage" (mặc định): Suspicious/Malicious/Packed đều tính là cảnh báo (positive)
    * Chế độ "strict": chỉ Malicious là positive
  - FPR riêng trên nhóm 1 (hệ thống Windows) và nhóm 2 (phần mềm bên thứ 3)
  - Ma trận 4 lớp (Benign/Suspicious/Malicious/Packed) theo nhóm dữ liệu
  - JSON Validity Rate (lần đầu & sau tự sửa), Obfuscation Awareness Rate (nhóm 4),
    tỷ lệ ảo giác MITRE tự động (mã không tồn tại / không có bằng chứng), Family accuracy (nhóm 3, 5)
  - Hiệu năng: giây/mẫu, tokens/giây, VRAM/RAM

Dùng: python -m bench.evaluate --results results --out results/report
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,  # noqa: E402
                             precision_score, recall_score)

POS_TRIAGE = {"Suspicious", "Malicious", "Packed"}
LABELS4 = ["Benign", "Suspicious", "Malicious", "Packed"]


def _norm_family(s: str) -> str:
    s = (s or "").lower()
    s = re.sub(r"(stealer|rat|bot|keylogger|loader)$", "", re.sub(r"[^a-z0-9]", "", s))
    return {"loki": "loki", "lokibot": "loki", "lokipws": "loki", "redline": "redline", "cobaltstrike": "cobaltstrike",
            "qakbot": "qakbot", "qbot": "qakbot", "agenttesla": "agenttesla", "async": "async"}.get(s, s)


def binary_metrics(df: pd.DataFrame, positive: set[str]) -> dict:
    y = (df["label"] == "malicious").astype(int)
    p = df["verdict"].isin(positive).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    return {"TP": int(tp), "FP": int(fp), "TN": int(tn), "FN": int(fn),
            "accuracy": round(accuracy_score(y, p), 4), "precision": round(precision_score(y, p, zero_division=0), 4),
            "recall": round(recall_score(y, p, zero_division=0), 4), "f1": round(f1_score(y, p, zero_division=0), 4),
            "fpr": round(fp / (fp + tn), 4) if (fp + tn) else 0.0}


def fpr_on(df: pd.DataFrame, group: int, positive: set[str]) -> float:
    d = df[df["group"] == group]
    return round(d["verdict"].isin(positive).mean(), 4) if len(d) else float("nan")


def evaluate_model(name: str, df: pd.DataFrame, rdir: Path) -> dict:
    df = df.copy()
    df["group"] = df["group"].astype(int)
    m = {"model": name, "n": len(df)}
    m["triage"] = binary_metrics(df, POS_TRIAGE)
    m["strict"] = binary_metrics(df, {"Malicious"})
    m["fpr_group1_os"] = fpr_on(df, 1, POS_TRIAGE)
    m["fpr_group2_thirdparty"] = fpr_on(df, 2, POS_TRIAGE)
    m["recall_by_group"] = {int(g): round(d["verdict"].isin(POS_TRIAGE).mean(), 4)
                            for g, d in df[df["label"] == "malicious"].groupby("group")}
    llm = df[df["json_valid"].astype(str) != ""]
    m["json_validity_rate"] = round((llm["json_valid"].astype(str) == "True").mean(), 4)
    m["json_validity_first_try"] = round((llm["json_valid_first_try"].astype(str) == "True").mean(), 4)
    g4 = df[df["group"] == 4]
    # Nhận diện đúng điểm mù = gắn Packed/blind_spot HOẶC đã tự động unpack UPX thành công
    unp = g4["upx_unpacked"].astype(str) == "True" if "upx_unpacked" in g4 else False
    m["obfuscation_awareness_rate"] = round(
        ((g4["verdict"] == "Packed") | (g4["blind_spot"].astype(str) == "True") | unp).mean(), 4) if len(g4) else None
    m["upx_auto_unpacked"] = int(unp.sum()) if len(g4) and not isinstance(unp, bool) else 0
    fam = df[df["group"].isin([3, 5]) & (df["family_true"].fillna("") != "")]
    m["family_accuracy"] = round((fam["family_true"].map(_norm_family) == fam["malware_family"].fillna("").map(_norm_family)).mean(), 4) if len(fam) else None

    # Ảo giác MITRE tự động từ các tệp JSON chi tiết
    tot = inval = ungr = remap = 0
    for jf in rdir.glob("*.json"):
        r = json.loads(jf.read_text(encoding="utf-8"))
        v = r.get("validation") or {}
        tot += v.get("techniques_total", 0)
        inval += len(v.get("invalid_ids", []))
        ungr += len(v.get("ungrounded", []))
        remap += len(v.get("remapped_ids", []))
    m["mitre_techniques_total"] = tot
    m["mitre_invalid_id_rate"] = round(inval / tot, 4) if tot else 0.0
    # Mã lỗi thời (đã bị ATT&CK thu hồi, được ánh xạ sang mã mới) - báo riêng, không tính là ảo giác
    m["mitre_deprecated_id_rate"] = round(remap / tot, 4) if tot else 0.0
    m["mitre_hallucination_rate_auto"] = round(ungr / tot, 4) if tot else 0.0

    num = lambda c: pd.to_numeric(df[c], errors="coerce")  # noqa: E731
    m["perf"] = {"avg_time_per_sample_s": round(num("total_time_s").mean(), 2),
                 "median_time_per_sample_s": round(num("total_time_s").median(), 2),
                 "avg_static_time_s": round(num("static_time_s").mean(), 2),
                 "avg_tokens_per_s": round(num("tokens_per_s").mean(), 2),
                 "avg_prompt_tokens": round(num("prompt_tokens").mean(), 0),
                 "avg_output_tokens": round(num("output_tokens").mean(), 0),
                 "vram_mb": round(num("vram_mb").max(), 0), "ram_mb": round(num("ram_mb").max(), 0),
                 "gpu_offload_pct": round(num("gpu_offload_pct").max(), 1)}
    m["errors"] = int((df["verdict"] == "ERROR").sum())
    return m


def plot_confusion(df: pd.DataFrame, name: str, out: Path) -> None:
    df = df.copy()
    df["group"] = df["group"].astype(int)
    y = (df["label"] == "malicious").astype(int)
    p = df["verdict"].isin(POS_TRIAGE).astype(int)
    cm = confusion_matrix(y, p, labels=[0, 1])
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.6))
    ax = axes[0]
    ax.imshow(cm, cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, cm[i, j], ha="center", va="center", fontsize=14,
                    color="white" if cm[i, j] > cm.max() / 2 else "black")
    ax.set_xticks([0, 1], ["Dự đoán Benign", "Dự đoán cảnh báo"])
    ax.set_yticks([0, 1], ["Thực tế Benign", "Thực tế Malicious"])
    ax.set_title(f"{name}: nhị phân (triage)")
    # 4 lớp theo nhóm dữ liệu
    tab = pd.crosstab(df["group"], pd.Categorical(df["verdict"], categories=LABELS4 + ["ERROR"]), dropna=False)
    ax = axes[1]
    ax.imshow(tab.values, cmap="Oranges", aspect="auto")
    for i in range(tab.shape[0]):
        for j in range(tab.shape[1]):
            ax.text(j, i, tab.values[i, j], ha="center", va="center")
    ax.set_xticks(range(tab.shape[1]), tab.columns.tolist(), rotation=20)
    names = {1: "1.OS sạch", 2: "2.Phần mềm sạch", 3: "3.Unpacked", 4: "4.Packed", 5: "5.DLL độc"}
    ax.set_yticks(range(tab.shape[0]), [names.get(g, str(g)) for g in tab.index])
    ax.set_title("Phân loại 4 lớp theo nhóm dữ liệu")
    fig.tight_layout()
    fig.savefig(out, dpi=150)
    plt.close(fig)


def plot_compare(metrics: list[dict], out: Path) -> None:
    names = [m["model"] for m in metrics]
    keys = [("Accuracy", lambda m: m["triage"]["accuracy"]), ("Precision", lambda m: m["triage"]["precision"]),
            ("Recall", lambda m: m["triage"]["recall"]), ("F1", lambda m: m["triage"]["f1"]),
            ("FPR", lambda m: m["triage"]["fpr"]), ("JSON valid", lambda m: m["json_validity_rate"]),
            ("Ảo giác MITRE", lambda m: m["mitre_hallucination_rate_auto"])]
    fig, axes = plt.subplots(1, 2, figsize=(13, 4.6), gridspec_kw={"width_ratios": [3, 1.3]})
    ax = axes[0]
    w = 0.8 / max(1, len(names))
    for i, m in enumerate(metrics):
        ax.bar([k + i * w for k in range(len(keys))], [f(m) for _, f in keys], w, label=m["model"])
    ax.set_xticks([k + w * (len(names) - 1) / 2 for k in range(len(keys))], [k for k, _ in keys])
    ax.set_ylim(0, 1.05)
    ax.legend()
    ax.set_title("So sánh chất lượng giữa các mô hình")
    ax = axes[1]
    ax.bar(names, [m["perf"]["avg_time_per_sample_s"] for m in metrics], color="#888")
    ax.set_ylabel("giây / mẫu")
    ax.set_title("Thời gian xử lý trung bình")
    ax.tick_params(axis="x", rotation=15)
    fig.tight_layout()
    fig.savefig(out, dpi=150)
    plt.close(fig)


def evaluate_results(results: str | Path, out: str | Path, verbose: bool = False) -> list[dict]:
    """Đánh giá mọi results/*/summary.csv, ghi metrics.json, comparison.csv và biểu đồ vào out."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    allm = []
    for summ in sorted(Path(results).glob("*/summary.csv")):
        name = summ.parent.name
        df = pd.read_csv(summ, dtype=str, keep_default_na=False)
        if df.empty:
            continue
        m = evaluate_model(name, df, summ.parent)
        allm.append(m)
        plot_confusion(df, name, out / f"confusion_{name}.png")
        if verbose:
            print(json.dumps(m, ensure_ascii=False, indent=1))
    if not allm:
        return []
    (out / "metrics.json").write_text(json.dumps(allm, ensure_ascii=False, indent=1), encoding="utf-8")
    flat = [{"model": m["model"], **{f"triage_{k}": v for k, v in m["triage"].items()},
             "strict_f1": m["strict"]["f1"], "strict_fpr": m["strict"]["fpr"],
             "fpr_os": m["fpr_group1_os"], "fpr_thirdparty": m["fpr_group2_thirdparty"],
             "json_valid": m["json_validity_rate"], "json_valid_first": m["json_validity_first_try"],
             "obfuscation_awareness": m["obfuscation_awareness_rate"], "family_acc": m["family_accuracy"],
             "mitre_invalid_id": m["mitre_invalid_id_rate"], "mitre_deprecated_id": m["mitre_deprecated_id_rate"], "mitre_halluc_auto": m["mitre_hallucination_rate_auto"],
             **m["perf"]} for m in allm]
    pd.DataFrame(flat).to_csv(out / "comparison.csv", index=False)
    plot_compare(allm, out / "model_comparison.png")
    return allm


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="results")
    ap.add_argument("--out", default="results/report")
    a = ap.parse_args()
    if not evaluate_results(a.results, a.out, verbose=True):
        raise SystemExit("Không thấy results/*/summary.csv - hãy chạy bench.benchmark trước.")
    print(f"Đã ghi {a.out}/comparison.csv, metrics.json và biểu đồ PNG.")


if __name__ == "__main__":
    main()
