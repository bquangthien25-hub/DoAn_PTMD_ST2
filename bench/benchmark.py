"""
benchmark.py - Tuần 3, Ngày 15-17: chạy Agent tự động trên toàn bộ bộ dữ liệu cho từng mô hình.

Kết quả: results/<model_key>/<sha256>.json  +  results/<model_key>/summary.csv
Hỗ trợ chạy tiếp (resume): bỏ qua mẫu đã có kết quả hợp lệ.

Dùng:
    python -m bench.benchmark --gt dataset/ground_truth.csv --samples dataset/samples
    python -m bench.benchmark --models qwen2.5-7b --limit 10          # thử nhanh 10 mẫu
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src import config  # noqa: E402
from src.agent import TriageAgent  # noqa: E402

SUMMARY_FIELDS = ["sha256", "file_name", "group", "label", "family_true", "verdict", "llm_verdict",
                  "malware_family", "confidence", "blind_spot", "guardrail", "upx_unpacked", "json_valid", "json_valid_first_try",
                  "n_techniques", "n_raw_techniques", "invalid_ids", "remapped_ids", "ungrounded", "static_time_s", "total_time_s",
                  "prompt_tokens", "output_tokens", "tokens_per_s", "vram_mb", "ram_mb", "gpu_offload_pct", "error"]


def row_from_result(gt: dict, r: dict) -> dict:
    rep = r.get("report") or {}
    lm = r.get("llm_metrics") or {}
    mem = r.get("memory") or {}
    val = r.get("validation") or {}
    return {
        "sha256": gt["sha256"], "file_name": gt["file_name"], "group": gt["group"], "label": gt["label"],
        "family_true": gt.get("family", ""), "verdict": rep.get("verdict", "ERROR"),
        "llm_verdict": r.get("llm_verdict", ""), "malware_family": rep.get("malware_family") or "",
        "confidence": rep.get("confidence", ""), "blind_spot": rep.get("static_analysis_blind_spot", ""),
        "guardrail": (r.get("guardrail") or {}).get("triggered", ""),
        "upx_unpacked": (r.get("guardrail") or {}).get("unpacked_with_upx", False),
        "json_valid": r.get("json_valid", False), "json_valid_first_try": r.get("json_valid_first_try", False),
        "n_techniques": len(rep.get("mitre_techniques", [])), "n_raw_techniques": len(r.get("report_raw_techniques", [])),
        "invalid_ids": ";".join(val.get("invalid_ids", [])),
        "remapped_ids": ";".join(val.get("remapped_ids", [])), "ungrounded": ";".join(val.get("ungrounded", [])),
        "static_time_s": r.get("static_time_s", ""), "total_time_s": r.get("total_time_s", ""),
        "prompt_tokens": lm.get("prompt_tokens", ""), "output_tokens": lm.get("output_tokens", ""),
        "tokens_per_s": lm.get("tokens_per_s", ""), "vram_mb": mem.get("vram_mb", ""), "ram_mb": mem.get("ram_mb", ""),
        "gpu_offload_pct": mem.get("gpu_offload_pct", ""), "error": (r.get("error") or "")[:200],
    }


def select_samples(gts: list[dict], limit: int) -> list[dict]:
    """Lấy mẫu đều giữa các nhóm khi thử nhanh."""
    if not limit or limit >= len(gts):
        return gts
    gts = sorted(gts, key=lambda g: (int(g["group"]), g["sha256"]))
    step = max(1, len(gts) // limit)
    return gts[::step][:limit]


def run_benchmark(gts: list[dict], samples: str | Path, results: str | Path, models: list[str],
                  url: str = config.OLLAMA_URL, react: bool = False, guardrail: str = "constrain",
                  use_floss: bool = True, rerun: bool = False, progress=None, should_stop=None) -> list[Path]:
    """Chạy Agent trên danh sách mẫu cho từng mô hình. progress(dict) được gọi sau mỗi mẫu."""
    out_dirs = []
    total = len(gts) * len(models)
    done = 0
    for mkey in models:
        model = config.MODELS.get(mkey, mkey)
        odir = Path(results) / mkey.replace(":", "_").replace("/", "_")
        odir.mkdir(parents=True, exist_ok=True)
        out_dirs.append(odir)
        agent = TriageAgent(model=model, base_url=url, react=react, use_floss=use_floss, guardrail_mode=guardrail)
        if model not in agent.llm.available_models() and "mock" not in model:
            print(f"[!] Ollama chưa có mô hình {model} (ollama pull {model}) - vẫn thử chạy")
        print(f"===== Mô hình: {model}  ({len(gts)} mẫu) =====")
        rows = []
        t_model = time.perf_counter()
        for i, gt in enumerate(gts, 1):
            if should_stop and should_stop():
                break
            jf = odir / f"{gt['sha256']}.json"
            r = None
            if jf.exists() and not rerun:
                r = json.loads(jf.read_text(encoding="utf-8"))
                if r.get("error"):
                    r = None
            if r is None:
                r = agent.analyze(Path(samples) / gt["file_name"])
                jf.write_text(json.dumps(r, ensure_ascii=False, indent=1), encoding="utf-8")
            row = row_from_result(gt, r)
            rows.append(row)
            done += 1
            line = (f"[{i:3}/{len(gts)}] {model} g{gt['group']} {gt['label']:9} -> {row['verdict']:10} "
                    f"{row['total_time_s']}s {row['tokens_per_s']} tok/s {row['error'][:60]}")
            print(line)
            if progress:
                progress({"done": done, "total": total, "model": model, "line": line})
        with (odir / "summary.csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=SUMMARY_FIELDS)
            w.writeheader()
            w.writerows(rows)
        print(f"Hoàn tất {model} trong {time.perf_counter() - t_model:.0f}s -> {odir/'summary.csv'}")
    return out_dirs


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--gt", default="dataset/ground_truth.csv")
    ap.add_argument("--samples", default="dataset/samples")
    ap.add_argument("--results", default="results")
    ap.add_argument("--models", nargs="*", default=list(config.MODELS),
                    help=f"khóa mô hình trong config.MODELS: {list(config.MODELS)} hoặc tên tag Ollama")
    ap.add_argument("--url", default=config.OLLAMA_URL)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--react", action="store_true")
    ap.add_argument("--guardrail", choices=["constrain", "skip", "off"], default="constrain")
    ap.add_argument("--no-floss", action="store_true", help="tắt FLOSS để tăng tốc")
    ap.add_argument("--rerun", action="store_true", help="chạy lại cả mẫu đã có kết quả")
    a = ap.parse_args()
    gts = select_samples(list(csv.DictReader(open(a.gt, encoding="utf-8"))), a.limit)
    run_benchmark(gts, a.samples, a.results, a.models, a.url, a.react, a.guardrail, not a.no_floss, a.rerun)


if __name__ == "__main__":
    main()
