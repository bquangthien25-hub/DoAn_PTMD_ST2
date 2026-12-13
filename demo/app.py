"""
demo/app.py - Giao diện Web của AI Agent (FastAPI + HTML).

Khởi động:
    Windows : bấm đúp run_web.bat           (mở http://127.0.0.1:8000)
    REMnux  : bash run_web.sh               (mở http://<IP-REMnux>:8000 từ trình duyệt Host)
    hoặc    : python -m uvicorn demo.app:app --host 127.0.0.1 --port 8000

Các trang:
    /           Phân tích tệp: tải lên .exe/.dll, chọn mô hình, xem verdict, entropy, API, MITRE, IOC
    /history    Lịch sử các lần phân tích (lưu ở webdata/history)
    /benchmark  Chạy benchmark nền trên ground_truth.csv, xem chỉ số và biểu đồ; tạo nhanh bộ tệp sạch
    /settings   Địa chỉ Ollama, mô hình mặc định, trạng thái kết nối, tải mô hình

Tệp tải lên được lưu tạm với tên SHA-256 (chỉ đọc), chỉ được ĐỌC để phân tích tĩnh, xóa ngay sau đó.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import os
import platform
import random
import shutil
import stat
import sys
import tempfile
import threading
from pathlib import Path
from urllib.parse import quote

import requests
from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src import config  # noqa: E402
from src.agent import TriageAgent, guardrail  # noqa: E402
from src.static_tools import build_llm_view, extract_features  # noqa: E402

MAX_UPLOAD = 50 * 1024 * 1024
ON_WINDOWS = platform.system() == "Windows"
DATA = config.ROOT / "webdata"
HISTORY = DATA / "history"
BENCH = DATA / "bench"
for d in (HISTORY, BENCH):
    d.mkdir(parents=True, exist_ok=True)
SETTINGS_FILE = DATA / "settings.json"
UPLOAD_DIR = Path(tempfile.gettempdir()) / "pe_triage_uploads"
UPLOAD_DIR.mkdir(exist_ok=True)

app = FastAPI(title="AI Agent SLM - Phân tích tĩnh PE")
app.mount("/data", StaticFiles(directory=str(DATA)), name="data")
templates = Jinja2Templates(directory=str(Path(__file__).with_name("templates")))


# --------------------------------------------------------------------------- #
# Cài đặt
# --------------------------------------------------------------------------- #

def load_settings() -> dict:
    s = {"ollama_url": config.OLLAMA_URL, "model": config.OLLAMA_MODEL, "guardrail": "constrain",
         "use_floss": not ON_WINDOWS}
    if SETTINGS_FILE.exists():
        try:
            s.update(json.loads(SETTINGS_FILE.read_text(encoding="utf-8")))
        except json.JSONDecodeError:
            pass
        return s
    # Lần chạy đầu: nếu mô hình mặc định chưa được tải, chọn mô hình đã có (ưu tiên theo đề cương)
    for url in dict.fromkeys([s["ollama_url"], "http://127.0.0.1:11434"]):
        try:
            names = [m["name"] for m in requests.get(f"{url}/api/tags", timeout=3).json().get("models", [])]
        except (requests.RequestException, ValueError):
            continue
        s["ollama_url"] = url
        if s["model"] not in names and names:
            pref = [n for m in config.MODELS.values() for n in names if n == m or n.split(":")[0] == m.split(":")[0]]
            s["model"] = pref[0] if pref else names[0]
        break
    save_settings(s)
    return s


def save_settings(s: dict) -> None:
    SETTINGS_FILE.write_text(json.dumps(s, ensure_ascii=False, indent=1), encoding="utf-8")


def ollama_status(url: str | None = None) -> dict:
    url = (url or load_settings()["ollama_url"]).rstrip("/")
    try:
        tags = requests.get(f"{url}/api/tags", timeout=3).json().get("models", [])
        ps = requests.get(f"{url}/api/ps", timeout=3).json().get("models", [])
        return {"ok": True, "url": url, "models": [m["name"] for m in tags], "loaded": ps}
    except (requests.RequestException, ValueError):
        return {"ok": False, "url": url, "models": [], "loaded": []}


def model_choices(installed: list[str] | None = None) -> list[str]:
    s = load_settings()
    installed = installed if installed is not None else ollama_status()["models"]
    return list(dict.fromkeys([s["model"], *installed, *config.MODELS.values()]))


def ctx(request: Request, page: str, **kw) -> dict:
    return {"page": page, "on_windows": ON_WINDOWS, "settings": load_settings(), **kw}


# --------------------------------------------------------------------------- #
# Tác vụ nền (benchmark, tải mô hình) – mỗi lúc chỉ chạy 1 tác vụ
# --------------------------------------------------------------------------- #

JOB: dict = {}
_LOCK = threading.Lock()


def _new_job(desc: str) -> dict | None:
    with _LOCK:
        if JOB.get("status") == "running":
            return None
        JOB.clear()
        JOB.update({"status": "running", "desc": desc, "done": 0, "total": 0, "log": [], "stop": False})
        return JOB


def _log(line: str) -> None:
    JOB.setdefault("log", []).append(line)
    del JOB["log"][:-300]


def _bench_worker(run_dir: Path, gts: list[dict], samples: str, models: list[str], opts: dict) -> None:
    from bench.benchmark import run_benchmark
    from bench.evaluate import evaluate_results
    try:
        JOB["total"] = len(gts) * len(models)

        def prog(p):
            JOB["done"] = p["done"]
            _log(p["line"])

        run_benchmark(gts, samples, run_dir / "results", models, url=opts["url"], react=opts["react"],
                      guardrail=opts["guardrail"], use_floss=opts["use_floss"], rerun=opts["rerun"],
                      progress=prog, should_stop=lambda: JOB.get("stop"))
        _log("Đang tính chỉ số và vẽ biểu đồ…")
        m = evaluate_results(run_dir / "results", run_dir / "report")
        _log(f"Xong: {len(m)} mô hình được đánh giá.")
        JOB["status"] = "stopped" if JOB.get("stop") else "done"
    except Exception as e:  # noqa: BLE001
        _log(f"LỖI: {e}")
        JOB["status"] = "error"


def _pull_worker(url: str, model: str) -> None:
    try:
        with requests.post(f"{url}/api/pull", json={"model": model, "stream": True}, stream=True, timeout=3600) as r:
            for line in r.iter_lines():
                if JOB.get("stop"):
                    break
                if not line:
                    continue
                j = json.loads(line)
                if j.get("error"):
                    raise RuntimeError(j["error"])
                if j.get("total"):
                    JOB["total"], JOB["done"] = j["total"], j.get("completed", 0)
                msg = j.get("status", "")
                if j.get("total"):
                    msg += f" {100 * j.get('completed', 0) // j['total']}%"
                if JOB["log"] and JOB["log"][-1].split(" ")[0] == msg.split(" ")[0]:
                    JOB["log"][-1] = msg
                else:
                    _log(msg)
        JOB["status"] = "done"
    except Exception as e:  # noqa: BLE001
        _log(f"LỖI: {e}")
        JOB["status"] = "error"


# --------------------------------------------------------------------------- #
# Lịch sử
# --------------------------------------------------------------------------- #

def save_history(res: dict) -> str:
    hid = dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "_" + (res.get("sha256") or "x")[:12]
    res["_saved_at"] = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    (HISTORY / f"{hid}.json").write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    return hid


def list_history() -> list[dict]:
    items = []
    for p in sorted(HISTORY.glob("*.json"), reverse=True):
        try:
            r = json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        rep = r.get("report") or {}
        items.append({"id": p.stem, "time": r.get("_saved_at", ""), "file": r.get("file", ""),
                      "sha256": r.get("sha256") or "", "model": r.get("model", "–") if r.get("llm_called") else "–",
                      "verdict": rep.get("verdict"), "confidence": rep.get("confidence"),
                      "time_s": r.get("total_time_s", r.get("static_time_s", ""))})
    return items


def _hist_path(hid: str) -> Path | None:
    p = (HISTORY / f"{hid}.json").resolve()
    return p if p.parent == HISTORY.resolve() and p.exists() else None


# --------------------------------------------------------------------------- #
# Phân tích
# --------------------------------------------------------------------------- #

def _store_upload(data: bytes) -> Path:
    p = UPLOAD_DIR / f"{hashlib.sha256(data).hexdigest()}.bin"
    if p.exists():
        os.chmod(p, stat.S_IWUSR | stat.S_IRUSR)
    p.write_bytes(data)
    os.chmod(p, stat.S_IRUSR)  # chỉ đọc, không thực thi
    return p


def _remove(p: Path) -> None:
    try:
        os.chmod(p, stat.S_IWUSR | stat.S_IRUSR)
        p.unlink(missing_ok=True)
    except OSError:
        pass


def run_analysis(p: Path, filename: str, model: str, use_llm: bool, react: bool) -> dict:
    s = load_settings()
    if use_llm:
        res = TriageAgent(model=model, base_url=s["ollama_url"], react=react, use_floss=s["use_floss"],
                          guardrail_mode=s["guardrail"]).analyze(p)
    else:
        feats = extract_features(p, use_floss=s["use_floss"])
        res = {"sha256": feats.get("sha256"), "guardrail": guardrail(feats), "features": build_llm_view(feats),
               "report": None, "llm_called": False}
    res["file"] = filename
    return res


def result_ctx(res: dict) -> dict:
    f = res.get("features") or {}
    return {"result": res, "sections": f.get("sections", []), "entropy_threshold": config.ENTROPY_PACKED}


@app.get("/", response_class=HTMLResponse)
def page_analyze(request: Request):
    return templates.TemplateResponse(request, "analyze.html", ctx(request, "analyze", models=model_choices(),
                                                                   result=None, error=None))


@app.post("/analyze", response_class=HTMLResponse)
async def analyze(request: Request, file: UploadFile = File(...), model: str = Form(""),
                  use_llm: bool = Form(False), react: bool = Form(False)):
    data = await file.read(MAX_UPLOAD + 1)
    c = ctx(request, "analyze", models=model_choices(), result=None, error=None)
    if len(data) > MAX_UPLOAD:
        c["error"] = "Tệp vượt quá 50 MB."
    elif data[:2] != b"MZ":
        c["error"] = "Không phải tệp PE (thiếu chữ ký MZ)."
    if c["error"]:
        return templates.TemplateResponse(request, "analyze.html", c)
    p = _store_upload(data)
    try:
        res = run_analysis(p, file.filename or p.name, model or load_settings()["model"], use_llm, react)
        save_history(res)
        c.update(result_ctx(res))
        if res.get("error") and not res.get("features"):
            c["error"] = res["error"]
    except Exception as e:  # noqa: BLE001
        c["error"] = f"Lỗi phân tích: {e}"
    finally:
        _remove(p)
    return templates.TemplateResponse(request, "analyze.html", c)


@app.post("/api/analyze")
async def api_analyze(file: UploadFile = File(...), model: str = Form(""), react: bool = Form(False),
                      use_llm: bool = Form(True)):
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD or data[:2] != b"MZ":
        return JSONResponse({"error": "tệp không hợp lệ"}, status_code=400)
    p = _store_upload(data)
    try:
        res = run_analysis(p, file.filename or p.name, model or load_settings()["model"], use_llm, react)
        save_history(res)
        return res
    finally:
        _remove(p)


# --------------------------------------------------------------------------- #
# Lịch sử
# --------------------------------------------------------------------------- #

@app.get("/history", response_class=HTMLResponse)
def page_history(request: Request):
    return templates.TemplateResponse(request, "history.html", ctx(request, "history", items=list_history(), result=None))


@app.get("/history/{hid}", response_class=HTMLResponse)
def page_history_item(request: Request, hid: str):
    p = _hist_path(hid)
    if not p:
        return RedirectResponse("/history", status_code=303)
    res = json.loads(p.read_text(encoding="utf-8"))
    return templates.TemplateResponse(request, "history.html", ctx(request, "history", hid=hid, **result_ctx(res)))


@app.get("/history/{hid}/json")
def history_json(hid: str):
    p = _hist_path(hid)
    return FileResponse(p, filename=f"{hid}.json") if p else JSONResponse({"error": "not found"}, 404)


@app.post("/history/{hid}/delete")
def history_delete(hid: str):
    p = _hist_path(hid)
    if p:
        p.unlink()
    return RedirectResponse("/history", status_code=303)


# --------------------------------------------------------------------------- #
# Benchmark
# --------------------------------------------------------------------------- #

def _bench_defaults() -> dict:
    quick = BENCH / "quickset"
    has_full = (config.ROOT / "dataset" / "ground_truth.csv").exists()
    if not has_full and (quick / "ground_truth.csv").exists():
        gt, samples = quick / "ground_truth.csv", quick / "samples"
    else:
        gt, samples = config.ROOT / "dataset" / "ground_truth.csv", config.ROOT / "dataset" / "samples"
    src = r"C:\Windows\System32" if ON_WINDOWS else str(config.ROOT / "benign_files")
    return {"gt": str(gt), "samples": str(samples), "quick_src": src}


def _runs() -> list[dict]:
    out = []
    for d in sorted([p for p in BENCH.iterdir() if p.is_dir() and p.name != "quickset"], reverse=True)[:5]:
        mf = d / "report" / "metrics.json"
        meta = json.loads((d / "run.json").read_text(encoding="utf-8")) if (d / "run.json").exists() else {}
        out.append({"id": d.name, "desc": meta.get("desc", ""),
                    "metrics": json.loads(mf.read_text(encoding="utf-8")) if mf.exists() else None,
                    "images": sorted(p.name for p in (d / "report").glob("*.png")) if (d / "report").exists() else []})
    return out


@app.get("/benchmark", response_class=HTMLResponse)
def page_benchmark(request: Request, quick_msg: str = "", error: str = ""):
    st = ollama_status()
    return templates.TemplateResponse(request, "benchmark.html", ctx(
        request, "benchmark", models=model_choices(st["models"]), installed=st["models"], defaults=_bench_defaults(),
        job=JOB if JOB.get("desc", "").startswith("Benchmark") else None, runs=_runs(),
        quick_msg=quick_msg, error=error))


@app.post("/benchmark/start")
def bench_start(gt: str = Form(...), samples: str = Form(...), models: list[str] = Form([]), limit: int = Form(0),
                guardrail: str = Form("constrain"), react: bool = Form(False), rerun: bool = Form(False)):
    from bench.benchmark import select_samples
    if not models:
        return RedirectResponse("/benchmark?error=" + quote("Chọn ít nhất 1 mô hình"), status_code=303)
    if not Path(gt).exists():
        return RedirectResponse("/benchmark?error=" + quote(f"Không thấy tệp {gt}"), status_code=303)
    gts = select_samples(list(csv.DictReader(open(gt, encoding="utf-8-sig"))), limit)
    desc = f"Benchmark {len(gts)} mẫu × {len(models)} mô hình"
    if _new_job(desc) is None:
        return RedirectResponse("/benchmark?error=" + quote("Đang có tác vụ khác chạy"), status_code=303)
    run_dir = BENCH / dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    run_dir.mkdir(parents=True, exist_ok=True)
    s = load_settings()
    (run_dir / "run.json").write_text(json.dumps({"desc": desc, "gt": gt, "models": models, "guardrail": guardrail,
                                                  "react": react}, ensure_ascii=False), encoding="utf-8")
    opts = {"url": s["ollama_url"], "react": react, "guardrail": guardrail, "use_floss": s["use_floss"], "rerun": rerun}
    threading.Thread(target=_bench_worker, args=(run_dir, gts, samples, models, opts), daemon=True).start()
    return RedirectResponse("/benchmark", status_code=303)


@app.post("/benchmark/stop")
def bench_stop():
    JOB["stop"] = True
    return RedirectResponse("/benchmark", status_code=303)


@app.post("/benchmark/quickset")
def bench_quickset(src: str = Form(...), n: int = Form(20)):
    """Tạo bộ thử chỉ gồm tệp sạch (nhóm 1) từ một thư mục, phục vụ đo FPR và tốc độ."""
    srcp = Path(src)
    if not srcp.is_dir():
        return RedirectResponse("/benchmark?quick_msg=" + quote(f"Không thấy thư mục {src}"), status_code=303)
    files = []
    for p in srcp.iterdir():
        try:
            if p.suffix.lower() in (".exe", ".dll") and p.is_file() and 20 * 1024 < p.stat().st_size < 30 * 1024 * 1024:
                files.append(p)
        except OSError:
            continue
    random.Random(2026).shuffle(files)
    n = max(2, min(n, 200))
    exes = [p for p in files if p.suffix.lower() == ".exe"][: (n * 3 + 4) // 5]
    dlls = [p for p in files if p.suffix.lower() == ".dll"][: n - len(exes)]
    q = BENCH / "quickset"
    shutil.rmtree(q, ignore_errors=True)
    (q / "samples").mkdir(parents=True)
    rows = []
    for p in exes + dlls:
        try:
            data = p.read_bytes()
        except OSError:
            continue
        if data[:2] != b"MZ":
            continue
        h = hashlib.sha256(data).hexdigest()
        ext = p.suffix.lower().lstrip(".")
        (q / "samples" / f"{h}.{ext}").write_bytes(data)
        rows.append({"sha256": h, "file_name": f"{h}.{ext}", "file_ext": ext, "label": "benign", "group": 1,
                     "group_name": "benign_quick", "family": "", "packed_expected": 0, "source": str(p),
                     "original_name": p.name, "tags": "", "signer": ""})
    if not rows:
        return RedirectResponse("/benchmark?quick_msg=" + quote("Không tìm thấy tệp .exe/.dll phù hợp"), status_code=303)
    with (q / "ground_truth.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    n_exe = sum(r["file_ext"] == "exe" for r in rows)
    msg = (f"Đã tạo bộ thử {len(rows)} tệp sạch ({n_exe} exe / {len(rows) - n_exe} dll). "
           "Ô đường dẫn phía trên đã được điền sẵn, chọn mô hình rồi bấm Bắt đầu.")
    return RedirectResponse("/benchmark?quick_msg=" + quote(msg), status_code=303)


@app.get("/api/job")
def api_job():
    return {k: v for k, v in JOB.items() if k != "stop"} or {"status": "idle", "done": 0, "total": 0, "log": []}


# --------------------------------------------------------------------------- #
# Cài đặt
# --------------------------------------------------------------------------- #

@app.get("/settings", response_class=HTMLResponse)
def page_settings(request: Request, saved: int = 0):
    st = ollama_status()
    tools = {t: bool(shutil.which(t)) for t in ("upx", "floss")}
    try:
        import yara  # noqa: F401
        tools["yara-python"] = True
    except ImportError:
        tools["yara-python"] = False
    return templates.TemplateResponse(request, "settings.html", ctx(
        request, "settings", status=st, models=model_choices(st["models"]), tools=tools, saved=saved,
        job=JOB if JOB.get("desc", "").startswith("Tải") else None))


@app.post("/settings")
def settings_save(ollama_url: str = Form(...), model: str = Form(...), guardrail: str = Form("constrain"),
                  use_floss: bool = Form(False)):
    s = load_settings()
    s.update({"ollama_url": ollama_url.strip().rstrip("/"), "model": model, "guardrail": guardrail,
              "use_floss": use_floss})
    save_settings(s)
    return RedirectResponse("/settings?saved=1", status_code=303)


@app.post("/settings/pull")
def settings_pull(model: str = Form(...)):
    if _new_job(f"Tải mô hình {model}") is not None:
        threading.Thread(target=_pull_worker, args=(load_settings()["ollama_url"], model), daemon=True).start()
    return RedirectResponse("/settings", status_code=303)


@app.get("/api/status")
def api_status():
    st = ollama_status()
    st.pop("loaded", None)
    return st
