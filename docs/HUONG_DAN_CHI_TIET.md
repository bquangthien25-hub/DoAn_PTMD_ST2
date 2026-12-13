# Hướng dẫn chi tiết triển khai và sử dụng

Tài liệu này hướng dẫn từng bước dựng môi trường, xây dựng bộ dữ liệu, chạy Agent, chạy benchmark
và sử dụng giao diện Web. Các bước bám theo kế hoạch 4 tuần trong đề cương.

---

## Mục lục
1. [Yêu cầu hệ thống](#1-yêu-cầu-hệ-thống)
2. [Dựng hạ tầng Hybrid (Windows Host + REMnux)](#2-dựng-hạ-tầng-hybrid)
3. [Cài đặt mã nguồn](#3-cài-đặt-mã-nguồn)
4. [Xây dựng bộ dữ liệu 200 mẫu](#4-xây-dựng-bộ-dữ-liệu-200-mẫu)
5. [Sử dụng giao diện Web](#5-sử-dụng-giao-diện-web)
6. [Sử dụng dòng lệnh (CLI)](#6-sử-dụng-dòng-lệnh-cli)
7. [Chạy benchmark và đánh giá](#7-chạy-benchmark-và-đánh-giá)
8. [Kiểm tra chéo MITRE ATT&CK](#8-kiểm-tra-chéo-mitre-attck)
9. [Giải thích kết quả báo cáo Triage](#9-giải-thích-kết-quả-báo-cáo-triage)
10. [Tùy chỉnh](#10-tùy-chỉnh)
11. [Xử lý sự cố](#11-xử-lý-sự-cố)
12. [Quy tắc an toàn](#12-quy-tắc-an-toàn)

---

## 1. Yêu cầu hệ thống

| Thành phần | Tối thiểu | Khuyến nghị |
|---|---|---|
| Windows Host | Windows 10/11, 16 GB RAM | 32 GB RAM |
| GPU | Không bắt buộc (chạy CPU) | NVIDIA ≥ 4 GB VRAM (3B chạy hết trên GPU; 7B/8B chia tải GPU + RAM) |
| Ollama | ≥ 0.5 (hỗ trợ structured outputs) | bản mới nhất |
| Hypervisor | VMware Workstation (mạng Host-Only VMnet1) | |
| Máy ảo phân tích | REMnux (Ubuntu), 2 vCPU, 4 GB RAM, 40 GB đĩa | 4 vCPU, 8 GB RAM |
| Python | 3.10+ | 3.11–3.14 |

Dung lượng mô hình (Q4_K_M): `qwen2.5:3b-instruct` ≈ 1.9 GB · `qwen2.5:7b-instruct` ≈ 4.7 GB ·
`llama3.1:8b-instruct` ≈ 4.9 GB.

---

## 2. Dựng hạ tầng Hybrid

### 2.1. Mạng Host-Only
1. VMware → *Edit → Virtual Network Editor* → kiểm tra **VMnet1 (Host-only)**, ghi lại dải mạng
   (ví dụ `192.168.56.0/24`). Tắt DHCP nếu muốn đặt IP tĩnh.
2. Card mạng của REMnux: chọn **Host-only (VMnet1)**. Thêm một card **NAT** nhưng để *Disconnected*;
   chỉ bật khi cần tải mẫu/cài thư viện.
3. Trên Windows chạy `ipconfig`, tìm *VMware Network Adapter VMnet1* → đây là **IP Host-Only**
   (ví dụ `192.168.56.1`).
4. Chụp **snapshot** REMnux sạch trước khi làm việc với mẫu.

### 2.2. Cấu hình Ollama trên Windows Host
Mở PowerShell **Run as Administrator** trong thư mục dự án:
```powershell
powershell -ExecutionPolicy Bypass -File setup\windows_ollama_setup.ps1 `
    -HostOnlyIP 192.168.56.1 -HostOnlySubnet 192.168.56.0/24
```
Script sẽ:
- Đặt biến môi trường hệ thống: `OLLAMA_HOST=<IP Host-Only>:11434`, `OLLAMA_FLASH_ATTENTION=1`,
  `OLLAMA_KV_CACHE_TYPE=q8_0`, `OLLAMA_KEEP_ALIVE=30m`, `OLLAMA_NUM_PARALLEL=1`, `OLLAMA_MAX_LOADED_MODELS=1`.
- Tạo luật Windows Firewall cho cổng 11434, **chỉ** chấp nhận kết nối từ dải Host-Only.
- Tải 3 mô hình của đề cương (bỏ qua bằng `-SkipPull`).
- In thông số CPU/RAM/GPU để đưa vào mục 3.1 của báo cáo.

Sau đó **thoát hẳn Ollama** (biểu tượng khay hệ thống → Quit) rồi mở lại.

> Chỉ muốn chạy thử trên một máy Windows (không có REMnux)? Bỏ qua bước này, Ollama mặc định lắng nghe
> `127.0.0.1:11434` và giao diện Web tự nhận địa chỉ đó.

### 2.3. Kiểm tra từ REMnux
```bash
curl http://192.168.56.1:11434/api/tags
```
Kết quả trả về JSON danh sách mô hình là thông suốt.

---

## 3. Cài đặt mã nguồn

### 3.1. Trên REMnux
```bash
git clone https://github.com/bquangthien25-hub/DoAn_PTMD_ST2.git
cd DoAn_PTMD_ST2
bash setup/remnux_setup.sh 192.168.56.1
```
Script tạo môi trường ảo `.venv`, cài `requirements.txt`, sinh tệp `.env` từ `.env.example`,
kiểm tra các công cụ có sẵn của REMnux (`upx`, `floss`, `yara`, `capa`) và kiểm tra cách ly mạng.

### 3.2. Trên Windows (chỉ để demo với tệp sạch)
Bấm đúp `run_web.bat`. Lần đầu script tự tạo `.venv` và cài thư viện (cần Python 3.10+ từ python.org).

### 3.3. Tệp cấu hình `.env`
| Biến | Ý nghĩa | Mặc định |
|---|---|---|
| `OLLAMA_URL` | Địa chỉ Ollama | `http://192.168.56.1:11434` |
| `OLLAMA_MODEL` | Mô hình mặc định | `qwen2.5:7b-instruct-q4_K_M` |
| `OLLAMA_TIMEOUT` | Thời gian chờ mỗi lần gọi (giây) | 300 |
| `OLLAMA_NUM_CTX` | Cửa sổ ngữ cảnh | 8192 |
| `MB_AUTH_KEY` | Khóa API MalwareBazaar | (trống) |
| `ENTROPY_PACKED` | Ngưỡng entropy của Guardrail | 7.2 |
| `LOW_IMPORT_COUNT` | Ngưỡng "ít import" của Guardrail | 10 |

---

## 4. Xây dựng bộ dữ liệu 200 mẫu

Cấu trúc phân tầng (Phần II đề cương):

| Nhóm | Số lượng | exe / dll | Nguồn |
|---|---|---|---|
| 1. Tệp hệ thống Windows (Benign) | 50 | 30 / 20 | System32, SysWOW64 |
| 2. Phần mềm bên thứ 3 (Benign) | 50 | 30 / 20 | 7-Zip, PuTTY, Notepad++, WinSCP, VLC |
| 3. Mã độc tường minh | 50 | 35 / 15 | MalwareBazaar: RedLine, AgentTesla, AsyncRAT, Loki |
| 4. Mã độc đóng gói/làm rối | 30 | 20 / 10 | tag upx, pyinstaller, themida, vmprotect |
| 5. Mã độc DLL chuyên biệt | 20 | 0 / 20 | CobaltStrike, QakBot, side-loading |

### 4.1. Gom 100 mẫu sạch (Windows Host)
1. Tải bản portable/cài đặt của 7-Zip, PuTTY, Notepad++, WinSCP, VLC **từ trang chủ**, giải nén/cài vào
   một thư mục, ví dụ `D:\benign_src`.
2. Chạy:
   ```powershell
   powershell -ExecutionPolicy Bypass -File setup\collect_benign.ps1 -ThirdPartyDir D:\benign_src -OutDir D:\PTMD\benign_bundle
   ```
   Script ưu tiên các LOLBins (rundll32, certutil, mshta, regsvr32…), chỉ lấy tệp có chữ ký hợp lệ
   (`Get-AuthenticodeSignature`), đặt tên theo SHA-256 và tạo `benign_manifest.csv` + `benign_bundle.zip`.
3. Chép `benign_bundle.zip` sang REMnux (thư mục chia sẻ hoặc `scp`), giải nén vào `~/benign_bundle`.

### 4.2. Tải 100 mẫu độc hại (REMnux)
1. Đăng ký khóa API miễn phí tại <https://auth.abuse.ch/>, điền `MB_AUTH_KEY` trong `.env`.
2. **Tạm bật card NAT**, rồi:
   ```bash
   python -m dataset.download_malwarebazaar --dry-run   # xem trước danh sách ứng viên
   python -m dataset.download_malwarebazaar             # tải zip (mật khẩu "infected"), KHÔNG giải nén
   ```
   Kết quả: `dataset/raw_zips/group{3,4,5}/<sha256>.zip` và `malicious_candidates.jsonl`.
   Hệ số tải dư (`oversample`) trong `dataset/plan.json` bù cho các mẫu bị loại ở bước sau.
3. **Tắt card NAT.**

### 4.3. Chuẩn hóa và lập nhãn
```bash
python -m dataset.build_dataset --benign-dir ~/benign_bundle --zips dataset/raw_zips --out dataset
```
- Giải nén từng mẫu, kiểm tra SHA-256, kiểm tra đúng định dạng PE và đúng loại exe/dll.
- Nhóm 3 phải **không** bị đóng gói, nhóm 4 **phải** bị đóng gói (dùng chính Guardrail để kiểm tra).
- Lưu `dataset/samples/<sha256>.<exe|dll>` với quyền chỉ đọc.
- Sinh `dataset/ground_truth.csv` và `dataset/rejected.csv` (mẫu bị loại kèm lý do).
- Cuối cùng in bảng thống kê theo nhóm; nếu thiếu, tăng `oversample`/`--limit` và chạy lại bước 4.2.

Các cột của `ground_truth.csv`: `sha256, file_name, file_ext, label, group, group_name, family,
packed_expected, source, original_name, tags, signer`.

---

## 5. Sử dụng giao diện Web

Khởi động:
- Windows: bấm đúp `run_web.bat` → <http://127.0.0.1:8000>
- REMnux: `bash run_web.sh` → từ Windows mở `http://<IP REMnux>:8000`

### 5.1. Tab Cài đặt (làm đầu tiên)
- **Địa chỉ Ollama**: `http://127.0.0.1:11434` khi chạy trên Windows; `http://<IP Host-Only>:11434`
  khi chạy trong REMnux.
- **Mô hình mặc định**, **Guardrail** (`constrain`/`skip`/`off`), **FLOSS** (bật để giải mã chuỗi, chậm hơn).
- Khung *Trạng thái* hiển thị kết nối, mô hình đã tải, mô hình đang nạp và mức VRAM.
- Nút **Tải <mô hình>** để kéo các mô hình còn thiếu ngay từ giao diện.

### 5.2. Tab Phân tích tệp
1. Kéo thả tệp `.exe`/`.dll` (≤ 50 MB) vào khung.
2. Chọn mô hình; bỏ chọn **Gọi SLM** nếu chỉ muốn xem đặc trưng tĩnh; chọn **ReAct** để mô hình
   được phép tự gọi công cụ tra cứu.
3. Bấm **Phân tích**. Kết quả gồm:
   - Kết luận (Benign / Suspicious / Malicious / Packed), độ tin cậy, họ mã độc dự đoán, lập luận.
   - Cảnh báo **Guardrail** nếu phát hiện điểm mù do đóng gói; trạng thái tự động unpack UPX.
   - Biểu đồ **entropy theo section** (đường đỏ = ngưỡng 7.2).
   - **API nguy hiểm** theo nhóm hành vi MalAPI; năng lực .NET; luật YARA khớp.
   - Bảng **MITRE ATT&CK** kèm bằng chứng; số mã bị loại do không có căn cứ.
   - Năng lực, khuyến nghị, IOC, bảng EAT (với DLL) và JSON đặc trưng gửi cho SLM.
   - Thời gian, tokens/s, VRAM/RAM.

Tệp tải lên được lưu tạm dưới tên SHA-256, chỉ đọc, và xóa ngay khi phân tích xong.

### 5.3. Tab Lịch sử
Danh sách mọi lần phân tích (lưu trong `webdata/history`). Bấm tên tệp để xem lại, **Tải JSON** để
lấy báo cáo, **Xóa** để xóa.

### 5.4. Tab Benchmark
- Điền đường dẫn `ground_truth.csv` và thư mục mẫu, chọn một hay nhiều mô hình, số mẫu tối đa,
  chế độ Guardrail, ReAct → **Bắt đầu**. Tiến trình chạy nền, có thanh tiến độ, log và nút **Dừng**.
- Khi xong, trang hiển thị bảng chỉ số, `confusion_<model>.png`, `model_comparison.png` và link tải
  `comparison.csv`, `metrics.json` (lưu trong `webdata/bench/<thời điểm>/`).
- **Tạo bộ thử nhanh**: sao chép N tệp sạch từ một thư mục (mặc định `C:\Windows\System32`) thành
  bộ dữ liệu chỉ gồm Benign để đo nhanh tỷ lệ báo động giả và tốc độ.

---

## 6. Sử dụng dòng lệnh (CLI)

```bash
# Chỉ trích xuất đặc trưng tĩnh (JSON rút gọn gửi cho SLM)
python -m src.static_tools <tệp> --llm-view --pretty

# Phân tích đầy đủ bằng Agent
python -m src.agent <tệp> --model qwen2.5:7b-instruct-q4_K_M --out report.json

# Tùy chọn
#   --url http://IP:11434     địa chỉ Ollama
#   --react                   bật vòng ReAct / tool calling
#   --guardrail constrain|skip|off
#   --no-floss                dùng trích chuỗi nội bộ thay cho FLOSS
#   --no-few-shot             tắt ví dụ few-shot (thí nghiệm ablation)
```

---

## 7. Chạy benchmark và đánh giá

```bash
python -m bench.benchmark --models qwen2.5-7b --limit 10   # thử nhanh 10 mẫu (Ngày 14)
python -m bench.benchmark                                  # 200 mẫu × 3 mô hình
python -m bench.evaluate --results results --out results/report
```
- `benchmark.py` lưu `results/<model>/<sha256>.json` (kết quả chi tiết) và `summary.csv`; chạy lại sẽ
  bỏ qua mẫu đã có kết quả (`--rerun` để chạy lại).
- `evaluate.py` sinh `comparison.csv`, `metrics.json`, `confusion_<model>.png`, `model_comparison.png`.

Ý nghĩa chỉ số:

| Chỉ số | Cách tính |
|---|---|
| Accuracy, Precision, Recall, F1, FPR | Nhị phân Benign/Malicious. Chế độ *triage*: Suspicious, Malicious, Packed đều tính là cảnh báo; chế độ *strict*: chỉ Malicious |
| FPR nhóm 1 / nhóm 2 | Tỷ lệ tệp sạch bị cảnh báo trong từng nhóm |
| JSON Validity Rate | Tỷ lệ đầu ra đúng schema (lần đầu / sau 1 lần tự sửa) |
| Obfuscation Awareness Rate | Nhóm 4: tỷ lệ được gắn Packed / blind spot hoặc tự unpack UPX thành công |
| Tỷ lệ ảo giác MITRE (tự động) | Mã không tồn tại trong ATT&CK hoặc bằng chứng không xuất hiện trong đặc trưng đầu vào |
| Family accuracy | Nhóm 3, 5: họ dự đoán khớp nhãn MalwareBazaar |
| Hiệu năng | giây/mẫu, tokens/giây, VRAM/RAM (từ `/api/ps` của Ollama) |

Thí nghiệm so sánh gợi ý: `--guardrail off` (đo vai trò luật cứng), `--react`, và `--no-few-shot`.

---

## 8. Kiểm tra chéo MITRE ATT&CK

```bash
python -m bench.mitre_crosscheck make     # tạo results/crosscheck_30.csv (30 mẫu độc ngẫu nhiên)
```
Với mỗi dòng, mở link ANY.RUN / MalwareBazaar theo SHA-256, ghi các mã kỹ thuật tham chiếu vào cột
`reference_techniques` (cách nhau bằng `;`). Sau đó:
```bash
python -m bench.mitre_crosscheck score    # MITRE Mapping Accuracy, recall, tỷ lệ ảo giác
```
Mã con được coi là khớp mã cha (ví dụ `T1055.012` ~ `T1055`).

Danh sách mã ATT&CK hợp lệ nằm ở `src/mitre_enterprise_ids.json`; cập nhật bằng
`python -m bench.update_mitre_kb` khi có Internet.

---

## 9. Giải thích kết quả báo cáo Triage

| Trường | Ý nghĩa |
|---|---|
| `verdict` | Benign / Suspicious / Malicious / Packed |
| `confidence` | 0–1 |
| `malware_family` | Họ mã độc dự đoán, `null` nếu không đủ căn cứ |
| `capabilities` | Năng lực/hành vi chính |
| `mitre_techniques[]` | `technique_id`, `technique_name`, `evidence[]` (nguyên văn từ đầu vào), `source` (IAT/EAT/Strings/DotNet/Structure/YARA) |
| `iocs` | URL, IP, domain, khóa registry, đường dẫn tệp, khác |
| `static_analysis_blind_spot` | `true` khi đóng gói/làm rối khiến phân tích tĩnh không đủ tin cậy |
| `reasoning` | Lập luận ngắn |
| `recommended_next_steps` | Khuyến nghị xử lý tiếp |

Các trường bổ sung trong tệp kết quả: `guardrail` (lý do kích hoạt), `llm_verdict` (kết luận gốc của
mô hình trước khi bị Guardrail ép), `validation` (mã MITRE không hợp lệ/không có căn cứ),
`report_raw_techniques`, `llm_metrics`, `memory`, `tool_calls`, `features`.

---

## 10. Tùy chỉnh

- **Từ điển API**: `src/malapi_dict.json` – thêm API vào nhóm, hoặc ánh xạ API → kỹ thuật trong
  `api_to_technique`.
- **Luật YARA**: thêm tệp `.yar` vào `src/rules/` (tự nạp toàn bộ).
- **Ngưỡng Guardrail**: `ENTROPY_PACKED`, `LOW_IMPORT_COUNT` trong `.env`.
- **Prompt / few-shot**: `SYSTEM_PROMPT` và `FEW_SHOT` trong `src/agent.py`.
- **Mô hình đối chiếu**: `MODELS` trong `src/config.py`.
- **Kế hoạch tải mẫu**: `dataset/plan.json` (họ mã độc, tag, hạn ngạch).

---

## 11. Xử lý sự cố

| Hiện tượng | Cách xử lý |
|---|---|
| Không kết nối được Ollama từ REMnux | Kiểm tra `OLLAMA_HOST` đã đúng IP Host-Only và Ollama đã khởi động lại; kiểm tra luật firewall `Ollama-HostOnly-11434`; ping IP Host-Only |
| `model not found` | Tải mô hình ở tab Cài đặt hoặc `ollama pull <tên>` |
| Chạy rất chậm với 7B/8B | VRAM không đủ nên một phần chạy trên CPU; xem `gpu_offload_pct`; giảm `OLLAMA_NUM_CTX` hoặc dùng 3B |
| `yara.Error: No such file or directory` trên Windows | Đã xử lý trong mã (luật được đọc bằng Python); cập nhật mã mới nhất |
| `python` không cài được thư viện trên Windows | Có thể đang dùng Python của MSYS2; dùng `py -3` (Python từ python.org) |
| Lỗi giải nén zip MalwareBazaar | Cài `pyzipper` (zip dùng AES) |
| Tệp hệ thống bị báo "không ký số" | Tệp System32 ký bằng catalog, không có chữ ký nhúng; trường `signed` chỉ phản ánh chữ ký nhúng |
| Script tải mẫu báo "Từ chối chạy trên Windows" | Thiết kế có chủ đích: chỉ chạy trong REMnux |

---

## 12. Quy tắc an toàn

- Hệ thống **không bao giờ thực thi mẫu**; mọi phân tích chỉ đọc byte của tệp.
- Mẫu độc hại chỉ được tải, giải nén và phân tích **trong REMnux**, mạng Host-Only, có snapshot.
- Chỉ bật NAT trong lúc tải mẫu/cài thư viện, tắt ngay sau đó.
- Không đưa `dataset/samples`, `dataset/raw_zips`, `results/`, `webdata/`, `.env` lên Git
  (đã cấu hình trong `.gitignore`).
- Windows Host chỉ nhận JSON đặc trưng qua mạng, không nhận tệp mẫu.
