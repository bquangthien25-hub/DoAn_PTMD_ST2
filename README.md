# AI Agent SLM – Phân tích tĩnh & phân loại sơ bộ tệp thực thi Windows

> **Đề tài:** Xây dựng AI Agent sử dụng mô hình ngôn ngữ nhỏ (SLM) cục bộ hỗ trợ phân tích tĩnh và
> phân loại sơ bộ (triage) tệp thực thi Windows độc hại (.exe / .dll).

Hệ thống tự động điều phối các công cụ phân tích tĩnh, trích xuất đặc trưng PE, ánh xạ kỹ thuật
**MITRE ATT&CK** và sinh **báo cáo Triage có cấu trúc** bằng một SLM chạy hoàn toàn cục bộ qua
**Ollama**: mẫu không rời khỏi mạng nội bộ, không cần dịch vụ LLM đám mây.

## Điểm nổi bật

- **Phân tích tĩnh, không thực thi mẫu**: PE header, entropy từng section, IAT/EAT, chuỗi & IOC,
  YARA, metadata .NET, tự động giải nén UPX.
- **Ánh xạ hành vi API** theo ~310 Windows API của MalAPI.io (10 nhóm: Injection, Spying, Evasion…).
- **Guardrail luật cứng** phát hiện điểm mù phân tích tĩnh (entropy > 7.2 + bảng import tối thiểu,
  Themida/VMProtect…) trước khi để SLM suy luận.
- **Structured Output**: Pydantic JSON Schema ép khuôn báo cáo; tự sửa khi JSON sai.
- **Chống ảo giác**: mỗi kỹ thuật MITRE phải kèm bằng chứng nguyên văn; mã không tồn tại hoặc thiếu
  căn cứ bị loại và được đo thành chỉ số.
- **ReAct / Tool calling** tùy chọn: SLM tự gọi công cụ tra cứu chuỗi, export, import, MITRE.
- **Benchmark 3 mô hình**: Qwen2.5-7B-Instruct, Llama-3.1-8B, Qwen2.5-3B-Instruct trên 200 mẫu
  (100 sạch / 100 độc hại), đầy đủ Accuracy, Precision, Recall, F1, FPR, tỷ lệ ảo giác, tốc độ, VRAM.
- **Giao diện Web**: phân tích kéo-thả, lịch sử, chạy benchmark có biểu đồ, cài đặt & tải mô hình.

## Kiến trúc

```
┌──────────────────────── VMware Host-Only ─────────────────────────┐
│  REMnux VM (phân tích tĩnh, cách ly)       Windows Host (suy luận)│
│  ┌──────────────────────────────┐  JSON   ┌──────────────────────┐│
│  │ static_tools → Guardrail →   │ ──────► │ Ollama  (GPU + RAM)  ││
│  │ agent (prompt, schema,       │ ◄────── │ Qwen2.5 / Llama3.1   ││
│  │ hậu kiểm MITRE) → báo cáo    │         │ Q4_K_M, Flash Attn   ││
│  └──────────────────────────────┘         └──────────────────────┘│
└───────────────────────────────────────────────────────────────────┘
```

Luồng xử lý: **Trích xuất đặc trưng → Guardrail → (ReAct) → SLM + JSON Schema → Hậu kiểm → Báo cáo**.

## Bắt đầu nhanh

**Windows (thử với tệp sạch):** cài [Ollama](https://ollama.com) và Python 3.10+, kéo một mô hình
(`ollama pull qwen2.5:3b-instruct-q4_K_M`), rồi bấm đúp **`run_web.bat`** → <http://127.0.0.1:8000>.

**REMnux (môi trường phân tích đầy đủ):**
```bash
git clone https://github.com/bquangthien25-hub/DoAn_PTMD_ST2.git && cd DoAn_PTMD_ST2
bash setup/remnux_setup.sh <IP-Host-Only>
bash run_web.sh                     # giao diện Web tại http://<IP-REMnux>:8000
python -m src.agent <tệp.exe>       # hoặc dùng dòng lệnh
```

👉 Hướng dẫn từng bước (hạ tầng, bộ dữ liệu, benchmark, đánh giá, xử lý sự cố):
**[docs/HUONG_DAN_CHI_TIET.md](docs/HUONG_DAN_CHI_TIET.md)**

📌 **Tiến độ và việc cần làm tiếp:** [docs/TIEN_DO.md](docs/TIEN_DO.md) · Lab VMware đang dùng: [docs/LAB_VMWARE.md](docs/LAB_VMWARE.md) · Kết quả chạy thử: [docs/KET_QUA_SO_BO.md](docs/KET_QUA_SO_BO.md)

## Ví dụ báo cáo Triage

```json
{
  "verdict": "Malicious",
  "confidence": 0.9,
  "malware_family": null,
  "capabilities": ["Chèn mã tiến trình", "Ghi phím", "Gửi dữ liệu qua HTTP"],
  "mitre_techniques": [
    {"technique_id": "T1055", "technique_name": "Process Injection",
     "evidence": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"], "source": "IAT"}
  ],
  "iocs": {"urls": ["http://185.0.2.10/gate.php"], "ips": [], "domains": [], "registry_keys": [], "file_paths": [], "other": []},
  "static_analysis_blind_spot": false,
  "reasoning": "Tổ hợp chèn mã + ghi phím + HTTP tới gate.php là đặc trưng InfoStealer/RAT.",
  "recommended_next_steps": ["Chặn IOC", "Phân tích động trong sandbox"]
}
```

## Cấu trúc mã nguồn

```
├── src/                 Lõi hệ thống
│   ├── static_tools.py  Engine bóc tách đặc trưng tĩnh PE
│   ├── agent.py         AI Agent: Guardrail, prompt few-shot, ReAct, hậu kiểm MITRE
│   ├── schema.py        Pydantic schema báo cáo Triage
│   ├── llm_client.py    Client Ollama (đo tokens/s, VRAM/RAM)
│   ├── malapi_dict.json Từ điển Windows API theo nhóm hành vi
│   ├── mitre_kb.json    Tri thức MITRE ATT&CK cục bộ (+ mitre_enterprise_ids.json)
│   └── rules/           Luật YARA nhận diện packer/compiler
├── setup/               Cấu hình Ollama + firewall, gom mẫu sạch, cài REMnux
├── dataset/             Tải MalwareBazaar, chuẩn hóa SHA-256, ground_truth.csv
├── bench/               Benchmark, đánh giá chỉ số, kiểm tra chéo MITRE
├── demo/                Giao diện Web (FastAPI + HTML)
├── tests/               Kiểm thử đơn vị + Ollama giả lập
├── docs/                Hướng dẫn chi tiết, khung báo cáo
├── run_web.bat          Khởi động giao diện Web trên Windows
└── run_web.sh           Khởi động giao diện Web trên REMnux
```

## Kiểm thử

```bash
python -m tests.mock_ollama &                       # Ollama giả lập, không cần GPU
TEST_PE=/đường/dẫn/tệp_sạch.exe pytest -q
```

## Lưu ý an toàn

Dự án phục vụ mục đích học thuật và phòng thủ. Hệ thống **không thực thi mẫu**. Mẫu độc hại chỉ được
xử lý trong máy ảo REMnux cách ly; các script tải/giải nén mẫu từ chối chạy trên Windows. Không đưa mẫu
hay kết quả phân tích lên kho mã (đã cấu hình `.gitignore`).

## Tác giả

Đồ án môn Phân tích mã độc.
