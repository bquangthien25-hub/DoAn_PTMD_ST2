# Khung báo cáo đồ án (bản nháp Chương 1–2, khung số liệu Chương 3–4)

> Bản nháp này bám theo Phần I của đề cương. Chương 1–2 đã có nội dung nháp mô tả đúng những gì mã nguồn
> đang làm; Chương 3–4 để chỗ trống `[...]` cần điền sau khi chạy benchmark trên máy thật.

---

## CHƯƠNG 1. TỔNG QUAN VÀ CƠ SỞ LÝ THUYẾT

### 1.1. Đặt vấn đề và tính cấp thiết
Trung tâm giám sát an ninh mạng (SOC) mỗi ngày nhận hàng trăm tệp nghi ngờ từ email, EDR và proxy. Việc
phân loại sơ bộ (triage) thủ công tốn thời gian của chuyên viên cấp 1, trong khi gửi mẫu lên dịch vụ LLM
trên đám mây có nguy cơ làm lộ mẫu nội bộ (tài liệu mật bị nhúng, mẫu tấn công có chủ đích, dữ liệu khách
hàng trong chuỗi). Mô hình ngôn ngữ nhỏ (SLM, 3–8 tỷ tham số) sau lượng tử hóa có thể chạy trên một máy
trạm có GPU phổ thông, giữ toàn bộ dữ liệu trong mạng nội bộ. Khi kết hợp với một tác tử (agent) biết điều
phối các công cụ phân tích tĩnh truyền thống, SLM không cần “đọc mã máy” mà chỉ cần lập luận trên các đặc
trưng đã được trích xuất và làm sạch, nhờ đó giảm yêu cầu phần cứng và giảm ảo giác.

### 1.2. Mục tiêu và phạm vi
- Xây dựng AI Agent tự động: trích xuất đặc trưng PE (.exe, .dll) → kiểm tra điểm mù → suy luận SLM →
  báo cáo Triage JSON có cấu trúc (verdict, họ mã độc, MITRE ATT&CK kèm bằng chứng, IOC, khuyến nghị).
- Phạm vi: định dạng PE32/PE32+ trên Windows, chỉ phân tích tĩnh (không thực thi mẫu).
- Đánh giá trên 200 mẫu (100 sạch / 100 độc hại) với 3 mô hình: Qwen2.5‑7B‑Instruct, Llama‑3.1‑8B,
  Qwen2.5‑3B‑Instruct.

### 1.3. Cấu trúc tệp PE
- **DOS Header** (`MZ`, `e_lfanew`) → **PE Signature** → **File Header** (Machine, NumberOfSections,
  TimeDateStamp, Characteristics: cờ `IMAGE_FILE_DLL`) → **Optional Header** (AddressOfEntryPoint,
  ImageBase, Subsystem, DllCharacteristics: ASLR/DEP/CFG, Data Directories).
- **Section**: `.text` (mã), `.rdata` (hằng, bảng import), `.data` (biến), `.rsrc` (tài nguyên),
  `.reloc`. Dấu hiệu bất thường: section vừa ghi vừa thực thi (RWX), tên lạ (`UPX0`, `.vmp0`,
  `.themida`), raw size = 0 nhưng virtual size lớn, entry point nằm ngoài `.text`.
- **IAT** (Import Address Table): danh sách DLL và hàm Windows API tệp sử dụng – nguồn bằng chứng hành
  vi quan trọng nhất của phân tích tĩnh. **EAT** (Export Address Table): hàm DLL cung cấp ra ngoài; với mã
  độc DLL, tên export như `ServiceMain`, `DllRegisterServer`, `StartW` hoặc export giả mạo DLL hợp pháp
  (side‑loading) là manh mối.
- **Shannon entropy** H = −Σ pᵢ log₂ pᵢ (0–8 bit/byte). Mã máy thông thường ~5–6.5; dữ liệu nén/mã hóa
  > 7.2. Section thực thi có entropy cao kèm IAT tối thiểu là dấu hiệu đóng gói/làm rối.
- **MITRE ATT&CK**: khung tri thức chiến thuật/kỹ thuật của đối thủ. Lưu ý phiên bản mới nhất (12/2026)
  đã tái cấu trúc một số kỹ thuật (ví dụ T1562 *Impair Defenses* và T1574.002 *DLL Side‑Loading* bị
  deprecated; thay bằng T1685 *Disable or Modify Tools* và T1574.001 *Hijack Execution Flow: DLL*) – hệ
  thống dùng danh sách mã tải trực tiếp từ MITRE CTI để kiểm tra.

### 1.4. AI Agent và SLM
- **ReAct / Tool calling**: mô hình xen kẽ suy luận và gọi công cụ; Ollama hỗ trợ tham số `tools`.
- **Lượng tử hóa Q4_K_M** (GGUF): trọng số 4‑bit theo khối với hệ số tỉ lệ 6‑bit, giảm ~70% bộ nhớ so
  với FP16, suy giảm chất lượng nhỏ. Mô hình 7–8B Q4_K_M cần ~4.5–5 GB.
- **Layer offloading**: llama.cpp/Ollama đặt số tầng vừa VRAM lên GPU, phần còn lại chạy trên CPU/RAM.
  `OLLAMA_FLASH_ATTENTION=1` và `OLLAMA_KV_CACHE_TYPE=q8_0` giảm bộ nhớ KV cache khoảng một nửa.
- **Structured Outputs**: truyền JSON Schema (sinh từ Pydantic) vào tham số `format`, bộ giải mã bị ràng
  buộc theo ngữ pháp nên đầu ra luôn đúng cú pháp; kết hợp kiểm tra ngữ nghĩa bằng Pydantic.
- **Giảm ảo giác**: (1) chỉ đưa đặc trưng đã làm sạch; (2) few‑shot; (3) yêu cầu bằng chứng nguyên văn;
  (4) hậu kiểm mã MITRE với tri thức cục bộ; (5) luật cứng cho các trường hợp mô hình dễ đoán sai.

---

## CHƯƠNG 2. PHÂN TÍCH VÀ THIẾT KẾ HỆ THỐNG

### 2.1. Kiến trúc tổng thể
(Chèn sơ đồ trong README mục 1.) Hai phân vùng nối qua VMware Host‑Only: REMnux chứa mẫu và toàn bộ công
cụ phân tích; Windows Host chỉ nhận JSON đặc trưng (không nhận tệp mẫu) và trả JSON báo cáo. Firewall
Windows chỉ mở cổng 11434 cho dải Host‑Only; Ollama chỉ lắng nghe trên IP card Host‑Only.

### 2.2. Module bóc tách đặc trưng tĩnh (`src/static_tools.py`)
| Nhóm đặc trưng | Kỹ thuật | Ghi chú |
|---|---|---|
| Định danh | MD5/SHA‑1/SHA‑256, imphash | SHA‑256 làm khóa mẫu |
| Header | loại EXE/DLL, kiến trúc, subsystem, timestamp (phát hiện bất thường), ASLR/DEP/CFG, Rich header | |
| Section | entropy từng section, RWX, tên không chuẩn, tỉ lệ virtual/raw | |
| IAT/EAT | DLL + hàm, import theo ordinal, delay‑load; export, forwarded, export đáng chú ý | |
| MalAPI | ~310 API, 10 nhóm (Enumeration, Injection, Evasion, Spying, Internet, AntiDebugging, Ransomware, Persistence, Execution, Credential) → kỹ thuật MITRE gợi ý | API tải động (xuất hiện dưới dạng chuỗi) cũng được tính |
| Chuỗi & IOC | FLOSS (nếu có) hoặc regex ASCII/UTF‑16 ≥5 ký tự; regex URL, IPv4 công khai, domain, email, registry, đường dẫn, ví BTC; lọc domain hợp pháp (Microsoft, CA…) và chuỗi phiên bản | |
| YARA | `rules/packers.yar` + bộ luật bên ngoài | |
| Đóng gói | phát hiện UPX → `upx -d` trên bản sao → phân tích lại bản đã giải nén | |
| .NET | phát hiện CLR, `dnfile` trích TypeRef/MemberRef → năng lực (WebClient, CopyFromScreen, Assembly::Load…) | quan trọng với AgentTesla/AsyncRAT vì IAT chỉ có `_CorExeMain` |
| Khác | overlay (loại trừ chữ ký Authenticode), tài nguyên (PE nhúng, entropy cao), TLS callback, chữ ký số | |

Đầu ra được rút gọn bằng `build_llm_view` (giới hạn số chuỗi/IOC/API) để vừa cửa sổ ngữ cảnh 8K token.

### 2.3. Luồng suy luận của Agent và cơ chế kiểm soát điểm mù
1. Trích xuất đặc trưng (mục 2.2).
2. Guardrail: `triggered` nếu (a) phát hiện Themida/WinLicense/VMProtect/Enigma, hoặc (b) entropy > 7.2
   **và** (import ≤ 10 hoặc IAT chỉ gồm LoadLibrary + GetProcAddress) – không áp cho .NET, hoặc (c) có
   packer nhưng unpack thất bại. Nếu UPX được giải nén thành công thì đánh giá lại trên bản giải nén.
3. Prompt = system prompt (quy tắc) + 2 ví dụ few‑shot (1 lành tính chứa API nhạy cảm, 1 độc hại) + JSON
   đặc trưng (+ chỉ dẫn GUARDRAIL nếu kích hoạt).
4. Gọi Ollama với `format` = JSON Schema, `temperature=0`, `seed=42`; sai schema → gửi lỗi và yêu cầu sửa (1 lần).
5. Hậu kiểm: ép `verdict=Packed` khi Guardrail kích hoạt; loại kỹ thuật có mã không tồn tại hoặc không có
   bằng chứng xuất hiện trong đầu vào (ghi nhận để đo tỷ lệ ảo giác); chuẩn hóa tên kỹ thuật.

Ba chế độ Guardrail để làm thí nghiệm so sánh: `constrain` (mặc định), `skip` (không gọi SLM với mẫu
packed), `off` (tắt luật cứng).

### 2.4. Schema báo cáo Triage (`src/schema.py`)
`verdict` ∈ {Benign, Suspicious, Malicious, Packed} · `confidence` ∈ [0,1] · `malware_family` (null nếu
không đủ căn cứ) · `capabilities[]` · `mitre_techniques[]` {`technique_id` (regex `^T\d{4}(\.\d{3})?$`),
`technique_name`, `evidence[]` (≥1), `source` ∈ {IAT, EAT, Strings, DotNet, Structure, YARA}} · `iocs`
{urls, ips, domains, registry_keys, file_paths, other} · `static_analysis_blind_spot` · `reasoning`
(≤1500 ký tự) · `recommended_next_steps[]`.

---

## CHƯƠNG 3. TRIỂN KHAI THỰC NGHIỆM VÀ ĐÁNH GIÁ

### 3.1. Môi trường
| Thành phần | Thông số |
|---|---|
| CPU / RAM Host | [...] (lấy từ output `windows_ollama_setup.ps1`) |
| GPU / VRAM | [...] |
| Ollama | phiên bản [...]; FLASH_ATTENTION=1; KV_CACHE_TYPE=q8_0; num_ctx=8192 |
| REMnux VM | [...] vCPU, [...] GB RAM, mạng Host‑Only |

### 3.2. Bộ dữ liệu
Bảng 5 nhóm theo Phần II đề cương; số lượng thực tế lấy từ output `build_dataset.py` và `rejected.csv`
(ghi rõ số mẫu bị loại và lý do).

### 3.3. Kết quả định lượng
Lấy từ `results/report/comparison.csv`:

| Chỉ số | Qwen2.5‑7B | Llama‑3.1‑8B | Qwen2.5‑3B |
|---|---|---|---|
| Accuracy / Precision / Recall / F1 (triage) | [...] | [...] | [...] |
| FPR tổng / nhóm 1 / nhóm 2 | [...] | [...] | [...] |
| JSON Validity (lần đầu / sau sửa) | [...] | [...] | [...] |
| Obfuscation Awareness (nhóm 4) | [...] | [...] | [...] |
| MITRE Mapping Accuracy (30 mẫu) | [...] | [...] | [...] |
| Tỷ lệ ảo giác MITRE (tự động / thủ công) | [...] | [...] | [...] |
| giây/mẫu · tokens/s · VRAM/RAM | [...] | [...] | [...] |

Chèn `confusion_<model>.png` và `model_comparison.png`.

### 3.4. Case study
1. Tệp hệ thống sạch chứa API nhạy cảm (ví dụ `rundll32.exe` hoặc `taskmgr.exe`): [...]
2. InfoStealer/RAT tường minh (AgentTesla/AsyncRAT .NET hoặc RedLine): [...]
3. Mã độc đóng gói đa lớp (Themida/Nuitka): [...]

---

## CHƯƠNG 4. KẾT LUẬN VÀ HƯỚNG PHÁT TRIỂN
- 4.1 Kết luận: [...]
- 4.2 Hạn chế: phân tích tĩnh bị vô hiệu trước làm rối đa lớp/ảo hóa mã; .NET bị obfuscate (ConfuserEx)
  làm mất tên kiểu; cửa sổ ngữ cảnh 8K buộc phải cắt bớt chuỗi/IOC; nhãn họ mã độc của MalwareBazaar
  có thể nhiễu.
- 4.3 Hướng phát triển: tích hợp sandbox (CAPE) để thu hành vi động, giám sát tiến trình/mạng, hình thành
  Hybrid Analysis Agent; RAG trên kho báo cáo nội bộ; fine‑tune LoRA cho SLM trên dữ liệu triage.
