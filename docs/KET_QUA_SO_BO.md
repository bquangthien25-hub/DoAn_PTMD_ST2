# Kết quả chạy thử sơ bộ

> Đây chỉ là lần chạy thử để kiểm tra hệ thống chạy được end-to-end, **chưa phải kết quả benchmark**.
> Không dùng số liệu ở đây cho Chương 3.

## Lần 1: 15/12/2026, qwen2.5:3b, một tệp sạch

**Môi trường:** lab VMware ([LAB_VMWARE.md](LAB_VMWARE.md)). Ollama 0.40.22 trong VM Win10 (10 vCPU, 12 GB RAM, **không GPU**). Agent chạy trên REMnux.

**Lệnh:**
```bash
python -m src.agent cli-64.exe --model qwen2.5:3b-instruct-q4_K_M --no-floss --out r1.json
```

**Tệp:** `cli-64.exe`, launcher của Python setuptools (phần mềm sạch, nhóm G2).
SHA-256 `bbb3de5707629e6a60a0c238cd477b28f07f0066982fda953fa6fcec39073a4a`.

| Chỉ số | Giá trị |
|---|---|
| Phân tích tĩnh | 0.1 s |
| Guardrail điểm mù | không kích hoạt (đúng: tệp không packed) |
| JSON hợp lệ | ✅ ngay lần đầu |
| Kết luận của model | **Suspicious**, confidence 0.75 → ❌ **dương tính giả** (nhãn đúng: Benign) |
| Kỹ thuật MITRE | T1106 (Native API, `CreateProcessA`), T1622 (Debugger Evasion, `IsDebuggerPresent`…) |
| Mã MITRE không tồn tại | 0/2 |
| Bằng chứng không có trong tệp | 0/2 → tỷ lệ ảo giác kỹ thuật = 0% |
| Prompt | 2 202 token, xử lý mất 47.7 s (~46 tok/s) |
| Output | 321 token, mất 43.3 s → **7.4 tok/s** |
| Nạp model | 5.1 s |
| **Tổng thời gian / tệp** | **~87 s** |
| Bộ nhớ model | 2.2 GB, 100% RAM (0% VRAM) |

## Lần 2: 15/12/2026, cả 3 mô hình, cùng tệp `cli-64.exe`, máy rảnh

Chạy liên tiếp, mỗi model nạp lại từ đầu, `--no-floss`.

| Mô hình | Kết luận | Conf. | JSON lần đầu | Kỹ thuật | Ảo giác | Prompt (s) | Sinh (s) | tok/s | Nạp model (s) | **Tổng (s)** | RAM |
|---|---|---|---|---|---|---|---|---|---|---|---|
| qwen2.5:3b | Suspicious ❌ | 0.75 | ✅ | T1106, T1622 | 0% | 0.3* | 38.3 | **7.7** | 0.0* | **35*** | 2.2 GB |
| qwen2.5:7b | Suspicious ❌ | 0.75 | ✅ | T1106, T1622 | 0% | 86.4 | 93.0 | **3.7** | 32.0 | **190** | 5.0 GB |
| llama3.1:8b | Suspicious ❌ | 0.70 | ✅ | T1622, T1106, T1016 | 0% | 90.3 | 93.7 | **3.3** | 36.8 | **199** | 5.5 GB |

\* 3B vẫn còn trong RAM và Ollama dùng lại cache prompt từ lần 1, nên số này thấp hơn thực tế. Khi chạy nguội, prompt mất khoảng 47 s và tổng khoảng 85 s (xem lần 1).

### Nhận xét

1. **Cả 3 model đều kết luận nhầm tệp sạch là Suspicious**, kể cả 7B và 8B. Vậy lỗi không nằm ở kích thước model mà nằm ở **đầu vào và prompt**: các API do CRT tự chèn vào (`IsDebuggerPresent`, `SetUnhandledExceptionFilter`) và `CreateProcessA` bị đánh dấu là hành vi đáng ngờ trước khi đưa cho model.
   → **Nên sửa trước khi chạy benchmark**, nếu không FPR trên G1/G2 sẽ rất cao:
   - Thêm danh sách API "nền" của CRT/MSVC, không tính là dấu hiệu độc hại trong `malapi_dict`.
   - Thêm 1 ví dụ few-shot là tệp sạch có các API này với kết luận Benign.
   - Trong prompt, nhấn mạnh: chỉ kết luận Suspicious khi có **tổ hợp** hành vi (ví dụ cấp phát bộ nhớ + ghi vào tiến trình khác + tạo luồng từ xa), không dựa vào một API đơn lẻ.
2. Không có mã MITRE nào sai hay bằng chứng nào bịa, JSON luôn hợp lệ ngay lần đầu. Phần structured output và kiểm tra ảo giác chạy tốt.
3. **Tốc độ trên CPU:** 7B/8B mất khoảng **150–160 s/tệp** khi model đã được nạp (cộng ~35 s cho lần nạp đầu). 3B mất khoảng 50–85 s/tệp.
   - Ước lượng benchmark 200 tệp: 3B ≈ 4 giờ, 7B ≈ 9 giờ, 8B ≈ 9 giờ, **tổng ≈ 22 giờ máy**.
   - Thời gian xử lý prompt (~2 200 token, ~90 s) chiếm khoảng một nửa. **Rút gọn `llm_view`** là cách tăng tốc hiệu quả nhất.

## Nhận xét ban đầu (lần 1)

1. **Pipeline chạy thông suốt:** REMnux → Ollama qua Host-Only, structured output trả JSON đúng schema, phần kiểm tra ảo giác hoạt động.
2. **Model 3B có xu hướng "nghi ngờ thừa".** Các API phổ biến trong mọi chương trình C/C++ (`IsDebuggerPresent`, `SetUnhandledExceptionFilter` do CRT tự chèn vào) bị coi là dấu hiệu độc hại. Phần `reasoning` còn nói tệp có "chèn mã", điều không có trong dữ liệu tĩnh. Đây là **ảo giác ở phần lập luận**, dù mã MITRE và bằng chứng đều đúng.
   → Khi chạy benchmark cần theo dõi **FPR trên G1/G2**, so sánh 3B với 7B/8B. Có thể bổ sung few-shot với một tệp sạch dùng các API CRT này.
3. **Tốc độ là nút thắt.** Thời gian xử lý prompt (47 s) xấp xỉ thời gian sinh output (43 s). Rút gọn `llm_view` (bớt chuỗi, bớt danh sách import) sẽ giảm đáng kể thời gian mỗi tệp.
4. Lần đo này diễn ra **trong lúc VM Win10 đang tải model 7B/8B**, nên tốc độ có thể thấp hơn thực tế một chút. Cần đo lại khi máy rảnh.

## Việc tiếp theo

- [x] Đo 7B và 8B trên cùng tệp này (lần 2).
- [ ] Sửa nguyên nhân dương tính giả (API CRT) rồi chạy lại cả 3 model.
- [ ] Rút gọn `llm_view` để giảm số token prompt.
- [ ] Chạy thử một tệp .NET sạch (`Microsoft.PowerShell.PSReadLine.dll`) để kiểm tra bộ lọc IOC mới trong PR #1.
- [ ] Chạy thử `--react` để so sánh chế độ có tool calling.
