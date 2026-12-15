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

## Nhận xét ban đầu

1. **Pipeline chạy thông suốt:** REMnux → Ollama qua Host-Only, structured output trả JSON đúng schema, phần kiểm tra ảo giác hoạt động.
2. **Model 3B có xu hướng "nghi ngờ thừa".** Các API phổ biến trong mọi chương trình C/C++ (`IsDebuggerPresent`, `SetUnhandledExceptionFilter` do CRT tự chèn vào) bị coi là dấu hiệu độc hại. Phần `reasoning` còn nói tệp có "chèn mã", điều không có trong dữ liệu tĩnh. Đây là **ảo giác ở phần lập luận**, dù mã MITRE và bằng chứng đều đúng.
   → Khi chạy benchmark cần theo dõi **FPR trên G1/G2**, so sánh 3B với 7B/8B. Có thể bổ sung few-shot với một tệp sạch dùng các API CRT này.
3. **Tốc độ là nút thắt.** Thời gian xử lý prompt (47 s) xấp xỉ thời gian sinh output (43 s). Rút gọn `llm_view` (bớt chuỗi, bớt danh sách import) sẽ giảm đáng kể thời gian mỗi tệp.
4. Lần đo này diễn ra **trong lúc VM Win10 đang tải model 7B/8B**, nên tốc độ có thể thấp hơn thực tế một chút. Cần đo lại khi máy rảnh.

## Việc tiếp theo

- [ ] Đo lại 3B khi máy rảnh, đo 7B và 8B trên cùng tệp này.
- [ ] Chạy thử một tệp .NET sạch (`Microsoft.PowerShell.PSReadLine.dll`) để kiểm tra bộ lọc IOC mới trong PR #1.
- [ ] Chạy thử `--react` để so sánh chế độ có tool calling.
