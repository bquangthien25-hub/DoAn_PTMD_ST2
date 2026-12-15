# Tiến độ đồ án

> Cập nhật: 15/12/2026. Ai làm xong việc nào thì sửa bảng này trong cùng PR với phần việc đó.

**Tổng thể: khoảng 50%.** Phần kỹ thuật (code + lab) gần xong. Phần **dữ liệu, chạy benchmark, phân tích kết quả, viết báo cáo** gần như chưa bắt đầu, mà đây là khoảng một nửa khối lượng còn lại.

## 1. Bảng tiến độ

| # | Hạng mục | Trạng thái | Ghi chú |
|---|---|---|---|
| 1 | Thiết kế, kiến trúc hệ thống | ✅ ~100% | REMnux (phân tích tĩnh + Agent) ↔ Ollama trong VM Win10 qua Host-Only |
| 2 | Module phân tích tĩnh `src/static_tools.py` | ✅ ~95% | PE header/section/entropy, IAT/EAT, .NET, YARA, FLOSS, UPX, Authenticode, IOC. PR #1 đã lọc IOC giả (version string, namespace .NET) và timestamp của reproducible build |
| 3 | AI Agent `src/agent.py` | ✅ ~90% | Prompt + few-shot, JSON schema, guardrail điểm mù, ReAct/tool calling, kiểm tra ảo giác, ánh xạ mã MITRE bị thu hồi |
| 4 | Web demo `demo/` | ✅ ~85% | Chạy được, chưa thử trên nhiều mẫu |
| 5 | Script benchmark + metrics `bench/` | ✅ ~85% | Có code, **chưa chạy trên dữ liệu thật** |
| 6 | Lab VMware | ✅ ~100% | Hai VM chạy, kết nối OK, đủ 3 model, đã chạy thử end-to-end cả 3. Xem [LAB_VMWARE.md](LAB_VMWARE.md) |
| 7 | **Bộ dữ liệu 200 mẫu (G1–G5)** | 🔴 ~5% | Mới có vài tệp sạch để test |
| 8 | **Chạy benchmark 3 mô hình** | 🔴 ~5% | Mới chạy 1 tệp với cả 3 model, **cả 3 đều dương tính giả**, cần sửa trước khi chạy thật, xem [KET_QUA_SO_BO.md](KET_QUA_SO_BO.md) |
| 9 | **Phân tích kết quả** (confusion matrix, Acc/P/R/F1/FPR, tok/s, biểu đồ) | 🔴 0% | `bench/evaluate.py` có sẵn, chỉ cần dữ liệu |
| 10 | **Báo cáo** (quyển) | 🔴 ~10% | Có khung ở [BAO_CAO_khung.md](BAO_CAO_khung.md). Chương 1–2 nháp, Chương 3–4 trống |
| 11 | **Slide bảo vệ + video demo** | 🔴 0% | |

## 2. Việc cần làm tiếp (theo thứ tự)

Ai nhận việc nào thì điền tên vào cột **Người làm**, rồi tạo Issue tương ứng trên GitHub.

| # | Việc | Phụ thuộc | Người làm | Ước lượng |
|---|---|---|---|---|
| A | Đăng ký key MalwareBazaar (auth.abuse.ch), đặt `MB_AUTH_KEY` trong `.env` **trên REMnux** (không commit) | | | 10 phút |
| B | Thu tệp sạch G1 (Windows OS: 30 exe + 20 dll) và G2 (phần mềm bên thứ ba: 30 exe + 20 dll) bằng `setup/collect_benign.ps1` | | | 1–2 giờ |
| C | Tải mẫu độc G3/G4/G5 bằng `dataset/download_malwarebazaar.py` theo `dataset/plan.json`, rồi lọc bằng `dataset/build_dataset.py` | A | | 2–3 giờ |
| D0 | **Sửa dương tính giả do API CRT** + rút gọn prompt (xem KET_QUA_SO_BO.md lần 2) | | | 3–4 giờ |
| D | Kiểm tra lại bộ dữ liệu: đúng số lượng từng nhóm, G3 thật sự không packed, G4 thật sự packed | B, C | | 1 giờ |
| E | Chạy benchmark qwen2.5:3b | D, D0 | | ~4–5 giờ máy |
| F | Chạy benchmark qwen2.5:7b (baseline) | D, D0 | | ~8–10 giờ máy, chạy qua đêm |
| G | Chạy benchmark llama3.1:8b | D, D0 | | ~8–10 giờ máy, chạy qua đêm |
| H | `bench/evaluate.py`: sinh bảng metrics + biểu đồ, so sánh 3 model | E, F, G | | 2 giờ |
| I | Kiểm tra chéo MITRE (`bench/mitre_crosscheck.py`) trên một mẫu con | E, F, G | | 2 giờ |
| J | Viết Chương 3 (môi trường, dữ liệu, kết quả) + chọn 2–3 case study | H, I | | |
| K | Hoàn thiện Chương 1, 2, 4 + tài liệu tham khảo | | | |
| L | Slide + quay video demo web | H | | |

**Có thể làm song song ngay:** A, B, K (không phụ thuộc gì).

## 3. Ước lượng thời gian chạy benchmark

Đo trên lab hiện tại (CPU, không GPU), xem [KET_QUA_SO_BO.md](KET_QUA_SO_BO.md):

- qwen2.5:3b: khoảng 7 tok/s, **~80–90 giây/tệp**, 200 tệp ≈ 4–5 giờ.
- 7B/8B: đo được 3.3–3.7 tok/s, **~150–160 giây/tệp**, 200 tệp ≈ 9 giờ mỗi model.
- **Cả benchmark ≈ 20–25 giờ máy.** Nên chạy mỗi model một đêm, dùng `--no-floss` nếu cần nhanh hơn.

Lệnh mẫu (chạy trong `tmux` trên REMnux để không bị ngắt khi tắt SSH):

```bash
tmux new -s bench
. .venv/bin/activate
python -m bench.benchmark --models qwen2.5-3b --no-floss   # mỗi đêm một model: qwen2.5-3b / qwen2.5-7b / llama3.1-8b
# Ctrl+B rồi D để thoát tmux; vào lại: tmux attach -t bench
# Đã có kết quả thì mẫu đó được bỏ qua, nên bị ngắt giữa chừng cứ chạy lại lệnh là chạy tiếp
```

## 4. Quy ước làm việc

- Không commit lên `main` trực tiếp: tạo nhánh, mở PR, có ít nhất 1 người xem rồi mới merge.
- **Không bao giờ commit**: mẫu độc hại, file zip mẫu, `results/` có IOC, `.env`, mật khẩu VM, file ổ đĩa VM, file model. `.gitignore` đã chặn phần lớn, nhưng vẫn kiểm tra `git status` trước khi commit.
- Kết quả benchmark (bảng số liệu tổng hợp, biểu đồ, **không có hash/IOC của mẫu**) có thể đưa vào `docs/` để viết báo cáo.
