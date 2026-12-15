# Lab VMware đang chạy thật

Tài liệu này mô tả lab mà nhóm đang dùng để chạy Agent và benchmark, kèm các lỗi đã gặp khi dựng.
Khác với hướng dẫn gốc trong [HUONG_DAN_CHI_TIET.md](HUONG_DAN_CHI_TIET.md) (Ollama cài trên máy Windows thật),
ở lab này **Ollama chạy trong một VM Win10**. Như vậy máy host là Linux hay Windows đều dựng lại được giống hệt.

## 1. Sơ đồ

```
                    VMware Workstation (máy host)
 ┌──────────────────────────────────────────────────────────────────┐
 │                                                                  │
 │  ┌──────────────────────┐   VMnet1 Host-Only   ┌──────────────┐  │
 │  │ REMnux               │   172.16.50.0/24     │ Win10-Ollama │  │
 │  │ 172.16.50.20         │ ───── HTTP ────────▶ │ 172.16.50.10 │  │
 │  │ phân tích tĩnh +     │   :11434 (Ollama)    │ Ollama       │  │
 │  │ Agent + web demo     │                      │ 3 mô hình    │  │
 │  └──────────┬───────────┘                      └──────┬───────┘  │
 │             │ VMnet8 NAT (chỉ để tải tool/mẫu/model)  │          │
 └─────────────┴─────────────────────────────────────────┴──────────┘
```

| VM | RAM | vCPU | Firmware | Card 1 (Host-Only) | Card 2 (NAT) |
|---|---|---|---|---|---|
| Win10-Ollama | 12 GB | 10 | EFI | e1000e, MAC `00:50:56:3A:10:10`, IP tĩnh `172.16.50.10/24` | e1000e, MAC `00:50:56:3A:10:11`, DHCP |
| REMnux | 4 GB | 4 | BIOS | vmxnet3, MAC `00:50:56:3A:20:20`, IP tĩnh `172.16.50.20/24` | vmxnet3, MAC `00:50:56:3A:20:21`, DHCP |

MAC được gán cố định trong `.vmx` (`ethernetN.addressType = "static"`), để script nhận đúng card và đặt IP tĩnh.

## 2. Cấu hình `.vmx` quan trọng

Thêm vào **cả hai** VM, để cô lập VM với máy host:

```ini
isolation.tools.copy.disable  = "TRUE"
isolation.tools.paste.disable = "TRUE"
isolation.tools.dnd.disable   = "TRUE"
isolation.tools.hgfs.disable  = "TRUE"   # không dùng Shared Folders
```

Card mạng (ví dụ cho Win10):

```ini
ethernet0.present        = "TRUE"
ethernet0.connectionType = "hostonly"
ethernet0.virtualDev     = "e1000e"
ethernet0.addressType    = "static"
ethernet0.address        = "00:50:56:3A:10:10"
ethernet1.present        = "TRUE"
ethernet1.connectionType = "nat"
ethernet1.virtualDev     = "e1000e"
ethernet1.addressType    = "static"
ethernet1.address        = "00:50:56:3A:10:11"
```

Mạng VMnet1 đặt subnet `172.16.50.0/24` (Virtual Network Editor, hoặc `vmnetcfg` trên Linux).

## 3. Dựng Win10-Ollama

1. Cài Win10, tạo một user thường (mật khẩu: hỏi trong nhóm, **không ghi vào repo**).
2. Tạo thư mục `C:\lab`, chép `OllamaSetup.exe` vào đó (tải từ ollama.com, khoảng 2 GB).
3. Chép [`setup/windows_vmware_provision.ps1`](../setup/windows_vmware_provision.ps1) vào `C:\lab`, mở PowerShell **Run as Administrator**:
   ```powershell
   cd C:\lab
   powershell -ExecutionPolicy Bypass -File .\windows_vmware_provision.ps1
   ```
   Script đặt IP tĩnh, cài Ollama, đặt biến môi trường, tạo firewall rule chỉ cho `172.16.50.0/24`,
   tạo task `OllamaServe` tự chạy khi khởi động, rồi pull 3 mô hình (khoảng 12 GB). Log nằm ở `C:\lab\provision-vmw.log`.
4. Kiểm tra từ REMnux:
   ```bash
   curl http://172.16.50.10:11434/api/version
   curl http://172.16.50.10:11434/api/tags
   ```

Biến môi trường script đặt cho Ollama:

| Biến | Giá trị | Lý do |
|---|---|---|
| `OLLAMA_HOST` | `172.16.50.10:11434` | chỉ lắng nghe trên mạng Host-Only |
| `OLLAMA_MODELS` | `C:\ollama\models` | gom model một chỗ |
| `OLLAMA_FLASH_ATTENTION` | `1` | giảm bộ nhớ |
| `OLLAMA_KV_CACHE_TYPE` | `q8_0` | giảm bộ nhớ KV cache |
| `OLLAMA_NUM_PARALLEL` | `1` | đo tốc độ công bằng giữa các model |
| `OLLAMA_MAX_LOADED_MODELS` | `1` | không giữ 2 model trong RAM cùng lúc |
| `OLLAMA_KEEP_ALIVE` | `30m` | không phải nạp lại model giữa các mẫu |

## 4. Dựng REMnux

1. Đặt IP tĩnh cho card Host-Only bằng netplan, nhận theo MAC (`/etc/netplan/60-lab.yaml`):
   ```yaml
   network:
     version: 2
     ethernets:
       hostonly:
         match: { macaddress: "00:50:56:3a:20:20" }
         set-name: hostonly
         addresses: [172.16.50.20/24]
       nat:
         match: { macaddress: "00:50:56:3a:20:21" }
         set-name: nat
         dhcp4: true
   ```
   Rồi chạy `sudo netplan apply`.
2. Clone repo và cài môi trường:
   ```bash
   git clone https://github.com/bquangthien25-hub/DoAn_PTMD_ST2.git
   cd DoAn_PTMD_ST2
   bash setup/remnux_setup.sh 172.16.50.10
   ```
3. Kiểm tra `.env` có dòng `OLLAMA_URL=http://172.16.50.10:11434`.
4. Chạy thử:
   ```bash
   . .venv/bin/activate
   python -m src.agent /đường/dẫn/tệp.exe --model qwen2.5:3b-instruct-q4_K_M --no-floss
   ```

## 5. Quy tắc an toàn khi đưa mẫu độc hại vào

- Mẫu chỉ nằm trong REMnux (`dataset/samples/`, đã nằm trong `.gitignore`). **Không bao giờ** chép mẫu sang Win10 hay sang máy host.
- **Ngắt card NAT của REMnux** (VM Settings → Network Adapter 2 → bỏ *Connected*) sau khi đã tải xong mẫu và tool, rồi mới phân tích.
- Không chạy mẫu. Toàn bộ hệ thống chỉ phân tích tĩnh.
- Không bật lại copy/paste, drag & drop hay Shared Folders.
- Chụp snapshot REMnux sạch trước khi đưa mẫu vào.

## 6. Lỗi đã gặp và cách xử lý

| Hiện tượng | Nguyên nhân | Cách xử lý |
|---|---|---|
| Máy host treo cứng | Chạy VirtualBox và VMware **cùng lúc** (hai hypervisor tranh nhau), cộng thêm thiếu RAM | Chỉ dùng một hypervisor. Tắt hết VM VirtualBox trước khi bật VMware. Tổng RAM cấp cho VM nên ≤ ~60% RAM host |
| Script provision đứng im sau bước cài Ollama | Installer Ollama tự mở cửa sổ "Welcome to Ollama", mà `Start-Process -Wait` chờ cả cây tiến trình | Tắt app Ollama bằng Task Manager hoặc `taskkill /f /t /im ollama*` (**chạy với quyền Admin**). Script dùng `ollama serve` qua scheduled task, không cần app GUI |
| Lúc khởi động Windows báo *"There is a file or folder called C:\Program"* | Một lần cài trước truyền đường dẫn `C:\Program Files\...` không có dấu nháy nên bị cắt, Ollama bị cài vào `C:\Program\` | Không ảnh hưởng chạy; script đã tự dò `C:\Program\ollama.exe`. Muốn sạch thì gỡ rồi cài lại |
| `ping 172.16.50.10` không trả lời nhưng `curl :11434` vẫn chạy | Windows Firewall chặn ICMP mặc định | Bình thường. Kiểm tra bằng `curl` |
| `.env` trỏ sai IP (`192.168.56.x`) | Bản `.env.example` cũ | Sửa thành `172.16.50.10` (đã sửa trong `.env.example`) |
| Model chạy rất chậm | VM không có GPU, Ollama chạy 100% CPU (`/api/ps` → `size_vram: 0`) | Xem [TIEN_DO.md](TIEN_DO.md) mục ước lượng thời gian. Chạy benchmark qua đêm |
