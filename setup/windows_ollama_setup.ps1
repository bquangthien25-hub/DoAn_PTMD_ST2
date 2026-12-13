<#
  windows_ollama_setup.ps1 - Tuần 1, Ngày 1-2: cấu hình Ollama trên Windows Host
  Chạy bằng PowerShell "Run as Administrator":
      powershell -ExecutionPolicy Bypass -File .\windows_ollama_setup.ps1 -HostOnlyIP 192.168.56.1 -HostOnlySubnet 192.168.56.0/24

  - Đặt biến môi trường hệ thống: OLLAMA_HOST (chỉ lắng nghe trên card Host-Only),
    OLLAMA_FLASH_ATTENTION=1, OLLAMA_KV_CACHE_TYPE=q8_0, OLLAMA_KEEP_ALIVE.
  - Tải 3 mô hình đối chiếu (Q4_K_M).
  - Tạo luật Windows Firewall CHỈ cho phép dải IP VMware Host-Only truy cập cổng 11434.
#>
param(
    [Parameter(Mandatory = $true)][string]$HostOnlyIP,       # IP Windows trên VMnet1, xem bằng ipconfig
    [Parameter(Mandatory = $true)][string]$HostOnlySubnet,   # vd 192.168.56.0/24
    [int]$Port = 11434,
    [switch]$SkipPull
)

$ErrorActionPreference = "Stop"

Write-Host "== 1. Biến môi trường Ollama (Machine scope) ==" -ForegroundColor Cyan
[Environment]::SetEnvironmentVariable("OLLAMA_HOST", "$($HostOnlyIP):$Port", "Machine")
[Environment]::SetEnvironmentVariable("OLLAMA_FLASH_ATTENTION", "1", "Machine")
[Environment]::SetEnvironmentVariable("OLLAMA_KV_CACHE_TYPE", "q8_0", "Machine")
[Environment]::SetEnvironmentVariable("OLLAMA_KEEP_ALIVE", "30m", "Machine")
[Environment]::SetEnvironmentVariable("OLLAMA_NUM_PARALLEL", "1", "Machine")
[Environment]::SetEnvironmentVariable("OLLAMA_MAX_LOADED_MODELS", "1", "Machine")
Get-ChildItem Env: | Where-Object Name -like "OLLAMA_*" | Format-Table -AutoSize
Write-Host "Lưu ý: thoát hẳn Ollama (khay hệ thống) rồi mở lại để áp dụng biến môi trường." -ForegroundColor Yellow

Write-Host "== 2. Luật Firewall chỉ cho dải Host-Only ==" -ForegroundColor Cyan
$ruleName = "Ollama-HostOnly-$Port"
Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Action Allow -Protocol TCP `
    -LocalPort $Port -LocalAddress $HostOnlyIP -RemoteAddress $HostOnlySubnet -Profile Any | Out-Null
Get-NetFirewallRule -DisplayName $ruleName | Get-NetFirewallAddressFilter | Format-List

if (-not $SkipPull) {
    Write-Host "== 3. Tải mô hình (Q4_K_M) ==" -ForegroundColor Cyan
    $env:OLLAMA_HOST = "$($HostOnlyIP):$Port"
    foreach ($m in @("qwen2.5:7b-instruct-q4_K_M", "llama3.1:8b-instruct-q4_K_M", "qwen2.5:3b-instruct-q4_K_M")) {
        Write-Host "ollama pull $m"
        ollama pull $m
    }
    ollama list
}

Write-Host "== 4. Thông tin phần cứng (đưa vào mục 3.1 báo cáo) ==" -ForegroundColor Cyan
Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors | Format-List
"{0:N1} GB RAM" -f ((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
Get-CimInstance Win32_VideoController | Select-Object Name, AdapterRAM, DriverVersion | Format-List
if (Get-Command nvidia-smi -ErrorAction SilentlyContinue) { nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv }

Write-Host "Kiểm tra từ REMnux:  curl http://$($HostOnlyIP):$Port/api/tags" -ForegroundColor Green
