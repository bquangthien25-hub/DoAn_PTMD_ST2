<#
  Dựng Ollama trong VM Win10 (lab VMware, xem docs/LAB_VMWARE.md).
  Chạy trong PowerShell quyền Administrator:
      powershell -ExecutionPolicy Bypass -File .\windows_vmware_provision.ps1
  Script chạy lại nhiều lần được (idempotent). Các việc nó làm:
    1. Đặt IP tĩnh 172.16.50.10/24 cho card Host-Only (nhận diện theo MAC 00-50-56-3A-10-10)
    2. Cài Ollama từ C:\lab\OllamaSetup.exe nếu chưa có
    3. Đặt biến môi trường OLLAMA_* (chỉ lắng nghe trên IP Host-Only)
    4. Firewall: chỉ mở 11434/TCP cho subnet 172.16.50.0/24
    5. Scheduled task "OllamaServe" chạy `ollama serve` lúc khởi động (SYSTEM)
    6. Pull 3 mô hình: qwen2.5:3b / qwen2.5:7b / llama3.1:8b (Q4_K_M)
  Log: C:\lab\provision-vmw.log
  Lưu ý: nếu đổi MAC trong .vmx thì sửa MAC ở bước 1.
#>
$ErrorActionPreference = 'Continue'
Start-Transcript -Path C:\lab\provision-vmw.log -Force
# 1. Static IP on host-only NIC (VMware MAC 00-50-56-3A-10-10)
$nic = Get-NetAdapter | Where-Object { $_.MacAddress -eq '00-50-56-3A-10-10' }
if ($nic) {
  Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled -ErrorAction SilentlyContinue
  Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
  New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 172.16.50.10 -PrefixLength 24 -ErrorAction SilentlyContinue
  Set-NetConnectionProfile -InterfaceIndex $nic.ifIndex -NetworkCategory Private -ErrorAction SilentlyContinue
  Write-Host "Host-only NIC: $($nic.Name) -> 172.16.50.10"
} else { Write-Host 'ERROR host-only NIC not found'; Get-NetAdapter | Format-Table Name,MacAddress }
# 2. Ollama install
$exe = "$env:LOCALAPPDATA\Programs\Ollama\ollama.exe"
$sys = 'C:\Program Files\Ollama\ollama.exe'; $old = 'C:\Program\ollama.exe'
if (-not (Test-Path $exe) -and -not (Test-Path $sys) -and -not (Test-Path $old)) {
  Start-Process C:\lab\OllamaSetup.exe -ArgumentList '/VERYSILENT','/NORESTART','/SUPPRESSMSGBOXES' -Wait
}
$ollama = @($old,$exe,$sys) | Where-Object { Test-Path $_ } | Select-Object -First 1
Write-Host "ollama at: $ollama"
Get-Process ollama*,'ollama app' -ErrorAction SilentlyContinue | Stop-Process -Force
# 3. Env + serve wrapper
New-Item -ItemType Directory -Force C:\ollama\models | Out-Null
$envs = @{OLLAMA_HOST='172.16.50.10:11434'; OLLAMA_MODELS='C:\ollama\models'; OLLAMA_FLASH_ATTENTION='1';
  OLLAMA_KV_CACHE_TYPE='q8_0'; OLLAMA_NUM_PARALLEL='1'; OLLAMA_MAX_LOADED_MODELS='1'; OLLAMA_KEEP_ALIVE='30m'}
foreach ($k in $envs.Keys) { [Environment]::SetEnvironmentVariable($k, $envs[$k], 'Machine'); Set-Item "env:$k" $envs[$k] }
$cmd = "@echo off`r`n" + (($envs.GetEnumerator() | ForEach-Object { "set $($_.Key)=$($_.Value)" }) -join "`r`n") + "`r`n`"$ollama`" serve >> C:\lab\ollama-serve.log 2>&1`r`n"
Set-Content -Path C:\lab\ollama-serve.cmd -Value $cmd -Encoding ASCII
# disable tray app autostart
Remove-Item "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\Ollama.lnk" -ErrorAction SilentlyContinue
# 4. Firewall: only host-only subnet
Get-NetFirewallRule -DisplayName 'Ollama-HostOnly-11434' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'Ollama-HostOnly-11434' -Direction Inbound -Protocol TCP -LocalPort 11434 -RemoteAddress 172.16.50.0/24 -Action Allow -Profile Any | Out-Null
# 5. Startup task
Unregister-ScheduledTask -TaskName OllamaServe -Confirm:$false -ErrorAction SilentlyContinue
$a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c C:\lab\ollama-serve.cmd'
$t = New-ScheduledTaskTrigger -AtStartup
$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -AllowStartIfOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName OllamaServe -Action $a -Trigger $t -Settings $s -User SYSTEM -RunLevel Highest | Out-Null
Start-ScheduledTask -TaskName OllamaServe
Start-Sleep 8
# 6. Pull models
foreach ($m in 'qwen2.5:3b-instruct-q4_K_M','qwen2.5:7b-instruct-q4_K_M','llama3.1:8b-instruct-q4_K_M') {
  Write-Host "PULL $m"; & $ollama pull $m 2>&1 | Select-Object -Last 2
}
& $ollama list
Write-Host 'PROVISION DONE'
Stop-Transcript
