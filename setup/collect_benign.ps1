<#
  collect_benign.ps1 - Tuần 1, Ngày 3-5: gom 100 mẫu SẠCH (.exe/.dll) và đóng gói chuyển sang REMnux.

  Nhóm 1 (50 mẫu: 30 exe/20 dll): tệp gốc Microsoft trong System32 & SysWOW64 (ưu tiên LOLBins).
  Nhóm 2 (50 mẫu: 30 exe/20 dll): phần mềm bên thứ 3 hợp pháp (7-Zip, PuTTY, Notepad++, WinSCP, VLC)
         - Tải bản portable/cài đặt từ trang chủ, giải nén/cài vào thư mục -ThirdPartyDir.

  Chạy:  powershell -ExecutionPolicy Bypass -File .\collect_benign.ps1 -ThirdPartyDir D:\benign_src -OutDir D:\PTMD\benign_bundle
  Kết quả: <OutDir>\files\*  +  <OutDir>\benign_manifest.csv  +  benign_bundle.zip
#>
param(
    [Parameter(Mandatory = $true)][string]$ThirdPartyDir,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [int]$Seed = 2026
)
$ErrorActionPreference = "Stop"
$files = Join-Path $OutDir "files"
New-Item -ItemType Directory -Force -Path $files | Out-Null
$rows = New-Object System.Collections.Generic.List[object]
$rand = New-Object System.Random($Seed)

# LOLBins ưu tiên (tệp hệ thống chứa nhiều API nhạy cảm -> kiểm tra báo động giả)
$lolbins = @("rundll32.exe","regsvr32.exe","mshta.exe","certutil.exe","bitsadmin.exe","wmic.exe","powershell.exe",
             "cmd.exe","schtasks.exe","reg.exe","sc.exe","netsh.exe","msiexec.exe","cscript.exe","wscript.exe",
             "taskmgr.exe","svchost.exe","lsass.exe","winlogon.exe","explorer.exe")

function Add-Signed($candidates, [int]$need, [int]$group, [string]$groupName, [string]$requiredSigner) {
    $picked = 0
    foreach ($f in $candidates) {
        if ($picked -ge $need) { break }
        try { $sig = Get-AuthenticodeSignature -FilePath $f.FullName } catch { continue }
        # Tệp hệ thống nhiều khi ký bằng catalog -> Status Valid nhưng SignerCertificate có thể từ catalog
        if ($sig.Status -ne "Valid") { continue }
        if ($requiredSigner -and ($sig.SignerCertificate.Subject -notmatch $requiredSigner)) { continue }
        $sha = (Get-FileHash -Algorithm SHA256 $f.FullName).Hash.ToLower()
        if ($script:rows | Where-Object { $_.sha256 -eq $sha }) { continue }
        $ext = $f.Extension.TrimStart(".").ToLower()
        Copy-Item $f.FullName (Join-Path $files "$sha.$ext")
        $script:rows.Add([pscustomobject]@{
            sha256 = $sha; original_name = $f.Name; source_path = $f.FullName; file_ext = $ext
            group = $group; group_name = $groupName; label = "benign"
            signer = ($sig.SignerCertificate.Subject -replace ",.*$", "")
            product = $f.VersionInfo.ProductName; version = $f.VersionInfo.FileVersion })
        $picked++
    }
    Write-Host ("  {0}: lấy {1}/{2}" -f $groupName, $picked, $need)
}

function Shuffle($arr) { $arr | Sort-Object { $rand.Next() } }

Write-Host "== Nhóm 1: tệp hệ thống Windows ==" -ForegroundColor Cyan
$sysExe = Get-ChildItem "$env:WINDIR\System32\*.exe","$env:WINDIR\SysWOW64\*.exe" -ErrorAction SilentlyContinue |
          Where-Object { $_.Length -gt 20KB -and $_.Length -lt 30MB }
$lol = $sysExe | Where-Object { $lolbins -contains $_.Name.ToLower() } | Sort-Object Name -Unique
$rest = Shuffle ($sysExe | Where-Object { $lolbins -notcontains $_.Name.ToLower() })
Add-Signed (@($lol) + @($rest)) 30 1 "benign_os" "Microsoft"
$sysDll = Shuffle (Get-ChildItem "$env:WINDIR\System32\*.dll","$env:WINDIR\SysWOW64\*.dll" -ErrorAction SilentlyContinue |
          Where-Object { $_.Length -gt 20KB -and $_.Length -lt 30MB })
Add-Signed $sysDll 20 1 "benign_os" "Microsoft"

Write-Host "== Nhóm 2: phần mềm bên thứ 3 ==" -ForegroundColor Cyan
$tpExe = Shuffle (Get-ChildItem $ThirdPartyDir -Recurse -Include *.exe | Where-Object { $_.Length -gt 10KB -and $_.Length -lt 60MB })
$tpDll = Shuffle (Get-ChildItem $ThirdPartyDir -Recurse -Include *.dll | Where-Object { $_.Length -gt 10KB -and $_.Length -lt 60MB })
Add-Signed $tpExe 30 2 "benign_thirdparty" $null
Add-Signed $tpDll 20 2 "benign_thirdparty" $null
# Một số DLL plugin (VLC, Notepad++) không ký riêng -> nếu thiếu, cho phép lấy DLL chưa ký từ cùng thư mục sản phẩm
$need = 20 - ($rows | Where-Object { $_.group -eq 2 -and $_.file_ext -eq "dll" }).Count
if ($need -gt 0) {
    Write-Host "  Bổ sung $need DLL chưa ký (ghi chú signer = unsigned)" -ForegroundColor Yellow
    foreach ($f in $tpDll) {
        if ($need -le 0) { break }
        $sha = (Get-FileHash -Algorithm SHA256 $f.FullName).Hash.ToLower()
        if ($rows | Where-Object { $_.sha256 -eq $sha }) { continue }
        Copy-Item $f.FullName (Join-Path $files "$sha.dll")
        $rows.Add([pscustomobject]@{ sha256 = $sha; original_name = $f.Name; source_path = $f.FullName; file_ext = "dll"
            group = 2; group_name = "benign_thirdparty"; label = "benign"; signer = "unsigned"
            product = $f.VersionInfo.ProductName; version = $f.VersionInfo.FileVersion })
        $need--
    }
}

$manifest = Join-Path $OutDir "benign_manifest.csv"
$rows | Export-Csv -NoTypeInformation -Encoding UTF8 $manifest
Compress-Archive -Force -Path $files, $manifest -DestinationPath (Join-Path $OutDir "benign_bundle.zip")
Write-Host ("Tổng: {0} mẫu sạch. Chuyển benign_bundle.zip sang REMnux (scp/shared folder)." -f $rows.Count) -ForegroundColor Green
$rows | Group-Object group, file_ext | Select-Object Name, Count | Format-Table
