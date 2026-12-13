/*
  Luật YARA nhận diện trình đóng gói / trình biên dịch (chỉ mang tính nhận diện,
  dùng cho phân tích tĩnh). Có thể bổ sung bộ luật cộng đồng trên REMnux
  (vd. /usr/local/share/yara-rules) qua tham số --yara-dir.
*/
import "pe"

rule Packer_UPX
{
    meta: description = "Đóng gói UPX (section UPX0/UPX1 hoặc chữ ký UPX!)"
    strings: $s = "UPX!"
    condition:
        uint16(0) == 0x5A4D and
        ( for any i in (0..pe.number_of_sections - 1): (pe.sections[i].name == "UPX0" or pe.sections[i].name == "UPX1") or $s )
}

rule Packer_MPRESS
{
    meta: description = "Đóng gói MPRESS"
    condition:
        uint16(0) == 0x5A4D and
        for any i in (0..pe.number_of_sections - 1): (pe.sections[i].name == ".MPRESS1" or pe.sections[i].name == ".MPRESS2")
}

rule Packer_Themida_WinLicense
{
    meta: description = "Dấu hiệu Themida/WinLicense (section .themida/.winlice)"
    condition:
        uint16(0) == 0x5A4D and
        for any i in (0..pe.number_of_sections - 1): (pe.sections[i].name == ".themida" or pe.sections[i].name == ".winlice")
}

rule Packer_VMProtect
{
    meta: description = "Dấu hiệu VMProtect (section .vmp0/.vmp1)"
    condition:
        uint16(0) == 0x5A4D and
        for any i in (0..pe.number_of_sections - 1): (pe.sections[i].name == ".vmp0" or pe.sections[i].name == ".vmp1" or pe.sections[i].name == ".vmp2")
}

rule Packer_ASPack
{
    meta: description = "Đóng gói ASPack"
    condition:
        uint16(0) == 0x5A4D and
        for any i in (0..pe.number_of_sections - 1): (pe.sections[i].name == ".aspack" or pe.sections[i].name == ".adata")
}

rule Bundler_PyInstaller
{
    meta: description = "Tệp đóng gói PyInstaller"
    strings:
        $a = "PyInstaller" ascii
        $b = "_MEIPASS" ascii
        $c = "pyi-runtime-tmpdir" ascii
        $magic = { 4D 45 49 0C 0B 0A 0B 0E }
    condition: uint16(0) == 0x5A4D and (2 of ($a, $b, $c) or $magic)
}

rule Compiler_Nuitka
{
    meta: description = "Tệp biên dịch bằng Nuitka"
    strings:
        $a = "nuitka" nocase ascii
        $b = "NUITKA_ONEFILE_PARENT" ascii wide
    condition: uint16(0) == 0x5A4D and any of them
}

rule Runtime_DotNet
{
    meta: description = "Tệp .NET (CLR) - IAT gần như rỗng là bình thường"
    condition: uint16(0) == 0x5A4D and pe.number_of_rva_and_sizes > 14 and pe.data_directories[14].virtual_address != 0
}

rule Installer_NSIS
{
    meta: description = "Bộ cài NSIS (thường gặp ở phần mềm hợp pháp lẫn dropper)"
    strings: $a = "Nullsoft Install System" ascii wide
    condition: uint16(0) == 0x5A4D and $a
}

rule Installer_InnoSetup
{
    meta: description = "Bộ cài Inno Setup"
    strings: $a = "Inno Setup" ascii wide
    condition: uint16(0) == 0x5A4D and $a
}
