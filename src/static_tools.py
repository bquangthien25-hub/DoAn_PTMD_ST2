"""
static_tools.py - Engine bóc tách đặc trưng tĩnh cho tệp PE (.exe/.dll).

Nguyên tắc: KHÔNG BAO GIỜ thực thi mẫu. Mọi thao tác chỉ đọc byte của tệp
(pefile, regex, YARA, FLOSS) và giải nén UPX bằng `upx -d` trên một BẢN SAO.

Các nhóm đặc trưng:
  1. Định danh: hash (MD5/SHA1/SHA256/imphash), kích thước, loại tệp, kiến trúc.
  2. Cấu trúc: DOS/PE/Optional Header, section + Shannon entropy, overlay,
     TLS callback, tài nguyên (resource), chữ ký số (Authenticode).
  3. IAT/EAT: hàm nhập theo DLL, hàm xuất (tệp .dll), ánh xạ nhóm hành vi MalAPI.
  4. Chuỗi & IOCs: strings ASCII/UTF-16 (hoặc FLOSS), lọc Regex URL/IP/domain/...
  5. YARA: nhận diện packer/compiler; tự động unpack UPX.
  6. .NET: phát hiện CLR, trích xuất tham chiếu kiểu/phương thức (dnfile, tùy chọn).

Dùng độc lập:  python -m src.static_tools <tệp> [--pretty]
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import ipaddress
import json
import math
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

import pefile

from . import config

# --------------------------------------------------------------------------- #
# Tiện ích chung
# --------------------------------------------------------------------------- #

STANDARD_SECTIONS = {
    ".text", ".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".idata", ".edata",
    ".tls", ".bss", ".crt", ".didat", ".gfids", ".00cfg", ".CRT", "CODE", "DATA",
    "BSS", ".textbss", ".sdata", ".xdata", ".giats", ".retplne", ".voltbl",
    ".fptable", ".orpc", ".wpp_sf", "PAGE", "INIT", ".debug", ".ndata", ".itext",
    ".rodata", ".eh_fram", ".buildid", ".gehcont", ".mrdata", ".detourc", ".detourd",
    ".sxdata", ".tlsdata", ".shared", "_RDATA",
}

PACKER_SECTION_HINTS = {
    "UPX0": "UPX", "UPX1": "UPX", "UPX2": "UPX", ".MPRESS1": "MPRESS", ".MPRESS2": "MPRESS",
    ".themida": "Themida", ".winlice": "WinLicense", ".vmp0": "VMProtect", ".vmp1": "VMProtect",
    ".vmp2": "VMProtect", ".aspack": "ASPack", ".adata": "ASPack", ".petite": "Petite",
    ".nsp0": "NsPack", ".nsp1": "NsPack", "pebundle": "PEBundle", ".enigma1": "Enigma",
    ".enigma2": "Enigma", ".packed": "Generic", ".perplex": "Perplex", "MEW": "MEW",
    ".boom": "Boomerang", ".kkrunchy": "kkrunchy",
}


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy theo bit/byte (0..8)."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _hashes(data: bytes) -> dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _dec(b: bytes | str | None) -> str:
    if b is None:
        return ""
    if isinstance(b, str):
        return b
    return b.decode("latin-1", errors="replace").rstrip("\x00")


def load_malapi(path: Path = config.MALAPI_PATH) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


_MALAPI_CACHE: dict[str, Any] | None = None


def _malapi() -> dict[str, Any]:
    global _MALAPI_CACHE
    if _MALAPI_CACHE is None:
        _MALAPI_CACHE = load_malapi()
    return _MALAPI_CACHE


def _api_base(name: str) -> str:
    """Chuẩn hóa tên API: bỏ hậu tố A/W khi tra cứu dự phòng."""
    return name[:-1] if len(name) > 3 and name[-1] in "AW" and name[-2].islower() else name


# --------------------------------------------------------------------------- #
# 1-2. Header, section, overlay, tài nguyên, chữ ký
# --------------------------------------------------------------------------- #

MACHINE = {0x14C: "x86 (PE32)", 0x8664: "x64 (PE32+)", 0xAA64: "ARM64", 0x1C0: "ARM"}
SUBSYSTEM = {1: "NATIVE", 2: "WINDOWS_GUI", 3: "WINDOWS_CUI", 9: "WINDOWS_CE_GUI",
             10: "EFI_APPLICATION", 16: "WINDOWS_BOOT_APPLICATION"}


def _is_reproducible(pe: pefile.PE) -> bool:
    """Debug Directory có mục IMAGE_DEBUG_TYPE_REPRO (16) => timestamp không phải thời điểm biên dịch."""
    try:
        return any(d.struct.Type == 16 for d in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or [])
    except Exception:
        return False


def analyze_headers(pe: pefile.PE, data: bytes) -> dict[str, Any]:
    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    is_dll = bool(fh.Characteristics & 0x2000)
    ts = fh.TimeDateStamp
    try:
        ts_str = _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        ts_str = "invalid"
    year = int(ts_str[:4]) if ts_str[:4].isdigit() else 0
    ep = oh.AddressOfEntryPoint
    ep_section = None
    for s in pe.sections:
        if s.contains_rva(ep):
            ep_section = _dec(s.Name)
            break
    dll_flags = oh.DllCharacteristics
    reproducible = _is_reproducible(pe)
    return {
        "file_type": "DLL" if is_dll else "EXE",
        "machine": MACHINE.get(fh.Machine, hex(fh.Machine)),
        "is_64bit": oh.Magic == 0x20B,
        "subsystem": SUBSYSTEM.get(oh.Subsystem, str(oh.Subsystem)),
        "compile_timestamp": ts_str,
        # Build reproducible (.NET/MSVC /Brepro): TimeDateStamp là giá trị băm, năm "tương lai" là bình thường
        "reproducible_build": reproducible,
        "timestamp_anomaly": ts == 0 or (not reproducible and (year > _dt.datetime.now().year or 0 < year < 1995)),
        "number_of_sections": fh.NumberOfSections,
        "entry_point_rva": hex(ep),
        "entry_point_section": ep_section,
        "entry_point_outside_text": ep_section not in (".text", "CODE", ".itext", None),
        "image_base": hex(oh.ImageBase),
        "size_of_image": oh.SizeOfImage,
        "checksum_declared": oh.CheckSum,
        "aslr": bool(dll_flags & 0x40),
        "dep_nx": bool(dll_flags & 0x100),
        "cfg": bool(dll_flags & 0x4000),
        "linker_version": f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}",
        "has_rich_header": pe.parse_rich_header() is not None,
    }


def analyze_sections(pe: pefile.PE) -> list[dict[str, Any]]:
    out = []
    for s in pe.sections:
        name = _dec(s.Name)
        ch = s.Characteristics
        execu, write = bool(ch & 0x20000000), bool(ch & 0x80000000)
        out.append({
            "name": name,
            "virtual_size": s.Misc_VirtualSize,
            "raw_size": s.SizeOfRawData,
            "entropy": round(s.get_entropy(), 3),
            "executable": execu,
            "writable": write,
            "rwx": execu and write,
            # Tên dạng "/4" là tên dài COFF (thông tin debug GCC) - không coi là bất thường
            "non_standard_name": name not in STANDARD_SECTIONS and not name.startswith("/"),
            "virtual_much_larger": s.SizeOfRawData == 0 and s.Misc_VirtualSize > 0
            or (s.SizeOfRawData > 0 and s.Misc_VirtualSize / s.SizeOfRawData > 10),
        })
    return out


def analyze_overlay(pe: pefile.PE, data: bytes) -> dict[str, Any]:
    off = pe.get_overlay_data_start_offset()
    if off is None:
        return {"present": False, "size": 0}
    ov = data[off:]
    sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    # Chữ ký Authenticode nằm ở cuối tệp (overlay) - không tính là overlay đáng ngờ
    sig_only = sec.VirtualAddress == off and sec.Size >= len(ov)
    return {
        "present": True,
        "offset": off,
        "size": len(ov),
        "entropy": round(shannon_entropy(ov[: 4 * 1024 * 1024]), 3),
        "is_signature_only": sig_only,
        "starts_with_mz": ov[:2] == b"MZ",
    }


def analyze_signature(pe: pefile.PE, data: bytes) -> dict[str, Any]:
    """Phát hiện Authenticode (chỉ có/không + tên người ký thô, KHÔNG xác minh chuỗi tin cậy)."""
    sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    if sec.VirtualAddress == 0 or sec.Size == 0:
        return {"signed": False, "signer_hints": []}
    blob = data[sec.VirtualAddress: sec.VirtualAddress + sec.Size]
    # Trích các chuỗi "O=..." / CN đơn giản trong chứng chỉ DER để gợi ý tên nhà phát hành
    hints = set()
    for m in re.finditer(rb"\x06\x03\x55\x04[\x03\x0a]\x0c?[\x0c\x13\x14\x16]?([\x04-\x7f])", blob):
        ln = m.group(1)[0]
        s = blob[m.end(): m.end() + ln]
        try:
            txt = s.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if txt.isprintable() and len(txt) > 3:
            hints.add(txt)
    return {"signed": True, "signature_size": sec.Size, "signer_hints": sorted(hints)[:8],
            "note": "Chỉ phát hiện sự hiện diện chữ ký; việc xác minh hợp lệ cần signtool/osslsigncode."}


def analyze_resources(pe: pefile.PE) -> dict[str, Any]:
    res = {"count": 0, "types": Counter(), "embedded_pe": 0, "high_entropy": 0, "largest": 0}
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return {"count": 0, "types": {}, "embedded_pe": 0, "high_entropy": 0, "largest": 0}

    def walk(entry, type_name):
        for e in getattr(entry, "entries", []):
            if hasattr(e, "directory"):
                walk(e.directory, type_name)
            elif hasattr(e, "data"):
                st = e.data.struct
                try:
                    blob = pe.get_data(st.OffsetToData, st.Size)
                except pefile.PEFormatError:
                    continue
                res["count"] += 1
                res["types"][type_name] += 1
                res["largest"] = max(res["largest"], st.Size)
                if blob[:2] == b"MZ":
                    res["embedded_pe"] += 1
                if st.Size > 1024 and shannon_entropy(blob) > 7.2:
                    res["high_entropy"] += 1

    for t in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        tname = pefile.RESOURCE_TYPE.get(t.id, _dec(t.name.string) if t.name else str(t.id))
        if hasattr(t, "directory"):
            walk(t.directory, str(tname))
    res["types"] = dict(res["types"])
    return res


def analyze_tls(pe: pefile.PE) -> dict[str, Any]:
    if not hasattr(pe, "DIRECTORY_ENTRY_TLS"):
        return {"present": False, "callbacks": 0}
    cb_va = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
    n = 0
    if cb_va:
        size = 8 if pe.OPTIONAL_HEADER.Magic == 0x20B else 4
        rva = cb_va - pe.OPTIONAL_HEADER.ImageBase
        for i in range(32):
            try:
                v = int.from_bytes(pe.get_data(rva + i * size, size), "little")
            except pefile.PEFormatError:
                break
            if v == 0:
                break
            n += 1
    return {"present": True, "callbacks": n}


# --------------------------------------------------------------------------- #
# 3. IAT / EAT và ánh xạ MalAPI
# --------------------------------------------------------------------------- #

def analyze_imports(pe: pefile.PE) -> dict[str, Any]:
    libs: dict[str, list[str]] = {}
    total, ordinals = 0, 0
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = _dec(entry.dll).lower()
        funcs = []
        for imp in entry.imports:
            total += 1
            if imp.name:
                funcs.append(_dec(imp.name))
            else:
                ordinals += 1
                funcs.append(f"ord#{imp.ordinal}")
        libs.setdefault(dll, []).extend(funcs)
    delay = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []):
        delay.append(_dec(entry.dll).lower())
        for imp in entry.imports:
            total += 1
            if imp.name:
                libs.setdefault(_dec(entry.dll).lower(), []).append(_dec(imp.name))
    return {"dll_count": len(libs), "function_count": total, "by_ordinal": ordinals,
            "libraries": libs, "delay_loaded": delay}


def analyze_exports(pe: pefile.PE) -> dict[str, Any]:
    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        return {"count": 0, "dll_name": None, "names": [], "forwarded": 0, "suspicious": []}
    ex = pe.DIRECTORY_ENTRY_EXPORT
    names, fwd = [], 0
    for s in ex.symbols:
        if s.forwarder:
            fwd += 1
        names.append(_dec(s.name) if s.name else f"ord#{s.ordinal}")
    sus_patterns = ("ServiceMain", "DllRegisterServer", "DllInstall", "Control_RunDLL", "StartW",
                    "Run", "Start", "Install", "DllCanUnloadNow", "DllGetClassObject", "rundll")
    suspicious = [n for n in names if any(n == p or n.startswith(p) for p in sus_patterns[:4])
                  or n in ("StartW", "Run", "Start", "Install", "Entry")]
    dll_name = None
    try:
        dll_name = _dec(pe.get_string_at_rva(ex.struct.Name))
    except Exception:  # noqa: BLE001
        pass
    return {"count": len(names), "dll_name": dll_name, "names": names, "forwarded": fwd,
            "suspicious": suspicious}


def map_malapi(api_names: list[str], dotnet_refs: list[str] | None = None) -> dict[str, Any]:
    db = _malapi()
    index: dict[str, str] = {}
    for cat, info in db["categories"].items():
        for a in info["apis"]:
            index.setdefault(a, cat)
            index.setdefault(_api_base(a), cat)
    hits: dict[str, list[str]] = {}
    for api in sorted(set(api_names)):
        cat = index.get(api) or index.get(_api_base(api))
        if cat:
            hits.setdefault(cat, []).append(api)
    # Ánh xạ .NET (tên lớp/phương thức thường gặp trong AgentTesla, AsyncRAT...)
    dn_hits: dict[str, list[str]] = {}
    for ref in dotnet_refs or []:
        for pat, cat in DOTNET_PATTERNS:
            if pat in ref:
                dn_hits.setdefault(cat, [])
                if ref not in dn_hits[cat]:
                    dn_hits[cat].append(ref)
    candidates: dict[str, list[str]] = {}
    for cat, apis in hits.items():
        for a in apis:
            t = db["api_to_technique"].get(a)
            if t:
                candidates.setdefault(t, []).append(a)
    for cat, refs in dn_hits.items():
        for t in DOTNET_TECH.get(cat, []):
            candidates.setdefault(t, []).extend(refs[:3])
    return {
        "categories": {c: {"count": len(v), "apis": v} for c, v in hits.items()},
        "dotnet_categories": {c: {"count": len(v), "refs": v} for c, v in dn_hits.items()},
        "candidate_techniques": {t: sorted(set(v))[:6] for t, v in candidates.items()},
    }


DOTNET_PATTERNS = [
    ("System.Net.WebClient", "Internet"), ("HttpWebRequest", "Internet"), ("System.Net.Sockets", "Internet"),
    ("TcpClient", "Internet"), ("System.Net.Mail.SmtpClient", "Internet"), ("FtpWebRequest", "Internet"),
    ("DownloadData", "Internet"), ("DownloadString", "Internet"), ("UploadData", "Internet"),
    ("CopyFromScreen", "Spying"), ("Clipboard::", "Spying"), ("GetAsyncKeyState", "Spying"),
    ("Microsoft.Win32.Registry", "Persistence"), ("RegistryKey", "Persistence"),
    ("System.Diagnostics.Process", "Execution"), ("ProcessStartInfo", "Execution"),
    ("Assembly::Load", "Evasion"), ("Assembly::LoadFile", "Evasion"), ("MethodBase::Invoke", "Evasion"), ("FromBase64String", "Evasion"),
    ("RijndaelManaged", "Ransomware"), ("AesCryptoServiceProvider", "Ransomware"), ("AesManaged", "Ransomware"),
    ("ProtectedData", "Credential"), ("Login Data", "Credential"), ("ManagementObjectSearcher", "Enumeration"),
    ("Win32_", "Enumeration"), ("Environment.MachineName", "Enumeration"), ("Environment.UserName", "Enumeration"),
    ("Debugger.IsAttached", "AntiDebugging"), ("IsDebuggerPresent", "AntiDebugging"),
]
DOTNET_TECH = {
    "Internet": ["T1071.001"], "Spying": ["T1113", "T1115"], "Persistence": ["T1112"],
    "Execution": ["T1106"], "Evasion": ["T1140", "T1620"], "Ransomware": ["T1486"],
    "Credential": ["T1555.003"], "Enumeration": ["T1082"], "AntiDebugging": ["T1622"],
}


# --------------------------------------------------------------------------- #
# 4. Chuỗi và IOCs
# --------------------------------------------------------------------------- #

ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")

IOC_PATTERNS = {
    "urls": re.compile(r"\b(?:https?|ftp)://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,200}", re.I),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{2,5})?\b"),
    "domains": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:com|net|org|info|biz|ru|cn|top|xyz|io|tk|ml|ga|cf|gq|pw|cc|su|online|site|club|onion|duckdns\.org|ddns\.net|no-ip\.org|vn)\b", re.I),
    "emails": re.compile(r"\b[A-Za-z0-9._%+\-]{2,}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,10}\b"),
    "registry": re.compile(r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|SOFTWARE|Software)\\[\\A-Za-z0-9 _\-.{}]{4,200}"),
    "file_paths": re.compile(r"(?:[A-Za-z]:\\|%[A-Za-z]+%\\|\\\\)[^\s\"'<>|*?]{3,200}"),
    "btc_wallets": re.compile(r"\b(?:bc1[a-z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
}

SUSPICIOUS_KEYWORDS = [
    "cmd.exe", "powershell", "-enc", "frombase64string", "invoke-expression", "iex(", "schtasks",
    "vssadmin", "delete shadows", "bcdedit", "wbadmin", "wmic", "reg add", "currentversion\\run",
    "netsh", "rundll32", "regsvr32", "mshta", "certutil", "bitsadmin", "sandboxie", "vmware",
    "virtualbox", "vbox", "qemu", "wireshark", "procmon", "ollydbg", "x64dbg", "ida", "keylog",
    "password", "passwd", "credential", "login data", "cookies", "wallet", "telegram", "discord",
    "smtp", "ftp://", "pastebin", "ngrok", "tor", ".onion", "ransom", "decrypt", "bitcoin",
    "mutex", "inject", "hollow", "shellcode", "bypass", "uac", "disableantispyware", "defender",
    "your files", "sqlite", "\\appdata\\", "\\temp\\", "startup",
]

BENIGN_DOMAINS = ("microsoft.com", "windows.com", "windowsupdate.com", "digicert.com", "verisign.com",
                  "symantec.com", "globalsign", "sectigo.com", "usertrust.com", "comodoca.com",
                  "w3.org", "xmlsoap.org", "openssl.org", "apache.org", "mozilla.org",
                  "videolan.org", "7-zip.org", "chiark.greenend.org.uk", "notepad-plus-plus.org",
                  "winscp.net", "entrust.net", "thawte.com", "godaddy.com", "letsencrypt.org",
                  "schemas.microsoft.com", "purl.org", "adobe.com", "ietf.org")


def extract_strings(data: bytes, use_floss: bool = True, path: Path | None = None,
                    limit: int = 20000) -> tuple[list[str], str]:
    """Trả về (danh sách chuỗi, công cụ đã dùng). Ưu tiên FLOSS nếu có (REMnux)."""
    if use_floss and path is not None and shutil.which("floss"):
        try:
            r = subprocess.run(["floss", "--quiet", "--json", "--no", "stack", "tight",
                                "--", str(path)], capture_output=True, timeout=180, text=True)
            if r.returncode == 0 and r.stdout.strip().startswith("{"):
                j = json.loads(r.stdout)
                strs = [s["string"] for s in j.get("strings", {}).get("static_strings", [])]
                strs += [s["string"] for s in j.get("strings", {}).get("decoded_strings", [])]
                return strs[:limit], "floss"
        except (subprocess.TimeoutExpired, json.JSONDecodeError, KeyError, OSError):
            pass
    out = [m.group().decode("ascii") for m in ASCII_RE.finditer(data)]
    out += [m.group().decode("utf-16le") for m in UTF16_RE.finditer(data)]
    return out[:limit], "builtin-regex"


def _is_public_ip(s: str) -> bool:
    try:
        ip = ipaddress.ip_address(s.split(":")[0])
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_reserved
                or ip.is_unspecified or ip.is_link_local)


def _looks_like_version(s: str) -> bool:
    # Loại các chuỗi phiên bản bị nhận nhầm là IP: 6.1.7600.016385, 4.0.0.0, 2.4.3.0
    # (địa chỉ kết thúc bằng .0 là địa chỉ mạng, gần như không bao giờ là IOC máy chủ)
    parts = s.split(":")[0].split(".")
    return any(len(p) > 1 and p.startswith("0") for p in parts) or parts[-1] == "0"


# Chuỗi chứa số phiên bản/assembly: mọi "IP" bên trong đều là số phiên bản
VERSION_CONTEXT = re.compile(r"version|assembly|culture=|publickeytoken", re.I)
# Namespace .NET trông giống domain (.io, .co...): System.IO, Microsoft.Win32.Registry
NAMESPACE_ROOTS = re.compile(r"^(System|Microsoft|Windows|Newtonsoft|Mono|Internal|Interop|MS|Avalonia|Xamarin)\.", re.I)


def _looks_like_namespace(d: str) -> bool:
    if NAMESPACE_ROOTS.match(d):
        return True
    labels = d.split(".")
    return any(c.isupper() for c in d) and all(re.match(r"^[A-Z][A-Za-z0-9]*$", x) for x in labels[:-1])


def extract_iocs(strings: list[str]) -> dict[str, list[str]]:
    iocs: dict[str, set[str]] = {k: set() for k in IOC_PATTERNS}
    for s in strings:
        if len(s) > 2000:
            s = s[:2000]
        for k, rx in IOC_PATTERNS.items():
            if k == "ipv4" and VERSION_CONTEXT.search(s):
                continue
            for m in rx.findall(s):
                iocs[k].add(m.strip().rstrip(".,;)"))
    iocs["ipv4"] = {i for i in iocs["ipv4"] if _is_public_ip(i) and not _looks_like_version(i)}
    iocs["domains"] = {d for d in iocs["domains"] if not d.lower().endswith(BENIGN_DOMAINS)
                       and not _looks_like_namespace(d)}
    iocs["urls"] = {u for u in iocs["urls"] if not any(b in u.lower() for b in BENIGN_DOMAINS)}
    # Ví BTC: giữ lại khi có ngữ cảnh rõ (tránh khớp nhầm chuỗi base58 ngẫu nhiên)
    if len(iocs["btc_wallets"]) > 5:
        iocs["btc_wallets"] = set()
    return {k: sorted(v)[: config.MAX_IOCS_PER_TYPE] for k, v in iocs.items()}


def suspicious_strings(strings: list[str], limit: int = config.MAX_STRINGS_TO_LLM) -> list[str]:
    out: list[str] = []
    seen = set()
    for s in strings:
        low = s.lower()
        if any(k in low for k in SUSPICIOUS_KEYWORDS):
            t = s.strip()[:160]
            if t and t.lower() not in seen:
                seen.add(t.lower())
                out.append(t)
        if len(out) >= limit:
            break
    return out


# --------------------------------------------------------------------------- #
# 5. YARA + UPX
# --------------------------------------------------------------------------- #

_YARA_CACHE: dict[str, Any] = {}


def run_yara(data: bytes, rules_dir: Path | None = None) -> list[dict[str, str]]:
    try:
        import yara  # type: ignore
    except ImportError:
        return [{"rule": "_yara_not_installed", "description": "pip install yara-python"}]
    rules_dir = Path(rules_dir or config.YARA_RULES_DIR)
    key = str(rules_dir)
    if key not in _YARA_CACHE:
        # Đọc luật bằng Python rồi compile(sources=...) vì libyara trên Windows không mở được
        # đường dẫn có ký tự không phải ASCII (vd D:\PTMD\ĐA\...)
        srcs = {f"r{i}": p.read_text(encoding="utf-8") for i, p in enumerate(sorted(rules_dir.glob("*.yar*")))}
        try:
            _YARA_CACHE[key] = yara.compile(sources=srcs) if srcs else None
        except Exception as e:  # noqa: BLE001
            return [{"rule": "_yara_error", "description": str(e)[:120]}]
    rules = _YARA_CACHE[key]
    if rules is None:
        return []
    try:
        matches = rules.match(data=data, timeout=60)
    except Exception as e:  # noqa: BLE001
        return [{"rule": "_yara_error", "description": str(e)[:120]}]
    return [{"rule": m.rule, "description": m.meta.get("description", "")} for m in matches]


def try_upx_unpack(path: Path) -> tuple[Path | None, str]:
    """Giải nén UPX trên bản sao tạm. Trả về (đường dẫn tệp đã giải nén | None, thông điệp)."""
    upx = shutil.which("upx")
    if not upx:
        return None, "không tìm thấy công cụ upx"
    tmpdir = Path(tempfile.mkdtemp(prefix="unpacked_"))
    out = tmpdir / (path.name + ".unpacked")
    try:
        r = subprocess.run([upx, "-d", "-q", "-o", str(out), str(path)],
                           capture_output=True, text=True, timeout=120)
    except (subprocess.TimeoutExpired, OSError) as e:
        return None, f"upx lỗi: {e}"
    if r.returncode == 0 and out.exists():
        return out, "giải nén UPX thành công"
    shutil.rmtree(tmpdir, ignore_errors=True)
    detail = (r.stderr or r.stdout or "").strip().splitlines()
    return None, "upx -d thất bại (có thể header UPX đã bị sửa đổi): " + (detail[-1] if detail else "")


# --------------------------------------------------------------------------- #
# 6. .NET
# --------------------------------------------------------------------------- #

def analyze_dotnet(path: Path, pe: pefile.PE) -> dict[str, Any]:
    clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
    if clr.VirtualAddress == 0:
        return {"is_dotnet": False}
    info: dict[str, Any] = {"is_dotnet": True, "member_refs": [], "type_refs": []}
    try:
        import dnfile  # type: ignore
    except ImportError:
        info["note"] = "cài dnfile để trích xuất metadata .NET"
        return info
    try:
        dn = dnfile.dnPE(str(path))
        md = dn.net.mdtables if dn.net else None
        if md is not None:
            if md.TypeRef:
                info["type_refs"] = sorted({f"{r.TypeNamespace}.{r.TypeName}" for r in md.TypeRef})[:1500]
            if md.MemberRef:
                refs = set()
                for r in md.MemberRef:
                    cls = getattr(r.Class, "row", None)
                    ns, tn = str(getattr(cls, "TypeNamespace", "") or ""), str(getattr(cls, "TypeName", "") or "")
                    cname = f"{ns}.{tn}" if ns and tn else tn
                    refs.add(f"{cname}::{r.Name}" if cname else str(r.Name))
                info["member_refs"] = sorted(refs)[:3000]
        dn.close()
    except Exception as e:  # noqa: BLE001
        info["note"] = f"dnfile lỗi: {str(e)[:100]}"
    return info


# --------------------------------------------------------------------------- #
# Hàm tổng hợp
# --------------------------------------------------------------------------- #

def detect_packers(sections: list[dict], yara_hits: list[dict], imports: dict) -> list[str]:
    found = set()
    for s in sections:
        if s["name"] in PACKER_SECTION_HINTS:
            found.add(PACKER_SECTION_HINTS[s["name"]])
    for y in yara_hits:
        r = y["rule"]
        if r.startswith(("Packer_", "Bundler_", "Compiler_Nuitka")):
            found.add(r.split("_", 1)[1])
    return sorted(found)


def packing_indicators(features: dict[str, Any]) -> dict[str, Any]:
    secs = features["sections"]
    exec_secs = [s for s in secs if s["executable"]] or secs
    max_exec_entropy = max((s["entropy"] for s in exec_secs), default=0.0)
    max_entropy = max((s["entropy"] for s in secs), default=0.0)
    n_imp = features["imports"]["function_count"]
    is_dotnet = features["dotnet"].get("is_dotnet", False)
    return {
        "file_entropy": features["file_entropy"],
        "max_section_entropy": max_entropy,
        "max_exec_section_entropy": max_exec_entropy,
        "import_count": n_imp,
        "low_imports": n_imp <= config.LOW_IMPORT_COUNT and not is_dotnet,
        "high_entropy": max_entropy > config.ENTROPY_PACKED or features["file_entropy"] > config.ENTROPY_PACKED,
        "rwx_sections": [s["name"] for s in secs if s["rwx"]],
        "non_standard_sections": [s["name"] for s in secs if s["non_standard_name"]],
        "only_loadlibrary_getprocaddress": _only_loader_apis(features["imports"]),
        "packers_detected": features["packers_detected"],
    }


def _only_loader_apis(imports: dict) -> bool:
    """Dấu hiệu kinh điển của packer: IAT tối thiểu chỉ gồm LoadLibrary* + GetProcAddress."""
    names = {f for fs in imports["libraries"].values() for f in fs}
    has_loader = any(n.startswith(("LoadLibrary", "LdrLoadDll")) for n in names)
    return 0 < len(names) <= 12 and has_loader and "GetProcAddress" in names


def extract_features(path: str | Path, *, use_floss: bool = True, auto_unpack: bool = True,
                     yara_dir: Path | None = None, _depth: int = 0) -> dict[str, Any]:
    """Bóc tách toàn bộ đặc trưng tĩnh của một tệp PE (không thực thi tệp)."""
    path = Path(path)
    data = path.read_bytes()
    feats: dict[str, Any] = {"file_name": path.name, "file_size": len(data), **_hashes(data)}
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except pefile.PEFormatError as e:
        feats.update({"is_pe": False, "error": f"Không phải PE hợp lệ: {e}"})
        return feats
    feats["is_pe"] = True
    try:
        feats["imphash"] = pe.get_imphash()
    except Exception:  # noqa: BLE001
        feats["imphash"] = ""
    feats["file_entropy"] = round(shannon_entropy(data), 3)
    feats["headers"] = analyze_headers(pe, data)
    feats["sections"] = analyze_sections(pe)
    feats["imports"] = analyze_imports(pe)
    feats["exports"] = analyze_exports(pe)
    feats["overlay"] = analyze_overlay(pe, data)
    feats["signature"] = analyze_signature(pe, data)
    feats["resources"] = analyze_resources(pe)
    feats["tls"] = analyze_tls(pe)
    feats["dotnet"] = analyze_dotnet(path, pe)
    pe.close()

    strings, tool = extract_strings(data, use_floss=use_floss, path=path)
    feats["strings_tool"] = tool
    feats["strings_total"] = len(strings)
    feats["iocs"] = extract_iocs(strings)
    feats["suspicious_strings"] = suspicious_strings(strings)

    api_names = [f for fs in feats["imports"]["libraries"].values() for f in fs]
    # API được tải động thường xuất hiện dưới dạng chuỗi -> tính cả chuỗi trùng tên API
    db_apis = {a for c in _malapi()["categories"].values() for a in c["apis"]}
    dyn = sorted({s for s in strings if s in db_apis and s not in api_names})
    feats["dynamic_api_strings"] = dyn[:80]
    dn_refs = feats["dotnet"].get("member_refs", []) + feats["dotnet"].get("type_refs", [])
    feats["malapi"] = map_malapi(api_names + dyn, dn_refs)

    feats["yara"] = run_yara(data, yara_dir)
    feats["packers_detected"] = detect_packers(feats["sections"], feats["yara"], feats["imports"])
    feats["packing"] = packing_indicators(feats)

    feats["unpacking"] = {"attempted": False}
    if auto_unpack and _depth == 0 and "UPX" in feats["packers_detected"]:
        out, msg = try_upx_unpack(path)
        feats["unpacking"] = {"attempted": True, "tool": "upx -d", "success": out is not None, "message": msg}
        if out is not None:
            inner = extract_features(out, use_floss=use_floss, auto_unpack=False,
                                     yara_dir=yara_dir, _depth=1)
            inner["file_name"] = path.name + " (unpacked)"
            feats["unpacked"] = inner
            shutil.rmtree(out.parent, ignore_errors=True)
    return feats


# --------------------------------------------------------------------------- #
# Rút gọn đặc trưng cho SLM (làm sạch, giới hạn kích thước ngữ cảnh)
# --------------------------------------------------------------------------- #

def build_llm_view(feats: dict[str, Any]) -> dict[str, Any]:
    """Chuyển đặc trưng đầy đủ thành JSON gọn, đã làm sạch để đưa vào SLM."""
    if not feats.get("is_pe"):
        return {"error": feats.get("error", "not PE")}
    src = feats.get("unpacked") or feats
    h = src["headers"]
    view: dict[str, Any] = {
        "file": {"name": feats["file_name"], "size": feats["file_size"], "sha256": feats["sha256"],
                 "type": h["file_type"], "arch": h["machine"], "subsystem": h["subsystem"],
                 "compile_time": h["compile_timestamp"], "timestamp_anomaly": h["timestamp_anomaly"],
                 "signed": feats["signature"]["signed"], "signer_hints": feats["signature"]["signer_hints"][:3],
                 "is_dotnet": src["dotnet"].get("is_dotnet", False)},
        "unpacking": feats["unpacking"],
        "packing": feats["packing"],
        "sections": [{k: s[k] for k in ("name", "entropy", "raw_size", "executable", "writable")}
                     for s in src["sections"]][:12],
        "entry_point_section": h["entry_point_section"],
        "imports_summary": {"dll_count": src["imports"]["dll_count"],
                            "function_count": src["imports"]["function_count"],
                            "dlls": sorted(src["imports"]["libraries"])[:25]},
        "malapi_categories": {c: v["apis"][: config.MAX_APIS_PER_CATEGORY]
                              for c, v in src["malapi"]["categories"].items()},
        "dotnet_capabilities": {c: v["refs"][:8] for c, v in src["malapi"]["dotnet_categories"].items()},
        "candidate_techniques_from_apis": src["malapi"]["candidate_techniques"],
        "dynamic_api_strings": src["dynamic_api_strings"][:25],
        "iocs": {k: v for k, v in src["iocs"].items() if v},
        "suspicious_strings": src["suspicious_strings"][:40],
        "yara": [y["rule"] for y in feats["yara"] if not y["rule"].startswith("_")],
        "overlay": {k: feats["overlay"].get(k) for k in ("present", "size", "entropy", "is_signature_only", "starts_with_mz")},
        "resources": {k: src["resources"][k] for k in ("count", "embedded_pe", "high_entropy")},
        "tls_callbacks": src["tls"]["callbacks"],
    }
    if h["file_type"] == "DLL":
        ex = src["exports"]
        view["exports"] = {"count": ex["count"], "dll_name": ex["dll_name"], "forwarded": ex["forwarded"],
                           "names": ex["names"][: config.MAX_EXPORTS_TO_LLM], "suspicious": ex["suspicious"]}
    return view


def main() -> None:
    ap = argparse.ArgumentParser(description="Bóc tách đặc trưng tĩnh tệp PE (không thực thi mẫu)")
    ap.add_argument("file")
    ap.add_argument("--llm-view", action="store_true", help="chỉ in phần JSON rút gọn cho SLM")
    ap.add_argument("--no-floss", action="store_true")
    ap.add_argument("--pretty", action="store_true")
    a = ap.parse_args()
    f = extract_features(a.file, use_floss=not a.no_floss)
    out = build_llm_view(f) if a.llm_view else f
    print(json.dumps(out, ensure_ascii=False, indent=2 if a.pretty else None, default=str))


if __name__ == "__main__":
    main()
