#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Hardened standalone release builder & PE verifier for PcCryptor (BLK-04).

Builds the Rust workspace in release mode into an isolated target directory
(`rust/target/hardened`) via `--workspace --release --locked --offline` with strict
`-D warnings` and `--remap-path-prefix` passed via `CARGO_ENCODED_RUSTFLAGS`
(`\x1f`-delimited, space-safe, with `RUSTFLAGS` unset in the child environment),
so subsequent `cargo test --workspace --release` runs cannot clobber the hardened
release artifacts.

Verifies PE32+ hardening invariants on both `PcCryptor.exe` and `pccryptor-cli.exe`:
  - PE32+ subsystem (`WINDOWS_GUI` for `PcCryptor.exe`, `WINDOWS_CUI` for `pccryptor-cli.exe`)
  - DllCharacteristics includes `HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE` (`0x8160`)
  - Embedded PE `.rsrc` `RT_MANIFEST(24, ID=1)` (`asInvoker`, Win10/11 `supportedOS`,
    `longPathAware=true`, `PerMonitorV2`, plus ComCtl32 v6 for GUI) and `RT_VERSION(16, ID=1)`
    (`VS_FIXEDFILEINFO` + live Win32 `version.dll` check matching workspace version) on BOTH EXEs
  - `0` forbidden network DLLs in both Import Directory (`DataDirectory[1]`) and
    Delay Import Directory (`DataDirectory[13]`)
  - `0` bytes PE Debug Directory (`DataDirectory[6]`)
  - `0` PDB / host user / Cargo registry / workspace / Windows drive-letter path strings
    in both ASCII and UTF-16LE scans
  - Prints exact byte size and SHA-256 for both final release artifacts.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import hashlib
import os
import re
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.dont_write_bytecode = True

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            # Best-effort UTF-8 console reconfiguration for non-TTY/redirected streams.
            pass

BUILD_TIMEOUT_SEC = 900

IMAGE_SUBSYSTEM_WINDOWS_GUI = 2
IMAGE_SUBSYSTEM_WINDOWS_CUI = 3
# HIGH_ENTROPY_VA (0x0020) | DYNAMIC_BASE (0x0040) | NX_COMPAT (0x0100) | TERMINAL_SERVER_AWARE (0x8000)
REQUIRED_DLL_CHARS = 0x8160

RT_ICON = 3
RT_GROUP_ICON = 14
RT_VERSION = 16
RT_MANIFEST = 24
IDI_APP_ICON = 1
VS_VERSION_INFO_ID = 1
CREATEPROCESS_MANIFEST_RESOURCE_ID = 1
VS_FFI_SIGNATURE = 0xFEEF04BD
WIN10_11_SUPPORTED_OS_GUID = "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"
EXPECTED_ICO_REL_PATH = Path("docs") / "design" / "assets" / "pccryptor.ico"
EXPECTED_ICO_SHA256 = "9a5df019aa86fb1fdbfdc9bc9c9045fabae2e14297fda5780d78adaa50c4aaa9"
EXPECTED_ICO_DIMS = [16, 24, 32, 48, 64, 128, 256]

FORBIDDEN_NETWORK_DLLS = {
    "ws2_32.dll",
    "wsock32.dll",
    "winhttp.dll",
    "wininet.dll",
    "dnsapi.dll",
    "iphlpapi.dll",
    "urlmon.dll",
    "cryptnet.dll",
    "mswsock.dll",
    "httpapi.dll",
    "netapi32.dll",
    "wlanapi.dll",
    "rasapi32.dll",
    "secur32.dll",
    "rpcrt4.dll",
    "sspicli.dll",
    "schannel.dll",
    "mpr.dll",
}

# Non-KnownDLL hijack-sensitive or redundant DLLs prohibited from static IAT (`CRT-05`, `CRT-02`).
# `dwmapi.dll`, `wtsapi32.dll`, and `wer.dll` MUST be loaded dynamically with
# `LOAD_LIBRARY_SEARCH_SYSTEM32` after `SetDefaultDllDirectories`.
FORBIDDEN_STATIC_HIJACK_DLLS = {
    "dwmapi.dll",
    "wtsapi32.dll",
    "wer.dll",
    "bcrypt.dll",
}

# Unmistakable compile-time marker embedded ONLY in isolated non-packaged Barrier 2
# `forensic-ram-audit` binaries (`--cfg pccryptor_forensic_allow_vm_read`). Production
# verification MUST reject any binary containing this marker (`CRT5-01`).
FORENSIC_AUDIT_ALLOW_VM_READ_MARKER = b"PCCRYPTOR_FORENSIC_AUDIT_ALLOW_VM_READ_NOT_FOR_RELEASE\x00"

# Exact 68-byte `.rodata` self-relative `SECURITY_DESCRIPTOR` embedded by `secure_mem.rs`
# (`THREAD_PROTECTED_SD`: `S-1-3-4 = 0x0010_0800` + `S-1-5-18 = 0x001F_FFFF`, `CRT6-H1`).
THREAD_PROTECTED_SD_BYTES = bytes(
    [
        0x01, 0x00, 0x04, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x30, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x14, 0x00, 0x00, 0x08, 0x10, 0x00,
        0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x04, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x14, 0x00, 0xFF, 0xFF, 0x1F, 0x00,
        0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00,
    ]
)

# Required startup process-hardening Win32 APIs statically imported from `kernel32.dll`
# on BOTH `PcCryptor.exe` and `pccryptor-cli.exe` (`CRT-01`, `CRT-02`, `CRT-05`, `CRT-10`).
REQUIRED_KERNEL32_HARDENING_IMPORTS = {
    "SetProcessWorkingSetSizeEx",
    "SetDefaultDllDirectories",
    "SetDllDirectoryW",
    "SetErrorMode",
    "SetUnhandledExceptionFilter",
    "SetProcessMitigationPolicy",
    "LoadLibraryExW",
    "GetProcAddress",
}


def normalize_dll_name(name: str) -> str:
    low = name.strip().lower()
    return low if low.endswith(".dll") else f"{low}.dll"

# Match printable ASCII / UTF-16LE Windows drive-letter paths (avoiding false positives on
# x86-64 `.text` machine code such as REX `0x42..0x46` + `0x3A` (`cmp`) + `0x5C` (ModRM/SIB)).
ASCII_DRIVE_PATH_RE = re.compile(
    rb"(?<![A-Za-z])[A-Za-z]:(?:\\|/(?!/))[A-Za-z0-9._\-][\x20-\x7E]{2,119}"
)
UTF16LE_DRIVE_PATH_RE = re.compile(
    rb"(?<![A-Za-z]\x00)[A-Za-z]\x00:\x00(?:\\\x00|/\x00(?!/\x00))(?:[\x20-\x7E]\x00){2,120}"
)


def hardened_target_dir(repo_root: Path) -> Path:
    return repo_root / "rust" / "target" / "hardened"


def hardened_release_dir(repo_root: Path) -> Path:
    return hardened_target_dir(repo_root) / "release"


def forensic_ram_audit_target_dir(repo_root: Path) -> Path:
    """Isolated non-packaged target dir for Barrier 2 ReadProcessMemory RAM-wipe scans (`CRT5-01`)."""
    return repo_root / "rust" / "target" / "forensic-ram-audit"


def forensic_ram_audit_release_dir(repo_root: Path) -> Path:
    return forensic_ram_audit_target_dir(repo_root) / "release"


def rva_to_offset(rva: int, sections: list[tuple[int, int, int, int]]) -> int | None:
    for vaddr, _vsize, raw_ptr, raw_size in sections:
        if raw_size > 0 and vaddr <= rva < vaddr + raw_size:
            return raw_ptr + (rva - vaddr)
    return None


def _mapped_rva_to_offset(
    rva: int, length: int, sections: list[tuple[int, int, int, int]]
) -> int | None:
    """Map [rva, rva + length) strictly within a section's mapped file extent min(raw_size, vsize) (KB-14J-01)."""
    if length <= 0:
        return None
    for vaddr, vsize, raw_ptr, raw_size in sections:
        eff_len = min(raw_size, vsize) if vsize > 0 else raw_size
        if eff_len >= length and vaddr <= rva and (rva + length) <= (vaddr + eff_len):
            return raw_ptr + (rva - vaddr)
    return None


def _read_c_string_at_rva(
    data: bytes, rva: int, sections: list[tuple[int, int, int, int]]
) -> str | None:
    """Read a NUL-terminated ASCII string strictly within a section's mapped min(raw_size, vsize) extent (CRT11-L04)."""
    for vaddr, vsize, raw_ptr, raw_size in sections:
        eff_len = min(raw_size, vsize) if vsize > 0 else raw_size
        if eff_len > 0 and vaddr <= rva < vaddr + eff_len:
            off = raw_ptr + (rva - vaddr)
            sec_raw_end = min(len(data), raw_ptr + eff_len)
            if off >= sec_raw_end:
                return None
            end = data.find(b"\x00", off, sec_raw_end)
            if end == -1:
                return None
            return data[off:end].decode("ascii", errors="replace").lower()
    return None


def parse_pe_metadata(data: bytes) -> dict[str, object]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("Not a valid MZ executable")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE signature")

    coff_off = e_lfanew + 4
    machine, num_sections, coff_timestamp, ptr_symtab, num_syms, opt_size, _ = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    opt_off = coff_off + 20
    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    if opt_magic != 0x20B:
        raise ValueError(f"Expected PE32+ (0x20B), found 0x{opt_magic:x}")

    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
    num_rva_and_sizes = struct.unpack_from("<I", data, opt_off + 108)[0]
    data_dirs_off = opt_off + 112

    sec_off = opt_off + opt_size
    sections: list[tuple[int, int, int, int]] = []
    section_names: list[str] = []
    section_characteristics: list[int] = []
    for idx in range(num_sections):
        entry_off = sec_off + idx * 40
        raw_sec_name = data[entry_off : entry_off + 8].split(b"\x00", 1)[0]
        sec_name = raw_sec_name.decode("ascii", errors="replace")
        section_names.append(sec_name)
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, entry_off + 8)
        sec_chars = struct.unpack_from("<I", data, entry_off + 36)[0]
        sections.append((vaddr, vsize, raw_ptr, raw_size))
        section_characteristics.append(sec_chars)
    debug_sections = [n for n in section_names if n.lower().startswith(".debug")]

    imported_dlls: list[str] = []
    imported_functions: dict[str, list[str]] = {}
    ntdll_nt_set_security_object_iat_rva: int | None = None
    if num_rva_and_sizes > 1:
        imp_rva, imp_size = struct.unpack_from("<II", data, data_dirs_off + 1 * 8)
        if imp_rva != 0 and imp_size != 0:
            imp_off = _mapped_rva_to_offset(imp_rva, imp_size, sections)
            if imp_off is None or imp_off + imp_size > len(data):
                raise ValueError(
                    f"CRT11-L04 Import directory RVA 0x{imp_rva:x} (+{imp_size} B) outside mapped sections"
                )
            cursor = imp_off
            imp_end = imp_off + imp_size
            while cursor + 20 <= imp_end:
                orig_first_thunk, _, _, name_rva, first_thunk = struct.unpack_from(
                    "<IIIII", data, cursor
                )
                if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
                    break
                if name_rva == 0:
                    raise ValueError(f"Import descriptor at 0x{cursor:x} has null name_rva")
                dll_name = _read_c_string_at_rva(data, name_rva, sections)
                if not dll_name:
                    raise ValueError(f"Import descriptor name_rva 0x{name_rva:x} undecodable")
                norm_dll = normalize_dll_name(dll_name)
                imported_dlls.append(norm_dll)

                thunk_rva = orig_first_thunk if orig_first_thunk != 0 else first_thunk
                funcs = imported_functions.setdefault(norm_dll, [])
                if thunk_rva != 0:
                    thunk_off = _mapped_rva_to_offset(thunk_rva, 8, sections)
                    if thunk_off is None:
                        raise ValueError(
                            f"CRT11-L04 Import thunk table RVA 0x{thunk_rva:x} for {norm_dll} outside mapped sections"
                        )
                    tcur = thunk_off
                    slot_idx = 0
                    while tcur + 8 <= len(data):
                        if _mapped_rva_to_offset(thunk_rva + slot_idx * 8, 8, sections) is None:
                            raise ValueError(
                                f"CRT11-L04 Import thunk table for {norm_dll} truncated past mapped section"
                            )
                        thunk_val = struct.unpack_from("<Q", data, tcur)[0]
                        if thunk_val == 0:
                            break
                        if (thunk_val & 0x8000_0000_0000_0000) == 0:
                            ibn_rva = int(thunk_val & 0x7FFF_FFFF)
                            ibn_off = _mapped_rva_to_offset(ibn_rva, 3, sections)
                            if ibn_off is not None and ibn_off + 2 < len(data):
                                fn_name = _read_c_string_at_rva(data, ibn_rva + 2, sections)
                                if fn_name is not None:
                                    # Preserve exact case for IAT function names (`NtSetSecurityObject`, etc.)
                                    raw_end = data.find(b"\x00", ibn_off + 2)
                                    exact_fn = data[ibn_off + 2 : raw_end].decode(
                                        "ascii", errors="replace"
                                    )
                                    funcs.append(exact_fn)
                                    if (
                                        norm_dll == "ntdll.dll"
                                        and exact_fn == "NtSetSecurityObject"
                                        and first_thunk != 0
                                    ):
                                        ntdll_nt_set_security_object_iat_rva = (
                                            first_thunk + slot_idx * 8
                                        )
                        tcur += 8
                        slot_idx += 1
                cursor += 20

    rsrc_rva = 0
    rsrc_dir_size = 0
    if num_rva_and_sizes > 2:
        rsrc_rva, rsrc_dir_size = struct.unpack_from("<II", data, data_dirs_off + 2 * 8)

    pdata_rva = 0
    pdata_dir_size = 0
    pdata_functions: dict[int, int] = {}
    if num_rva_and_sizes > 3:
        pdata_rva, pdata_dir_size = struct.unpack_from("<II", data, data_dirs_off + 3 * 8)
        if pdata_rva != 0 and pdata_dir_size >= 12:
            pdata_off = _mapped_rva_to_offset(pdata_rva, pdata_dir_size, sections)
            if pdata_off is None or pdata_off + pdata_dir_size > len(data):
                raise ValueError(
                    f"CRT11-L04 PE Exception (.pdata) directory RVA 0x{pdata_rva:x} (+{pdata_dir_size} B) outside mapped sections"
                )
            pcur = pdata_off
            pend = pdata_off + pdata_dir_size
            while pcur + 12 <= pend:
                begin_rva, end_rva, unwind_rva = struct.unpack_from("<III", data, pcur)
                if begin_rva == 0 and end_rva == 0 and unwind_rva == 0:
                    break
                if begin_rva < end_rva:
                    pdata_functions[begin_rva] = end_rva
                pcur += 12

    reloc_rva = 0
    reloc_dir_size = 0
    reloc_dir64_rvas: set[int] = set()
    if num_rva_and_sizes > 5:
        reloc_rva, reloc_dir_size = struct.unpack_from("<II", data, data_dirs_off + 5 * 8)
        if reloc_rva != 0 and reloc_dir_size >= 8:
            reloc_off = _mapped_rva_to_offset(reloc_rva, reloc_dir_size, sections)
            if reloc_off is None or reloc_off + reloc_dir_size > len(data):
                raise ValueError(
                    f"CRT11-L04 PE Base Relocation directory RVA 0x{reloc_rva:x} (+{reloc_dir_size} B) outside mapped sections"
                )
            rcur = reloc_off
            rend = reloc_off + reloc_dir_size
            while rcur + 8 <= rend:
                page_rva, blk_sz = struct.unpack_from("<II", data, rcur)
                if blk_sz < 8 or rcur + blk_sz > rend:
                    break
                entry_cnt = (blk_sz - 8) // 2
                for j in range(entry_cnt):
                    ent = struct.unpack_from("<H", data, rcur + 8 + j * 2)[0]
                    if (ent >> 12) == 10:  # IMAGE_REL_BASED_DIR64
                        reloc_dir64_rvas.add(page_rva + (ent & 0x0FFF))
                rcur += blk_sz

    debug_rva = 0
    debug_dir_size = 0
    if num_rva_and_sizes > 6:
        debug_rva, debug_dir_size = struct.unpack_from("<II", data, data_dirs_off + 6 * 8)

    tls_rva = 0
    tls_dir_size = 0
    tls_addr_of_callbacks_slot_rva = 0
    tls_callback_table_rva = 0
    tls_callback_rvas: list[int] = []
    if num_rva_and_sizes > 9:
        tls_rva, tls_dir_size = struct.unpack_from("<II", data, data_dirs_off + 9 * 8)
        if tls_rva != 0 and tls_dir_size >= 40:
            tls_off = _mapped_rva_to_offset(tls_rva, 40, sections)
            if tls_off is None or tls_off + 40 > len(data):
                raise ValueError(
                    f"CRT11-L04 PE TLS directory RVA 0x{tls_rva:x} (+40 B) outside mapped sections"
                )
            tls_addr_of_callbacks_slot_rva = tls_rva + 24
            addr_of_callbacks_va = struct.unpack_from("<Q", data, tls_off + 24)[0]
            if addr_of_callbacks_va != 0:
                if addr_of_callbacks_va < image_base:
                    raise ValueError(
                        f"PE TLS AddressOfCallBacks VA 0x{addr_of_callbacks_va:x} < image_base 0x{image_base:x}"
                    )
                cb_table_rva = int(addr_of_callbacks_va - image_base)
                tls_callback_table_rva = cb_table_rva
                cb_off = _mapped_rva_to_offset(cb_table_rva, 8, sections)
                if cb_off is None or cb_off + 8 > len(data):
                    raise ValueError(
                        f"CRT11-L04 PE TLS AddressOfCallBacks RVA 0x{cb_table_rva:x} outside mapped sections"
                    )
                found_null_terminator = False
                for idx in range(64):
                    if (
                        _mapped_rva_to_offset(cb_table_rva, (idx + 1) * 8, sections) is None
                        or cb_off + (idx + 1) * 8 > len(data)
                    ):
                        raise ValueError(
                            f"CRT11-L04 PE TLS callback table RVA 0x{cb_table_rva:x} "
                            f"(+{(idx + 1) * 8} B) exceeds mapped section extent"
                        )
                    cb_va = struct.unpack_from("<Q", data, cb_off + idx * 8)[0]
                    if cb_va == 0:
                        found_null_terminator = True
                        break
                    if cb_va < image_base:
                        raise ValueError(
                            f"PE TLS callback[{idx}] VA 0x{cb_va:x} < image_base 0x{image_base:x}"
                        )
                    tls_callback_rvas.append(int(cb_va - image_base))
                if not found_null_terminator:
                    raise ValueError(
                        f"CRT11-L04 PE TLS callback table RVA 0x{cb_table_rva:x} missing NULL terminator within 64 entries"
                    )

    delay_imported_dlls: list[str] = []
    delay_rva = 0
    delay_dir_size = 0
    if num_rva_and_sizes > 13:
        delay_rva, delay_dir_size = struct.unpack_from("<II", data, data_dirs_off + 13 * 8)
        if delay_rva != 0 and delay_dir_size != 0:
            delay_off = _mapped_rva_to_offset(delay_rva, delay_dir_size, sections)
            if delay_off is None or delay_off + delay_dir_size > len(data):
                raise ValueError(
                    f"CRT11-L04 Delay Import directory RVA 0x{delay_rva:x} (+{delay_dir_size} B) outside mapped sections"
                )
            cursor = delay_off
            # ImgDelayDescr is 32 bytes (8 x uint32): grAttrs, rvaDLLName, rvaHmod, rvaIAT,
            # rvaINT, rvaBoundIAT, rvaUnloadIAT, dwTimeStamp.
            while cursor + 32 <= len(data):
                fields = struct.unpack_from("<8I", data, cursor)
                if all(v == 0 for v in fields):
                    break
                gr_attrs, raw_name = fields[0], fields[1]
                if gr_attrs & 1:
                    name_rva = raw_name
                else:
                    if raw_name < image_base:
                        raise ValueError(
                            f"Delay Import descriptor VA 0x{raw_name:x} < image_base 0x{image_base:x}"
                        )
                    name_rva = raw_name - image_base
                if name_rva == 0:
                    raise ValueError(f"Delay Import descriptor at 0x{cursor:x} has null name_rva")
                dll_name = _read_c_string_at_rva(data, int(name_rva), sections)
                if not dll_name:
                    raise ValueError(f"Delay Import descriptor name_rva 0x{name_rva:x} undecodable")
                delay_imported_dlls.append(normalize_dll_name(dll_name))
                cursor += 32

    return {
        "machine": machine,
        "image_base": image_base,
        "coff_timestamp": coff_timestamp,
        "coff_ptr_symtab": ptr_symtab,
        "coff_num_syms": num_syms,
        "subsystem": subsystem,
        "dll_chars": dll_chars,
        "imported_dlls": sorted(set(imported_dlls)),
        "imported_functions": {k: sorted(set(v)) for k, v in imported_functions.items()},
        "ntdll_nt_set_security_object_iat_rva": ntdll_nt_set_security_object_iat_rva,
        "delay_imported_dlls": sorted(set(delay_imported_dlls)),
        "delay_rva": delay_rva,
        "delay_dir_size": delay_dir_size,
        "debug_rva": debug_rva,
        "debug_dir_size": debug_dir_size,
        "debug_sections": debug_sections,
        "reloc_rva": reloc_rva,
        "reloc_dir_size": reloc_dir_size,
        "reloc_dir64_rvas": reloc_dir64_rvas,
        "tls_rva": tls_rva,
        "tls_dir_size": tls_dir_size,
        "tls_addr_of_callbacks_slot_rva": tls_addr_of_callbacks_slot_rva,
        "tls_callback_table_rva": tls_callback_table_rva,
        "tls_callback_rvas": tls_callback_rvas,
        "rsrc_rva": rsrc_rva,
        "rsrc_dir_size": rsrc_dir_size,
        "pdata_rva": pdata_rva,
        "pdata_dir_size": pdata_dir_size,
        "pdata_functions": pdata_functions,
        "sections": sections,
        "section_names": section_names,
        "section_characteristics": section_characteristics,
    }


def _read_rsrc_dir_entries(
    data: bytes,
    rsrc_rva: int,
    rel_off: int,
    sections: list[tuple[int, int, int, int]],
) -> list[tuple[int, bool, int]]:
    off = _mapped_rva_to_offset(rsrc_rva + rel_off, 16, sections)
    if off is None or off + 16 > len(data):
        raise ValueError(
            f"CRT11-L04/KB-14K-04 PE .rsrc directory table RVA 0x{rsrc_rva + rel_off:x} outside mapped sections"
        )
    num_named, num_id = struct.unpack_from("<HH", data, off + 12)
    total = num_named + num_id
    table_bytes = 16 + total * 8
    if _mapped_rva_to_offset(rsrc_rva + rel_off, table_bytes, sections) is None or off + table_bytes > len(data):
        raise ValueError(
            f"CRT11-L04/KB-14K-04 PE .rsrc directory entries RVA 0x{rsrc_rva + rel_off:x} (+{table_bytes} B) outside mapped sections"
        )
    entries: list[tuple[int, bool, int]] = []
    cursor = off + 16
    for _ in range(total):
        name_or_id, data_or_subdir = struct.unpack_from("<II", data, cursor)
        entries.append(
            (name_or_id, bool(data_or_subdir & 0x8000_0000), data_or_subdir & 0x7FFF_FFFF)
        )
        cursor += 8
    return entries


def parse_ico_frames(data: bytes) -> list[dict[str, object]]:
    if len(data) < 6:
        raise ValueError("ICO data shorter than 6-byte header")
    reserved, ico_type, count = struct.unpack_from("<HHH", data, 0)
    if reserved != 0 or ico_type != 1 or count == 0:
        raise ValueError(
            f"Invalid ICO header: reserved={reserved}, type={ico_type}, count={count}"
        )
    dir_end = 6 + count * 16
    if len(data) < dir_end:
        raise ValueError("ICO truncated inside ICONDIRENTRY table")
    frames: list[dict[str, object]] = []
    for idx in range(count):
        entry_off = 6 + idx * 16
        dir_header_12 = data[entry_off : entry_off + 12]
        raw_w, raw_h = dir_header_12[0], dir_header_12[1]
        dim_w = 256 if raw_w == 0 else raw_w
        dim_h = 256 if raw_h == 0 else raw_h
        bytes_in_res, image_offset = struct.unpack_from("<II", data, entry_off + 8)
        if bytes_in_res == 0 or image_offset + bytes_in_res > len(data):
            raise ValueError(f"ICO frame {idx} payload out of bounds")
        payload = data[image_offset : image_offset + bytes_in_res]
        frames.append(
            {
                "index": idx,
                "width": dim_w,
                "height": dim_h,
                "dir_header_12": dir_header_12,
                "payload": payload,
                "size_bytes": len(payload),
                "is_png": payload.startswith(b"\x89PNG\r\n\x1a\n"),
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
        )
    return frames


def read_workspace_version_quad(repo_root: Path) -> str:
    cargo_toml = (repo_root / "rust" / "Cargo.toml").read_text(encoding="utf-8")
    in_pkg = False
    for line in cargo_toml.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_pkg = stripped == "[workspace.package]"
            continue
        if in_pkg:
            m = re.match(r'^version\s*=\s*"([0-9]+)\.([0-9]+)\.([0-9]+)(?:-[0-9A-Za-z.-]+)?"$', stripped)
            if m:
                return f"{m.group(1)}.{m.group(2)}.{m.group(3)}.0"
    raise ValueError("Could not parse [workspace.package] version from rust/Cargo.toml")


def extract_pe_rsrc_by_type(data: bytes) -> dict[str, object]:
    meta = parse_pe_metadata(data)
    rsrc_rva = int(meta["rsrc_rva"])
    rsrc_size = int(meta["rsrc_dir_size"])
    sections = list(meta["sections"])
    if rsrc_rva == 0 or rsrc_size == 0:
        return {"rsrc_dir_size": 0, "by_type": {}}

    rsrc_base = _mapped_rva_to_offset(rsrc_rva, rsrc_size, sections)
    if rsrc_base is None or rsrc_base + rsrc_size > len(data):
        raise ValueError(
            f"CRT11-L04/KB-14K-04 PE .rsrc directory RVA 0x{rsrc_rva:x} (+{rsrc_size} B) outside mapped sections"
        )

    by_type: dict[int, dict[int, bytes]] = {}
    for type_id, type_is_dir, type_sub_off in _read_rsrc_dir_entries(data, rsrc_rva, 0, sections):
        if not type_is_dir:
            continue
        items: dict[int, bytes] = {}
        for res_id, res_is_dir, res_sub_off in _read_rsrc_dir_entries(
            data, rsrc_rva, type_sub_off, sections
        ):
            if not res_is_dir:
                continue
            lang_entries = _read_rsrc_dir_entries(data, rsrc_rva, res_sub_off, sections)
            if not lang_entries:
                continue
            _, lang_is_dir, data_entry_rel = lang_entries[0]
            if lang_is_dir:
                raise ValueError(
                    f"Unexpected 4th-level PE .rsrc directory for type={type_id}, id={res_id}"
                )
            de_off = _mapped_rva_to_offset(rsrc_rva + data_entry_rel, 16, sections)
            if de_off is None or de_off + 16 > len(data):
                raise ValueError(
                    f"CRT11-L04/KB-14K-04 PE .rsrc DATA_ENTRY RVA 0x{rsrc_rva + data_entry_rel:x} outside mapped sections for type={type_id}, id={res_id}"
                )
            payload_rva, payload_size, _, _ = struct.unpack_from("<IIII", data, de_off)
            if payload_size == 0:
                payload_off = _mapped_rva_to_offset(payload_rva, 1, sections)
            else:
                payload_off = _mapped_rva_to_offset(payload_rva, payload_size, sections)
            if payload_off is None or payload_off + payload_size > len(data):
                raise ValueError(
                    f"CRT11-L04/KB-14K-04 PE .rsrc payload RVA 0x{payload_rva:x} (size={payload_size}) outside mapped sections"
                )
            items[res_id] = data[payload_off : payload_off + payload_size]
        by_type[type_id] = items

    return {
        "rsrc_dir_size": rsrc_size,
        "by_type": by_type,
    }


def extract_pe_rsrc_icons(data: bytes) -> dict[str, object]:
    extracted = extract_pe_rsrc_by_type(data)
    by_type: dict[int, dict[int, bytes]] = dict(extracted["by_type"])
    return {
        "rsrc_dir_size": int(extracted["rsrc_dir_size"]),
        "group_icons": dict(by_type.get(RT_GROUP_ICON, {})),
        "icons": dict(by_type.get(RT_ICON, {})),
    }


def verify_embedded_manifest(
    pe_bytes: bytes, is_gui: bool, expected_version_quad: str
) -> dict[str, object]:
    """Verify PE .rsrc RT_MANIFEST(24, ID=1) XML attributes (EXT-FINAL-18)."""
    extracted = extract_pe_rsrc_by_type(pe_bytes)
    by_type: dict[int, dict[int, bytes]] = dict(extracted["by_type"])
    manifests = by_type.get(RT_MANIFEST, {})
    if CREATEPROCESS_MANIFEST_RESOURCE_ID not in manifests:
        raise ValueError(
            f"Missing RT_MANIFEST({CREATEPROCESS_MANIFEST_RESOURCE_ID}) in PE .rsrc "
            f"(types present: {sorted(by_type)})"
        )
    raw_xml = manifests[CREATEPROCESS_MANIFEST_RESOURCE_ID]
    try:
        xml_text = raw_xml.decode("utf-8")
        root = ET.fromstring(xml_text)
    except (UnicodeDecodeError, ET.ParseError) as exc:
        raise ValueError(f"Invalid RT_MANIFEST UTF-8 XML: {exc}") from exc

    def _local_tag(elem: ET.Element) -> str:
        return elem.tag.rsplit("}", 1)[-1]

    if _local_tag(root) != "assembly":
        raise ValueError(f"RT_MANIFEST root element is {root.tag!r}, expected 'assembly'")

    root_identity = next((child for child in root if _local_tag(child) == "assemblyIdentity"), None)
    if root_identity is None:
        raise ValueError("RT_MANIFEST missing root <assemblyIdentity>")
    if root_identity.attrib.get("version") != expected_version_quad:
        raise ValueError(
            f"RT_MANIFEST assemblyIdentity version={root_identity.attrib.get('version')!r} "
            f"!= {expected_version_quad!r}"
        )
    if root_identity.attrib.get("processorArchitecture") != "amd64":
        raise ValueError(
            f"RT_MANIFEST processorArchitecture={root_identity.attrib.get('processorArchitecture')!r} != 'amd64'"
        )

    exec_levels = [el for el in root.iter() if _local_tag(el) == "requestedExecutionLevel"]
    as_invoker = any(
        el.attrib.get("level") == "asInvoker" and el.attrib.get("uiAccess") == "false"
        for el in exec_levels
    )
    if not as_invoker:
        raise ValueError("RT_MANIFEST missing <requestedExecutionLevel level='asInvoker' uiAccess='false'/>")

    supported_ids = {
        el.attrib.get("Id", "").lower()
        for el in root.iter()
        if _local_tag(el) == "supportedOS"
    }
    if WIN10_11_SUPPORTED_OS_GUID not in supported_ids:
        raise ValueError(f"RT_MANIFEST missing Win10/11 supportedOS {WIN10_11_SUPPORTED_OS_GUID}")

    long_path_ok = any(
        (el.text or "").strip().lower() == "true"
        for el in root.iter()
        if _local_tag(el) == "longPathAware"
    )
    if not long_path_ok:
        raise ValueError("RT_MANIFEST missing <longPathAware>true</longPathAware>")

    dpi_pmv2_ok = any(
        "permonitorv2" in (el.text or "").strip().lower()
        for el in root.iter()
        if _local_tag(el) == "dpiAwareness"
    )
    dpi_legacy_ok = any(
        "true/pm" in (el.text or "").strip().lower()
        for el in root.iter()
        if _local_tag(el) == "dpiAware"
    )
    if not dpi_pmv2_ok or not dpi_legacy_ok:
        raise ValueError("RT_MANIFEST missing PerMonitorV2 / true/pm DPI awareness")

    comctl32_v6_ok = False
    for dep in root.iter():
        if _local_tag(dep) == "dependentAssembly":
            for ident in dep:
                if (
                    _local_tag(ident) == "assemblyIdentity"
                    and ident.attrib.get("name") == "Microsoft.Windows.Common-Controls"
                    and ident.attrib.get("version") == "6.0.0.0"
                ):
                    comctl32_v6_ok = True
    if is_gui and not comctl32_v6_ok:
        raise ValueError("GUI RT_MANIFEST missing Microsoft.Windows.Common-Controls v6.0.0.0 dependency")

    return {
        "resource_id": CREATEPROCESS_MANIFEST_RESOURCE_ID,
        "size_bytes": len(raw_xml),
        "sha256": hashlib.sha256(raw_xml).hexdigest(),
        "version": expected_version_quad,
        "as_invoker": True,
        "win10_11_supported_os": True,
        "long_path_aware": True,
        "per_monitor_v2": True,
        "comctl32_v6": comctl32_v6_ok,
    }


def _verify_win32_version_dll(
    exe_path: Path, expected_version_quad: str, expected_original_filename: str
) -> dict[str, str]:
    version_dll = ctypes.WinDLL("version", use_last_error=True)
    version_dll.GetFileVersionInfoSizeW.argtypes = [wt.LPCWSTR, ctypes.POINTER(wt.DWORD)]
    version_dll.GetFileVersionInfoSizeW.restype = wt.DWORD
    version_dll.GetFileVersionInfoW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p]
    version_dll.GetFileVersionInfoW.restype = wt.BOOL
    version_dll.VerQueryValueW.argtypes = [
        ctypes.c_void_p,
        wt.LPCWSTR,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wt.UINT),
    ]
    version_dll.VerQueryValueW.restype = wt.BOOL

    handle_out = wt.DWORD(0)
    info_size = int(version_dll.GetFileVersionInfoSizeW(str(exe_path), ctypes.byref(handle_out)))
    if info_size <= 0:
        raise ValueError(
            f"Win32 GetFileVersionInfoSizeW({exe_path.name}) returned 0 (err={ctypes.get_last_error()})"
        )

    buf = ctypes.create_string_buffer(info_size)
    if not version_dll.GetFileVersionInfoW(str(exe_path), 0, info_size, buf):
        raise ValueError(
            f"Win32 GetFileVersionInfoW({exe_path.name}) failed (err={ctypes.get_last_error()})"
        )

    val_ptr = ctypes.c_void_p(0)
    val_len = wt.UINT(0)
    if not version_dll.VerQueryValueW(buf, "\\", ctypes.byref(val_ptr), ctypes.byref(val_len)):
        raise ValueError(f"Win32 VerQueryValueW('\\') failed for {exe_path.name}")
    if val_len.value < 52 or not val_ptr.value:
        raise ValueError(f"Win32 VS_FIXEDFILEINFO too small ({val_len.value} B) for {exe_path.name}")

    ffi_bytes = ctypes.string_at(val_ptr.value, 52)
    sig, _, fv_ms, fv_ls, pv_ms, pv_ls = struct.unpack_from("<6I", ffi_bytes, 0)
    if sig != VS_FFI_SIGNATURE:
        raise ValueError(f"Win32 VS_FIXEDFILEINFO bad signature 0x{sig:08x}")
    file_quad = f"{fv_ms >> 16}.{fv_ms & 0xFFFF}.{fv_ls >> 16}.{fv_ls & 0xFFFF}"
    prod_quad = f"{pv_ms >> 16}.{pv_ms & 0xFFFF}.{pv_ls >> 16}.{pv_ls & 0xFFFF}"
    if file_quad != expected_version_quad or prod_quad != expected_version_quad:
        raise ValueError(
            f"Win32 VS_FIXEDFILEINFO version mismatch: file={file_quad}, product={prod_quad} "
            f"(expected {expected_version_quad})"
        )

    strings_found: dict[str, str] = {}
    for key in ("FileVersion", "ProductVersion", "ProductName", "OriginalFilename", "FileDescription"):
        s_ptr = ctypes.c_void_p(0)
        s_len = wt.UINT(0)
        subblock = f"\\StringFileInfo\\040904B0\\{key}"
        if not version_dll.VerQueryValueW(buf, subblock, ctypes.byref(s_ptr), ctypes.byref(s_len)):
            raise ValueError(f"Win32 VerQueryValueW({subblock!r}) failed for {exe_path.name}")
        if not s_ptr.value or s_len.value == 0:
            raise ValueError(f"Win32 version string {key!r} is empty in {exe_path.name}")
        strings_found[key] = ctypes.wstring_at(s_ptr.value)

    if strings_found["FileVersion"] != expected_version_quad:
        raise ValueError(
            f"Win32 StringFileInfo FileVersion={strings_found['FileVersion']!r} != {expected_version_quad!r}"
        )
    if strings_found["ProductVersion"] != expected_version_quad:
        raise ValueError(
            f"Win32 StringFileInfo ProductVersion={strings_found['ProductVersion']!r} != {expected_version_quad!r}"
        )
    if strings_found["ProductName"] != "PcCryptor":
        raise ValueError(f"Win32 StringFileInfo ProductName={strings_found['ProductName']!r} != 'PcCryptor'")
    if strings_found["OriginalFilename"] != expected_original_filename:
        raise ValueError(
            f"Win32 StringFileInfo OriginalFilename={strings_found['OriginalFilename']!r} "
            f"!= {expected_original_filename!r}"
        )
    return strings_found


def verify_embedded_version_info(
    pe_bytes: bytes,
    exe_path: Path,
    expected_version_quad: str,
    expected_original_filename: str,
) -> dict[str, object]:
    """Verify PE .rsrc RT_VERSION(16, ID=1) VS_FIXEDFILEINFO & live Win32 version.dll (EXT-FINAL-18)."""
    extracted = extract_pe_rsrc_by_type(pe_bytes)
    by_type: dict[int, dict[int, bytes]] = dict(extracted["by_type"])
    versions = by_type.get(RT_VERSION, {})
    if VS_VERSION_INFO_ID not in versions:
        raise ValueError(
            f"Missing RT_VERSION({VS_VERSION_INFO_ID}) in PE .rsrc (types present: {sorted(by_type)})"
        )
    raw_ver = versions[VS_VERSION_INFO_ID]
    if len(raw_ver) < 92:
        raise ValueError(f"RT_VERSION payload too short ({len(raw_ver)} B)")
    w_len, w_val_len, w_type = struct.unpack_from("<HHH", raw_ver, 0)
    expected_key = "VS_VERSION_INFO\0".encode("utf-16-le")
    if w_len > len(raw_ver) or w_val_len != 52 or w_type != 0 or raw_ver[6 : 6 + len(expected_key)] != expected_key:
        raise ValueError(
            f"Invalid VS_VERSION_INFO header: wLength={w_len}, wValueLength={w_val_len}, wType={w_type}"
        )
    ffi_off = (6 + len(expected_key) + 3) & ~3
    sig, _, fv_ms, fv_ls, pv_ms, pv_ls = struct.unpack_from("<6I", raw_ver, ffi_off)
    if sig != VS_FFI_SIGNATURE:
        raise ValueError(f"PE .rsrc VS_FIXEDFILEINFO bad signature 0x{sig:08x}")
    file_quad = f"{fv_ms >> 16}.{fv_ms & 0xFFFF}.{fv_ls >> 16}.{fv_ls & 0xFFFF}"
    prod_quad = f"{pv_ms >> 16}.{pv_ms & 0xFFFF}.{pv_ls >> 16}.{pv_ls & 0xFFFF}"
    if file_quad != expected_version_quad or prod_quad != expected_version_quad:
        raise ValueError(
            f"PE .rsrc VS_FIXEDFILEINFO mismatch: file={file_quad}, product={prod_quad} "
            f"(expected {expected_version_quad})"
        )

    win32_strings = _verify_win32_version_dll(
        exe_path, expected_version_quad, expected_original_filename
    )
    return {
        "resource_id": VS_VERSION_INFO_ID,
        "size_bytes": len(raw_ver),
        "file_version": file_quad,
        "product_version": prod_quad,
        "product_name": win32_strings["ProductName"],
        "original_filename": win32_strings["OriginalFilename"],
        "win32_version_dll_ok": True,
    }


def verify_embedded_app_icon(pe_bytes: bytes, repo_root: Path) -> dict[str, object]:
    """Verify PE .rsrc contains RT_GROUP_ICON(1) + all 7 RT_ICON frames matching canonical B3-1 pccryptor.ico."""
    canonical_ico_path = repo_root / EXPECTED_ICO_REL_PATH
    if not canonical_ico_path.is_file():
        raise ValueError(f"Missing canonical B3-1 ICO asset: {canonical_ico_path}")
    canonical_bytes = canonical_ico_path.read_bytes()
    canonical_sha = hashlib.sha256(canonical_bytes).hexdigest()
    if canonical_sha != EXPECTED_ICO_SHA256:
        raise ValueError(
            f"Canonical pccryptor.ico SHA-256 mismatch: {canonical_sha} != {EXPECTED_ICO_SHA256}"
        )

    gui_ico_path = repo_root / "rust" / "crates" / "pccryptor-gui" / "assets" / "pccryptor.ico"
    if not gui_ico_path.is_file() or gui_ico_path.is_symlink():
        raise ValueError(f"Missing or symlinked GUI crate assets/pccryptor.ico: {gui_ico_path}")
    gui_ico_sha = hashlib.sha256(gui_ico_path.read_bytes()).hexdigest()
    if gui_ico_sha != EXPECTED_ICO_SHA256:
        raise ValueError(
            f"GUI crate assets/pccryptor.ico SHA-256 drift: {gui_ico_sha} != {EXPECTED_ICO_SHA256}"
        )

    canon_frames = parse_ico_frames(canonical_bytes)
    canon_dims = [int(f["width"]) for f in canon_frames]
    if canon_dims != EXPECTED_ICO_DIMS:
        raise ValueError(f"Unexpected canonical ICO dimensions: {canon_dims} != {EXPECTED_ICO_DIMS}")

    extracted = extract_pe_rsrc_icons(pe_bytes)
    rsrc_size = int(extracted["rsrc_dir_size"])
    group_icons = dict(extracted["group_icons"])
    icons = dict(extracted["icons"])

    if rsrc_size == 0:
        raise ValueError("PE Resource Directory (DataDirectory[2]) is empty (missing embedded app icon)")
    if IDI_APP_ICON not in group_icons:
        raise ValueError(
            f"Missing RT_GROUP_ICON({IDI_APP_ICON}) in PE .rsrc (found group IDs: {sorted(group_icons)})"
        )

    grp = group_icons[IDI_APP_ICON]
    if len(grp) < 6:
        raise ValueError(f"RT_GROUP_ICON({IDI_APP_ICON}) shorter than 6 bytes")
    reserved, grp_type, grp_count = struct.unpack_from("<HHH", grp, 0)
    if reserved != 0 or grp_type != 1 or grp_count != len(canon_frames):
        raise ValueError(
            f"Invalid RT_GROUP_ICON({IDI_APP_ICON}) header: reserved={reserved}, type={grp_type}, count={grp_count}"
        )
    if len(grp) < 6 + grp_count * 14:
        raise ValueError(f"RT_GROUP_ICON({IDI_APP_ICON}) truncated ({len(grp)} B)")

    frames_report: list[dict[str, object]] = []
    for idx, canon in enumerate(canon_frames):
        off = 6 + idx * 14
        entry_hdr12 = grp[off : off + 12]
        n_id = struct.unpack_from("<H", grp, off + 12)[0]
        if entry_hdr12 != canon["dir_header_12"]:
            raise ValueError(f"RT_GROUP_ICON frame {idx} header mismatch vs canonical pccryptor.ico")
        if n_id not in icons:
            raise ValueError(f"RT_GROUP_ICON frame {idx} references missing RT_ICON({n_id})")
        actual_payload = icons[n_id]
        expected_payload = bytes(canon["payload"])
        if actual_payload != expected_payload:
            raise ValueError(
                f"RT_ICON({n_id}) ({canon['width']}x{canon['height']}) payload SHA-256 mismatch: "
                f"{hashlib.sha256(actual_payload).hexdigest()} != {canon['sha256']}"
            )
        frames_report.append(
            {
                "res_id": n_id,
                "width": int(canon["width"]),
                "height": int(canon["height"]),
                "format": "PNG" if canon["is_png"] else "DIB32",
                "size_bytes": len(actual_payload),
                "sha256": str(canon["sha256"]),
            }
        )

    return {
        "rsrc_dir_size": rsrc_size,
        "group_icon_id": IDI_APP_ICON,
        "frame_count": len(frames_report),
        "frame_dims": [int(f["width"]) for f in frames_report],
        "canonical_ico_sha256": canonical_sha,
        "frames": frames_report,
    }


def scan_forbidden_strings(data: bytes, workspace_root: Path, cargo_home: Path) -> list[str]:
    findings: list[str] = []
    lower_ascii = data.lower()
    user_profile = os.environ.get("USERPROFILE", "")
    username = os.environ.get("USERNAME", "")

    needles: list[tuple[str, str]] = [
        ("cargo_registry", ".cargo\\registry"),
        ("cargo_registry_slash", ".cargo/registry"),
        ("registry_src", "registry\\src"),
        ("registry_src_slash", "registry/src"),
        ("pdb_ext", ".pdb"),
        ("workspace_name", "encryption\\pccryptor"),
        ("workspace_name_slash", "encryption/pccryptor"),
        ("workspace_root", str(workspace_root)),
        ("workspace_root_slash", str(workspace_root).replace("\\", "/")),
        ("cargo_home", str(cargo_home)),
        ("cargo_home_slash", str(cargo_home).replace("\\", "/")),
    ]
    if user_profile:
        needles.append(("user_profile", user_profile))
        needles.append(("user_profile_slash", user_profile.replace("\\", "/")))
    if username and len(username) >= 3:
        needles.append(("users_dir_back", f"\\users\\{username}"))
        needles.append(("users_dir_fwd", f"/users/{username}"))

    for label, text in needles:
        if not text:
            continue
        needle_ascii = text.lower().encode("ascii", errors="ignore")
        if needle_ascii and needle_ascii in lower_ascii:
            findings.append(f"ASCII forbidden pattern '{label}': {text!r}")

        needle_utf16_lo = text.lower().encode("utf-16-le")
        needle_utf16_orig = text.encode("utf-16-le")
        if needle_utf16_orig in data or needle_utf16_lo in data:
            findings.append(f"UTF-16LE forbidden pattern '{label}': {text!r}")

    for match in ASCII_DRIVE_PATH_RE.finditer(data):
        sample = match.group(0).decode("ascii", errors="replace")
        findings.append(f"ASCII drive-letter path leaked: {sample!r}")
        if len(findings) >= 20:
            break

    for match in UTF16LE_DRIVE_PATH_RE.finditer(data):
        sample = match.group(0).decode("utf-16-le", errors="replace")
        findings.append(f"UTF-16LE drive-letter path leaked: {sample!r}")
        if len(findings) >= 25:
            break

    return findings


IMAGE_SCN_MEM_EXECUTE = 0x2000_0000
IMAGE_SCN_MEM_READ = 0x4000_0000
IMAGE_SCN_MEM_WRITE = 0x8000_0000


def _decode_modrm_length(code: bytes, pos: int) -> tuple[int, int, int, int, bool, int]:
    """Decode x86-64 ModRM (+ optional SIB/disp) starting at `pos`."""
    if pos >= len(code):
        raise ValueError(f"truncated x64 ModRM at +{pos}")
    modrm = code[pos]
    mod = modrm >> 6
    reg = (modrm >> 3) & 0x07
    rm = modrm & 0x07
    size = 1
    is_rip_rel = False
    disp_off = -1
    if mod != 3 and rm == 4:
        if pos + 1 >= len(code):
            raise ValueError(f"truncated x64 SIB at +{pos}")
        sib = code[pos + 1]
        size += 1
        if mod == 0 and (sib & 0x07) == 5:
            size += 4
    elif mod == 0 and rm == 5:
        is_rip_rel = True
        disp_off = pos + 1
        size += 4
    if mod == 1:
        size += 1
    elif mod == 2:
        size += 4
    if pos + size > len(code):
        raise ValueError(f"truncated x64 ModRM displacement at +{pos}")
    return size, mod, reg, rm, is_rip_rel, disp_off


def _decode_x64_insn(code: bytes, pos: int) -> tuple[int, dict[str, object]]:
    """Decode one exact x86-64 instruction at `pos` for CRT8-L01/CRT10-M02/KB-14J-01 TLS callback verification."""
    next_pos, info = _decode_x64_insn_core(code, pos)
    if (next_pos - pos) > 15:
        raise ValueError(
            f"KB-14J-01 x64 instruction length {next_pos - pos} exceeds 15-byte hardware limit at +{pos}"
        )
    return next_pos, info


def _decode_x64_insn_core(code: bytes, pos: int) -> tuple[int, dict[str, object]]:
    n = len(code)
    cur = pos
    has_66 = False
    has_lock = False
    has_f2 = False
    has_f3 = False
    has_seg_override = False
    while cur < n and code[cur] in (
        0xF0, 0xF2, 0xF3, 0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67
    ):
        pb = code[cur]
        if pb == 0x67:
            raise ValueError(f"CRT10-M02 forbidden 0x67 address-size prefix at +{pos}")
        if pb in (0x64, 0x65):
            raise ValueError(
                f"CRT11-M02 forbidden FS/GS segment override prefix 0x{pb:02X} at +{pos}"
            )
        if pb == 0x66:
            has_66 = True
        elif pb == 0xF0:
            has_lock = True
        elif pb == 0xF2:
            has_f2 = True
        elif pb == 0xF3:
            has_f3 = True
        elif pb in (0x26, 0x2E, 0x36, 0x3E):
            has_seg_override = True
        cur += 1
    rex = 0
    if cur < n and 0x40 <= code[cur] <= 0x4F:
        rex = code[cur]
        cur += 1
    rex_w = bool(rex & 0x08)
    if cur >= n:
        raise ValueError(f"truncated x64 opcode after prefixes at +{pos}")

    op = code[cur]
    cur += 1
    # CRT10-M02/KB-14J-01: On real x86-64 hardware, REX.W overrides the 0x66 operand-size prefix
    # for ALU/MOV/TEST/PUSH-imm immediate sizes (`imm32` stays 4 bytes when `rex_w` is set).
    imm32_sz = 2 if (has_66 and not rex_w) else 4

    if op == 0x0F:
        if cur >= n:
            raise ValueError(f"truncated 0F opcode at +{pos}")
        op2 = code[cur]
        cur += 1
        if 0x80 <= op2 <= 0x8F:
            if has_lock:
                raise ValueError(f"CRT11-M02 illegal 0xF0 LOCK prefix on 0F {op2:02X} jcc at +{pos}")
            if has_seg_override:
                raise ValueError(f"CRT11-M02 forbidden segment override on 0F {op2:02X} jcc at +{pos}")
            if has_66:
                raise ValueError(f"CRT10-M02 forbidden 0x66 prefix on 0F {op2:02X} jcc at +{pos}")
            if cur + 4 > n:
                raise ValueError(f"truncated jcc rel32 at +{pos}")
            rel = struct.unpack_from("<i", code, cur)[0]
            return cur + 4, {"kind": "jcc", "rel": rel}
        if op2 == 0x0B:
            return cur, {"kind": "ud2"}
        if op2 in (0x31, 0xA2):
            if has_lock:
                raise ValueError(f"CRT11-M02 illegal 0xF0 LOCK prefix on 0F {op2:02X} at +{pos}")
            return cur, {"kind": "other"}
        if (
            op2 in (0x10, 0x11, 0x1F, 0x28, 0x29, 0x6F, 0x7F, 0xAF, 0xB0, 0xB1, 0xB6, 0xB7, 0xBE, 0xBF, 0xC0, 0xC1)
            or (0x40 <= op2 <= 0x4F)
            or (0x90 <= op2 <= 0x9F)
        ):
            # CRT11-M02: Reject hardware #UD SSE/SIMD mandatory prefix combinations.
            if op2 in (0x6F, 0x7F) and has_f2:
                raise ValueError(f"CRT11-M02 #UD 0xF2 prefix on 0F {op2:02X} at +{pos}")
            if op2 in (0x28, 0x29) and (has_f2 or has_f3):
                raise ValueError(f"CRT11-M02 #UD 0xF2/0xF3 prefix on 0F {op2:02X} at +{pos}")
            if op2 in (0x10, 0x11, 0x6F, 0x7F) and has_f2 and has_f3:
                raise ValueError(f"CRT11-M02 conflicting 0xF2+0xF3 prefixes on 0F {op2:02X} at +{pos}")
            mlen, mod, _, _, _, _ = _decode_modrm_length(code, cur)
            if has_lock and (op2 not in (0xB0, 0xB1, 0xC0, 0xC1) or mod == 3):
                raise ValueError(
                    f"CRT11-M02 illegal 0xF0 LOCK prefix on 0F {op2:02X} (mod={mod}) at +{pos}"
                )
            return cur + mlen, {"kind": "other"}
        raise ValueError(f"unsupported x64 0F {op2:02X} opcode at +{pos}")

    if op == 0xC3:
        if has_lock:
            raise ValueError(f"CRT11-M02 illegal 0xF0 LOCK prefix on ret (0xC3) at +{pos}")
        if has_seg_override:
            raise ValueError(f"CRT11-M02 forbidden segment override on ret (0xC3) at +{pos}")
        if has_66:
            raise ValueError(f"CRT10-M02 forbidden 0x66 prefix on ret (0xC3) at +{pos}")
        return cur, {"kind": "ret"}
    if op == 0xC2:
        if has_lock:
            raise ValueError(f"CRT11-M02 illegal 0xF0 LOCK prefix on ret imm16 (0xC2) at +{pos}")
        if has_seg_override:
            raise ValueError(f"CRT11-M02 forbidden segment override on ret imm16 (0xC2) at +{pos}")
        if has_66:
            raise ValueError(f"CRT10-M02 forbidden 0x66 prefix on ret imm16 (0xC2) at +{pos}")
        if cur + 2 > n:
            raise ValueError(f"truncated ret imm16 at +{pos}")
        return cur + 2, {"kind": "ret"}
    if op == 0xCC:
        return cur, {"kind": "int3"}
    if op in (0x90, 0x98, 0x99, 0x9E, 0x9F, 0xC9, 0xF8, 0xF9, 0xFC, 0xFD) or (0x50 <= op <= 0x5F):
        if has_lock:
            raise ValueError(f"CRT11-M02 illegal 0xF0 LOCK prefix on opcode 0x{op:02X} at +{pos}")
        return cur, {"kind": "other"}
    if 0x70 <= op <= 0x7F:
        if has_lock:
            raise ValueError(f"CRT11-M02 illegal 0xF0 LOCK prefix on jcc rel8 (0x{op:02X}) at +{pos}")
        if has_seg_override:
            raise ValueError(f"CRT11-M02 forbidden segment override on jcc rel8 (0x{op:02X}) at +{pos}")
        if has_66:
            raise ValueError(f"CRT10-M02 forbidden 0x66 prefix on jcc rel8 (0x{op:02X}) at +{pos}")
        if cur + 1 > n:
            raise ValueError(f"truncated jcc rel8 at +{pos}")
        rel = struct.unpack_from("<b", code, cur)[0]
        return cur + 1, {"kind": "jcc", "rel": rel}
    if op == 0xEB:
        if has_lock:
            raise ValueError(f"CRT11-M02 illegal 0xF0 LOCK prefix on jmp rel8 (0xEB) at +{pos}")
        if has_seg_override:
            raise ValueError(f"CRT11-M02 forbidden segment override on jmp rel8 (0xEB) at +{pos}")
        if has_66:
            raise ValueError(f"CRT10-M02 forbidden 0x66 prefix on jmp rel8 (0xEB) at +{pos}")
        if cur + 1 > n:
            raise ValueError(f"truncated jmp rel8 at +{pos}")
        rel = struct.unpack_from("<b", code, cur)[0]
        return cur + 1, {"kind": "jmp_short", "rel": rel}
    if op in (0xE8, 0xE9):
        if has_lock:
            raise ValueError(f"CRT11-M02 illegal 0xF0 LOCK prefix on call/jmp rel32 (0x{op:02X}) at +{pos}")
        if has_seg_override:
            raise ValueError(f"CRT11-M02 forbidden segment override on call/jmp rel32 (0x{op:02X}) at +{pos}")
        if has_66:
            raise ValueError(f"CRT10-M02 forbidden 0x66 prefix on call/jmp rel32 (0x{op:02X}) at +{pos}")
        if cur + 4 > n:
            raise ValueError(f"truncated call/jmp rel32 at +{pos}")
        rel = struct.unpack_from("<i", code, cur)[0]
        return cur + 4, {"kind": "call_rel" if op == 0xE8 else "jmp_rel", "rel": rel}
    if 0xB0 <= op <= 0xB7 or op in (0x04, 0x0C, 0x14, 0x1C, 0x24, 0x2C, 0x34, 0x3C, 0x6A, 0xA8):
        if has_lock:
            raise ValueError(f"CRT11-M02 illegal 0xF0 LOCK prefix on opcode 0x{op:02X} at +{pos}")
        if cur + 1 > n:
            raise ValueError(f"truncated imm8 instruction 0x{op:02X} at +{pos}")
        return cur + 1, {"kind": "other"}
    if 0xB8 <= op <= 0xBF:
        if has_lock:
            raise ValueError(f"CRT11-M02 illegal 0xF0 LOCK prefix on opcode 0x{op:02X} at +{pos}")
        isz = 8 if rex_w else imm32_sz
        if cur + isz > n:
            raise ValueError(f"truncated mov r,imm at +{pos}")
        return cur + isz, {"kind": "other"}
    if op in (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D, 0x68, 0xA9):
        if has_lock:
            raise ValueError(f"CRT11-M02 illegal 0xF0 LOCK prefix on opcode 0x{op:02X} at +{pos}")
        if cur + imm32_sz > n:
            raise ValueError(f"truncated imm32 instruction 0x{op:02X} at +{pos}")
        return cur + imm32_sz, {"kind": "other"}
    if op == 0x8D:
        if has_lock:
            raise ValueError(f"CRT11-M02 illegal 0xF0 LOCK prefix on lea (0x8D) at +{pos}")
        if has_seg_override:
            raise ValueError(f"CRT11-M02 forbidden segment override on lea (0x8D) at +{pos}")
        if has_66:
            raise ValueError(f"CRT10-M02 forbidden 0x66 prefix on lea (0x8D) at +{pos}")
        mlen, mod, _, _, is_rip_rel, disp_off = _decode_modrm_length(code, cur)
        if mod == 3:
            raise ValueError(f"KB-14J-01 invalid x64 lea (0x8D) register operand mod=3 at +{pos}")
        info: dict[str, object] = {"kind": "other"}
        if rex_w and is_rip_rel:
            info = {"kind": "lea_rip", "disp": struct.unpack_from("<i", code, disp_off)[0]}
        return cur + mlen, info
    if op == 0xFE:
        mlen, mod, reg, _, _, _ = _decode_modrm_length(code, cur)
        if reg not in (0, 1):
            raise ValueError(f"CRT10-M02 invalid x64 0xFE /{reg} opcode at +{pos}")
        if has_lock and mod == 3:
            raise ValueError(f"CRT11-M02 illegal 0xF0 LOCK prefix on 0xFE /{reg} register operand (mod=3) at +{pos}")
        return cur + mlen, {"kind": "other"}
    if op in (
        0x00, 0x01, 0x02, 0x03, 0x08, 0x09, 0x0A, 0x0B,
        0x10, 0x11, 0x12, 0x13, 0x18, 0x19, 0x1A, 0x1B,
        0x20, 0x21, 0x22, 0x23, 0x28, 0x29, 0x2A, 0x2B,
        0x30, 0x31, 0x32, 0x33, 0x38, 0x39, 0x3A, 0x3B,
        0x63, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B,
        0xD0, 0xD1, 0xD2, 0xD3,
    ):
        mlen, mod, _, _, _, _ = _decode_modrm_length(code, cur)
        lockable_1b = (
            0x00, 0x01, 0x08, 0x09, 0x10, 0x11, 0x18, 0x19,
            0x20, 0x21, 0x28, 0x29, 0x30, 0x31, 0x86, 0x87,
        )
        if has_lock and (op not in lockable_1b or mod == 3):
            raise ValueError(
                f"CRT11-M02 illegal 0xF0 LOCK prefix on opcode 0x{op:02X} (mod={mod}) at +{pos}"
            )
        return cur + mlen, {"kind": "other"}
    if op in (0x6B, 0x80, 0x83, 0xC0, 0xC1, 0xC6):
        mlen, mod, reg, _, _, _ = _decode_modrm_length(code, cur)
        if op == 0xC6 and reg != 0:
            raise ValueError(f"KB-14J-01 invalid x64 0xC6 /{reg} opcode at +{pos}")
        if has_lock and (op not in (0x80, 0x83) or reg == 7 or mod == 3):
            raise ValueError(
                f"CRT11-M02 illegal 0xF0 LOCK prefix on 0x{op:02X} /{reg} (mod={mod}) at +{pos}"
            )
        if cur + mlen + 1 > n:
            raise ValueError(f"truncated modrm+imm8 0x{op:02X} at +{pos}")
        return cur + mlen + 1, {"kind": "other"}
    if op in (0x69, 0x81, 0xC7):
        mlen, mod, reg, _, _, _ = _decode_modrm_length(code, cur)
        if op == 0xC7 and reg != 0:
            raise ValueError(f"KB-14J-01 invalid x64 0xC7 /{reg} opcode at +{pos}")
        if has_lock and (op != 0x81 or reg == 7 or mod == 3):
            raise ValueError(
                f"CRT11-M02 illegal 0xF0 LOCK prefix on 0x{op:02X} /{reg} (mod={mod}) at +{pos}"
            )
        if cur + mlen + imm32_sz > n:
            raise ValueError(f"truncated modrm+imm32 0x{op:02X} at +{pos}")
        return cur + mlen + imm32_sz, {"kind": "other"}
    if op == 0xF6:
        mlen, mod, reg, _, _, _ = _decode_modrm_length(code, cur)
        if has_lock and (reg not in (2, 3) or mod == 3):
            raise ValueError(
                f"CRT11-M02 illegal 0xF0 LOCK prefix on 0xF6 /{reg} (mod={mod}) at +{pos}"
            )
        extra = 1 if reg in (0, 1) else 0
        if cur + mlen + extra > n:
            raise ValueError(f"truncated F6 instruction at +{pos}")
        return cur + mlen + extra, {"kind": "other"}
    if op == 0xF7:
        mlen, mod, reg, _, _, _ = _decode_modrm_length(code, cur)
        if has_lock and (reg not in (2, 3) or mod == 3):
            raise ValueError(
                f"CRT11-M02 illegal 0xF0 LOCK prefix on 0xF7 /{reg} (mod={mod}) at +{pos}"
            )
        extra = imm32_sz if reg in (0, 1) else 0
        if cur + mlen + extra > n:
            raise ValueError(f"truncated F7 instruction at +{pos}")
        return cur + mlen + extra, {"kind": "other"}
    if op == 0xFF:
        mlen, mod, reg, _, is_rip_rel, disp_off = _decode_modrm_length(code, cur)
        if reg == 7:
            raise ValueError(f"CRT10-M02 invalid x64 0xFF /7 opcode at +{pos}")
        if has_lock and (reg not in (0, 1) or mod == 3):
            raise ValueError(
                f"CRT11-M02 illegal 0xF0 LOCK prefix on 0xFF /{reg} (mod={mod}) at +{pos}"
            )
        if reg in (2, 3):
            if has_seg_override:
                raise ValueError(f"CRT11-M02 forbidden segment override on indirect call (0xFF /{reg}) at +{pos}")
            if has_66:
                raise ValueError(f"CRT10-M02 forbidden 0x66 prefix on indirect call (0xFF /{reg}) at +{pos}")
            if reg == 3 and mod == 3:
                raise ValueError(f"CRT11-M02 #UD 0xFF /3 with mod=3 at +{pos}")
            info = {"kind": "call_ind", "is_rip_rel": (reg == 2 and is_rip_rel)}
            if reg == 2 and is_rip_rel:
                info["disp"] = struct.unpack_from("<i", code, disp_off)[0]
            return cur + mlen, info
        if reg in (4, 5):
            if has_seg_override:
                raise ValueError(f"CRT11-M02 forbidden segment override on indirect jmp (0xFF /{reg}) at +{pos}")
            if has_66:
                raise ValueError(f"CRT10-M02 forbidden 0x66 prefix on indirect jmp (0xFF /{reg}) at +{pos}")
            if reg == 5 and mod == 3:
                raise ValueError(f"CRT11-M02 #UD 0xFF /5 with mod=3 at +{pos}")
            info = {"kind": "jmp_ind", "is_rip_rel": (reg == 4 and is_rip_rel)}
            if reg == 4 and is_rip_rel:
                info["disp"] = struct.unpack_from("<i", code, disp_off)[0]
            return cur + mlen, info
        return cur + mlen, {"kind": "other"}
    raise ValueError(f"unsupported x64 opcode 0x{op:02X} at +{pos}")


def _verify_tls_dacl_callback_code(
    raw: bytes,
    cb_rva_int: int,
    cb_end_rva: int,
    text_sections: list[tuple[int, int, int, int]],
    sd_rvas: set[int],
    nt_iat_rva: int,
) -> list[str]:
    """CRT8-L01/CRT10-L04 exact instruction-boundary audit of PE TLS callback[0] inside its .pdata bounds."""
    cb_sec: tuple[int, int, int, int] | None = None
    for sec in text_sections:
        va, vs, rp, rs = sec
        sec_end = va + min(rs, vs) if vs > 0 else va + rs
        if rs > 0 and va <= cb_rva_int < sec_end:
            cb_sec = sec
            break
    if cb_sec is None:
        return [f"CRT8-L01/CRT10-L04 PE TLS callback[0] RVA 0x{cb_rva_int:x} is outside mapped RX .text"]
    va, vs, rp, rs = cb_sec
    text_sec_end = va + min(rs, vs) if vs > 0 else va + rs
    scan_end_rva = min(cb_end_rva, text_sec_end)
    if cb_end_rva > text_sec_end or scan_end_rva <= cb_rva_int:
        return [
            f"CRT8-L01/CRT10-L04 PE TLS callback[0] .pdata range [0x{cb_rva_int:x}, 0x{cb_end_rva:x}) "
            f"exceeds mapped .text section end 0x{text_sec_end:x}"
        ]
    fn_len = scan_end_rva - cb_rva_int
    if fn_len > 512:
        return [
            f"CRT8-L01 PE TLS callback[0] .pdata size {fn_len} B exceeds 512 B Loader-Lock bound"
        ]
    cb_off = rp + (cb_rva_int - va)
    if cb_off + fn_len > len(raw):
        return [f"CRT8-L01 PE TLS callback[0] raw bytes truncated at 0x{cb_off:x}"]
    code = raw[cb_off : cb_off + fn_len]
    if not code or code[0] in (0xC3, 0xC2, 0xCC):
        return [
            f"CRT8-L01 PE TLS callback[0] starts with forbidden early-exit/trap opcode 0x{code[0]:02X}"
            if code
            else "CRT8-L01 PE TLS callback[0] is empty"
        ]

    refs_sd = False
    calls_nt_set_sec = False
    saw_ret = False
    insn_rvas: set[int] = set()
    jcc_targets: list[tuple[int, int]] = []
    pos = 0
    while pos < len(code):
        insn_rva = cb_rva_int + pos
        insn_rvas.add(insn_rva)
        try:
            next_pos, insn = _decode_x64_insn(code, pos)
        except ValueError as exc:
            return [f"CRT8-L01 PE TLS callback[0] decode failed at 0x{insn_rva:x}: {exc}"]
        kind = str(insn["kind"])
        next_rva = cb_rva_int + next_pos
        if kind in ("int3", "ud2"):
            return [
                f"CRT8-L01 PE TLS callback[0] contains forbidden trap ({kind}) at 0x{insn_rva:x}"
            ]
        if kind == "ret":
            if not (refs_sd and calls_nt_set_sec):
                return [
                    f"CRT8-L01 PE TLS callback[0] early ret at 0x{insn_rva:x} "
                    f"before THREAD_PROTECTED_SD reference and NtSetSecurityObject call"
                ]
            saw_ret = True
        elif kind == "lea_rip":
            target_rva = next_rva + int(insn["disp"])
            if target_rva in sd_rvas:
                refs_sd = True
        elif kind == "jcc":
            jtarget = next_rva + int(insn["rel"])
            if not (cb_rva_int <= jtarget < scan_end_rva):
                return [
                    f"CRT8-L01 PE TLS callback[0] conditional branch at 0x{insn_rva:x} "
                    f"escapes .pdata bounds to 0x{jtarget:x}"
                ]
            jcc_targets.append((insn_rva, jtarget))
        elif kind == "jmp_short":
            return [
                f"CRT8-L01 PE TLS callback[0] contains disallowed unconditional short jmp "
                f"at 0x{insn_rva:x} outside ntdll!NtSetSecurityObject IAT thunk"
            ]
        elif kind in ("call_rel", "jmp_rel"):
            target_rva = next_rva + int(insn["rel"])
            toff = _mapped_rva_to_offset(target_rva, 6, text_sections)
            matched_nt_thunk = False
            if (
                toff is not None
                and toff + 6 <= len(raw)
                and raw[toff : toff + 2] == b"\xFF\x25"
            ):
                tdisp = struct.unpack_from("<i", raw, toff + 2)[0]
                if (target_rva + 6 + tdisp) == nt_iat_rva:
                    matched_nt_thunk = True
            if matched_nt_thunk:
                if not refs_sd:
                    return [
                        f"CRT9-L09 PE TLS callback[0] {kind} to ntdll!NtSetSecurityObject at "
                        f"0x{insn_rva:x} precedes THREAD_PROTECTED_SD reference"
                    ]
                calls_nt_set_sec = True
            else:
                return [
                    f"CRT8-L01 PE TLS callback[0] {kind} at 0x{insn_rva:x} "
                    f"targets 0x{target_rva:x} outside ntdll!NtSetSecurityObject IAT thunk"
                ]
        elif kind in ("call_ind", "jmp_ind"):
            if insn.get("is_rip_rel") and (next_rva + int(insn["disp"])) == nt_iat_rva:
                if not refs_sd:
                    return [
                        f"CRT9-L09 PE TLS callback[0] indirect {kind} to ntdll!NtSetSecurityObject "
                        f"at 0x{insn_rva:x} precedes THREAD_PROTECTED_SD reference"
                    ]
                calls_nt_set_sec = True
            else:
                return [
                    f"CRT8-L01 PE TLS callback[0] indirect {kind} at 0x{insn_rva:x} "
                    f"outside ntdll!NtSetSecurityObject IAT slot"
                ]
        pos = next_pos

    errs: list[str] = []
    for site_rva, jtarget in jcc_targets:
        if jtarget not in insn_rvas:
            errs.append(
                f"CRT9-L09 PE TLS callback[0] jcc at 0x{site_rva:x} targets mid-instruction "
                f"RVA 0x{jtarget:x}"
            )
    if not (refs_sd and calls_nt_set_sec):
        errs.append(
            f"CRT7-M1/CRT8-L01 FAIL: PE TLS callback[0] 0x{cb_rva_int:x} does not structurally "
            f"reference .rdata THREAD_PROTECTED_SD (refs_sd={refs_sd}) AND call "
            f"ntdll!NtSetSecurityObject IAT thunk (calls_nt_set_sec={calls_nt_set_sec})"
        )
    if not saw_ret:
        errs.append(
            f"CRT8-L01 FAIL: PE TLS callback[0] 0x{cb_rva_int:x} missing return instruction inside .pdata bounds"
        )
    return errs


def verify_crt_runtime_hardening_iat(
    raw: bytes, meta: dict[str, object], is_gui: bool
) -> list[str]:
    """Verify BLK-14 CRT-01/02/05/10/CRT7-M1/CRT8-L01/CRT8-L02 PE IAT, sections & TLS callback."""
    errors: list[str] = []
    dlls = set(meta.get("imported_dlls", []))
    imp_funcs: dict[str, list[str]] = dict(meta.get("imported_functions", {}))

    forbidden_static = sorted(dlls & FORBIDDEN_STATIC_HIJACK_DLLS)
    if forbidden_static:
        errors.append(
            f"CRT-05/02 forbidden static DLL imports (must be dynamic System32 or absent): {forbidden_static}"
        )

    k32_funcs = set(imp_funcs.get("kernel32.dll", []))
    missing_k32 = sorted(REQUIRED_KERNEL32_HARDENING_IMPORTS - k32_funcs)
    if missing_k32:
        errors.append(
            f"CRT-01/02/05/10 missing required kernel32.dll hardening IAT imports: {missing_k32}"
        )

    if b"WerSetFlags\x00" not in raw or "wer.dll\0".encode("utf-16-le") not in raw:
        errors.append(
            "CRT-02 missing System32-pinned dynamic WerSetFlags / wer.dll markers in PE image"
        )

    if b"SetSecurityInfo\x00" not in raw or "advapi32.dll\0".encode("utf-16-le") not in raw:
        errors.append(
            "CRT5-01 missing System32-pinned dynamic SetSecurityInfo / advapi32.dll Process DACL markers in PE image"
        )

    ntdll_funcs = set(imp_funcs.get("ntdll.dll", []))
    if "NtSetSecurityObject" not in ntdll_funcs:
        errors.append(
            "CRT6-H1 missing static ntdll.dll!NtSetSecurityObject IAT import for Loader-Lock-safe PE TLS Thread DACL callback"
        )

    if THREAD_PROTECTED_SD_BYTES not in raw:
        errors.append(
            "CRT6-H1 missing static 68-byte THREAD_PROTECTED_SD (S-1-3-4=0x00100800 + S-1-5-18=0x001FFFFF) in PE image"
        )

    tls_rva = int(meta.get("tls_rva", 0))
    tls_dir_size = int(meta.get("tls_dir_size", 0))
    tls_cbs = [int(x) for x in list(meta.get("tls_callback_rvas", []))]
    sections = list(meta.get("sections", []))
    section_names = list(meta.get("section_names", []))
    section_chars = list(meta.get("section_characteristics", []))
    pdata_funcs: dict[int, int] = dict(meta.get("pdata_functions", {}))

    if len(section_chars) != len(sections):
        errors.append("CRT8-L02 missing parsed PE section Characteristics table")
        section_chars = [0] * len(sections)

    text_sections: list[tuple[int, int, int, int]] = []
    rdata_sections: list[tuple[int, int, int, int]] = []
    readonly_sections: list[tuple[int, int, int, int]] = []
    for name, sec, chars in zip(section_names, sections, section_chars):
        # CRT10-L05: Enforce W^X (never both WRITE and EXECUTE) across EVERY PE section.
        if (chars & (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)) == (
            IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE
        ):
            errors.append(
                f"CRT10-L05 PE section {name!r} violates W^X (Characteristics=0x{chars:08x} has both W and X)"
            )
        if (chars & IMAGE_SCN_MEM_READ) != 0 and (
            chars & (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
        ) == 0:
            readonly_sections.append(sec)
        lname = name.lower()
        if lname.startswith(".text"):
            if (chars & (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)) != (
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE
            ) or (chars & IMAGE_SCN_MEM_WRITE) != 0:
                errors.append(
                    f"CRT8-L02 PE section {name!r} has invalid Characteristics=0x{chars:08x} "
                    f"(expected RX without W)"
                )
            else:
                text_sections.append(sec)
        elif lname.startswith((".rdata", ".rodata")):
            if (chars & IMAGE_SCN_MEM_READ) == 0 or (
                chars & (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
            ) != 0:
                errors.append(
                    f"CRT8-L02 PE read-only section {name!r} has invalid Characteristics=0x{chars:08x} "
                    f"(expected R without W/X)"
                )
            else:
                rdata_sections.append(sec)

    sd_rvas: set[int] = set()
    sd_len = len(THREAD_PROTECTED_SD_BYTES)
    search_pos = 0
    while True:
        hit = raw.find(THREAD_PROTECTED_SD_BYTES, search_pos)
        if hit == -1:
            break
        for va, vs, rp, rs in rdata_sections:
            # CRT9-L09: Bound `.rdata`/`.rodata` SD scan strictly by `min(rs, vs)` (when vs > 0)
            # so unmapped raw-alignment tail bytes past VirtualSize are never accepted.
            eff_len = min(rs, vs) if vs > 0 else rs
            if rp <= hit and hit + sd_len <= rp + eff_len:
                cand_rva = va + (hit - rp)
                if (cand_rva % 8) == 0:
                    sd_rvas.add(cand_rva)
        search_pos = hit + 1
    if not sd_rvas:
        errors.append(
            "CRT7-M1/CRT8-L02/CRT9-L09 THREAD_PROTECTED_SD 68-byte descriptor not located fully "
            "inside an 8-byte-aligned mapped read-only (R, no W/X, within min(rs, vs)) .rdata/.rodata section"
        )

    nt_iat_rva = meta.get("ntdll_nt_set_security_object_iat_rva")
    if nt_iat_rva is None:
        errors.append(
            "CRT7-M1 could not resolve PE IAT slot RVA for ntdll.dll!NtSetSecurityObject"
        )

    if not pdata_funcs:
        errors.append("CRT8-L01 missing PE Exception (.pdata / DataDirectory[3]) RUNTIME_FUNCTION table")

    if tls_rva == 0 or tls_dir_size < 40:
        errors.append(
            f"CRT6-H1/CRT7-M1 missing PE TLS Directory (DataDirectory[9]): rva=0x{tls_rva:x}, size={tls_dir_size} B"
        )
    elif len(tls_cbs) < 3 or len(set(tls_cbs)) < 3:
        errors.append(
            f"CRT7-M1/CRT8-L02 PE TLS AddressOfCallBacks has {len(tls_cbs)} callback(s) "
            f"({len(set(tls_cbs))} unique; expected >=3 unique: .CRT$XLB Thread DACL callback + 2 MinGW CRT callbacks; check LTO/gc-sections!)"
        )
    else:
        for idx, cb_rva_int in enumerate(tls_cbs):
            matched_text_sec: tuple[int, int, int, int] | None = None
            for sec in text_sections:
                va, vs, _rp, rs = sec
                text_sec_end = va + min(rs, vs) if vs > 0 else va + rs
                if rs > 0 and va <= cb_rva_int < text_sec_end:
                    matched_text_sec = sec
                    break
            if matched_text_sec is None:
                errors.append(
                    f"CRT6-H1/CRT7-M1/CRT8-L02/CRT10-L04 PE TLS callback[{idx}] RVA 0x{cb_rva_int:x} "
                    f"does not point into mapped RX .text (within min(rs, vs))"
                )
                continue
            if cb_rva_int not in pdata_funcs:
                errors.append(
                    f"CRT8-L01 PE TLS callback[{idx}] RVA 0x{cb_rva_int:x} is not an exact .pdata RUNTIME_FUNCTION BeginAddress"
                )
                continue
            va, vs, _rp, rs = matched_text_sec
            text_sec_end = va + min(rs, vs) if vs > 0 else va + rs
            if pdata_funcs[cb_rva_int] > text_sec_end:
                errors.append(
                    f"CRT10-L04 PE TLS callback[{idx}] .pdata EndAddress 0x{pdata_funcs[cb_rva_int]:x} "
                    f"exceeds mapped .text section end 0x{text_sec_end:x}"
                )
        cb0_rva = tls_cbs[0]
        if nt_iat_rva is not None and cb0_rva in pdata_funcs and sd_rvas:
            cb0_errs = _verify_tls_dacl_callback_code(
                raw,
                cb0_rva,
                pdata_funcs[cb0_rva],
                text_sections,
                sd_rvas,
                int(nt_iat_rva),
            )
            errors.extend(cb0_errs)

        # CRT11-L04: Enforce that both the 40-byte PE TLS directory and the entire
        # null-terminated TLS callback pointer table reside strictly inside mapped read-only
        # (R, non-W, non-X, bounded by min(raw_size, vsize)) sections.
        cb_table_rva = int(meta.get("tls_callback_table_rva", 0))
        if _mapped_rva_to_offset(tls_rva, 40, readonly_sections) is None:
            errors.append(
                f"CRT11-L04 FAIL: PE TLS directory [0x{tls_rva:x}, +40 B) must reside inside a mapped read-only (non-W, non-X) section"
            )
        cb_table_len = (len(tls_cbs) + 1) * 8
        if cb_table_rva == 0 or _mapped_rva_to_offset(cb_table_rva, cb_table_len, readonly_sections) is None:
            errors.append(
                f"CRT11-L04 FAIL: PE TLS callback table [0x{cb_table_rva:x}, +{cb_table_len} B) must reside inside a mapped read-only (non-W, non-X) section"
            )

        # CRT7-M1: Verify PE `.reloc` (`IMAGE_REL_BASED_DIR64`) covers `AddressOfCallBacks`
        # AND every callback pointer slot so ASLR/HE-ASLR relocates the entire TLS callback chain.
        reloc_dir64 = set(meta.get("reloc_dir64_rvas", set()))
        addr_slot_rva = int(meta.get("tls_addr_of_callbacks_slot_rva", 0))
        if addr_slot_rva == 0 or addr_slot_rva not in reloc_dir64:
            errors.append(
                f"CRT7-M1 FAIL: PE .reloc IMAGE_REL_BASED_DIR64 missing TLS AddressOfCallBacks slot RVA 0x{addr_slot_rva:x}"
            )
        for idx in range(len(tls_cbs)):
            slot_rva = cb_table_rva + idx * 8
            if cb_table_rva == 0 or slot_rva not in reloc_dir64:
                errors.append(
                    f"CRT7-M1 FAIL: PE .reloc IMAGE_REL_BASED_DIR64 missing TLS callback[{idx}] pointer slot RVA 0x{slot_rva:x}"
                )

    if FORENSIC_AUDIT_ALLOW_VM_READ_MARKER in raw:
        errors.append(
            "CRT5-01 FORBIDDEN forensic-audit marker (pccryptor_forensic_allow_vm_read) found in production PE image!"
        )

    if is_gui:
        if "dwmapi.dll\0".encode("utf-16-le") not in raw:
            errors.append("CRT-05 GUI binary missing System32-pinned dynamic dwmapi.dll marker")
        if "wtsapi32.dll\0".encode("utf-16-le") not in raw:
            errors.append("CRT-05 GUI binary missing System32-pinned dynamic wtsapi32.dll marker")

    return errors


def _build_encoded_rustflags(repo_root: Path, extra_flags: list[str] | None = None) -> list[str]:
    user_profile = Path(os.environ.get("USERPROFILE", str(Path.home())))
    cargo_home = Path(os.environ.get("CARGO_HOME", str(user_profile / ".cargo")))
    registry_src = cargo_home / "registry" / "src"

    # rustc applies --remap-path-prefix in reverse order (last match wins),
    # so order prefixes from broadest (shortest) to most specific (longest).
    remap_pairs = [
        (repo_root, "/src"),
        (user_profile, "/user"),
        (cargo_home, "/cargo-home"),
        (registry_src, "/cargo"),
    ]
    remap_entries: list[tuple[str, str]] = []
    seen_prefixes: set[str] = set()
    for src_path, dst_prefix in sorted(remap_pairs, key=lambda item: len(str(item[0]))):
        native = str(src_path)
        for variant in (native, native.replace("\\", "/")):
            if variant and variant not in seen_prefixes:
                seen_prefixes.add(variant)
                remap_entries.append((variant, dst_prefix))

    flags = [
        "-D",
        "warnings",
        "--cfg",
        'getrandom_backend="windows_legacy"',
        "-C",
        "link-arg=-Wl,--no-insert-timestamp",
        "-C",
        "link-arg=-Wl,--dynamicbase",
        "-C",
        "link-arg=-Wl,--high-entropy-va",
        "-C",
        "link-arg=-Wl,--nxcompat",
        "-C",
        "link-arg=-Wl,--tsaware",
    ]
    if extra_flags:
        flags.extend(extra_flags)
    flags.extend(f"--remap-path-prefix={src}={dst}" for src, dst in remap_entries)
    return flags


def build_forensic_ram_audit_binaries(repo_root: Path) -> tuple[Path, Path]:
    """Build isolated non-packaged Barrier 2 forensic-audit EXEs (`--cfg pccryptor_forensic_allow_vm_read`)."""
    manifest_path = repo_root / "rust" / "Cargo.toml"
    target_dir = forensic_ram_audit_target_dir(repo_root)
    release_dir = forensic_ram_audit_release_dir(repo_root)
    encoded_flags = _build_encoded_rustflags(
        repo_root, extra_flags=["--cfg", "pccryptor_forensic_allow_vm_read"]
    )
    env = os.environ.copy()
    env.pop("RUSTFLAGS", None)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(encoded_flags)

    cmd = [
        "cargo",
        "build",
        "--manifest-path",
        str(manifest_path),
        "--target-dir",
        str(target_dir),
        "--workspace",
        "--release",
        "--locked",
        "--offline",
    ]
    print(f"[FORENSIC-AUDIT-BUILD] Running: {' '.join(cmd)} (cfg=pccryptor_forensic_allow_vm_read)")
    proc = subprocess.run(
        cmd,
        cwd=str(repo_root),
        env=env,
        timeout=BUILD_TIMEOUT_SEC,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Forensic-RAM-audit cargo build failed with rc={proc.returncode}")

    gui_exe = release_dir / "PcCryptor.exe"
    cli_exe = release_dir / "pccryptor-cli.exe"
    for exe in (gui_exe, cli_exe):
        if not exe.is_file():
            raise RuntimeError(f"Missing isolated forensic-ram-audit binary: {exe}")
        raw = exe.read_bytes()
        if FORENSIC_AUDIT_ALLOW_VM_READ_MARKER not in raw:
            raise RuntimeError(
                f"Isolated forensic-ram-audit binary {exe} missing expected forensic marker"
            )
    return gui_exe, cli_exe


def ensure_forensic_ram_audit_binaries(repo_root: Path) -> tuple[Path, Path]:
    """Return up-to-date isolated non-packaged forensic-ram-audit binaries, building if missing/stale."""
    rel_dir = forensic_ram_audit_release_dir(repo_root)
    gui_exe = rel_dir / "PcCryptor.exe"
    cli_exe = rel_dir / "pccryptor-cli.exe"
    if gui_exe.is_file() and cli_exe.is_file():
        newest_src_mtime = 0.0
        prod_inputs: list[Path] = [
            repo_root / "rust" / "Cargo.toml",
            repo_root / "rust" / "Cargo.lock",
            repo_root / "rust" / "crates" / "pccryptor-gui" / "assets" / "pccryptor.ico",
            hardened_release_dir(repo_root) / "PcCryptor.exe",
            hardened_release_dir(repo_root) / "pccryptor-cli.exe",
        ]
        crates_dir = repo_root / "rust" / "crates"
        for crate_dir in crates_dir.iterdir():
            if not crate_dir.is_dir():
                continue
            for top_file in (crate_dir / "Cargo.toml", crate_dir / "build.rs"):
                if top_file.is_file():
                    prod_inputs.append(top_file)
            src_dir = crate_dir / "src"
            if src_dir.is_dir():
                for p in src_dir.rglob("*.rs"):
                    if p.is_file():
                        prod_inputs.append(p)
        for p in prod_inputs:
            if p.is_file():
                newest_src_mtime = max(newest_src_mtime, p.stat().st_mtime)
        min_audit_mtime = min(gui_exe.stat().st_mtime, cli_exe.stat().st_mtime)
        if (
            min_audit_mtime >= newest_src_mtime
            and FORENSIC_AUDIT_ALLOW_VM_READ_MARKER in gui_exe.read_bytes()
            and FORENSIC_AUDIT_ALLOW_VM_READ_MARKER in cli_exe.read_bytes()
        ):
            return gui_exe, cli_exe
    return build_forensic_ram_audit_binaries(repo_root)


def _find_section_header_offsets(raw: bytes) -> list[tuple[str, int]]:
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    coff_off = e_lfanew + 4
    _, num_sections, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", raw, coff_off)
    sec_off = coff_off + 20 + opt_size
    out: list[tuple[str, int]] = []
    for idx in range(num_sections):
        eo = sec_off + idx * 40
        sn = raw[eo : eo + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        out.append((sn, eo))
    return out


def _find_non_tls_harden_thread_pdata_fn(raw: bytes, meta: dict[str, object]) -> int | None:
    """Locate a real compiled non-TLS `.pdata` function (e.g. `harden_current_thread_dacl`) that references SD."""
    cbs = [int(x) for x in list(meta.get("tls_callback_rvas", []))]
    cb0 = cbs[0] if cbs else -1
    sections = list(meta.get("sections", []))
    section_names = list(meta.get("section_names", []))
    pdata_funcs: dict[int, int] = dict(meta.get("pdata_functions", {}))
    rdata_secs = [
        sec for nm, sec in zip(section_names, sections) if nm.lower().startswith((".rdata", ".rodata"))
    ]
    sd_pos = raw.find(THREAD_PROTECTED_SD_BYTES)
    sd_rvas: set[int] = set()
    if sd_pos != -1:
        for va, _vs, rp, rs in rdata_secs:
            if rp <= sd_pos and sd_pos + len(THREAD_PROTECTED_SD_BYTES) <= rp + rs:
                sd_rvas.add(va + (sd_pos - rp))
    best_rva: int | None = None
    best_len = 1 << 30
    for begin_rva, end_rva in pdata_funcs.items():
        if begin_rva == cb0 or end_rva <= begin_rva or (end_rva - begin_rva) > 512:
            continue
        off = rva_to_offset(begin_rva, sections)
        if off is None or off + (end_rva - begin_rva) > len(raw):
            continue
        code = raw[off : off + (end_rva - begin_rva)]
        for k in range(max(0, len(code) - 6)):
            if code[k] in (0x48, 0x4C) and code[k + 1] == 0x8D and (code[k + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", code, k + 3)[0]
                if (begin_rva + k + 7 + disp) in sd_rvas:
                    if (end_rva - begin_rva) < best_len:
                        best_len = end_rva - begin_rva
                        best_rva = begin_rva
                    break
    return best_rva


def verify_negative_two_callback_rejection(
    repo_root: Path, prod_samples: list[tuple[str, bytes, bool]]
) -> list[str]:
    """CRT7-M1/CRT8-L01/CRT8-L02/CRT10-M02/KB-14J-01 negative self-tests proving ALL PE TLS/section bypasses fail closed."""
    neg_errors: list[str] = []
    per_exe_counts: list[int] = []

    def _expect_rejected(label: str, mut_bytes: bytes, is_gui: bool, needle: str) -> None:
        try:
            mut_meta = parse_pe_metadata(mut_bytes)
            mut_errs = verify_crt_runtime_hardening_iat(mut_bytes, mut_meta, is_gui=is_gui)
        except ValueError as exc:
            mut_errs = [str(exc)]
        if not any(needle in e for e in mut_errs):
            neg_errors.append(
                f"Negative PE TLS self-test FAILED ({label}): expected error containing {needle!r}, got {mut_errs}"
            )

    for name, raw, is_gui in prod_samples:
        tested_here = 0

        def _check_mut(label: str, mut_bytes: bytes, needle: str) -> None:
            nonlocal tested_here
            tested_here += 1
            _expect_rejected(label, mut_bytes, is_gui, needle)

        meta = parse_pe_metadata(raw)
        cbs = [int(x) for x in list(meta.get("tls_callback_rvas", []))]
        sections = list(meta.get("sections", []))
        cb_table_rva = int(meta.get("tls_callback_table_rva", 0))
        cb_table_off = rva_to_offset(cb_table_rva, sections)
        cb0_off = rva_to_offset(cbs[0], sections) if cbs else None
        if len(cbs) < 3 or cb_table_off is None or cb0_off is None:
            neg_errors.append(f"Negative test setup invalid for {name}: len(cbs)={len(cbs)}")
            continue
        image_base = int(meta["image_base"])
        sec_hdrs = _find_section_header_offsets(raw)

        # 1. Synthetic LTO-stripped 2-callback `[cb1, cb2, 0]` (`CRT7-M1`)
        m1 = bytearray(raw)
        struct.pack_into("<QQQ", m1, cb_table_off, image_base + cbs[1], image_base + cbs[2], 0)
        _check_mut(f"{name}:2-callback", bytes(m1), "expected >=3 unique")

        # 2. Duplicate callbacks `[cb0, cb0, cb0]` (`CRT8-L02`)
        m2 = bytearray(raw)
        struct.pack_into("<QQQ", m2, cb_table_off, image_base + cbs[0], image_base + cbs[0], image_base + cbs[0])
        _check_mut(f"{name}:duplicate-cbs", bytes(m2), "expected >=3 unique")

        # 3. Reordered callbacks `[cb1, cb2, cb0]` (`CRT8-L02` — .CRT$XLB must be cb[0])
        m3 = bytearray(raw)
        struct.pack_into("<QQQ", m3, cb_table_off, image_base + cbs[1], image_base + cbs[2], image_base + cbs[0])
        _check_mut(f"{name}:reordered-cbs", bytes(m3), "CRT8-L01")

        # 4. Entry `0xC3` (`ret`) at cb[0] (`CRT8-L01`)
        m4 = bytearray(raw)
        m4[cb0_off] = 0xC3
        _check_mut(f"{name}:entry-0xC3", bytes(m4), "CRT8-L01")

        # 5. Entry `0xCC` (`int3`) at cb[0] (`CRT8-L01`)
        m5 = bytearray(raw)
        m5[cb0_off] = 0xCC
        _check_mut(f"{name}:entry-0xCC", bytes(m5), "CRT8-L01")

        # 6. Decoy early `ret` stub (`sub rsp, 0x28; add rsp, 0x28; ret; nop; nop`) before `lea`+`call` (`CRT8-L01`)
        m6 = bytearray(raw)
        m6[cb0_off : cb0_off + 11] = bytes([0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90, 0x90])
        _check_mut(f"{name}:decoy-early-ret", bytes(m6), "early ret")

        # 7. Mid-function pointer `cb0 + 4` (`CRT8-L01` — inside .text, not exact .pdata BeginAddress)
        m7 = bytearray(raw)
        struct.pack_into("<Q", m7, cb_table_off, image_base + cbs[0] + 4)
        _check_mut(f"{name}:mid-function-cb0", bytes(m7), "exact .pdata RUNTIME_FUNCTION BeginAddress")

        # 8. Non-TLS `.pdata` `harden_current_thread_dacl` substituted into `cb[0]` (`CRT8-L01`)
        non_tls_fn = _find_non_tls_harden_thread_pdata_fn(raw, meta)
        if non_tls_fn is None:
            neg_errors.append(f"CRT8-L01 negative test could not locate non-TLS harden_current_thread_dacl in {name}")
        else:
            m8 = bytearray(raw)
            struct.pack_into("<Q", m8, cb_table_off, image_base + non_tls_fn)
            _check_mut(f"{name}:non-tls-harden-thread-fn", bytes(m8), "outside ntdll!NtSetSecurityObject")

        # 9. Writable `.rdata` section Characteristics (`CRT8-L02`)
        rdata_hdr = next((eo for sn, eo in sec_hdrs if sn.lower().startswith((".rdata", ".rodata"))), None)
        text_hdr = next((eo for sn, eo in sec_hdrs if sn.lower().startswith(".text")), None)
        if rdata_hdr is None or text_hdr is None:
            neg_errors.append(f"CRT8-L02 negative test could not locate .rdata/.text headers in {name}")
        else:
            m9 = bytearray(raw)
            old_ch = struct.unpack_from("<I", m9, rdata_hdr + 36)[0]
            struct.pack_into("<I", m9, rdata_hdr + 36, old_ch | IMAGE_SCN_MEM_WRITE)
            _check_mut(f"{name}:writable-rdata", bytes(m9), "CRT8-L02")

            # 10. Writable `.text` section Characteristics (`CRT8-L02`)
            m10 = bytearray(raw)
            old_tch = struct.unpack_from("<I", m10, text_hdr + 36)[0]
            struct.pack_into("<I", m10, text_hdr + 36, old_tch | IMAGE_SCN_MEM_WRITE)
            _check_mut(f"{name}:writable-text", bytes(m10), "CRT8-L02")

            # 11. OOB & misaligned `THREAD_PROTECTED_SD` (`CRT8-L02`)
            sd_hit = raw.find(THREAD_PROTECTED_SD_BYTES)
            rdata_vs, rdata_va, rdata_rs, rdata_rp = struct.unpack_from("<IIII", raw, rdata_hdr + 8)
            if sd_hit != -1 and rdata_rp <= sd_hit < rdata_rp + rdata_rs:
                old_sd_rva = rdata_va + (sd_hit - rdata_rp)
                # 11a. OOB `THREAD_PROTECTED_SD` straddling end of `.rdata` (8-byte aligned start inside `.rdata`,
                #      end exceeds `rp + rs`, with `cb[0]` LEA disp patched to point at the straddling RVA).
                oob_hit = rdata_rp + rdata_rs - 32
                if oob_hit >= rdata_rp and oob_hit + len(THREAD_PROTECTED_SD_BYTES) <= len(raw):
                    m11a = bytearray(raw)
                    m11a[sd_hit : sd_hit + len(THREAD_PROTECTED_SD_BYTES)] = b"\x00" * len(THREAD_PROTECTED_SD_BYTES)
                    m11a[oob_hit : oob_hit + len(THREAD_PROTECTED_SD_BYTES)] = THREAD_PROTECTED_SD_BYTES
                    oob_rva = rdata_va + (oob_hit - rdata_rp)
                    delta_oob = oob_rva - old_sd_rva
                    for k in range(48):
                        if m11a[cb0_off + k] in (0x48, 0x4C) and m11a[cb0_off + k + 1] == 0x8D and (m11a[cb0_off + k + 2] & 0xC7) == 0x05:
                            old_disp = struct.unpack_from("<i", m11a, cb0_off + k + 3)[0]
                            struct.pack_into("<i", m11a, cb0_off + k + 3, old_disp + delta_oob)
                            break
                    _check_mut(f"{name}:oob-thread-sd", bytes(m11a), "CRT8-L02")
                # 11b. Misaligned (`% 8 != 0`) THREAD_PROTECTED_SD with cb[0] LEA disp adjusted +1
                m11b = bytearray(raw)
                m11b[sd_hit : sd_hit + len(THREAD_PROTECTED_SD_BYTES)] = b"\x00" * len(THREAD_PROTECTED_SD_BYTES)
                m11b[sd_hit + 1 : sd_hit + 1 + len(THREAD_PROTECTED_SD_BYTES)] = THREAD_PROTECTED_SD_BYTES
                # Patch cb[0] lea disp32 +1 so the ONLY reason it fails is alignment `% 8 != 0`!
                for k in range(48):
                    if m11b[cb0_off + k] in (0x48, 0x4C) and m11b[cb0_off + k + 1] == 0x8D and (m11b[cb0_off + k + 2] & 0xC7) == 0x05:
                        old_disp = struct.unpack_from("<i", m11b, cb0_off + k + 3)[0]
                        struct.pack_into("<i", m11b, cb0_off + k + 3, old_disp + 1)
                        break
                _check_mut(f"{name}:misaligned-thread-sd", bytes(m11b), "CRT8-L02")

                # 12. CRT9-L09: Call to `ntdll!NtSetSecurityObject` BEFORE `lea` referencing `THREAD_PROTECTED_SD`
                nt_iat_rva_neg = meta.get("ntdll_nt_set_security_object_iat_rva")
                pdata_funcs_neg: dict[int, int] = dict(meta.get("pdata_functions", {}))
                cb0_end_rva = pdata_funcs_neg.get(cbs[0], 0)
                fn_len_neg = cb0_end_rva - cbs[0]
                if nt_iat_rva_neg is not None and fn_len_neg >= 16:
                    m12 = bytearray(raw)
                    call_disp = int(nt_iat_rva_neg) - (cbs[0] + 6)
                    lea_disp = old_sd_rva - (cbs[0] + 13)
                    stub = bytearray()
                    stub += b"\xFF\x15" + struct.pack("<i", call_disp)
                    stub += b"\x4C\x8D\x0D" + struct.pack("<i", lea_disp)
                    stub += b"\x90" * (fn_len_neg - 14) + b"\xC3"
                    m12[cb0_off : cb0_off + fn_len_neg] = stub
                    _check_mut(f"{name}:call-before-sd", bytes(m12), "CRT9-L09")
                else:
                    neg_errors.append(f"CRT9-L09 call-before-sd negative setup failed for {name}")

                # 13. CRT9-L09: Mid-instruction `jcc` target inside `.pdata` bounds
                if fn_len_neg >= 16:
                    cb_slice = raw[cb0_off : cb0_off + fn_len_neg]
                    dec_pos = 0
                    dec_starts: set[int] = set()
                    first_jcc: tuple[int, int, int] | None = None
                    while dec_pos < len(cb_slice):
                        dec_starts.add(dec_pos)
                        nxt, insn_d = _decode_x64_insn(cb_slice, dec_pos)
                        if insn_d["kind"] == "jcc" and first_jcc is None:
                            first_jcc = (dec_pos, nxt, nxt - dec_pos)
                        dec_pos = nxt
                    mid_off = next((o for o in range(1, fn_len_neg) if o not in dec_starts), None)
                    if first_jcc is not None and mid_off is not None:
                        jpos, jnxt, jlen = first_jcc
                        m13 = bytearray(raw)
                        new_rel = mid_off - jnxt
                        if jlen == 2 and -128 <= new_rel <= 127:
                            m13[cb0_off + jpos + 1] = new_rel & 0xFF
                            _check_mut(f"{name}:mid-insn-jcc", bytes(m13), "CRT9-L09")
                        elif jlen == 6:
                            struct.pack_into("<i", m13, cb0_off + jpos + 2, new_rel)
                            _check_mut(f"{name}:mid-insn-jcc", bytes(m13), "CRT9-L09")
                        else:
                            neg_errors.append(f"CRT9-L09 mid-insn-jcc unexpected jcc encoding len={jlen} for {name}")
                    else:
                        neg_errors.append(f"CRT9-L09 mid-insn-jcc could not find jcc/mid-offset in {name}")

                # 14. CRT9-L09: `THREAD_PROTECTED_SD` placed past `.rodata` `VirtualSize` (inside `rs`, outside `min(rs, vs)`),
                #     keeping `.rdata`'s TLS dir & callback table intact so `parse_pe_metadata` succeeds and `CRT9-L09` fires directly.
                xdata_hdr = next((eo for sn, eo in sec_hdrs if sn.lower() == ".xdata"), None)
                if xdata_hdr is not None:
                    x_vs, _x_va, x_rs, x_rp = struct.unpack_from("<IIII", raw, xdata_hdr + 8)
                    sd_tail_rel = ((x_rs - len(THREAD_PROTECTED_SD_BYTES)) // 8) * 8
                    shrunk_x_vs = sd_tail_rel + len(THREAD_PROTECTED_SD_BYTES) - 4
                    if x_rs >= len(THREAD_PROTECTED_SD_BYTES) + 16 and 0 < shrunk_x_vs < x_rs and x_rp + x_rs <= len(raw):
                        m14 = bytearray(raw)
                        # Wipe original SD in `.rdata`, relabel `.xdata` -> `.rodata`, place 8B-aligned SD straddling `VirtualSize`.
                        m14[sd_hit : sd_hit + len(THREAD_PROTECTED_SD_BYTES)] = b"\x00" * len(THREAD_PROTECTED_SD_BYTES)
                        m14[xdata_hdr : xdata_hdr + 8] = b".rodata\x00"
                        m14[x_rp + sd_tail_rel : x_rp + sd_tail_rel + len(THREAD_PROTECTED_SD_BYTES)] = THREAD_PROTECTED_SD_BYTES
                        struct.pack_into("<I", m14, xdata_hdr + 8, shrunk_x_vs)
                        _check_mut(f"{name}:rdata-tail-past-vs", bytes(m14), "CRT9-L09")
                    else:
                        neg_errors.append(f"CRT9-L09 rdata-tail-past-vs invalid .xdata setup for {name}")
                else:
                    neg_errors.append(f"CRT9-L09 rdata-tail-past-vs could not locate .xdata header in {name}")

                # 15. CRT10-M02 / KB-14J-01: Hardware-proven `0x66 + REX.W` disassembler desync payloads
                #     15a: `66 48 3D 00 00 48 B8 C3` + 7 NOPs + `lea` + `call` + `ret` -> MUST fail as early ret!
                #     15b: `66 48 68 00 00 48 B8 58 C3` + 6 NOPs + `lea` + `call` + `ret` -> MUST fail as early ret!
                if nt_iat_rva_neg is not None and fn_len_neg >= 30:
                    lea_disp15 = old_sd_rva - (cbs[0] + 22)
                    call_disp15 = int(nt_iat_rva_neg) - (cbs[0] + 28)
                    tail15 = (
                        b"\x4C\x8D\x0D"
                        + struct.pack("<i", lea_disp15)
                        + b"\xFF\x15"
                        + struct.pack("<i", call_disp15)
                        + b"\x90" * (fn_len_neg - 29)
                        + b"\xC3"
                    )
                    m15a = bytearray(raw)
                    m15a[cb0_off : cb0_off + fn_len_neg] = b"\x66\x48\x3D\x00\x00\x48\xB8\xC3" + b"\x90" * 7 + tail15
                    _check_mut(f"{name}:66-rexw-desync-ret", bytes(m15a), "early ret")

                    m15b = bytearray(raw)
                    m15b[cb0_off : cb0_off + fn_len_neg] = b"\x66\x48\x68\x00\x00\x48\xB8\x58\xC3" + b"\x90" * 6 + tail15
                    _check_mut(f"{name}:66-rexw-push68-desync-ret", bytes(m15b), "early ret")

                    # 16. CRT10-M02 / KB-14J-01: `0x67`, `0x66` on control-flow/LEA, `0xFF /7`, `0xFE /2`, `0xC7 /7`, `0xC6 /7`
                    for sub_lbl, prefix_bytes, exp_needle in (
                        ("prefix-0x67", b"\x67\x90", "0x67"),
                        ("prefix-0x66-ret", b"\x66\xC3", "0x66"),
                        ("prefix-0x66-call", b"\x66\xE8\x00\x00\x00\x00", "0x66"),
                        ("prefix-0x66-lea", b"\x66\x48\x8D\x05\x00\x00\x00\x00", "0x66"),
                        ("invalid-0xFF-7", b"\xFF\xF8", "0xFF /7"),
                        ("invalid-0xFE-2", b"\xFE\xD0", "0xFE /2"),
                        ("invalid-0xC7-7", b"\xC7\xF8\x00\x00\x00\x00", "0xC7 /7"),
                        ("invalid-0xC6-7", b"\xC6\xF8\x01", "0xC6 /7"),
                    ):
                        m_op = bytearray(raw)
                        m_op[cb0_off : cb0_off + len(prefix_bytes)] = prefix_bytes
                        _check_mut(f"{name}:{sub_lbl}", bytes(m_op), exp_needle)

                # 17. CRT10-L04: `.text` `VirtualSize < SizeOfRawData` clamping hiding `0xCC` in `[text_sec_end, cb_end_rva)`
                text_vs, text_va, text_rs, text_rp = struct.unpack_from("<IIII", raw, text_hdr + 8)
                shrunk_text_vs = (cbs[0] - text_va) + fn_len_neg - 2
                if 0 < shrunk_text_vs < text_rs and fn_len_neg >= 16:
                    m17 = bytearray(raw)
                    struct.pack_into("<I", m17, text_hdr + 8, shrunk_text_vs)
                    m17[cb0_off + fn_len_neg - 2 : cb0_off + fn_len_neg] = b"\xCC\xCC"
                    _check_mut(f"{name}:text-vs-clamped-cb0", bytes(m17), "CRT10-L04")
                    # Also directly exercise `_verify_tls_dacl_callback_code` isolated from cb[1..2] RVAs.
                    direct_errs = _verify_tls_dacl_callback_code(
                        bytes(m17),
                        cbs[0],
                        cb0_end_rva,
                        [(text_va, shrunk_text_vs, text_rp, text_rs)],
                        {old_sd_rva},
                        int(nt_iat_rva_neg),
                    )
                    if not any("CRT10-L04" in e for e in direct_errs):
                        neg_errors.append(
                            f"CRT10-L04 direct _verify_tls_dacl_callback_code test failed for {name}: {direct_errs}"
                        )
                else:
                    neg_errors.append(f"CRT10-L04 text-vs-clamped-cb0 invalid setup for {name}")

                # 18. KB-14J-01: Unmapped `.text` `call_rel` `FF 25` thunk placed past `VirtualSize` (inside `raw_size`)
                if nt_iat_rva_neg is not None and fn_len_neg >= 16 and text_vs > 0 and (text_rs - text_vs) >= 6:
                    thunk_rva = text_va + text_vs
                    thunk_off = text_rp + text_vs
                    if thunk_off + 6 <= len(raw):
                        m18_thunk = bytearray(raw)
                        tdisp = int(nt_iat_rva_neg) - (thunk_rva + 6)
                        m18_thunk[thunk_off : thunk_off + 6] = b"\xFF\x25" + struct.pack("<i", tdisp)
                        lea_disp18 = old_sd_rva - (cbs[0] + 7)
                        call_rel18 = thunk_rva - (cbs[0] + 12)
                        stub18 = (
                            b"\x4C\x8D\x0D"
                            + struct.pack("<i", lea_disp18)
                            + b"\xE8"
                            + struct.pack("<i", call_rel18)
                            + b"\x90" * (fn_len_neg - 13)
                            + b"\xC3"
                        )
                        m18_thunk[cb0_off : cb0_off + fn_len_neg] = stub18
                        _check_mut(
                            f"{name}:unmapped-call-rel-thunk",
                            bytes(m18_thunk),
                            "outside ntdll!NtSetSecurityObject IAT thunk",
                        )
                        # Also directly verify straddling [VirtualSize-2, VirtualSize+4) is rejected.
                        straddle_errs = _verify_tls_dacl_callback_code(
                            bytes(m18_thunk),
                            cbs[0],
                            cb0_end_rva,
                            [(text_va, text_vs + 2, text_rp, text_rs)],
                            {old_sd_rva},
                            int(nt_iat_rva_neg),
                        )
                        if not any("outside ntdll!NtSetSecurityObject IAT thunk" in e for e in straddle_errs):
                            neg_errors.append(
                                f"KB-14J-01 straddling unmapped call_rel thunk test failed for {name}: {straddle_errs}"
                            )
                    else:
                        neg_errors.append(f"KB-14J-01 unmapped-call-rel-thunk offset OOB for {name}")
                else:
                    neg_errors.append(
                        f"KB-14J-01 unmapped-call-rel-thunk invalid .text tail setup for {name} "
                        f"(vs={text_vs}, rs={text_rs})"
                    )

                # 19. CRT10-L05: RWX `.data` section (`IMAGE_SCN_MEM_EXECUTE` set on `.data`) rejected!
                data_hdr = next((eo for sn, eo in sec_hdrs if sn.lower() == ".data"), None)
                if data_hdr is None:
                    neg_errors.append(f"CRT10-L05 negative test could not locate .data header in {name}")
                else:
                    m19 = bytearray(raw)
                    old_dch = struct.unpack_from("<I", m19, data_hdr + 36)[0]
                    struct.pack_into("<I", m19, data_hdr + 36, old_dch | IMAGE_SCN_MEM_EXECUTE)
                    _check_mut(f"{name}:rwx-data-section", bytes(m19), "CRT10-L05")

                # 20. CRT11-M02: `0xF0` LOCK legality, segment overrides (`65 FF 15`, `2E LEA`), and `#UD`
                #     `0xF2 0x0F 6F/7F` + `0xF2/0xF3 0x0F 28/29` embedded in otherwise-valid `lea + call + ret` stubs!
                if nt_iat_rva_neg is not None and fn_len_neg >= 24:
                    def _build_valid_cb_with_prefix_insn(prefix_insn: bytes) -> bytes:
                        pl = len(prefix_insn)
                        lea_d = old_sd_rva - (cbs[0] + pl + 7)
                        call_d = int(nt_iat_rva_neg) - (cbs[0] + pl + 13)
                        return (
                            prefix_insn
                            + b"\x4C\x8D\x0D"
                            + struct.pack("<i", lea_d)
                            + b"\xFF\x15"
                            + struct.pack("<i", call_d)
                            + b"\x90" * (fn_len_neg - pl - 14)
                            + b"\xC3"
                        )

                    for sub_lbl, bad_insn, exp_needle in (
                        ("lock-nop", b"\xF0\x90", "CRT11-M02"),
                        ("lock-inc-reg", b"\xF0\xFF\xC0", "CRT11-M02"),
                        ("ud-f2-0f6f", b"\xF2\x0F\x6F\xC0", "CRT11-M02"),
                        ("ud-f2-0f7f", b"\xF2\x0F\x7F\xC0", "CRT11-M02"),
                        ("ud-f2-0f28", b"\xF2\x0F\x28\xC0", "CRT11-M02"),
                        ("ud-f3-0f28", b"\xF3\x0F\x28\xC0", "CRT11-M02"),
                        ("ud-f2-0f29", b"\xF2\x0F\x29\xC0", "CRT11-M02"),
                        ("ud-f3-0f29", b"\xF3\x0F\x29\xC0", "CRT11-M02"),
                    ):
                        m_m02 = bytearray(raw)
                        m_m02[cb0_off : cb0_off + fn_len_neg] = _build_valid_cb_with_prefix_insn(bad_insn)
                        _check_mut(f"{name}:{sub_lbl}", bytes(m_m02), exp_needle)

                    # Direct `65 FF 15` (`GS:` call_ind), `F0 FF 15` (`LOCK` call_ind), and `2E 4C 8D 0D` (`CS:` LEA)
                    lea_d_gs = old_sd_rva - (cbs[0] + 7)
                    call_d_gs = int(nt_iat_rva_neg) - (cbs[0] + 14)
                    for sub_lbl, call_pref in (("gs-call-ind", b"\x65"), ("lock-call-ind", b"\xF0")):
                        m_callp = bytearray(raw)
                        stub_cp = (
                            b"\x4C\x8D\x0D"
                            + struct.pack("<i", lea_d_gs)
                            + call_pref
                            + b"\xFF\x15"
                            + struct.pack("<i", call_d_gs)
                            + b"\x90" * (fn_len_neg - 15)
                            + b"\xC3"
                        )
                        m_callp[cb0_off : cb0_off + fn_len_neg] = stub_cp
                        _check_mut(f"{name}:{sub_lbl}", bytes(m_callp), "CRT11-M02")

                    m_seg_lea = bytearray(raw)
                    lea_d_seg = old_sd_rva - (cbs[0] + 8)
                    call_d_seg = int(nt_iat_rva_neg) - (cbs[0] + 14)
                    stub_sl = (
                        b"\x2E\x4C\x8D\x0D"
                        + struct.pack("<i", lea_d_seg)
                        + b"\xFF\x15"
                        + struct.pack("<i", call_d_seg)
                        + b"\x90" * (fn_len_neg - 15)
                        + b"\xC3"
                    )
                    m_seg_lea[cb0_off : cb0_off + fn_len_neg] = stub_sl
                    _check_mut(f"{name}:seg-override-lea", bytes(m_seg_lea), "CRT11-M02")

                # 21. CRT11-L04: TLS dir / callback table truncated past VirtualSize OR placed in writable `.data`
                tls_rva_neg = int(meta.get("tls_rva", 0))
                if rdata_va <= tls_rva_neg < rdata_va + rdata_vs and rdata_va <= cb_table_rva < rdata_va + rdata_vs:
                    # 21a. Shrink `.rdata` VirtualSize so `tls_rva + 40` exceeds `min(raw_size, vsize)`
                    shrunk_tls_vs = (tls_rva_neg - rdata_va) + 24
                    if 0 < shrunk_tls_vs < rdata_rs:
                        m_l04_tls = bytearray(raw)
                        struct.pack_into("<I", m_l04_tls, rdata_hdr + 8, shrunk_tls_vs)
                        _check_mut(f"{name}:tls-dir-past-vs", bytes(m_l04_tls), "CRT11-L04")
                    # 21b. Shrink `.rdata` VirtualSize so `cb_table_rva + (len+1)*8` exceeds `min(raw_size, vsize)`
                    shrunk_cb_vs = (cb_table_rva - rdata_va) + 16
                    if 0 < shrunk_cb_vs < rdata_rs and shrunk_cb_vs >= (tls_rva_neg - rdata_va) + 40:
                        m_l04_cb = bytearray(raw)
                        struct.pack_into("<I", m_l04_cb, rdata_hdr + 8, shrunk_cb_vs)
                        _check_mut(f"{name}:cb-table-past-vs", bytes(m_l04_cb), "CRT11-L04")
                    # 21c. Relocate TLS directory into writable `.data` section -> rejected by CRT11-L04
                    if data_hdr is not None:
                        data_vs, data_va, data_rs, data_rp = struct.unpack_from("<IIII", raw, data_hdr + 8)
                        e_lfanew_neg = struct.unpack_from("<I", raw, 0x3C)[0]
                        tls_dd_off = e_lfanew_neg + 4 + 20 + 112 + 9 * 8
                        tls_raw_off = rva_to_offset(tls_rva_neg, sections)
                        if tls_raw_off is not None and data_vs >= 96 and data_rs >= 96:
                            m_l04_wtls = bytearray(raw)
                            m_l04_wtls[data_rp : data_rp + 40] = raw[tls_raw_off : tls_raw_off + 40]
                            struct.pack_into("<I", m_l04_wtls, tls_dd_off, data_va)
                            _check_mut(f"{name}:tls-dir-in-writable-data", bytes(m_l04_wtls), "CRT11-L04")
                            # 21d. Relocate `AddressOfCallBacks` table into writable `.data` section
                            cb_tbl_len_neg = (len(cbs) + 1) * 8
                            m_l04_wcb = bytearray(raw)
                            m_l04_wcb[data_rp : data_rp + cb_tbl_len_neg] = raw[
                                cb_table_off : cb_table_off + cb_tbl_len_neg
                            ]
                            struct.pack_into("<Q", m_l04_wcb, tls_raw_off + 24, image_base + data_va)
                            _check_mut(f"{name}:cb-table-in-writable-data", bytes(m_l04_wcb), "CRT11-L04")

                # 22. KB-14K-04 / CRT11-L04: `.rsrc` VirtualSize truncation rejecting BOTH directory & payload straddling min(raw_size, vsize)
                rsrc_hdr = next((eo for sn, eo in sec_hdrs if sn.lower() == ".rsrc"), None)
                rsrc_rva_neg = int(meta.get("rsrc_rva", 0))
                rsrc_sz_neg = int(meta.get("rsrc_dir_size", 0))
                if rsrc_hdr is not None and rsrc_rva_neg != 0 and rsrc_sz_neg > 64:
                    rsrc_vs, rsrc_va, rsrc_rs, _rsrc_rp = struct.unpack_from("<IIII", raw, rsrc_hdr + 8)
                    shrunk_rsrc_vs = max(32, min(rsrc_vs, rsrc_rs) - 16)
                    # 22a. Shrink `.rsrc` VirtualSize below DataDirectory[2].Size (`rsrc_dir_size`)
                    tested_here += 1
                    m_rsrc_dir = bytearray(raw)
                    struct.pack_into("<I", m_rsrc_dir, rsrc_hdr + 8, shrunk_rsrc_vs)
                    try:
                        extract_pe_rsrc_by_type(bytes(m_rsrc_dir))
                    except ValueError as exc:
                        if "CRT11-L04" not in str(exc):
                            neg_errors.append(
                                f"KB-14K-04 negative test FAILED ({name}:rsrc-dir-past-vs): unexpected error {exc!r}"
                            )
                    else:
                        neg_errors.append(
                            f"KB-14K-04 negative test FAILED ({name}:rsrc-dir-past-vs): truncated .rsrc dir was NOT rejected"
                        )

                    # 22b. Shrink BOTH `.rsrc` VirtualSize AND DataDirectory[2].Size so `rsrc_base` maps cleanly,
                    #      proving the inner resource payload `_mapped_rva_to_offset` check directly fails closed!
                    tested_here += 1
                    m_rsrc_pay = bytearray(raw)
                    e_lfanew_rsrc = struct.unpack_from("<I", raw, 0x3C)[0]
                    rsrc_dd_size_off = e_lfanew_rsrc + 4 + 20 + 112 + 2 * 8 + 4
                    struct.pack_into("<I", m_rsrc_pay, rsrc_hdr + 8, shrunk_rsrc_vs)
                    struct.pack_into("<I", m_rsrc_pay, rsrc_dd_size_off, shrunk_rsrc_vs)
                    try:
                        extract_pe_rsrc_by_type(bytes(m_rsrc_pay))
                    except ValueError as exc:
                        if "CRT11-L04" not in str(exc):
                            neg_errors.append(
                                f"KB-14K-04 negative test FAILED ({name}:rsrc-payload-past-vs): unexpected error {exc!r}"
                            )
                    else:
                        neg_errors.append(
                            f"KB-14K-04 negative test FAILED ({name}:rsrc-payload-past-vs): truncated .rsrc payload was NOT rejected"
                        )
                else:
                    neg_errors.append(f"KB-14K-04 negative test could not locate valid .rsrc section in {name}")
        per_exe_counts.append(tested_here)

    # 20. Real isolated Barrier 2 `forensic-ram-audit` 2-callback EXEs (when built on disk).
    audit_dir = forensic_ram_audit_release_dir(repo_root)
    audit_checked = 0
    for fname, is_gui in (("PcCryptor.exe", True), ("pccryptor-cli.exe", False)):
        audit_exe = audit_dir / fname
        if not audit_exe.is_file():
            continue
        audit_checked += 1
        a_raw = audit_exe.read_bytes()
        a_meta = parse_pe_metadata(a_raw)
        a_cbs = list(a_meta.get("tls_callback_rvas", []))
        if len(a_cbs) != 2:
            neg_errors.append(
                f"CRT7-M1 negative test unexpected callback count on forensic-ram-audit/{fname}: {len(a_cbs)} != 2"
            )
        a_errs = verify_crt_runtime_hardening_iat(a_raw, a_meta, is_gui=is_gui)
        if not any("expected >=3 unique" in e for e in a_errs):
            neg_errors.append(
                f"CRT7-M1 negative test FAILED: 2-callback forensic-ram-audit/{fname} was NOT rejected (errs={a_errs})"
            )

    if not neg_errors:
        per_exe_str = "/".join(str(c) for c in per_exe_counts)
        total_mut = sum(per_exe_counts)
        print(
            f"[PASS] CRT7-M1/CRT8-L01/CRT8-L02/CRT9-L09/CRT10-M02/L04/L05/KB-14J-01/CRT11-M02/L04/KB-14K-04 negative PE TLS/.rsrc self-tests: "
            f"rejected {total_mut}/{total_mut} ({per_exe_str} per EXE) bypass mutations across BOTH production EXEs "
            f"(2-cb, dup-cb, reorder, 0xC3, 0xCC, decoy-ret, mid-fn, non-TLS .pdata fn, "
            f"writable .rdata/.text, OOB & misaligned SD, call-before-SD, mid-insn jcc, .rdata tail past VirtualSize, "
            f"0x66+REX.W 0x3D & 0x68 desync ret, 0x67, 0x66 control-flow/LEA, 0xFF /7, 0xFE /2, 0xC7 /7, 0xC6 /7, "
            f".text VirtualSize<SizeOfRawData, unmapped call_rel FF 25 thunk past VirtualSize, RWX .data, "
            f"0xF0 LOCK legality, GS:/CS: segment overrides, #UD 0xF2/0xF3 0x0F 28/29/6F/7F, "
            f"TLS dir & cb-table VirtualSize truncation & writable-section placement, "
            f".rsrc dir & payload VirtualSize truncation) "
            f"+ {audit_checked}/2 real 2-callback forensic-ram-audit EXEs"
        )
    return neg_errors


def build_and_verify(skip_build: bool = False) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    manifest_path = repo_root / "rust" / "Cargo.toml"
    target_dir = hardened_target_dir(repo_root)
    release_dir = hardened_release_dir(repo_root)
    user_profile = Path(os.environ.get("USERPROFILE", str(Path.home())))
    cargo_home = Path(os.environ.get("CARGO_HOME", str(user_profile / ".cargo")))

    # Use CARGO_ENCODED_RUSTFLAGS (\x1f-separated) so paths with spaces are never split,
    # and unset RUSTFLAGS so Cargo exclusively honors CARGO_ENCODED_RUSTFLAGS.
    # NEVER set `pccryptor_forensic_allow_vm_read` in production builds (`CRT5-01`).
    encoded_flags = _build_encoded_rustflags(repo_root)
    env = os.environ.copy()
    env.pop("RUSTFLAGS", None)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(encoded_flags)

    if not skip_build:
        cmd = [
            "cargo",
            "build",
            "--manifest-path",
            str(manifest_path),
            "--target-dir",
            str(target_dir),
            "--workspace",
            "--release",
            "--locked",
            "--offline",
        ]
        print(f"[BUILD] Running: {' '.join(cmd)}")
        print(f"[BUILD] CARGO_ENCODED_RUSTFLAGS ({len(encoded_flags)} args): {encoded_flags}")
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(repo_root),
                env=env,
                timeout=BUILD_TIMEOUT_SEC,
                check=False,
            )
        except subprocess.TimeoutExpired:
            print(
                f"[FAIL] cargo build timed out after {BUILD_TIMEOUT_SEC}s",
                file=sys.stderr,
            )
            return 124
        if proc.returncode != 0:
            print(f"[FAIL] cargo build exited with code {proc.returncode}", file=sys.stderr)
            return proc.returncode

    expected_version_quad = read_workspace_version_quad(repo_root)
    targets = [
        (release_dir / "PcCryptor.exe", IMAGE_SUBSYSTEM_WINDOWS_GUI),
        (release_dir / "pccryptor-cli.exe", IMAGE_SUBSYSTEM_WINDOWS_CUI),
    ]

    all_ok = True
    prod_samples: list[tuple[str, bytes, bool]] = []
    for exe_path, expected_subsystem in targets:
        if not exe_path.is_file():
            print(f"[FAIL] Missing hardened release artifact: {exe_path}", file=sys.stderr)
            all_ok = False
            continue

        raw = exe_path.read_bytes()
        sha256_hex = hashlib.sha256(raw).hexdigest()
        meta = parse_pe_metadata(raw)
        subsystem = int(meta["subsystem"])
        dll_chars = int(meta["dll_chars"])
        dlls = list(meta["imported_dlls"])
        delay_dlls = list(meta["delay_imported_dlls"])
        delay_rva = int(meta["delay_rva"])
        delay_dir_size = int(meta["delay_dir_size"])
        debug_rva = int(meta["debug_rva"])
        debug_dir_size = int(meta["debug_dir_size"])
        coff_timestamp = int(meta["coff_timestamp"])
        coff_ptr_symtab = int(meta["coff_ptr_symtab"])
        coff_num_syms = int(meta["coff_num_syms"])
        debug_sections = list(meta["debug_sections"])

        net_dlls = [d for d in dlls if normalize_dll_name(d) in FORBIDDEN_NETWORK_DLLS]
        delay_net_dlls = [d for d in delay_dlls if normalize_dll_name(d) in FORBIDDEN_NETWORK_DLLS]
        path_leaks = scan_forbidden_strings(raw, repo_root, cargo_home)

        errors: list[str] = []
        if subsystem != expected_subsystem:
            errors.append(f"subsystem={subsystem} (expected {expected_subsystem})")
        if (dll_chars & REQUIRED_DLL_CHARS) != REQUIRED_DLL_CHARS:
            errors.append(f"DllCharacteristics=0x{dll_chars:04x} missing 0x{REQUIRED_DLL_CHARS:04x}")
        if net_dlls:
            errors.append(f"forbidden network DLL imports: {net_dlls}")
        if delay_net_dlls:
            errors.append(f"forbidden network Delay Import DLLs (DataDirectory[13]): {delay_net_dlls}")
        if delay_rva != 0 or delay_dir_size != 0:
            errors.append(f"non-zero PE Delay Import Directory: rva=0x{delay_rva:x}, size={delay_dir_size} B")
        if debug_rva != 0 or debug_dir_size != 0:
            errors.append(f"non-empty PE Debug Directory: rva=0x{debug_rva:x}, size={debug_dir_size} B")
        if coff_ptr_symtab != 0 or coff_num_syms != 0:
            errors.append(f"non-zero COFF symbol table: ptr=0x{coff_ptr_symtab:x}, num_syms={coff_num_syms}")
        if debug_sections:
            errors.append(f"forbidden DWARF .debug* sections present: {debug_sections}")
        if coff_timestamp != 0:
            errors.append(f"non-deterministic COFF TimeDateStamp=0x{coff_timestamp:08x} (expected 0)")
        if path_leaks:
            errors.extend(path_leaks)

        rsrc_summary = ""
        is_gui = expected_subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI
        prod_samples.append((exe_path.name, raw, is_gui))
        errors.extend(verify_crt_runtime_hardening_iat(raw, meta, is_gui=is_gui))
        try:
            manifest_meta = verify_embedded_manifest(raw, is_gui=is_gui, expected_version_quad=expected_version_quad)
            rsrc_summary += (
                f" | rt_manifest={manifest_meta['size_bytes']} B"
                f"(asInvoker,longPath,PMv2{',ComCtl32v6' if is_gui else ''})"
            )
        except ValueError as exc:
            errors.append(f"PE .rsrc RT_MANIFEST gate (EXT-FINAL-18) failed: {exc}")

        try:
            ver_meta = verify_embedded_version_info(
                raw,
                exe_path=exe_path,
                expected_version_quad=expected_version_quad,
                expected_original_filename=exe_path.name,
            )
            rsrc_summary += f" | rt_version={ver_meta['file_version']}(win32=OK)"
        except ValueError as exc:
            errors.append(f"PE .rsrc RT_VERSION gate (EXT-FINAL-18) failed: {exc}")

        if is_gui:
            try:
                icon_meta = verify_embedded_app_icon(raw, repo_root)
                dims_str = ",".join(str(d) for d in icon_meta["frame_dims"])
                rsrc_summary += (
                    f" | rsrc_icons={icon_meta['frame_count']}/7 "
                    f"({dims_str}px, rsrc={icon_meta['rsrc_dir_size']} B, "
                    f"ico_sha256={str(icon_meta['canonical_ico_sha256'])[:12]}...)"
                )
            except ValueError as exc:
                errors.append(f"PE .rsrc app icon gate (D-QA-07) failed: {exc}")

        status = "PASS" if not errors else "FAIL"
        tls_cb_count = len(list(meta.get("tls_callback_rvas", [])))
        print(
            f"[{status}] {exe_path.name} ({exe_path}) | size={len(raw)} B | sha256={sha256_hex} "
            f"| subsystem={subsystem} | dll_chars=0x{dll_chars:04x} "
            f"| net_dlls={len(net_dlls)} | delay_imports={len(delay_dlls)} "
            f"(delay_dir={delay_dir_size} B, delay_net={len(delay_net_dlls)}) "
            f"| tls_callbacks={tls_cb_count} | debug_dir={debug_dir_size} B | path_leaks={len(path_leaks)}{rsrc_summary}"
        )
        print(f"       imports ({len(dlls)}): {', '.join(dlls)}")
        if delay_dlls:
            print(f"       delay_imports ({len(delay_dlls)}): {', '.join(delay_dlls)}")
        if errors:
            all_ok = False
            for err in errors:
                print(f"       [ERROR] {err}", file=sys.stderr)

    if all_ok and len(prod_samples) == 2:
        neg_errs = verify_negative_two_callback_rejection(repo_root, prod_samples)
        if neg_errs:
            all_ok = False
            for err in neg_errs:
                print(f"       [ERROR] {err}", file=sys.stderr)

    return 0 if all_ok else 1


def main() -> int:
    if "--build-forensic-ram-audit" in sys.argv[1:]:
        repo_root = Path(__file__).resolve().parent.parent
        gui_exe, cli_exe = build_forensic_ram_audit_binaries(repo_root)
        print(
            f"[PASS] Isolated Barrier 2 forensic-ram-audit build ready (NOT for release): "
            f"{gui_exe} & {cli_exe}"
        )
        return 0
    skip_build = "--verify-only" in sys.argv[1:]
    return build_and_verify(skip_build=skip_build)


if __name__ == "__main__":
    raise SystemExit(main())
