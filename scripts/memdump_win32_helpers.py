#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Win32 ctypes, KDF/HMAC & 6-encoding canary helpers for `verify_blk15b_memory_dump_forensics.py`."""
from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wt
import hashlib
import os
import struct
import time
from pathlib import Path

ERROR_ACCESS_DENIED = 5
ERROR_INVALID_PARAMETER = 87
E_ACCESSDENIED_U32 = 0x80070005
MINI_DUMP_WITH_FULL_MEMORY = 0x00000002
TH32CS_SNAPTHREAD = 0x00000004
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
GENERIC_WRITE = 0x40000000
CREATE_ALWAYS = 2
FILE_ATTRIBUTE_NORMAL = 0x80

PROCESS_TERMINATE = 0x0001
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_SYNC = 0x00101000
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000
MEM_IMAGE = 0x1000000
PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01
READABLE_PROTS = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}
WRITABLE_PROTS = {0x04, 0x08, 0x40, 0x80}

CTRL_BTN_MODE_ENCRYPT = 102
CTRL_BTN_MODE_DECRYPT = 103
CTRL_BTN_FMT_TFS2 = 104
CTRL_EDIT_SOURCE = 106
CTRL_EDIT_DEST = 109
CTRL_FIELD_PASSWORD = 111
CTRL_FIELD_CONFIRM = 113
CTRL_BTN_START = 114
CTRL_BTN_CANCEL = 115
CTRL_BTN_VIEWER = 116
CTRL_BTN_CLEAR_ALL = 118
VIEWER_BTN_PANIC_CLOSE = 312

WM_SIZE = 0x0005
WM_SETTEXT = 0x000C
WM_CLOSE = 0x0010
WM_CHAR = 0x0102
WM_COMMAND = 0x0111
SIZE_MINIMIZED = 1
SW_RESTORE = 9
WDA_EXCLUDEFROMCAPTURE = 0x11

VIEWER_STATIC_TITLES = frozenset(
    {
        "PcCryptor — Secure Viewer",
        "PcCryptor — Безопасный просмотр",
        "PcCryptor — Sicherer Betrachter",
        "PcCryptor — Visionneuse sécurisée",
        "PcCryptor — Visor seguro",
        "PcCryptor — Visualizador seguro",
        "PcCryptor — 安全查看器",
        "PcCryptor — 安全ビューアー",
    }
)

PROC_DENIED_MASKS = (
    ("PROCESS_VM_READ", 0x0010),
    ("PROCESS_VM_WRITE", 0x0020),
    ("PROCESS_VM_OPERATION", 0x0008),
    ("PROCESS_DUP_HANDLE", 0x0040),
    ("PROCESS_CREATE_THREAD", 0x0002),
    ("PROCESS_CREATE_PROCESS", 0x0080),
    ("PROCESS_SET_INFORMATION", 0x0200),
    ("PROCESS_SUSPEND_RESUME", 0x0800),
    ("PROCESS_QUERY_INFORMATION", 0x0400),
    ("READ_CONTROL", 0x00020000),
    ("WRITE_DAC", 0x00040000),
    ("WRITE_OWNER", 0x00080000),
)
THREAD_DENIED_MASKS = (
    ("THREAD_TERMINATE", 0x0001),
    ("THREAD_SUSPEND_RESUME", 0x0002),
    ("THREAD_GET_CONTEXT", 0x0008),
    ("THREAD_SET_CONTEXT", 0x0010),
    ("THREAD_SET_INFORMATION", 0x0020),
    ("THREAD_QUERY_INFORMATION", 0x0040),
    ("THREAD_SET_THREAD_TOKEN", 0x0080),
    ("THREAD_IMPERSONATE", 0x0100),
    ("THREAD_DIRECT_IMPERSONATION", 0x0200),
    ("READ_CONTROL", 0x00020000),
    ("WRITE_DAC", 0x00040000),
    ("WRITE_OWNER", 0x00080000),
)

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
dbghelp = ctypes.WinDLL("dbghelp", use_last_error=True)
LRESULT, WPARAM, LPARAM = ctypes.c_ssize_t, ctypes.c_size_t, ctypes.c_ssize_t
ENUM_WIN_PROC = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, LPARAM)


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wt.DWORD),
        ("PartitionId", wt.WORD),
        ("_p1", wt.WORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
        ("_p2", wt.DWORD),
    ]


class TE32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD),
        ("cntUsage", wt.DWORD),
        ("th32ThreadID", wt.DWORD),
        ("th32OwnerProcessID", wt.DWORD),
        ("tpBasePri", wt.LONG),
        ("tpDeltaPri", wt.LONG),
        ("dwFlags", wt.DWORD),
    ]


user32.EnumWindows.argtypes = [ENUM_WIN_PROC, LPARAM]
user32.EnumWindows.restype = wt.BOOL
user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
user32.GetWindowThreadProcessId.restype = wt.DWORD
user32.GetClassNameW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
user32.GetClassNameW.restype = ctypes.c_int
user32.GetWindowTextW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
user32.GetWindowTextW.restype = ctypes.c_int
user32.GetDlgItem.argtypes = [wt.HWND, ctypes.c_int]
user32.GetDlgItem.restype = wt.HWND
user32.IsWindow.argtypes = [wt.HWND]
user32.IsWindow.restype = wt.BOOL
user32.IsWindowEnabled.argtypes = [wt.HWND]
user32.IsWindowEnabled.restype = wt.BOOL
user32.IsWindowVisible.argtypes = [wt.HWND]
user32.IsWindowVisible.restype = wt.BOOL
user32.GetWindowDisplayAffinity.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
user32.GetWindowDisplayAffinity.restype = wt.BOOL
user32.ShowWindow.argtypes = [wt.HWND, ctypes.c_int]
user32.ShowWindow.restype = wt.BOOL
user32.SendMessageW.argtypes = [wt.HWND, wt.UINT, WPARAM, LPARAM]
user32.SendMessageW.restype = LRESULT
user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, WPARAM, LPARAM]
user32.PostMessageW.restype = wt.BOOL

kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenThread.restype = wt.HANDLE
kernel32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wt.HANDLE
kernel32.Thread32First.argtypes = [wt.HANDLE, ctypes.POINTER(TE32)]
kernel32.Thread32First.restype = wt.BOOL
kernel32.Thread32Next.argtypes = [wt.HANDLE, ctypes.POINTER(TE32)]
kernel32.Thread32Next.restype = wt.BOOL
kernel32.CloseHandle.argtypes = [wt.HANDLE]
kernel32.CloseHandle.restype = wt.BOOL
kernel32.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
kernel32.TerminateProcess.restype = wt.BOOL
kernel32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
kernel32.CreateFileW.restype = wt.HANDLE
kernel32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
kernel32.VirtualQueryEx.restype = ctypes.c_size_t
kernel32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
kernel32.ReadProcessMemory.restype = wt.BOOL

dbghelp.MiniDumpWriteDump.argtypes = [wt.HANDLE, wt.DWORD, wt.HANDLE, wt.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
dbghelp.MiniDumpWriteDump.restype = wt.BOOL

_SHA_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_SHA_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)
_KRC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KROT = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61), (28, 55, 25, 21, 56), (27, 20, 39, 8, 14))
_M64 = (1 << 64) - 1


def sha256_block(st: tuple[int, ...], blk: bytes) -> tuple[int, ...]:
    r = lambda x, n: ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF
    w = list(struct.unpack(">16I", blk)) + [0] * 48
    for i in range(16, 64):
        w[i] = (w[i - 16] + (r(w[i - 15], 7) ^ r(w[i - 15], 18) ^ (w[i - 15] >> 3)) + w[i - 7] + (r(w[i - 2], 17) ^ r(w[i - 2], 19) ^ (w[i - 2] >> 10))) & 0xFFFFFFFF
    a, b, c, d, e, f, g, h = st
    for i in range(64):
        t1 = (h + (r(e, 6) ^ r(e, 11) ^ r(e, 25)) + ((e & f) ^ ((~e & 0xFFFFFFFF) & g)) + _SHA_K[i] + w[i]) & 0xFFFFFFFF
        t2 = ((r(a, 2) ^ r(a, 13) ^ r(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) & 0xFFFFFFFF
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & 0xFFFFFFFF, c, b, a, (t1 + t2) & 0xFFFFFFFF
    return tuple((s + v) & 0xFFFFFFFF for s, v in zip(st, (a, b, c, d, e, f, g, h)))


def hmac_states(key: bytes) -> dict[str, bytes]:
    kb = (hashlib.sha256(key).digest() if len(key) > 64 else key).ljust(64, b"\x00")
    iw = sha256_block(_SHA_IV, bytes(b ^ 0x36 for b in kb))
    ow = sha256_block(_SHA_IV, bytes(b ^ 0x5C for b in kb))
    return {"in_le": struct.pack("<8I", *iw), "in_be": struct.pack(">8I", *iw), "out_le": struct.pack("<8I", *ow), "out_be": struct.pack(">8I", *ow)}


def _cshake256(data: bytes, n_b: bytes, s_b: bytes, out_len: int) -> bytes:
    st, pos, rate = [0] * 25, 0, 136
    lenc = lambda v: b"\x01\x00" if v == 0 else bytes([(v.bit_length() + 7) // 8]) + v.to_bytes((v.bit_length() + 7) // 8, "big")
    def perm():
        for rc in _KRC:
            c = [st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20] for x in range(5)]
            d = [c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & _M64) for x in range(5)]
            for i in range(25):
                st[i] ^= d[i % 5]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    v, rt = st[x + 5 * y], _KROT[x][y]
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = ((v << rt) | (v >> (64 - rt))) & _M64 if rt else v
            for x in range(5):
                for y in range(5):
                    st[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y] & _M64) & b[((x + 2) % 5) + 5 * y])
            st[0] ^= rc
    def absorb(chunk: bytes):
        nonlocal pos
        for byte in chunk:
            st[pos // 8] ^= byte << ((pos % 8) * 8)
            pos += 1
            if pos == rate:
                perm()
                pos = 0
    absorb(lenc(rate) + lenc(len(n_b) * 8) + n_b + lenc(len(s_b) * 8) + s_b)
    if pos:
        perm()
        pos = 0
    absorb(data)
    st[pos // 8] ^= 0x04 << ((pos % 8) * 8)
    st[(rate - 1) // 8] ^= 0x80 << (((rate - 1) % 8) * 8)
    perm()
    out = bytearray()
    while len(out) < out_len:
        blk = b"".join(x.to_bytes(8, "little") for x in st)
        out.extend(blk[: min(rate, out_len - len(out))])
        if len(out) < out_len:
            perm()
    return bytes(out)


def derive_tfs2_keys_py(password_utf8: bytes, salt: bytes) -> dict[str, bytes]:
    master = hashlib.pbkdf2_hmac("sha256", password_utf8, salt, 300_000, dklen=64)
    return {
        "master": master,
        "tfs1_key128": _cshake256(master, b"KDF", b"Threefish-1024/Key/PBKDF2-SHA256;i=300000;v=1", 128),
        "tfs2_enc_key": _cshake256(master, b"KDF", b"Threefish-1024/TFS2/EncKey/v1", 128),
        "tfs2_mac_key": _cshake256(master, b"KDF", b"Threefish-1024/TFS2/MacKey/v1", 64),
    }


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for ch in iter(lambda: f.read(1024 * 1024), b""):
            h.update(ch)
    return h.hexdigest()


def build_6enc_patterns(prefix: str, raw: bytes, *, text: str | None = None, slices: bool = True) -> dict[str, bytes]:
    pats: dict[str, bytes] = {f"{prefix}_raw": raw}
    hx_lo = raw.hex().encode("ascii")
    pats[f"{prefix}_hex_lo"] = hx_lo
    pats[f"{prefix}_hex_hi"] = hx_lo.upper()
    if text is not None:
        pats[f"{prefix}_utf16le"] = text.encode("utf-16-le")
        pats[f"{prefix}_utf16be"] = text.encode("utf-16-be")
    else:
        pats[f"{prefix}_hex_utf16le"] = hx_lo.decode("ascii").encode("utf-16-le")
        pats[f"{prefix}_hex_utf16be"] = hx_lo.decode("ascii").encode("utf-16-be")
    b64_std = base64.b64encode(raw).rstrip(b"=")
    b64_url = base64.urlsafe_b64encode(raw).rstrip(b"=")
    if len(b64_std) >= 12:
        pats[f"{prefix}_b64_std"] = b64_std
        pats[f"{prefix}_b64_url"] = b64_url
    if slices and len(raw) >= 24:
        offs = list(range(0, len(raw) - 15, 8))
        if offs[-1] != len(raw) - 16:
            offs.append(len(raw) - 16)
        for idx, off in enumerate(offs):
            pats[f"{prefix}_s16_{idx}"] = raw[off : off + 16]
    return pats


def build_key_bundle_patterns(prefix: str, keys: dict[str, bytes]) -> dict[str, bytes]:
    pats: dict[str, bytes] = {}
    for kname in ("master", "tfs2_enc_key", "tfs2_mac_key"):
        pats.update(build_6enc_patterns(f"{prefix}_{kname}", keys[kname], slices=True))
    for hname, hbytes in hmac_states(keys["tfs2_mac_key"]).items():
        pats.update(build_6enc_patterns(f"{prefix}_hmac_{hname}", hbytes, slices=True))
    return pats


def scan_bytes_for_patterns(data: bytes, patterns: dict[str, bytes]) -> dict[str, int]:
    return {k: data.count(v) for k, v in patterns.items() if v and v in data}


def assert_t0_positive(label: str, hits: dict[str, int]) -> int:
    total = sum(hits.values())
    if total <= 0:
        raise RuntimeError(f"PCC-MEM-DUMP anti-blindness FAIL: T0 positive control '{label}' found 0 hits!")
    return total


def scan_process_ram(pid: int, patterns: dict[str, bytes]) -> tuple[dict[str, int], int]:
    h = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not h:
        raise RuntimeError(f"OpenProcess(pid={pid}) failed err={ctypes.get_last_error()}")
    hits: dict[str, int] = {}
    total, addr, mbi, msz = 0, 0, MBI(), ctypes.sizeof(MBI)
    max_p = max((len(v) for v in patterns.values()), default=0)
    csz, buf = 512 * 1024, ctypes.create_string_buffer(512 * 1024)
    try:
        while kernel32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), msz) == msz:
            base, rsz, pl = mbi.BaseAddress or 0, mbi.RegionSize, mbi.Protect & 0xFF
            ok_reg = mbi.State == MEM_COMMIT and (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0 and (
                (mbi.Type in (MEM_PRIVATE, MEM_MAPPED) and pl in READABLE_PROTS)
                or (mbi.Type == MEM_IMAGE and pl in WRITABLE_PROTS)
            )
            if ok_reg and rsz >= 16:
                off = 0
                while off < rsz:
                    got = ctypes.c_size_t(0)
                    want = min(rsz - off, csz)
                    if kernel32.ReadProcessMemory(h, ctypes.c_void_p(base + off), buf, want, ctypes.byref(got)) and got.value > 0:
                        data = buf.raw[: got.value]
                        total += got.value
                        for k, v in patterns.items():
                            if v and v in data:
                                hits[k] = hits.get(k, 0) + data.count(v)
                        rd = got.value
                    else:
                        rd = want
                    off += max((rd - max_p) if rd > max_p else rd, 1)
            nxt = base + rsz
            if nxt <= addr:
                break
            addr = nxt
    finally:
        kernel32.CloseHandle(h)
    if total <= 0:
        raise RuntimeError(f"RAM scan read 0 bytes for pid={pid} — refusing vacuous pass")
    return hits, total


def enum_tids(pid: int) -> list[int]:
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        raise RuntimeError(f"CreateToolhelp32Snapshot failed err={ctypes.get_last_error()}")
    tids: list[int] = []
    try:
        e = TE32()
        e.dwSize = ctypes.sizeof(TE32)
        ok = kernel32.Thread32First(snap, ctypes.byref(e))
        while ok:
            if e.th32OwnerProcessID == pid:
                tids.append(int(e.th32ThreadID))
            ok = kernel32.Thread32Next(snap, ctypes.byref(e))
    finally:
        kernel32.CloseHandle(snap)
    return tids


def find_hwnd(pid: int, cls: str, timeout_s: float = 15.0) -> int:
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        found: list[int] = []
        @ENUM_WIN_PROC
        def cb(hw: int, _: int) -> bool:
            wp = wt.DWORD(0)
            user32.GetWindowThreadProcessId(hw, ctypes.byref(wp))
            if wp.value == pid and user32.IsWindowVisible(hw):
                b = ctypes.create_unicode_buffer(128)
                user32.GetClassNameW(hw, b, 128)
                if b.value == cls:
                    found.append(hw)
                    return False
            return True
        user32.EnumWindows(cb, 0)
        if found:
            return found[0]
        time.sleep(0.03)
    raise RuntimeError(f"Timed out waiting for {cls} (pid={pid})")


def set_text(hwnd: int, text: str) -> None:
    buf = ctypes.create_unicode_buffer(text)
    user32.SendMessageW(hwnd, WM_SETTEXT, 0, ctypes.addressof(buf))


def type_utf16(hwnd: int, text: str) -> None:
    for (u,) in struct.iter_unpack("<H", text.encode("utf-16-le")):
        user32.SendMessageW(hwnd, WM_CHAR, u, 0)


def click_ctrl(hwnd: int, cid: int, post: bool = False, zero_child: bool = False) -> None:
    ch = 0 if zero_child else user32.GetDlgItem(hwnd, cid)
    if not zero_child and not ch:
        raise RuntimeError(f"Missing child control {cid} on HWND {hwnd:#x}")
    (user32.PostMessageW if post else user32.SendMessageW)(hwnd, WM_COMMAND, cid, ch)


def wait_worker_busy(main_hwnd: int, timeout_s: float = 5.0) -> bool:
    bc = user32.GetDlgItem(main_hwnd, CTRL_BTN_CANCEL)
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        if user32.IsWindowEnabled(bc):
            return True
        time.sleep(0.005)
    return False


def wait_worker_done(main_hwnd: int, timeout_s: float = 45.0) -> None:
    bs, bc = user32.GetDlgItem(main_hwnd, CTRL_BTN_START), user32.GetDlgItem(main_hwnd, CTRL_BTN_CANCEL)
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        if user32.IsWindowEnabled(bs) and not user32.IsWindowEnabled(bc):
            time.sleep(0.05)
            return
        time.sleep(0.03)
    raise RuntimeError("Timed out waiting for PcCryptor.exe worker completion")


def wait_closed(hwnd: int, timeout_s: float = 10.0) -> None:
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        if not user32.IsWindow(hwnd):
            time.sleep(0.08)
            return
        time.sleep(0.03)
    raise RuntimeError(f"Timed out waiting for HWND {hwnd:#x} close")


def terminate_hard(pid: int) -> None:
    h = kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if not h:
        raise RuntimeError(f"OpenProcess(TERMINATE, pid={pid}) failed err={ctypes.get_last_error()}")
    try:
        if not kernel32.TerminateProcess(h, 9):
            raise RuntimeError(f"TerminateProcess(pid={pid}) failed err={ctypes.get_last_error()}")
    finally:
        kernel32.CloseHandle(h)


def snapshot_wer_dumps() -> set[str]:
    d = Path(os.environ.get("LOCALAPPDATA", "")) / "CrashDumps"
    return {p.name for p in d.glob("*.dmp")} if d.is_dir() else set()
