#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Live Win32 Memory Dump Forensics & Zeroization Gate (`PCC-MEM-DUMP`, `DEC-029`).

Implements `MEMORY-DUMP-FORENSICS-GATE v1.0` for PcCryptor on Windows x64:
  - `--self-test`: 6-encoding synthetic detection (`UTF-8`, `UTF-16LE`, `UTF-16BE`, `Base64`
    std/url-safe, `Hex` lower/upper, sliding `16B` key/text slices), `T0 == 0` anti-blindness,
    and clean high-entropy noise control.
  - Barrier 1 (Production `PcCryptor.exe` & `pccryptor-cli.exe`): `0` forensic markers,
    `12/12` `OpenProcess` `DENIED(5)`, `ReadProcessMemory(limited)` `DENIED(5)`,
    `DbgHelp!MiniDumpWriteDump(limited, MiniDumpWithFullMemory=2)` `E_ACCESSDENIED (0x80070005)`
    with `0 B` output, `100%` ALL-TID `OpenThread` `12/12 DENIED(5)` (`unhardened_tids == 0`),
    `WDA_EXCLUDEFROMCAPTURE (0x11)`, and `0` new WER `.dmp` files after `TerminateProcess`.
  - Barrier 2 (Isolated `forensic-ram-audit` `PcCryptor.exe`): fresh synthetic canaries scanned
    across ALL committed readable `MEM_PRIVATE | MEM_MAPPED` & writable `MEM_IMAGE` pages at
    `T0..T4` (`T0 > 0`; `T1..T4 == 0` across all 6 encodings + derived keys + HMAC states +
    16B slices; `0` `%TEMP%`/`.tmp`/WER `.dmp` leaks).
  - Anti-DSE Proof: release (`opt-level=3 lto=fat codegen-units=1`) `--emit=asm` verification
    + live PE `.text` chained volatile zero-store check on BOTH hardened production EXEs.
  - `--verify-only [--require-clean-head]`: runs `--self-test`, checks report integrity & live
    hardened EXE SHA-256 + PE `.text` Anti-DSE counts, and verifies `0` `rust/` drift.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import ctypes.wintypes as wt
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
for _s in (sys.stdout, sys.stderr):
    if hasattr(_s, "reconfigure"):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import build_hardened_release as bhr
import memdump_win32_helpers as mh

REPORT_REL_PATH = Path("evidence/blk-15b/PCC_MEM_DUMP_FORENSICS_REPORT.json")
SCHEMA_ID = "pccryptor.memory_dump_forensics.v1"

def _build_report_leak_re() -> re.Pattern[str]:
    patterns = [
        r"[A-Za-z]:[\\/]",
        r"\\\\[^\\\s\"']+[\\/]",
        r"(?:/Users/|/home/)[^\s\"']+",
        r"PccMemDump-",
        r"PCC_MEM_DUMP_NOTE_",
        r"PCC_MEM_DUMP_WRONG_",
        r"PCC_MEM_DUMP_IDLE_",
    ]
    user_tokens: set[str] = set()
    for env_key in ("USERNAME", "USER"):
        val = os.environ.get(env_key, "").strip()
        if len(val) >= 3:
            user_tokens.add(val)
    home_name = Path.home().name.strip()
    if len(home_name) >= 3:
        user_tokens.add(home_name)
    for tok in sorted(user_tokens):
        patterns.append(rf"\b{re.escape(tok)}\b")
    return re.compile("|".join(patterns), re.IGNORECASE)


_REPORT_LEAK_RE = _build_report_leak_re()


def run_scanner_self_test(repo_root: Path) -> dict[str, object]:
    kat_json = repo_root / "evidence" / "blk-00" / "tfs1_golden_kat" / "GOLDEN_KAT_MANIFEST.json"
    if kat_json.is_file():
        v0 = json.loads(kat_json.read_text(encoding="utf-8"))["vectors"][0]
        k0 = mh.derive_tfs2_keys_py(str(v0["password"]).encode("utf-8"), bytes.fromhex(str(v0["saltHex"])))
        if k0["tfs1_key128"].hex() != str(v0["derivedKey128Hex"]):
            raise RuntimeError("Pure-Python cSHAKE256 self-check mismatch against KAT #1")
        st = mh.hmac_states(k0["tfs2_mac_key"])
        iw, ow = struct.unpack("<8I", st["in_le"]), struct.unpack("<8I", st["out_le"])
        idig = struct.pack(">8I", *mh.sha256_block(iw, b"\x80" + b"\x00" * 55 + struct.pack(">Q", 512)))
        comp = struct.pack(">8I", *mh.sha256_block(ow, idig + b"\x80" + b"\x00" * 23 + struct.pack(">Q", 768)))
        if comp != hmac.new(k0["tfs2_mac_key"], b"", hashlib.sha256).digest():
            raise RuntimeError("Pure-Python HMAC-SHA256 state self-check failed")

    syn_text = f"SelfTest-Пароль-{secrets.token_hex(8)}-CanaryText-2026!"
    syn_key = secrets.token_bytes(32)
    pats = {
        **mh.build_6enc_patterns("txt", syn_text.encode("utf-8"), text=syn_text, slices=True),
        **mh.build_6enc_patterns("key", syn_key, slices=True),
    }
    if mh.scan_bytes_for_patterns(secrets.token_bytes(128 * 1024), pats):
        raise RuntimeError("Scanner self-test false positive on random noise")

    vectors = [
        ("utf8", syn_text.encode("utf-8")),
        ("utf16le", syn_text.encode("utf-16-le")),
        ("utf16be", syn_text.encode("utf-16-be")),
        ("b64_std", base64.b64encode(syn_text.encode("utf-8")).rstrip(b"=")),
        ("b64_url", base64.urlsafe_b64encode(syn_key).rstrip(b"=")),
        ("hex_lower", syn_key.hex().encode("ascii")),
        ("hex_upper", syn_key.hex().upper().encode("ascii")),
        ("key_16b_slice", syn_key[8:24]),
        ("text_16b_slice", syn_text.encode("utf-8")[8:24]),
    ]
    for name, needle in vectors:
        blob = secrets.token_bytes(4096) + needle + secrets.token_bytes(4096)
        if not mh.scan_bytes_for_patterns(blob, pats):
            raise RuntimeError(f"Scanner self-test MISSED synthetic encoding {name!r}!")
    try:
        mh.assert_t0_positive("synthetic_blind_t0", {})
    except RuntimeError:
        pass
    else:
        raise RuntimeError("Anti-blindness gate FAILED: T0 == 0 was NOT rejected!")
    for probe in (r"X:\Temp\demo", r"\\srv\share\file", "/Users/demo/file"):
        if not _REPORT_LEAK_RE.search(probe):
            raise RuntimeError(f"Report leak scanner self-test MISSED {probe!r}")
    return {"encodings_verified": [n for n, _ in vectors], "anti_blindness_t0_gate": "PASS", "clean_noise_hits": 0}


def _assert_prod_dacl_and_minidump(pid: int, label: str, tmp_dir: Path, min_tids: int) -> dict[str, object]:
    for mname, mval in mh.PROC_DENIED_MASKS:
        ctypes.set_last_error(0)
        h = mh.kernel32.OpenProcess(mval, False, pid)
        if h:
            mh.kernel32.CloseHandle(h)
            raise RuntimeError(f"Barrier 1 FAIL ({label}): OpenProcess({mname}) SUCCEEDED!")
        if ctypes.get_last_error() != mh.ERROR_ACCESS_DENIED:
            raise RuntimeError(f"Barrier 1 FAIL ({label}): OpenProcess({mname}) err={ctypes.get_last_error()} != 5")

    h_lim = mh.kernel32.OpenProcess(mh.PROCESS_QUERY_LIMITED_SYNC, False, pid)
    if not h_lim:
        raise RuntimeError(f"Barrier 1 ({label}): OpenProcess(QUERY_LIMITED|SYNC) failed err={ctypes.get_last_error()}")
    try:
        buf, got = ctypes.create_string_buffer(64), ctypes.c_size_t(0)
        ctypes.set_last_error(0)
        ok_rpm = mh.kernel32.ReadProcessMemory(h_lim, ctypes.c_void_p(0x10000), buf, 64, ctypes.byref(got))
        if ok_rpm or ctypes.get_last_error() != mh.ERROR_ACCESS_DENIED:
            raise RuntimeError(f"Barrier 1 FAIL ({label}): ReadProcessMemory(limited) ok={ok_rpm}, err={ctypes.get_last_error()}")

        dmp_path = tmp_dir / f"denied_{pid}.dmp"
        hf = mh.kernel32.CreateFileW(str(dmp_path), mh.GENERIC_WRITE, 0, None, mh.CREATE_ALWAYS, mh.FILE_ATTRIBUTE_NORMAL, None)
        if not hf or hf == mh.INVALID_HANDLE_VALUE:
            raise RuntimeError(f"CreateFileW({dmp_path}) failed err={ctypes.get_last_error()}")
        try:
            ctypes.set_last_error(0)
            ok_md = mh.dbghelp.MiniDumpWriteDump(h_lim, pid, hf, mh.MINI_DUMP_WITH_FULL_MEMORY, None, None, None)
            err_md = ctypes.get_last_error() & 0xFFFFFFFF
        finally:
            mh.kernel32.CloseHandle(hf)
        dmp_sz = dmp_path.stat().st_size if dmp_path.exists() else -1
        if ok_md or err_md != mh.E_ACCESSDENIED_U32 or dmp_sz != 0:
            raise RuntimeError(f"Barrier 1 FAIL ({label}): MiniDumpWriteDump ok={ok_md}, err=0x{err_md:08x}, size={dmp_sz}")
    finally:
        mh.kernel32.CloseHandle(h_lim)

    deadline, verified = time.monotonic() + 0.8, set()
    while True:
        unhardened = []
        for tid in mh.enum_tids(pid):
            bad_tid = False
            for _, tmask in mh.THREAD_DENIED_MASKS:
                ctypes.set_last_error(0)
                ht = mh.kernel32.OpenThread(tmask, False, tid)
                if ht:
                    mh.kernel32.CloseHandle(ht)
                    bad_tid = True
                    break
                err = ctypes.get_last_error()
                if err == mh.ERROR_INVALID_PARAMETER:
                    break
                if err != mh.ERROR_ACCESS_DENIED:
                    raise RuntimeError(f"Barrier 1 ({label}) tid={tid} unexpected err={err}")
            if bad_tid:
                unhardened.append(tid)
            else:
                verified.add(tid)
        if not unhardened and len(verified) >= min_tids:
            break
        if time.monotonic() >= deadline:
            raise RuntimeError(f"Barrier 1 FAIL ({label}): unhardened_tids={unhardened}, verified={len(verified)}")
        time.sleep(0.01)

    return {
        "open_process_denied": f"{len(mh.PROC_DENIED_MASKS)}/{len(mh.PROC_DENIED_MASKS)} DENIED(5)",
        "read_process_memory_limited": "DENIED(5)",
        "minidump_write_dump": f"E_ACCESSDENIED(0x{mh.E_ACCESSDENIED_U32:08x}), 0 B",
        "tids_verified": len(verified),
        "unhardened_tids": 0,
    }


def run_barrier1_production_checks(gui_exe: Path, cli_exe: Path, work_dir: Path) -> dict[str, object]:
    for exe in (gui_exe, cli_exe):
        if not exe.is_file():
            raise RuntimeError(f"Missing hardened production binary: {exe}")
        if bhr.FORENSIC_AUDIT_ALLOW_VM_READ_MARKER in exe.read_bytes():
            raise RuntimeError(f"CRITICAL: Forensic marker leaked into production {exe}!")

    wer_before = mh.snapshot_wer_dumps()
    gp = subprocess.Popen([str(gui_exe)], cwd=str(work_dir))
    try:
        mhw = mh.find_hwnd(gp.pid, "PcCryptorMainWnd")
        aff = wt.DWORD(0)
        if not mh.user32.GetWindowDisplayAffinity(mhw, ctypes.byref(aff)) or aff.value != mh.WDA_EXCLUDEFROMCAPTURE:
            raise RuntimeError(f"Barrier 1 GUI WDA=0x{aff.value:x} != 0x11")
        time.sleep(0.15)
        gui_res = _assert_prod_dacl_and_minidump(gp.pid, "Production PcCryptor.exe", work_dir, min_tids=2)
        gui_res["wda_affinity"] = f"0x{aff.value:x}"
        mh.terminate_hard(gp.pid)
        gp.wait(timeout=10)
    finally:
        if gp.poll() is None:
            gp.kill()
            gp.wait(timeout=5)

    probe_in, probe_out = work_dir / "b1_probe.bin", work_dir / "b1_probe.tfs2"
    probe_in.write_bytes(b"B1_PROD_CLI_PROBE" * (1024 * 1024))
    cp = subprocess.Popen(
        [str(cli_exe), "encrypt", str(probe_in), str(probe_out), "--password-stdin", "--no-confirm", "-q"],
        cwd=str(work_dir),
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        end = time.monotonic() + 5.0
        while time.monotonic() < end:
            if cp.poll() is not None:
                raise RuntimeError(f"Barrier 1 CLI exited early rc={cp.returncode}")
            ctypes.set_last_error(0)
            ht = mh.kernel32.OpenProcess(mh.PROCESS_VM_READ, False, cp.pid)
            if ht:
                mh.kernel32.CloseHandle(ht)
                time.sleep(0.02)
                continue
            if ctypes.get_last_error() == mh.ERROR_ACCESS_DENIED:
                break
        cli_res = _assert_prod_dacl_and_minidump(cp.pid, "Production pccryptor-cli.exe", work_dir, min_tids=1)
        if cp.stdin is not None:
            cp.stdin.write(b"B1_PROD_CLI_RAYON_PASS_2026!\n")
            cp.stdin.flush()
            cp.stdin.close()
        time.sleep(0.12)
        if cp.poll() is None:
            mid_cli = _assert_prod_dacl_and_minidump(cp.pid, "Production pccryptor-cli.exe active", work_dir, min_tids=1)
            cli_res["tids_verified"] = max(int(cli_res["tids_verified"]), int(mid_cli["tids_verified"]))
            mh.terminate_hard(cp.pid)
        cp.wait(timeout=10)
    finally:
        if cp.stdin is not None and not cp.stdin.closed:
            cp.stdin.close()
        if cp.poll() is None:
            cp.kill()
            cp.wait(timeout=5)
        probe_in.unlink(missing_ok=True)
        probe_out.unlink(missing_ok=True)

    time.sleep(0.15)
    new_wer = sorted(mh.snapshot_wer_dumps() - wer_before)
    if new_wer:
        raise RuntimeError(f"Barrier 1 FAIL: WER created .dmp file(s) after TerminateProcess: {new_wer}")
    return {"forensic_marker_absent": True, "gui": gui_res, "cli": cli_res, "wer_new_dmp_files": 0}


def run_barrier2_live_t0_t4(repo_root: Path, cli_exe: Path, work_dir: Path) -> dict[str, object]:
    forensic_gui, _ = bhr.ensure_forensic_ram_audit_binaries(repo_root)
    iso_temp = work_dir / "iso_temp"
    iso_temp.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "TEMP": str(iso_temp), "TMP": str(iso_temp)}

    c_pass = f"PccMemDump-Пароль-{secrets.token_hex(8)}-Кириллица!#9"
    c_wrong = f"PCC_MEM_DUMP_WRONG_{secrets.token_hex(10)}_НеверныйПароль!"
    c_idle = f"PCC_MEM_DUMP_IDLE_{secrets.token_hex(10)}_АвтолокПароль!"
    c_note = f"PCC_MEM_DUMP_NOTE_{secrets.token_hex(12)}_СекретнаяЗаметка_{secrets.token_hex(8)}"
    c_file = b"PCCFILE!" + secrets.token_bytes(32) + b"!ENDFILE"

    sample_bin, sample_tfs2, sample_dec = work_dir / "sample.bin", work_dir / "sample.tfs2", work_dir / "sample.dec"
    sample_bin.write_bytes(c_file + os.urandom(192 * 1024 + 17) + c_file)
    sample_sha = mh.sha256_file(sample_bin)

    note_txt, note_tfs2 = work_dir / "note.txt", work_dir / "note.txt.tfs2"
    note_txt.write_text(c_note + "\n", encoding="utf-8")
    r_enc = subprocess.run(
        [str(cli_exe), "encrypt", str(note_txt), str(note_tfs2), "--password-stdin", "--no-confirm", "-q"],
        input=(c_pass + "\n").encode("utf-8"),
        capture_output=True,
        timeout=60,
        check=False,
    )
    if r_enc.returncode != 0 or not note_tfs2.is_file():
        raise RuntimeError(f"Barrier 2 note setup encrypt failed rc={r_enc.returncode}")
    note_txt.unlink()
    note_keys = mh.derive_tfs2_keys_py(c_pass.encode("utf-8"), note_tfs2.read_bytes()[5:37])

    pat_pass = mh.build_6enc_patterns("pass", c_pass.encode("utf-8"), text=c_pass, slices=True)
    pat_wrong = mh.build_6enc_patterns("wrong", c_wrong.encode("utf-8"), text=c_wrong, slices=True)
    pat_idle = mh.build_6enc_patterns("idle", c_idle.encode("utf-8"), text=c_idle, slices=True)
    pat_note = mh.build_6enc_patterns("note", c_note.encode("utf-8"), text=c_note, slices=True)
    pat_file = mh.build_6enc_patterns("file", c_file, slices=True)
    pat_note_keys = mh.build_key_bundle_patterns("notekey", note_keys)

    checkpoints: dict[str, dict[str, object]] = {}
    wer_before = mh.snapshot_wer_dumps()

    proc = subprocess.Popen([str(forensic_gui)], cwd=str(work_dir), env=env)
    try:
        mhw = mh.find_hwnd(proc.pid, "PcCryptorMainWnd")
        pw_hw = mh.user32.GetDlgItem(mhw, mh.CTRL_FIELD_PASSWORD)
        cf_hw = mh.user32.GetDlgItem(mhw, mh.CTRL_FIELD_CONFIRM)
        es_hw = mh.user32.GetDlgItem(mhw, mh.CTRL_EDIT_SOURCE)
        ed_hw = mh.user32.GetDlgItem(mhw, mh.CTRL_EDIT_DEST)

        mh.click_ctrl(mhw, mh.CTRL_BTN_MODE_ENCRYPT)
        mh.click_ctrl(mhw, mh.CTRL_BTN_FMT_TFS2)
        mh.set_text(es_hw, str(sample_bin))
        mh.set_text(ed_hw, str(sample_tfs2))
        mh.type_utf16(pw_hw, c_pass)
        mh.type_utf16(cf_hw, c_pass)
        time.sleep(0.08)
        t0_p_hits, t0_p_b = mh.scan_process_ram(proc.pid, pat_pass)
        checkpoints["T0_passphrase"] = {"hits": mh.assert_t0_positive("T0_passphrase", t0_p_hits), "bytes_scanned": t0_p_b}

        mh.click_ctrl(mhw, mh.CTRL_BTN_START, post=True)
        mh.wait_worker_busy(mhw, timeout_s=3.0)
        mh.wait_worker_done(mhw)
        if not sample_tfs2.is_file():
            raise RuntimeError("Barrier 2 sample.tfs2 encrypt missing")
        sample_salt = sample_tfs2.read_bytes()[5:37]
        all_op_pats = {**pat_pass, **pat_file, **mh.build_key_bundle_patterns("smpkey", mh.derive_tfs2_keys_py(c_pass.encode("utf-8"), sample_salt))}

        t1_e, t1_eb = mh.scan_process_ram(proc.pid, all_op_pats)
        if t1_e:
            raise RuntimeError(f"Barrier 2 FAIL at T1_post_encrypt: {t1_e}")
        checkpoints["T1_post_encrypt"] = {"hits": 0, "bytes_scanned": t1_eb}

        mh.click_ctrl(mhw, mh.CTRL_BTN_MODE_DECRYPT)
        mh.set_text(es_hw, str(sample_tfs2))
        mh.set_text(ed_hw, str(sample_dec))
        mh.type_utf16(pw_hw, c_pass)
        mh.click_ctrl(mhw, mh.CTRL_BTN_START, post=True)
        mh.wait_worker_busy(mhw, timeout_s=3.0)
        mh.wait_worker_done(mhw)
        if not sample_dec.is_file() or mh.sha256_file(sample_dec) != sample_sha:
            raise RuntimeError("Barrier 2 sample.dec SHA-256 mismatch")
        t1_d, t1_db = mh.scan_process_ram(proc.pid, all_op_pats)
        if t1_d:
            raise RuntimeError(f"Barrier 2 FAIL at T1_post_decrypt: {t1_d}")
        checkpoints["T1_post_decrypt"] = {"hits": 0, "bytes_scanned": t1_db}

        mh.set_text(es_hw, str(note_tfs2))
        mh.type_utf16(pw_hw, c_pass)
        mh.click_ctrl(mhw, mh.CTRL_BTN_VIEWER, post=True)
        vhw = mh.find_hwnd(proc.pid, "PcCryptorSecView")
        vaff = wt.DWORD(0)
        if not mh.user32.GetWindowDisplayAffinity(vhw, ctypes.byref(vaff)) or vaff.value != mh.WDA_EXCLUDEFROMCAPTURE:
            raise RuntimeError(f"Barrier 2 Viewer WDA=0x{vaff.value:x} != 0x11")
        tbuf = ctypes.create_unicode_buffer(256)
        nlen = mh.user32.GetWindowTextW(vhw, tbuf, 256)
        if tbuf.value[:nlen] not in mh.VIEWER_STATIC_TITLES:
            raise RuntimeError(f"Barrier 2 Viewer non-static title: {tbuf.value[:nlen]!r}")
        time.sleep(0.18)
        t0_v, t0_vb = mh.scan_process_ram(proc.pid, pat_note)
        checkpoints["T0_viewer_active"] = {"hits": mh.assert_t0_positive("T0_viewer_active", t0_v), "bytes_scanned": t0_vb}

        mh.click_ctrl(vhw, mh.VIEWER_BTN_PANIC_CLOSE, post=True, zero_child=True)
        mh.wait_closed(vhw)
        all_v_pats = {**all_op_pats, **pat_note, **pat_note_keys}
        t1_v, t1_vb = mh.scan_process_ram(proc.pid, all_v_pats)
        if t1_v:
            raise RuntimeError(f"Barrier 2 FAIL at T1_post_viewer_close: {t1_v}")
        checkpoints["T1_post_viewer_close"] = {"hits": 0, "bytes_scanned": t1_vb}

        bad_dec = work_dir / "bad.dec"
        mh.click_ctrl(mhw, mh.CTRL_BTN_MODE_DECRYPT)
        mh.set_text(es_hw, str(sample_tfs2))
        mh.set_text(ed_hw, str(bad_dec))
        mh.type_utf16(pw_hw, c_wrong)
        mh.click_ctrl(mhw, mh.CTRL_BTN_START, post=True)
        mh.wait_worker_busy(mhw, timeout_s=3.0)
        mh.wait_worker_done(mhw)
        if bad_dec.exists():
            raise RuntimeError("Barrier 2 wrong-password decrypt created output")
        mh.click_ctrl(mhw, mh.CTRL_BTN_CLEAR_ALL)
        time.sleep(0.10)
        all_t2_pats = {**all_v_pats, **pat_wrong, **mh.build_key_bundle_patterns("wkey", mh.derive_tfs2_keys_py(c_wrong.encode("utf-8"), sample_salt))}
        t2_h, t2_b = mh.scan_process_ram(proc.pid, all_t2_pats)
        if t2_h:
            raise RuntimeError(f"Barrier 2 FAIL at T2_post_lock_clear: {t2_h}")
        checkpoints["T2_post_lock_clear"] = {"hits": 0, "bytes_scanned": t2_b}

        mh.type_utf16(pw_hw, c_idle)
        time.sleep(0.08)
        t0_i, t0_ib = mh.scan_process_ram(proc.pid, pat_idle)
        checkpoints["T0_idle_pre"] = {"hits": mh.assert_t0_positive("T0_idle_pre", t0_i), "bytes_scanned": t0_ib}
        mh.user32.SendMessageW(mhw, mh.WM_SIZE, mh.SIZE_MINIMIZED, 0)
        time.sleep(0.15)
        maff = wt.DWORD(0)
        if not mh.user32.GetWindowDisplayAffinity(mhw, ctypes.byref(maff)) or maff.value != mh.WDA_EXCLUDEFROMCAPTURE:
            raise RuntimeError(f"Barrier 2 T3 WDA=0x{maff.value:x} != 0x11")
        all_t3_pats = {**all_t2_pats, **pat_idle}
        t3_h, t3_b = mh.scan_process_ram(proc.pid, all_t3_pats)
        if t3_h:
            raise RuntimeError(f"Barrier 2 FAIL at T3_post_minimize_idle: {t3_h}")
        checkpoints["T3_post_minimize_idle"] = {"hits": 0, "bytes_scanned": t3_b, "wda_affinity": f"0x{maff.value:x}"}

        mh.user32.ShowWindow(mhw, mh.SW_RESTORE)
        time.sleep(0.08)
        mh.set_text(es_hw, str(note_tfs2))
        mh.type_utf16(pw_hw, c_pass)
        mh.click_ctrl(mhw, mh.CTRL_BTN_VIEWER, post=True)
        mh.find_hwnd(proc.pid, "PcCryptorSecView")
        time.sleep(0.12)
        mh.terminate_hard(proc.pid)
        proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    time.sleep(0.15)
    new_wer = sorted(mh.snapshot_wer_dumps() - wer_before)
    temp_files = sorted(p.name for p in iso_temp.iterdir())
    tmp_left = sorted(p.name for p in work_dir.rglob("*") if p.name.endswith(".tmp") or p.name.startswith(".pccryptor."))
    if new_wer or temp_files or tmp_left:
        raise RuntimeError(f"Barrier 2 T4 disk/WER leak: wer={new_wer}, temp={temp_files}, tmp={tmp_left}")

    proc2 = subprocess.Popen([str(forensic_gui)], cwd=str(work_dir), env=env)
    try:
        mhw2 = mh.find_hwnd(proc2.pid, "PcCryptorMainWnd")
        time.sleep(0.10)
        t4_h, t4_b = mh.scan_process_ram(proc2.pid, all_t3_pats)
        if t4_h:
            raise RuntimeError(f"Barrier 2 FAIL at T4_post_crash_restart: {t4_h}")
        checkpoints["T4_post_crash_restart"] = {"hits": 0, "bytes_scanned": t4_b}
        mh.user32.PostMessageW(mhw2, mh.WM_CLOSE, 0, 0)
        if proc2.wait(timeout=10) != 0:
            raise RuntimeError("Barrier 2 restarted process WM_CLOSE rc != 0")
    finally:
        if proc2.poll() is None:
            proc2.kill()
            proc2.wait(timeout=5)

    return {
        "canary_metadata": {
            "passphrase_utf8_bytes": len(c_pass.encode("utf-8")),
            "passphrase_sha256": hashlib.sha256(c_pass.encode("utf-8")).hexdigest(),
            "plaintext_text_utf8_bytes": len(c_note.encode("utf-8")),
            "plaintext_text_sha256": hashlib.sha256(c_note.encode("utf-8")).hexdigest(),
            "plaintext_file_bytes": len(c_file),
            "plaintext_file_sha256": hashlib.sha256(c_file).hexdigest(),
            "total_6enc_patterns": len(all_t3_pats),
        },
        "checkpoints": checkpoints,
        "temp_leaks": 0,
        "tmp_leaks": 0,
        "wer_new_dmp_files": 0,
    }


def measure_pe_text_anti_dse(exe_path: Path) -> dict[str, int]:
    raw = exe_path.read_bytes()
    meta = bhr.parse_pe_metadata(raw)
    for name, sec in zip(meta["section_names"], meta["sections"]):
        if name == ".text":
            tb = raw[sec[2] : sec[2] + sec[3]]
            chained = len(re.findall(rb"(?:\x41?\xc6[\x40-\x47].\x00){4,}", tb))
            single = len(re.findall(rb"\x41?\xc6[\x40-\x47].\x00", tb))
            if chained < 100 or single < 1000:
                raise RuntimeError(f"Anti-DSE PE .text check FAILED on {exe_path.name}: chained={chained}, single={single}")
            return {"text_bytes": len(tb), "chained_volatile_zero_stores": chained, "single_zero_stores": single}
    raise RuntimeError(f"Missing .text section in {exe_path}")


def run_anti_dse_proof(repo_root: Path, gui_exe: Path, cli_exe: Path) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="pccryptor_antidse_asm_") as td:
        env = os.environ.copy()
        env.pop("RUSTFLAGS", None)
        env["CARGO_TARGET_DIR"] = td
        proc = subprocess.run(
            [
                "cargo", "rustc", "--manifest-path", str(repo_root / "rust" / "Cargo.toml"),
                "--release", "--locked", "--offline", "--package", "pccryptor-cli", "--bin", "pccryptor-cli",
                "--", "--emit=asm",
            ],
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            timeout=600,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Anti-DSE --emit=asm failed rc={proc.returncode}: {proc.stderr.decode('utf-8', 'replace')[-1000:]}")
        asm_files = sorted(
            (p for p in Path(td).rglob("*.s") if "pccryptor" in p.name.lower()),
            key=lambda p: p.stat().st_size,
            reverse=True,
        )
        if not asm_files:
            raise RuntimeError("Anti-DSE --emit=asm produced no .s assembly file")
        asm_txt = asm_files[0].read_text(encoding="utf-8", errors="replace")
        counts = {
            "zeroize_refs": len(re.findall(r"zeroize", asm_txt, re.IGNORECASE)),
            "emergency_wipe_refs": len(re.findall(r"emergency_wipe", asm_txt)),
            "rust_dealloc_refs": len(re.findall(r"__rust_dealloc", asm_txt)),
            "mov_zero_byte_insns": len(re.findall(r"\bmovb\s+\$0,", asm_txt)),
        }
        if counts["zeroize_refs"] < 10 or counts["emergency_wipe_refs"] < 1 or counts["rust_dealloc_refs"] < 10 or counts["mov_zero_byte_insns"] < 100:
            raise RuntimeError(f"Anti-DSE assembly verification FAILED: {counts}")
    return {"release_lto_fat_asm": counts, "gui_pe_text": measure_pe_text_anti_dse(gui_exe), "cli_pe_text": measure_pe_text_anti_dse(cli_exe)}


def _git_head(repo_root: Path) -> str:
    p = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(repo_root), capture_output=True, timeout=30, check=False)
    if p.returncode != 0:
        raise RuntimeError("git rev-parse HEAD failed")
    return p.stdout.decode("utf-8", "replace").strip()


def verify_existing_report(repo_root: Path, *, require_clean_head: bool = False) -> dict[str, object]:
    st = run_scanner_self_test(repo_root)
    report_path = repo_root / REPORT_REL_PATH
    if not report_path.is_file() or report_path.is_symlink():
        raise RuntimeError(f"Missing PCC-MEM-DUMP report: {report_path}")
    raw_txt = report_path.read_text(encoding="utf-8")
    leak_m = _REPORT_LEAK_RE.search(raw_txt)
    if leak_m:
        raise RuntimeError(f"PCC-MEM-DUMP report contains forbidden literal: {leak_m.group(0)!r}")
    rep = json.loads(raw_txt)
    if rep.get("schema") != SCHEMA_ID or rep.get("verdict") != "PASS":
        raise RuntimeError(f"Invalid PCC-MEM-DUMP report schema/verdict: {rep.get('schema')}/{rep.get('verdict')}")

    hdir = bhr.hardened_release_dir(repo_root)
    for key, exe in (("gui", hdir / "PcCryptor.exe"), ("cli", hdir / "pccryptor-cli.exe")):
        if not exe.is_file():
            raise RuntimeError(f"Missing hardened EXE: {exe}")
        if bhr.FORENSIC_AUDIT_ALLOW_VM_READ_MARKER in exe.read_bytes():
            raise RuntimeError(f"Forensic marker found in hardened {exe.name}!")
        if rep.get("binaries", {}).get(key, {}).get("sha256") != mh.sha256_file(exe):
            raise RuntimeError(f"PCC-MEM-DUMP report {key} SHA-256 stale vs live {exe.name}")
        measure_pe_text_anti_dse(exe)

    b1 = rep.get("barrier1_production", {})
    if b1.get("forensic_marker_absent") is not True or b1.get("wer_new_dmp_files") != 0:
        raise RuntimeError("PCC-MEM-DUMP Barrier 1 report invalid")
    for side in ("gui", "cli"):
        if b1.get(side, {}).get("unhardened_tids") != 0 or "E_ACCESSDENIED" not in str(b1.get(side, {}).get("minidump_write_dump", "")):
            raise RuntimeError(f"PCC-MEM-DUMP Barrier 1 {side} check invalid")

    b2 = rep.get("barrier2_t0_t4", {})
    if b2.get("temp_leaks") != 0 or b2.get("tmp_leaks") != 0 or b2.get("wer_new_dmp_files") != 0:
        raise RuntimeError("PCC-MEM-DUMP Barrier 2 disk/WER leak counters non-zero")
    cp = b2.get("checkpoints", {})
    for pos_k in ("T0_passphrase", "T0_viewer_active", "T0_idle_pre"):
        if int(cp.get(pos_k, {}).get("hits", 0)) <= 0 or int(cp.get(pos_k, {}).get("bytes_scanned", 0)) <= 0:
            raise RuntimeError(f"PCC-MEM-DUMP report failed T0 positive control {pos_k}")
    for zero_k in ("T1_post_encrypt", "T1_post_decrypt", "T1_post_viewer_close", "T2_post_lock_clear", "T3_post_minimize_idle", "T4_post_crash_restart"):
        if int(cp.get(zero_k, {}).get("hits", -1)) != 0 or int(cp.get(zero_k, {}).get("bytes_scanned", 0)) <= 0:
            raise RuntimeError(f"PCC-MEM-DUMP report failed zero-hit gate {zero_k}")

    asm = rep.get("anti_dse", {}).get("release_lto_fat_asm", {})
    if (
        int(asm.get("zeroize_refs", 0)) < 10
        or int(asm.get("emergency_wipe_refs", 0)) < 1
        or int(asm.get("rust_dealloc_refs", 0)) < 10
        or int(asm.get("mov_zero_byte_insns", 0)) < 100
    ):
        raise RuntimeError(f"PCC-MEM-DUMP Anti-DSE asm section invalid: {asm!r}")

    rep_head = str(rep.get("git_head", ""))
    if not re.fullmatch(r"[0-9a-f]{40}", rep_head):
        raise RuntimeError(f"Invalid git_head in PCC-MEM-DUMP report: {rep_head!r}")
    diff_p = subprocess.run(["git", "diff", "--name-only", f"{rep_head}..HEAD", "--", "rust"], cwd=str(repo_root), capture_output=True, timeout=30, check=False)
    if diff_p.returncode != 0 or diff_p.stdout.decode("utf-8", "replace").strip():
        raise RuntimeError(f"PCC-MEM-DUMP report stale: rust/ changed since {rep_head[:8]}")
    if require_clean_head:
        wt_p = subprocess.run(["git", "status", "--porcelain", "--", "rust"], cwd=str(repo_root), capture_output=True, timeout=30, check=False)
        if wt_p.returncode != 0 or wt_p.stdout.decode("utf-8", "replace").strip():
            raise RuntimeError("PCC-MEM-DUMP --require-clean-head failed: dirty rust/ files")
    return {"verdict": "PASS", "report_sha256": mh.sha256_file(report_path), "git_head": rep_head, "self_test": st}


def main() -> int:
    ap = argparse.ArgumentParser(description="PcCryptor live Win32 Memory Dump Forensics Gate (PCC-MEM-DUMP)")
    ap.add_argument("--self-test", action="store_true", help="Run 6-encoding + anti-blindness self-test only")
    ap.add_argument("--verify-only", action="store_true", help="Verify recorded report + live PE Anti-DSE + self-test")
    ap.add_argument("--require-clean-head", action="store_true", help="Require clean rust/ tree in --verify-only")
    args = ap.parse_args()
    try:
        if args.self_test and not args.verify_only:
            st = run_scanner_self_test(REPO_ROOT)
            print(f"[PASS] PCC-MEM-DUMP --self-test OK ({len(st['encodings_verified'])} synthetic vectors + T0 gate + 0 noise hits)")
            return 0
        if args.verify_only:
            res = verify_existing_report(REPO_ROOT, require_clean_head=args.require_clean_head)
            print(f"[PASS] PCC-MEM-DUMP --verify-only OK | head={res['git_head'][:8]} | report_sha256={res['report_sha256']}")
            return 0

        st = run_scanner_self_test(REPO_ROOT)
        hdir = bhr.hardened_release_dir(REPO_ROOT)
        gui_exe, cli_exe = hdir / "PcCryptor.exe", hdir / "pccryptor-cli.exe"
        with tempfile.TemporaryDirectory(prefix="pccryptor_memdump_") as td:
            work = Path(td)
            b1 = run_barrier1_production_checks(gui_exe, cli_exe, work)
            b2 = run_barrier2_live_t0_t4(REPO_ROOT, cli_exe, work)
        adse = run_anti_dse_proof(REPO_ROOT, gui_exe, cli_exe)

        report = {
            "schema": SCHEMA_ID,
            "directive": "MEMORY-DUMP-FORENSICS-GATE v1.0 (PCC-MEM-DUMP)",
            "git_head": _git_head(REPO_ROOT),
            "binaries": {
                "gui": {"file": gui_exe.name, "size_bytes": gui_exe.stat().st_size, "sha256": mh.sha256_file(gui_exe), "forensic_marker_absent": True},
                "cli": {"file": cli_exe.name, "size_bytes": cli_exe.stat().st_size, "sha256": mh.sha256_file(cli_exe), "forensic_marker_absent": True},
            },
            "self_test": st,
            "barrier1_production": b1,
            "barrier2_t0_t4": b2,
            "anti_dse": adse,
            "verdict": "PASS",
        }
        rep_txt = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        if _REPORT_LEAK_RE.search(rep_txt):
            raise RuntimeError("Generated PCC-MEM-DUMP report failed self-leak scan!")
        out_path = REPO_ROOT / REPORT_REL_PATH
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rep_txt, encoding="utf-8", newline="\n")
        if (REPO_ROOT / "scripts" / "__pycache__").exists():
            raise RuntimeError("Forbidden scripts/__pycache__ directory detected")
        print(
            f"[PASS] PCC-MEM-DUMP FULL LIVE GATE PASSED | Barrier1=12/12 DENIED(5) + MiniDump E_ACCESSDENIED + 0 WER "
            f"| Barrier2 T0=({b2['checkpoints']['T0_passphrase']['hits']},{b2['checkpoints']['T0_viewer_active']['hits']},{b2['checkpoints']['T0_idle_pre']['hits']}) "
            f"T1..T4=0 | Anti-DSE=PASS | report={REPORT_REL_PATH.as_posix()}"
        )
        return 0
    except Exception as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
