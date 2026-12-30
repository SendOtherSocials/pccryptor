//! Multi-encoding forensic RAM zeroization & temp-leak verification suite (`BLK-04` Iter 2).
//!
//! Uses Win32 `VirtualQueryEx` + `ReadProcessMemory` across ALL committed readable
//! `MEM_PRIVATE | MEM_MAPPED` pages of the process (`scanned_bytes > 0` asserted on every scan)
//! WITHOUT any post-API `scrub_test_stack()` masking (`KB-04-03`):
//! - Test passwords are decoded off-thread into page-isolated `LockedBytes`, and derived key +
//!   HMAC-SHA256 inner/outer state patterns are derived off-thread so the main test thread's stack
//!   is NEVER scrubbed or overwritten between the tested API call and `scan_process_memory`.
//! - Positive control proves BOTH live `LockedBytes` passwords AND live derived `Tfs2Keys` +
//!   live `StreamingHmacSha256` inner/outer states ARE detected while in scope and drop to `0`
//!   hits immediately after drop.
//! - Zero residue (`0` hits) across UTF-8/UTF-16LE/UTF-16BE/UTF-32LE/Base64(0/1/2)/Hex(lo/hi)
//!   passwords, ALL `4x32B` slices of 128-byte keys (`2x32B` for 64-byte keys), key-equivalent
//!   HMAC-SHA256 inner & outer states (LE & BE), and plaintext file canaries after:
//!   1. Single-file `TFS2` encrypt & decrypt (`encrypt_file_atomic` / `decrypt_file_atomic`),
//!   2. Multi-file nested folder `TFS2` encrypt, decrypt, and wrong-password (`process_path` + `rayon`),
//!   3. Single-file `TFS1` encrypt & decrypt,
//!   4. Mid-operation cancellation (`AtomicBool`),
//!   5. Error paths (wrong password on `TFS2`, tampered MAC/ciphertext, `in == out`),
//!   6. Non-ASCII Cyrillic + Emoji surrogate-pair password round-trip.

#![cfg(windows)]

use std::fs;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use pccryptor_core::{
    decrypt_age_to_memory, decrypt_file_atomic, decrypt_file_atomic_with_legacy,
    decrypt_ssp1_to_memory, derive_tfs1_key, derive_tfs2_keys, encrypt_age_file_atomic,
    encrypt_file_atomic, encrypt_ssp1_file_atomic, pbkdf2_hmac_sha256, process_path, read_header,
    AgeDecryptCredentials, AgeEncryptTarget, AgeX25519Identity, BatchOptions, CryptoError,
    FileFormat, LockedBytes, LockedSecret, PqKeyPair, PqSuite, PqVault, Ssp1EncryptOptions,
    StreamingHmacSha256, VaultOwnKey, CONTENT_TYPE_FILE, DEFAULT_VIEWER_MAX_RAM_BYTES,
    MASTER_KEY_LEN, PBKDF2_ITERATIONS, SALT_LEN,
};
use sha2::digest::consts::U64;
use sha2::digest::generic_array::GenericArray;
use tempfile::TempDir;
use windows_sys::Win32::Foundation::{BOOL, HANDLE};
use windows_sys::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_MAPPED, MEM_PRIVATE,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
    PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
};
use zeroize::{Zeroize, Zeroizing};

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> HANDLE;
    fn ReadProcessMemory(
        hprocess: HANDLE,
        lpbaseaddress: *const core::ffi::c_void,
        lpbuffer: *mut core::ffi::c_void,
        nsize: usize,
        lpnumberofbytesread: *mut usize,
    ) -> BOOL;
}

/// Serializes RAM scans within this test binary so concurrent tests cannot hold each other's
/// active keys/passwords during a scan pass.
static SCAN_LOCK: Mutex<()> = Mutex::new(());

const PW_XOR: u8 = 0x5A;
const KEY_XOR: u8 = 0xA5;
const PLAIN_XOR: u8 = 0x3C;
const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

struct ObfPattern {
    label: String,
    obf: Vec<u8>,
    xor_mask: u8,
}

impl ObfPattern {
    fn from_plain_slice(label: impl Into<String>, plain: &[u8], xor_mask: u8) -> Self {
        let obf = plain.iter().map(|&b| b ^ xor_mask).collect();
        Self {
            label: label.into(),
            obf,
            xor_mask,
        }
    }
}

fn encode_base64_aligned(raw: &[u8]) -> Zeroizing<Vec<u8>> {
    let aligned_len = (raw.len() / 3) * 3;
    let mut out = Zeroizing::new(Vec::with_capacity((aligned_len / 3) * 4));
    for chunk in raw[..aligned_len].as_chunks::<3>().0 {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(B64_TABLE[((n >> 18) & 0x3F) as usize]);
        out.push(B64_TABLE[((n >> 12) & 0x3F) as usize]);
        out.push(B64_TABLE[((n >> 6) & 0x3F) as usize]);
        out.push(B64_TABLE[(n & 0x3F) as usize]);
    }
    out
}

fn encode_hex_case(raw: &[u8], upper: bool) -> Zeroizing<Vec<u8>> {
    let alphabet: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = Zeroizing::new(Vec::with_capacity(raw.len() * 2));
    for &b in raw {
        out.push(alphabet[(b >> 4) as usize]);
        out.push(alphabet[(b & 0x0F) as usize]);
    }
    out
}

/// Decodes a compile-time XOR-obfuscated password into a page-isolated `LockedBytes` on a
/// short-lived helper thread so the main test thread's stack never holds decoded password bytes
/// before or after the tested API call (`KB-04-03`).
fn decode_password_locked(obf_utf8: &[u8]) -> LockedBytes {
    let obf = obf_utf8.to_vec();
    std::thread::spawn(move || {
        let mut plain = Zeroizing::new(Vec::with_capacity(obf.len()));
        for &b in &obf {
            plain.push(b ^ PW_XOR);
        }
        LockedBytes::from_utf8_bytes(plain.as_slice()).expect("valid UTF-8 canary")
    })
    .join()
    .expect("decode_password_locked helper thread")
}

/// Writes a test payload embedding an XOR-obfuscated plaintext canary on a short-lived helper
/// thread so the main test thread's heap/stack never retains the plaintext canary.
fn write_file_with_canary_off_thread(path: &Path, obf_canary: &[u8], body_len: usize, seed: u8) {
    let path_owned = path.to_path_buf();
    let obf = obf_canary.to_vec();
    std::thread::spawn(move || {
        let mut canary = Zeroizing::new(Vec::with_capacity(obf.len()));
        for &b in &obf {
            canary.push(b ^ PLAIN_XOR);
        }
        let mut data = Zeroizing::new(Vec::with_capacity(canary.len() * 2 + body_len));
        data.extend_from_slice(canary.as_slice());
        for i in 0..body_len {
            data.push(((i.wrapping_mul(73).wrapping_add(usize::from(seed))) & 0xFF) as u8);
        }
        data.extend_from_slice(canary.as_slice());
        fs::write(&path_owned, data.as_slice()).expect("write test payload");
    })
    .join()
    .expect("write_file_with_canary_off_thread helper thread");
}

/// Verifies file contents match expected canary+body on a short-lived helper thread without
/// loading the plaintext canary into the main test thread's memory.
fn verify_file_with_canary_off_thread(path: &Path, obf_canary: &[u8], body_len: usize, seed: u8) {
    let path_owned = path.to_path_buf();
    let obf = obf_canary.to_vec();
    std::thread::spawn(move || {
        let actual = Zeroizing::new(fs::read(&path_owned).expect("read decrypted file"));
        let mut canary = Zeroizing::new(Vec::with_capacity(obf.len()));
        for &b in &obf {
            canary.push(b ^ PLAIN_XOR);
        }
        let expected_len = canary.len() * 2 + body_len;
        assert_eq!(actual.len(), expected_len, "decrypted length mismatch");
        assert_eq!(
            &actual[..canary.len()],
            canary.as_slice(),
            "head canary mismatch"
        );
        assert_eq!(
            &actual[canary.len() + body_len..],
            canary.as_slice(),
            "tail canary mismatch"
        );
        for (i, &byte) in actual[canary.len()..canary.len() + body_len]
            .iter()
            .enumerate()
        {
            let exp = ((i.wrapping_mul(73).wrapping_add(usize::from(seed))) & 0xFF) as u8;
            assert_eq!(byte, exp, "payload byte mismatch at {i}");
        }
    })
    .join()
    .expect("verify_file_with_canary_off_thread helper thread");
}

/// Builds multi-encoding password patterns on a short-lived helper thread so the main test
/// thread's stack is never touched or scrubbed.
fn build_password_patterns_off_thread(obf_utf8: &[u8], prefix: &str) -> Vec<ObfPattern> {
    let obf = obf_utf8.to_vec();
    let pfx = prefix.to_string();
    std::thread::spawn(move || {
        let mut plain_utf8 = Zeroizing::new(Vec::with_capacity(obf.len()));
        for &b in &obf {
            plain_utf8.push(b ^ PW_XOR);
        }
        let plain_str = std::str::from_utf8(plain_utf8.as_slice()).expect("valid UTF-8 canary");

        let mut patterns = Vec::new();
        patterns.push(ObfPattern::from_plain_slice(
            format!("{pfx}_utf8"),
            plain_utf8.as_slice(),
            PW_XOR,
        ));

        let mut utf16_le = Zeroizing::new(Vec::with_capacity(plain_utf8.len() * 2));
        let mut utf16_be = Zeroizing::new(Vec::with_capacity(plain_utf8.len() * 2));
        for unit in plain_str.encode_utf16() {
            utf16_le.extend_from_slice(&unit.to_le_bytes());
            utf16_be.extend_from_slice(&unit.to_be_bytes());
        }
        patterns.push(ObfPattern::from_plain_slice(
            format!("{pfx}_utf16le"),
            utf16_le.as_slice(),
            PW_XOR,
        ));
        patterns.push(ObfPattern::from_plain_slice(
            format!("{pfx}_utf16be"),
            utf16_be.as_slice(),
            PW_XOR,
        ));

        let mut utf32_le = Zeroizing::new(Vec::with_capacity(plain_utf8.len() * 4));
        for ch in plain_str.chars() {
            utf32_le.extend_from_slice(&(ch as u32).to_le_bytes());
        }
        patterns.push(ObfPattern::from_plain_slice(
            format!("{pfx}_utf32le"),
            utf32_le.as_slice(),
            PW_XOR,
        ));

        let b64_off0 = encode_base64_aligned(plain_utf8.as_slice());
        let b64_off1 = encode_base64_aligned(&plain_utf8[2..]);
        let b64_off2 = encode_base64_aligned(&plain_utf8[1..]);
        patterns.push(ObfPattern::from_plain_slice(
            format!("{pfx}_b64_off0"),
            b64_off0.as_slice(),
            PW_XOR,
        ));
        patterns.push(ObfPattern::from_plain_slice(
            format!("{pfx}_b64_off1"),
            b64_off1.as_slice(),
            PW_XOR,
        ));
        patterns.push(ObfPattern::from_plain_slice(
            format!("{pfx}_b64_off2"),
            b64_off2.as_slice(),
            PW_XOR,
        ));

        let hex_lo = encode_hex_case(plain_utf8.as_slice(), false);
        let hex_up = encode_hex_case(plain_utf8.as_slice(), true);
        patterns.push(ObfPattern::from_plain_slice(
            format!("{pfx}_hex_lower"),
            hex_lo.as_slice(),
            PW_XOR,
        ));
        patterns.push(ObfPattern::from_plain_slice(
            format!("{pfx}_hex_upper"),
            hex_up.as_slice(),
            PW_XOR,
        ));
        patterns
    })
    .join()
    .expect("build_password_patterns_off_thread helper thread")
}

fn push_key_patterns(patterns: &mut Vec<ObfPattern>, base_label: &str, raw_key: &[u8]) {
    patterns.push(ObfPattern::from_plain_slice(
        format!("{base_label}_raw"),
        raw_key,
        KEY_XOR,
    ));
    // Cover ALL 32-byte slices: [0..32], [32..64], [64..96], [96..128] for 128B keys (`KB-04-03`).
    for idx in 0..(raw_key.len() / 32) {
        let start = idx * 32;
        patterns.push(ObfPattern::from_plain_slice(
            format!("{base_label}_s{idx}"),
            &raw_key[start..start + 32],
            KEY_XOR,
        ));
    }
    let hex_lo = encode_hex_case(raw_key, false);
    patterns.push(ObfPattern::from_plain_slice(
        format!("{base_label}_hex"),
        hex_lo.as_slice(),
        KEY_XOR,
    ));
    let b64 = encode_base64_aligned(raw_key);
    patterns.push(ObfPattern::from_plain_slice(
        format!("{base_label}_b64"),
        b64.as_slice(),
        KEY_XOR,
    ));
}

fn push_hmac_state_patterns(patterns: &mut Vec<ObfPattern>, prefix: &str, mac_key: &[u8]) {
    let mut key_block = Zeroizing::new([0u8; 64]);
    let copy_len = mac_key.len().min(64);
    key_block[..copy_len].copy_from_slice(&mac_key[..copy_len]);

    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5Cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner_state = Zeroizing::new(SHA256_IV);
    let mut outer_state = Zeroizing::new(SHA256_IV);
    sha2::compress256(
        &mut inner_state,
        core::slice::from_ref(GenericArray::<u8, U64>::from_slice(ipad.as_slice())),
    );
    sha2::compress256(
        &mut outer_state,
        core::slice::from_ref(GenericArray::<u8, U64>::from_slice(opad.as_slice())),
    );

    let mut inner_le = Zeroizing::new([0u8; 32]);
    let mut inner_be = Zeroizing::new([0u8; 32]);
    let mut outer_le = Zeroizing::new([0u8; 32]);
    let mut outer_be = Zeroizing::new([0u8; 32]);
    for i in 0..8 {
        inner_le[i * 4..i * 4 + 4].copy_from_slice(&inner_state[i].to_le_bytes());
        inner_be[i * 4..i * 4 + 4].copy_from_slice(&inner_state[i].to_be_bytes());
        outer_le[i * 4..i * 4 + 4].copy_from_slice(&outer_state[i].to_le_bytes());
        outer_be[i * 4..i * 4 + 4].copy_from_slice(&outer_state[i].to_be_bytes());
    }

    patterns.push(ObfPattern::from_plain_slice(
        format!("{prefix}_mac_inner_le"),
        inner_le.as_slice(),
        KEY_XOR,
    ));
    patterns.push(ObfPattern::from_plain_slice(
        format!("{prefix}_mac_inner_be"),
        inner_be.as_slice(),
        KEY_XOR,
    ));
    patterns.push(ObfPattern::from_plain_slice(
        format!("{prefix}_mac_outer_le"),
        outer_le.as_slice(),
        KEY_XOR,
    ));
    patterns.push(ObfPattern::from_plain_slice(
        format!("{prefix}_mac_outer_be"),
        outer_be.as_slice(),
        KEY_XOR,
    ));
}

/// Derives obfuscated key + HMAC inner/outer state patterns on a dedicated helper thread so the
/// main test thread's stack is NEVER disturbed or scrubbed after the tested API call (`KB-04-03`).
fn derive_obfuscated_key_patterns_off_thread(
    obf_utf8: &[u8],
    salt: &[u8; SALT_LEN],
    include_tfs1: bool,
    include_tfs2: bool,
    prefix: &str,
) -> Vec<ObfPattern> {
    let obf = obf_utf8.to_vec();
    let salt_copy = *salt;
    let pfx = prefix.to_string();
    std::thread::spawn(move || {
        let mut patterns = Vec::new();
        let mut plain_utf8 = Zeroizing::new(Vec::with_capacity(obf.len()));
        for &b in &obf {
            plain_utf8.push(b ^ PW_XOR);
        }

        let mut master = LockedSecret::<MASTER_KEY_LEN>::new_zeroed();
        pbkdf2_hmac_sha256(
            plain_utf8.as_slice(),
            &salt_copy,
            PBKDF2_ITERATIONS,
            master.as_mut_slice(),
        )
        .expect("derive master for canary");
        push_key_patterns(&mut patterns, &format!("{pfx}_master"), master.as_slice());
        drop(master);

        if include_tfs1 {
            let key128 =
                derive_tfs1_key(plain_utf8.as_slice(), &salt_copy).expect("derive tfs1 canary");
            push_key_patterns(
                &mut patterns,
                &format!("{pfx}_tfs1_key128"),
                key128.as_slice(),
            );
            drop(key128);
        }

        if include_tfs2 {
            let keys =
                derive_tfs2_keys(plain_utf8.as_slice(), &salt_copy).expect("derive tfs2 canary");
            push_key_patterns(
                &mut patterns,
                &format!("{pfx}_tfs2_enc_key"),
                keys.enc_key.as_slice(),
            );
            push_key_patterns(
                &mut patterns,
                &format!("{pfx}_tfs2_mac_key"),
                keys.mac_key.as_slice(),
            );
            push_hmac_state_patterns(&mut patterns, &pfx, keys.mac_key.as_slice());
            drop(keys);
        }

        patterns
    })
    .join()
    .expect("derive_obfuscated_key_patterns_off_thread helper thread")
}

fn scan_process_memory(patterns: &[ObfPattern]) -> (Vec<(String, usize)>, usize) {
    let mut counts = vec![0usize; patterns.len()];
    let max_pat_len = patterns.iter().map(|p| p.obf.len()).max().unwrap_or(0);
    assert!(
        max_pat_len > 0,
        "scan_process_memory called with empty patterns"
    );

    let mut chunk = Zeroizing::new(vec![0u8; 256 * 1024]);
    let scan_buf_start = chunk.as_ptr() as usize;
    let scan_buf_end = scan_buf_start.saturating_add(chunk.len());
    let mut scanned_bytes = 0usize;

    // SAFETY: Read-only enumeration and reading of committed MEM_PRIVATE | MEM_MAPPED pages
    // belonging to the current process via Win32 VirtualQueryEx and ReadProcessMemory.
    unsafe {
        let proc_handle = GetCurrentProcess();
        let mut addr: usize = 0;
        let mut mbi: MEMORY_BASIC_INFORMATION = core::mem::zeroed();
        let mbi_size = core::mem::size_of::<MEMORY_BASIC_INFORMATION>();

        while VirtualQueryEx(
            proc_handle,
            addr as *const _,
            ptr::from_mut(&mut mbi),
            mbi_size,
        ) == mbi_size
        {
            let base = mbi.BaseAddress as usize;
            let region_size = mbi.RegionSize;
            let is_target_type = mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED;
            let readable = mbi.State == MEM_COMMIT
                && is_target_type
                && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0
                && matches!(
                    mbi.Protect & 0xFF,
                    PAGE_READONLY
                        | PAGE_READWRITE
                        | PAGE_WRITECOPY
                        | PAGE_EXECUTE_READ
                        | PAGE_EXECUTE_READWRITE
                        | PAGE_EXECUTE_WRITECOPY
                );

            if readable && region_size > 0 {
                let mut offset = 0usize;
                while offset < region_size {
                    let read_start = base.saturating_add(offset);
                    let to_read = (region_size - offset).min(chunk.len());
                    let mut bytes_read = 0usize;
                    let ok = ReadProcessMemory(
                        proc_handle,
                        read_start as *const _,
                        chunk.as_mut_ptr().cast(),
                        to_read,
                        ptr::from_mut(&mut bytes_read),
                    );
                    if ok != 0 && bytes_read > 0 {
                        scanned_bytes = scanned_bytes.saturating_add(bytes_read);
                        let slice = &chunk[..bytes_read];
                        for (pat_idx, pat) in patterns.iter().enumerate() {
                            let n = pat.obf.len();
                            if n == 0 || bytes_read < n {
                                continue;
                            }
                            let first_plain = pat.obf[0] ^ pat.xor_mask;
                            let last_plain = pat.obf[n - 1] ^ pat.xor_mask;
                            for i in 0..=(bytes_read - n) {
                                if slice[i] == first_plain && slice[i + n - 1] == last_plain {
                                    let abs = read_start.saturating_add(i);
                                    if abs < scan_buf_end && abs.saturating_add(n) > scan_buf_start
                                    {
                                        continue;
                                    }
                                    if pat
                                        .obf
                                        .iter()
                                        .enumerate()
                                        .all(|(k, &b)| slice[i + k] == (b ^ pat.xor_mask))
                                    {
                                        counts[pat_idx] += 1;
                                    }
                                }
                            }
                        }
                        chunk[..bytes_read].zeroize();
                    }

                    let step = if to_read > max_pat_len {
                        to_read - max_pat_len
                    } else {
                        to_read
                    };
                    offset = offset.saturating_add(step.max(1));
                }
            }

            let Some(next) = base.checked_add(region_size) else {
                break;
            };
            if next <= addr {
                break;
            }
            addr = next;
        }
    }

    assert!(
        scanned_bytes > 0,
        "scan_process_memory scanned 0 bytes — refusing vacuous pass"
    );

    let hits = patterns
        .iter()
        .zip(counts)
        .filter(|(_, count)| *count > 0)
        .map(|(pat, count)| (pat.label.clone(), count))
        .collect();
    (hits, scanned_bytes)
}

fn count_tmp_files(dir: &Path) -> usize {
    let mut total = 0usize;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                total += count_tmp_files(&p);
            } else if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                if name.ends_with(".tmp") || name.starts_with(".pccryptor.") {
                    total += 1;
                }
            }
        }
    }
    total
}

fn read_salt_from_file(path: &Path) -> [u8; SALT_LEN] {
    let mut f = fs::File::open(path).expect("open encrypted container");
    let (hdr, _) = read_header(&mut f).expect("parse container header");
    hdr.salt
}

const fn xor_const<const N: usize>(src: &[u8; N], mask: u8) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = src[i] ^ mask;
        i += 1;
    }
    out
}

// Compile-time XOR-obfuscated passwords & plaintext canaries (NEVER in plaintext in the binary).
const OBF_PW_POS_CTRL: [u8; 42] = xor_const(b"BLK04_POSITIVE_CTRL_CANARY_847291630_VLOCK", PW_XOR);
const OBF_PW_TFS2: [u8; 42] = xor_const(b"BLK04_TFS2_ROUNDTRIP_KEYZERO_931752486#AE!", PW_XOR);
const OBF_PW_FOLDER: [u8; 44] = xor_const(b"BLK04_FOLDER_TFS2_RAYON_ZERO_5522991144#BOX!", PW_XOR);
const OBF_PW_FOLDER_WRONG: [u8; 44] =
    xor_const(b"BLK04_FOLDER_TFS2_WRONG_AUTH_8833664411!DENY", PW_XOR);
const OBF_PW_TFS1: [u8; 42] = xor_const(b"BLK04_TFS1_LEGACY_FORENSIC_2026_7153984%K?", PW_XOR);
const OBF_PW_CANCEL: [u8; 42] = xor_const(b"BLK04_MID_CANCEL_WIPE_CANARY_66442200_ZRO@", PW_XOR);
const OBF_PW_ERR_RIGHT: [u8; 42] = xor_const(b"BLK04_ERR_RIGHT_TAMPER_MAC_1122334455_PWD!", PW_XOR);
const OBF_PW_ERR_WRONG: [u8; 42] = xor_const(b"BLK04_ERR_WRONG_AUTHFAIL_9988776655_NOLEAK", PW_XOR);

const OBF_PLAIN_TFS2: [u8; 48] = xor_const(
    b"BLK04_PLAIN_CANARY_TFS2_SINGLE_8811992277_CLEAN!",
    PLAIN_XOR,
);
const OBF_PLAIN_TFS1: [u8; 48] = xor_const(
    b"BLK04_PLAIN_CANARY_TFS1_LEGACY_4455667788_CLEAN!",
    PLAIN_XOR,
);
const OBF_PLAIN_F0: [u8; 44] =
    xor_const(b"BLK04_FOLDER_PLAIN_ALPHA_1029384756_NO_LEAK!", PLAIN_XOR);
const OBF_PLAIN_F1: [u8; 44] =
    xor_const(b"BLK04_FOLDER_PLAIN_BETA_5647382910_NO_LEAK!!", PLAIN_XOR);
const OBF_PLAIN_F2: [u8; 44] =
    xor_const(b"BLK04_FOLDER_PLAIN_GAMMA_9988776655_NO_LEAK!", PLAIN_XOR);
const OBF_PLAIN_F3: [u8; 44] =
    xor_const(b"BLK04_FOLDER_PLAIN_DELTA_1122334455_NO_LEAK!", PLAIN_XOR);

// UTF-8 bytes of "🔐Пароль-Форензика-2026✓!#98765" XORed with PW_XOR (0x5A):
const OBF_PW_UNICODE: [u8; 50] = [
    0xF0 ^ PW_XOR,
    0x9F ^ PW_XOR,
    0x94 ^ PW_XOR,
    0x90 ^ PW_XOR,
    0xD0 ^ PW_XOR,
    0x9F ^ PW_XOR,
    0xD0 ^ PW_XOR,
    0xB0 ^ PW_XOR,
    0xD1 ^ PW_XOR,
    0x80 ^ PW_XOR,
    0xD0 ^ PW_XOR,
    0xBE ^ PW_XOR,
    0xD0 ^ PW_XOR,
    0xBB ^ PW_XOR,
    0xD1 ^ PW_XOR,
    0x8C ^ PW_XOR,
    0x2D ^ PW_XOR,
    0xD0 ^ PW_XOR,
    0xA4 ^ PW_XOR,
    0xD0 ^ PW_XOR,
    0xBE ^ PW_XOR,
    0xD1 ^ PW_XOR,
    0x80 ^ PW_XOR,
    0xD0 ^ PW_XOR,
    0xB5 ^ PW_XOR,
    0xD0 ^ PW_XOR,
    0xBD ^ PW_XOR,
    0xD0 ^ PW_XOR,
    0xB7 ^ PW_XOR,
    0xD0 ^ PW_XOR,
    0xB8 ^ PW_XOR,
    0xD0 ^ PW_XOR,
    0xBA ^ PW_XOR,
    0xD0 ^ PW_XOR,
    0xB0 ^ PW_XOR,
    0x2D ^ PW_XOR,
    0x32 ^ PW_XOR,
    0x30 ^ PW_XOR,
    0x32 ^ PW_XOR,
    0x36 ^ PW_XOR,
    0xE2 ^ PW_XOR,
    0x9C ^ PW_XOR,
    0x93 ^ PW_XOR,
    0x21 ^ PW_XOR,
    0x23 ^ PW_XOR,
    0x39 ^ PW_XOR,
    0x38 ^ PW_XOR,
    0x37 ^ PW_XOR,
    0x36 ^ PW_XOR,
    0x35 ^ PW_XOR,
];

#[test]
fn forensic_ram_scanner_positive_control_and_locked_drop_zeroization() {
    let _guard = SCAN_LOCK.lock().expect("scan lock");
    let salt = [0x42u8; SALT_LEN];

    let mut patterns = build_password_patterns_off_thread(&OBF_PW_POS_CTRL, "pos_pw");
    patterns.extend(derive_obfuscated_key_patterns_off_thread(
        &OBF_PW_POS_CTRL,
        &salt,
        false,
        true,
        "pos",
    ));

    // 1. Positive control: hold live LockedBytes + live Tfs2Keys + live StreamingHmacSha256.
    let live_secret = decode_password_locked(&OBF_PW_POS_CTRL);
    assert!(
        live_secret.is_locked(),
        "LockedBytes must hold Win32 VirtualLock"
    );
    let live_keys = derive_tfs2_keys(live_secret.as_bytes(), &salt).expect("derive live keys");
    let live_hmac = StreamingHmacSha256::new(live_keys.mac_key.as_slice());
    assert!(
        live_hmac.is_locked(),
        "StreamingHmacSha256 must hold Win32 VirtualLock"
    );

    let (pre_hits, scanned_pre) = scan_process_memory(&patterns);
    assert!(scanned_pre > 0);
    for required in [
        "pos_pw_utf8",
        "pos_tfs2_enc_key_s0",
        "pos_tfs2_enc_key_s3",
        "pos_tfs2_mac_key_s0",
        "pos_mac_inner_le",
        "pos_mac_outer_le",
    ] {
        assert!(
            pre_hits
                .iter()
                .any(|(label, count)| label == required && *count >= 1),
            "positive control failed: expected >=1 hit for {required}, got {pre_hits:?}"
        );
    }

    // 2. Drop all live secrets (NO post-drop scrub_test_stack masking!) -> strictly 0 hits.
    drop(live_hmac);
    drop(live_keys);
    drop(live_secret);

    let (post_hits, scanned_post) = scan_process_memory(&patterns);
    assert!(scanned_post > 0);
    assert!(
        post_hits.is_empty(),
        "expected 0 canary hits after dropping LockedBytes/Tfs2Keys/StreamingHmacSha256, found: {post_hits:?}"
    );
}

#[test]
fn forensic_tfs2_encrypt_and_decrypt_zero_password_and_derived_key_residue() {
    let _guard = SCAN_LOCK.lock().expect("scan lock");
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("payload.bin");
    let enc = dir.path().join("payload.tfs2");
    let dec = dir.path().join("payload.dec");

    let body_len = 512 * 1024 + 37;
    write_file_with_canary_off_thread(&src, &OBF_PLAIN_TFS2, body_len, 19);

    // 1. Encrypt TFS2 atomically (NO post-API stack scrub masking!).
    {
        let pw = decode_password_locked(&OBF_PW_TFS2);
        encrypt_file_atomic(
            &src,
            &enc,
            pw.as_bytes(),
            FileFormat::Tfs2,
            false,
            None,
            |_, _| {},
        )
        .expect("tfs2 encrypt");
    }

    let salt = read_salt_from_file(&enc);
    let mut patterns = build_password_patterns_off_thread(&OBF_PW_TFS2, "t2_pw");
    patterns.extend(derive_obfuscated_key_patterns_off_thread(
        &OBF_PW_TFS2,
        &salt,
        false,
        true,
        "t2",
    ));
    patterns.push(ObfPattern {
        label: "t2_plain_canary".to_string(),
        obf: OBF_PLAIN_TFS2.to_vec(),
        xor_mask: PLAIN_XOR,
    });

    let (post_enc_hits, scanned_enc) = scan_process_memory(&patterns);
    assert!(scanned_enc > 0);
    assert!(
        post_enc_hits.is_empty(),
        "TFS2 encrypt left password/key/HMAC/plaintext residue in RAM: {post_enc_hits:?}"
    );
    assert_eq!(count_tmp_files(dir.path()), 0);

    // 2. Decrypt TFS2 atomically and verify exact round-trip off-thread.
    let summary = {
        let pw = decode_password_locked(&OBF_PW_TFS2);
        decrypt_file_atomic(&enc, &dec, pw.as_bytes(), false, None, |_, _| {})
            .expect("tfs2 decrypt")
    };
    assert_eq!(summary.format, FileFormat::Tfs2);
    assert_eq!(
        summary.original_size,
        (body_len + OBF_PLAIN_TFS2.len() * 2) as u64
    );

    let (post_dec_hits, scanned_dec) = scan_process_memory(&patterns);
    assert!(scanned_dec > 0);
    assert!(
        post_dec_hits.is_empty(),
        "TFS2 decrypt left password/key/HMAC/plaintext residue in RAM: {post_dec_hits:?}"
    );
    verify_file_with_canary_off_thread(&dec, &OBF_PLAIN_TFS2, body_len, 19);
    assert_eq!(count_tmp_files(dir.path()), 0);
}

#[test]
fn forensic_process_path_folder_tfs2_encrypt_decrypt_and_wrong_pwd_zero_residue() {
    let _guard = SCAN_LOCK.lock().expect("scan lock");
    let dir = TempDir::new().expect("tempdir");
    let src_tree = dir.path().join("src_tree");
    let enc_tree = dir.path().join("enc_tree");
    let dec_tree = dir.path().join("dec_tree");
    let bad_tree = dir.path().join("bad_tree");
    fs::create_dir_all(src_tree.join("sub_a")).expect("mkdir sub_a");
    fs::create_dir_all(src_tree.join("sub_b").join("deep")).expect("mkdir deep");

    let specs: [(&str, &[u8], usize, u8); 4] = [
        ("alpha.bin", &OBF_PLAIN_F0, 96 * 1024 + 13, 11),
        ("sub_a/beta.bin", &OBF_PLAIN_F1, 64 * 1024 + 29, 23),
        ("sub_b/gamma.bin", &OBF_PLAIN_F2, 48 * 1024 + 7, 37),
        ("sub_b/deep/delta.bin", &OBF_PLAIN_F3, 32 * 1024 + 5, 53),
    ];
    for (rel, obf_plain, len, seed) in specs {
        write_file_with_canary_off_thread(&src_tree.join(rel), obf_plain, len, seed);
    }

    // 1. Multi-file folder TFS2 encrypt via process_path (exercises persistent rayon workers!).
    let enc_summary = {
        let pw = decode_password_locked(&OBF_PW_FOLDER);
        let opts = BatchOptions::encrypt_default();
        process_path(&src_tree, &enc_tree, &pw, &opts, None, |_| {}).expect("folder tfs2 encrypt")
    };
    assert_eq!(enc_summary.files_processed, 4);
    assert_eq!(enc_summary.tfs2_files, 4);
    assert_eq!(count_tmp_files(dir.path()), 0);

    let mut patterns = build_password_patterns_off_thread(&OBF_PW_FOLDER, "f_pw");
    let mut salts = Vec::with_capacity(4);
    for (idx, (rel, obf_plain, _, _)) in specs.iter().enumerate() {
        let salt = read_salt_from_file(&enc_tree.join(rel));
        salts.push(salt);
        patterns.extend(derive_obfuscated_key_patterns_off_thread(
            &OBF_PW_FOLDER,
            &salt,
            false,
            true,
            &format!("f{idx}"),
        ));
        patterns.push(ObfPattern {
            label: format!("f{idx}_plain_canary"),
            obf: obf_plain.to_vec(),
            xor_mask: PLAIN_XOR,
        });
    }

    let (post_enc_hits, scanned_enc) = scan_process_memory(&patterns);
    assert!(scanned_enc > 0);
    assert!(
        post_enc_hits.is_empty(),
        "Folder process_path TFS2 encrypt left RAM residue: {post_enc_hits:?}"
    );

    // 2. Multi-file folder TFS2 decrypt via process_path.
    let dec_summary = {
        let pw = decode_password_locked(&OBF_PW_FOLDER);
        let opts = BatchOptions::decrypt_default();
        process_path(&enc_tree, &dec_tree, &pw, &opts, None, |_| {}).expect("folder tfs2 decrypt")
    };
    assert_eq!(dec_summary.files_processed, 4);
    assert_eq!(dec_summary.tfs2_files, 4);
    assert_eq!(count_tmp_files(dir.path()), 0);

    let (post_dec_hits, scanned_dec) = scan_process_memory(&patterns);
    assert!(scanned_dec > 0);
    assert!(
        post_dec_hits.is_empty(),
        "Folder process_path TFS2 decrypt left RAM residue: {post_dec_hits:?}"
    );
    for (rel, obf_plain, len, seed) in specs {
        verify_file_with_canary_off_thread(&dec_tree.join(rel), obf_plain, len, seed);
    }

    // 3. Multi-file folder wrong-password TFS2 decrypt via process_path.
    let err = {
        let wrong_pw = decode_password_locked(&OBF_PW_FOLDER_WRONG);
        let opts = BatchOptions::decrypt_default();
        process_path(&enc_tree, &bad_tree, &wrong_pw, &opts, None, |_| {})
            .expect_err("wrong-password folder decrypt must fail")
    };
    assert!(
        matches!(
            err,
            CryptoError::BatchFailed { .. } | CryptoError::AuthenticationFailed
        ),
        "unexpected error: {err:?}"
    );
    assert!(
        !bad_tree.exists(),
        "wrong-password folder decrypt must not create destination tree"
    );
    assert_eq!(count_tmp_files(dir.path()), 0);

    let mut wrong_patterns = build_password_patterns_off_thread(&OBF_PW_FOLDER_WRONG, "fw_pw");
    for (idx, salt) in salts.iter().enumerate() {
        wrong_patterns.extend(derive_obfuscated_key_patterns_off_thread(
            &OBF_PW_FOLDER_WRONG,
            salt,
            false,
            true,
            &format!("fw{idx}"),
        ));
    }

    let (wrong_hits, scanned_wrong) = scan_process_memory(&wrong_patterns);
    assert!(scanned_wrong > 0);
    assert!(
        wrong_hits.is_empty(),
        "Folder process_path TFS2 wrong-pwd left RAM residue: {wrong_hits:?}"
    );
}

#[test]
fn forensic_tfs1_encrypt_and_decrypt_zero_password_and_key128_residue() {
    let _guard = SCAN_LOCK.lock().expect("scan lock");
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("legacy.bin");
    let enc = dir.path().join("legacy.tfs1");
    let dec = dir.path().join("legacy.dec");

    let body_len = 256 * 1024 + 13;
    write_file_with_canary_off_thread(&src, &OBF_PLAIN_TFS1, body_len, 7);

    {
        let pw = decode_password_locked(&OBF_PW_TFS1);
        encrypt_file_atomic(
            &src,
            &enc,
            pw.as_bytes(),
            FileFormat::Tfs1,
            false,
            None,
            |_, _| {},
        )
        .expect("tfs1 encrypt");
    }

    let salt = read_salt_from_file(&enc);
    let mut patterns = build_password_patterns_off_thread(&OBF_PW_TFS1, "t1_pw");
    patterns.extend(derive_obfuscated_key_patterns_off_thread(
        &OBF_PW_TFS1,
        &salt,
        true,
        false,
        "t1",
    ));
    patterns.push(ObfPattern {
        label: "t1_plain_canary".to_string(),
        obf: OBF_PLAIN_TFS1.to_vec(),
        xor_mask: PLAIN_XOR,
    });

    let (post_enc_hits, scanned_enc) = scan_process_memory(&patterns);
    assert!(scanned_enc > 0);
    assert!(
        post_enc_hits.is_empty(),
        "TFS1 encrypt left password/key128/plaintext residue in RAM: {post_enc_hits:?}"
    );
    assert_eq!(count_tmp_files(dir.path()), 0);

    let summary = {
        let pw = decode_password_locked(&OBF_PW_TFS1);
        decrypt_file_atomic_with_legacy(&enc, &dec, pw.as_bytes(), false, true, None, |_, _| {})
            .expect("tfs1 decrypt")
    };
    assert_eq!(summary.format, FileFormat::Tfs1);

    let (post_dec_hits, scanned_dec) = scan_process_memory(&patterns);
    assert!(scanned_dec > 0);
    assert!(
        post_dec_hits.is_empty(),
        "TFS1 decrypt left password/key128/plaintext residue in RAM: {post_dec_hits:?}"
    );
    verify_file_with_canary_off_thread(&dec, &OBF_PLAIN_TFS1, body_len, 7);
    assert_eq!(count_tmp_files(dir.path()), 0);
}

#[test]
fn forensic_mid_operation_cancel_zero_residue_and_zero_tmp() {
    let _guard = SCAN_LOCK.lock().expect("scan lock");
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("cancel_src.bin");
    let enc = dir.path().join("cancel_out.tfs2");

    let payload = vec![0x42u8; 6 * 1024 * 1024];
    fs::write(&src, &payload).expect("write cancel src");

    let cancel = AtomicBool::new(false);
    let err = {
        let pw = decode_password_locked(&OBF_PW_CANCEL);
        encrypt_file_atomic(
            &src,
            &enc,
            pw.as_bytes(),
            FileFormat::Tfs2,
            false,
            Some(&cancel),
            |done, _| {
                if done > 0 {
                    cancel.store(true, Ordering::Release);
                }
            },
        )
        .expect_err("mid-stream cancel must return CryptoError::Cancelled")
    };
    assert!(matches!(err, CryptoError::Cancelled), "got {err:?}");
    assert!(
        !enc.exists(),
        "cancelled encrypt must not create output file"
    );
    assert_eq!(count_tmp_files(dir.path()), 0);

    let patterns = build_password_patterns_off_thread(&OBF_PW_CANCEL, "cancel_pw");
    let (hits, scanned) = scan_process_memory(&patterns);
    assert!(scanned > 0);
    assert!(
        hits.is_empty(),
        "mid-operation cancel left password residue in RAM: {hits:?}"
    );
}

#[test]
fn forensic_error_paths_wrong_password_tampered_mac_and_in_eq_out_zero_residue() {
    let _guard = SCAN_LOCK.lock().expect("scan lock");
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("err_src.bin");
    let enc = dir.path().join("err_src.tfs2");
    let dec_wrong = dir.path().join("err_wrong.dec");
    let dec_tampered = dir.path().join("err_tampered.dec");

    let payload: Vec<u8> = (0..(128 * 1024 + 5))
        .map(|i| ((i * 17) & 0xFF) as u8)
        .collect();
    fs::write(&src, &payload).expect("write src");

    {
        let pw = decode_password_locked(&OBF_PW_ERR_RIGHT);
        encrypt_file_atomic(
            &src,
            &enc,
            pw.as_bytes(),
            FileFormat::Tfs2,
            false,
            None,
            |_, _| {},
        )
        .expect("encrypt ok");
    }
    let salt = read_salt_from_file(&enc);

    // 1. Wrong password on TFS2 -> AuthenticationFailed, 0 output, 0 .tmp, 0 wrong-pw/key/HMAC residue.
    let err_wrong = {
        let wrong_pw = decode_password_locked(&OBF_PW_ERR_WRONG);
        decrypt_file_atomic(
            &enc,
            &dec_wrong,
            wrong_pw.as_bytes(),
            false,
            None,
            |_, _| {},
        )
        .expect_err("wrong password must fail TFS2 MAC")
    };
    assert!(matches!(err_wrong, CryptoError::AuthenticationFailed));
    assert!(!dec_wrong.exists());
    assert_eq!(count_tmp_files(dir.path()), 0);

    let mut wrong_patterns = build_password_patterns_off_thread(&OBF_PW_ERR_WRONG, "errw_pw");
    wrong_patterns.extend(derive_obfuscated_key_patterns_off_thread(
        &OBF_PW_ERR_WRONG,
        &salt,
        false,
        true,
        "errw",
    ));
    let (wrong_hits, scanned_w) = scan_process_memory(&wrong_patterns);
    assert!(scanned_w > 0);
    assert!(
        wrong_hits.is_empty(),
        "wrong-password path left residue in RAM: {wrong_hits:?}"
    );

    // 2. Tampered ciphertext byte with right password -> AuthenticationFailed, 0 output, 0 .tmp, 0 residue.
    let mut tampered_bytes = fs::read(&enc).expect("read enc");
    let mid = tampered_bytes.len() / 2;
    tampered_bytes[mid] ^= 0x80;
    let tampered_path = dir.path().join("err_tampered.tfs2");
    fs::write(&tampered_path, &tampered_bytes).expect("write tampered");

    let err_tamper = {
        let right_pw = decode_password_locked(&OBF_PW_ERR_RIGHT);
        decrypt_file_atomic(
            &tampered_path,
            &dec_tampered,
            right_pw.as_bytes(),
            false,
            None,
            |_, _| {},
        )
        .expect_err("tampered ciphertext must fail TFS2 MAC")
    };
    assert!(matches!(err_tamper, CryptoError::AuthenticationFailed));
    assert!(!dec_tampered.exists());
    assert_eq!(count_tmp_files(dir.path()), 0);

    // 3. in == out guard -> SameInputAndOutput, 0 .tmp, 0 residue.
    let err_same = {
        let right_pw = decode_password_locked(&OBF_PW_ERR_RIGHT);
        encrypt_file_atomic(
            &src,
            &src,
            right_pw.as_bytes(),
            FileFormat::Tfs2,
            true,
            None,
            |_, _| {},
        )
        .expect_err("in == out must fail")
    };
    assert!(matches!(err_same, CryptoError::SameInputAndOutput));
    assert_eq!(count_tmp_files(dir.path()), 0);

    let mut right_patterns = build_password_patterns_off_thread(&OBF_PW_ERR_RIGHT, "errr_pw");
    right_patterns.extend(derive_obfuscated_key_patterns_off_thread(
        &OBF_PW_ERR_RIGHT,
        &salt,
        false,
        true,
        "errr",
    ));
    let (right_hits, scanned_r) = scan_process_memory(&right_patterns);
    assert!(scanned_r > 0);
    assert!(
        right_hits.is_empty(),
        "tampered/in==out error paths left residue in RAM: {right_hits:?}"
    );
}

#[test]
fn forensic_unicode_cyrillic_emoji_password_zero_multi_encoding_residue() {
    let _guard = SCAN_LOCK.lock().expect("scan lock");
    let dir = TempDir::new().expect("tempdir");
    let src = dir.path().join("unicode.bin");
    let enc = dir.path().join("unicode.tfs2");
    let dec = dir.path().join("unicode.dec");

    let payload = b"Unicode surrogate-pair & Cyrillic forensic zeroization payload 2026".to_vec();
    fs::write(&src, &payload).expect("write src");

    {
        let pw = decode_password_locked(&OBF_PW_UNICODE);
        encrypt_file_atomic(
            &src,
            &enc,
            pw.as_bytes(),
            FileFormat::Tfs2,
            false,
            None,
            |_, _| {},
        )
        .expect("unicode encrypt");
    }
    {
        let pw = decode_password_locked(&OBF_PW_UNICODE);
        decrypt_file_atomic(&enc, &dec, pw.as_bytes(), false, None, |_, _| {})
            .expect("unicode decrypt");
    }
    assert_eq!(fs::read(&dec).expect("read dec"), payload);

    let salt = read_salt_from_file(&enc);
    let mut patterns = build_password_patterns_off_thread(&OBF_PW_UNICODE, "uni_pw");
    patterns.extend(derive_obfuscated_key_patterns_off_thread(
        &OBF_PW_UNICODE,
        &salt,
        false,
        true,
        "uni",
    ));

    let (hits, scanned) = scan_process_memory(&patterns);
    assert!(scanned > 0);
    assert!(
        hits.is_empty(),
        "Unicode Cyrillic+Emoji password/keys/HMAC left residue in RAM: {hits:?}"
    );
    assert_eq!(count_tmp_files(dir.path()), 0);
}

#[test]
fn forensic_kb06_02_03_age_bech32_and_pq_vault_four_pqb_seeds_zero_residue() {
    let _guard = SCAN_LOCK.lock().expect("scan lock");
    let dir = TempDir::new().expect("tempdir");

    // 1. KB-06-02: AgeX25519Identity Bech32 encode/parse + decrypt_age_to_memory -> 0 RAM leaks.
    let age_plain = dir.path().join("age_secret.txt");
    let age_enc = dir.path().join("age_secret.txt.age");
    let age_canary = b"KB06_02_AGE_BECH32_PLAINTEXT_CANARY_9081726354!";
    let age_canary_obf: Vec<u8> = age_canary.iter().map(|&b| b ^ PLAIN_XOR).collect();
    write_file_with_canary_off_thread(&age_plain, &age_canary_obf, 1024, 0x21);

    let (age_patterns, _age_recipient) = std::thread::spawn({
        let age_plain = age_plain.clone();
        let age_enc = age_enc.clone();
        move || {
            let id = AgeX25519Identity::generate().expect("gen x25519");
            let recip = id.to_recipient();
            let bech = id.to_bech32_zeroizing();
            let bech_lower = Zeroizing::new(bech.to_ascii_lowercase());
            let mut pats = vec![
                ObfPattern::from_plain_slice("age_bech_upper", bech.as_bytes(), KEY_XOR),
                ObfPattern::from_plain_slice("age_bech_lower", bech_lower.as_bytes(), KEY_XOR),
            ];
            let recips = [recip.clone()];
            let target = AgeEncryptTarget::X25519(&recips);
            encrypt_age_file_atomic(&age_plain, &age_enc, &target, true, false, None)
                .expect("enc age x25519");
            // Exercise parse + RAM decrypt using the Bech32 string on this helper scope? No — run
            // on main thread via LockedBytes returned below? Let's return obfuscated bech bytes.
            let obf_bech: Vec<u8> = bech.as_bytes().iter().map(|&b| b ^ PW_XOR).collect();
            let plain_vec = Zeroizing::new(
                age_canary_obf
                    .iter()
                    .map(|&b| b ^ PLAIN_XOR)
                    .collect::<Vec<_>>(),
            );
            pats.push(ObfPattern::from_plain_slice(
                "age_plain",
                plain_vec.as_slice(),
                PLAIN_XOR,
            ));
            (pats, (obf_bech, recip))
        }
    })
    .join()
    .expect("age setup thread");

    {
        let locked_bech = decode_password_locked(&_age_recipient.0);
        let bech_str = std::str::from_utf8(locked_bech.as_bytes()).expect("utf8 bech32");
        let parsed = AgeX25519Identity::parse(bech_str).expect("parse AGE-SECRET-KEY-1");
        let re_encoded = parsed.to_bech32_zeroizing();
        assert_eq!(re_encoded.as_bytes(), locked_bech.as_bytes());
        let id_refs = [&parsed];
        let creds = AgeDecryptCredentials::identities(&id_refs);
        let mut mem = decrypt_age_to_memory(&age_enc, &creds, DEFAULT_VIEWER_MAX_RAM_BYTES, None)
            .expect("decrypt age x25519 to ram");
        assert_eq!(mem.len(), age_canary.len() * 2 + 1024);
        mem.zeroize_now();
    }

    let (age_hits, age_scanned) = scan_process_memory(&age_patterns);
    assert!(age_scanned > 0);
    assert!(
        age_hits.is_empty(),
        "KB-06-02 AgeX25519Identity Bech32 / plaintext left residue in RAM: {age_hits:?}"
    );

    // 2. KB-06-03: PqVault with 4 PQ-B keys (>10 KiB TLV, well above old 4096B Vec cap) ->
    // serialize_tlv_locked + export_ssbk_atomic + import_ssbk_file + decrypt_ssp1_to_memory -> 0 RAM leaks.
    let ssbk_path = dir.path().join("four_pqb.ssbk");
    let ssp_plain = dir.path().join("pqb_secret.bin");
    let ssp_enc = dir.path().join("pqb_secret.ssp");
    let ssp_canary_obf: Vec<u8> = b"KB06_03_PQB_FOUR_KEYS_PLAINTEXT_CANARY_192837465!"
        .iter()
        .map(|&b| b ^ PLAIN_XOR)
        .collect();
    write_file_with_canary_off_thread(&ssp_plain, &ssp_canary_obf, 2048, 0x33);

    // Build 4 deterministic 64-byte ML-KEM seeds obfuscated off-thread.
    let (obf_seeds, pq_patterns) = std::thread::spawn({
        let ssp_canary_obf = ssp_canary_obf.clone();
        move || {
            let mut obf_list: Vec<Vec<u8>> = Vec::with_capacity(4);
            let mut pats: Vec<ObfPattern> = Vec::new();
            for k in 0..4u8 {
                let mut seed = Zeroizing::new([0u8; 64]);
                for (i, b) in seed.iter_mut().enumerate() {
                    let v = (i as u8)
                        .wrapping_mul(37)
                        .wrapping_add(k.wrapping_mul(59))
                        .wrapping_add(0x41);
                    *b = v;
                }
                pats.push(ObfPattern::from_plain_slice(
                    format!("pqb_seed{k}_lo32"),
                    &seed[..32],
                    KEY_XOR,
                ));
                pats.push(ObfPattern::from_plain_slice(
                    format!("pqb_seed{k}_hi32"),
                    &seed[32..64],
                    KEY_XOR,
                ));
                obf_list.push(seed.iter().map(|&b| b ^ PW_XOR).collect());
            }
            let plain_vec = Zeroizing::new(
                ssp_canary_obf
                    .iter()
                    .map(|&b| b ^ PLAIN_XOR)
                    .collect::<Vec<_>>(),
            );
            pats.push(ObfPattern::from_plain_slice(
                "pqb_plain",
                plain_vec.as_slice(),
                PLAIN_XOR,
            ));
            (obf_list, pats)
        }
    })
    .join()
    .expect("pqb seed setup thread");

    let ssbk_pw_obf: Vec<u8> = b"KB06_03_SSBK_VAULT_PASSWORD_88442200!"
        .iter()
        .map(|&b| b ^ PW_XOR)
        .collect();

    {
        let mut vault = PqVault::default();
        for (idx, obf_seed) in obf_seeds.iter().enumerate() {
            let mut raw_seed = LockedSecret::<64>::new_zeroed();
            for (dst, &src_b) in raw_seed.as_mut_slice().iter_mut().zip(obf_seed.iter()) {
                *dst = src_b ^ PW_XOR;
            }
            let seed_arr: &[u8; 64] = raw_seed.as_slice().try_into().expect("64-byte seed");
            let kp =
                PqKeyPair::from_seed_slice(PqSuite::PqB, seed_arr).expect("derive pqb keypair");
            vault.own_keys.push(VaultOwnKey {
                alias: format!("Forensic-PQB-{idx}"),
                created_at_epoch_ms: 1_766_500_000_000 + i64::try_from(idx).unwrap_or(0),
                keypair: kp,
            });
        }
        let pw = decode_password_locked(&ssbk_pw_obf);
        vault
            .export_ssbk_atomic(&ssbk_path, pw.as_bytes(), false)
            .expect("export 4-key pqb ssbk");

        let fourth_card = [vault.own_keys[3].keypair.public_card()];
        let enc_opts = Ssp1EncryptOptions {
            recipients: &fourth_card,
            content_type: CONTENT_TYPE_FILE,
            include_recipient_hint: true,
            filename: "pqb_secret.bin",
            mime_type: "application/octet-stream",
            overwrite: false,
        };
        encrypt_ssp1_file_atomic(&ssp_plain, &ssp_enc, &enc_opts, None)
            .expect("encrypt ssp with 4th pqb key");
        drop(vault);

        let restored = PqVault::import_ssbk(&ssbk_path, pw.as_bytes()).expect("import ssbk");
        assert_eq!(restored.own_keys.len(), 4);
        let key_refs: Vec<&PqKeyPair> = restored.own_keys.iter().map(|k| &k.keypair).collect();
        let (mut mem, _meta) =
            decrypt_ssp1_to_memory(&ssp_enc, &key_refs, DEFAULT_VIEWER_MAX_RAM_BYTES, None)
                .expect("decrypt ssp to ram");
        assert_eq!(mem.len(), ssp_canary_obf.len() * 2 + 2048);
        mem.zeroize_now();
    }

    let mut all_pq_pats = pq_patterns;
    all_pq_pats.extend(build_password_patterns_off_thread(&ssbk_pw_obf, "ssbk_pw"));
    let (pq_hits, pq_scanned) = scan_process_memory(&all_pq_pats);
    assert!(pq_scanned > 0);
    assert!(
        pq_hits.is_empty(),
        "KB-06-03 PqVault 4x PQ-B ML-KEM seeds / password / plaintext left residue in RAM: {pq_hits:?}"
    );
    assert_eq!(count_tmp_files(dir.path()), 0);
}
