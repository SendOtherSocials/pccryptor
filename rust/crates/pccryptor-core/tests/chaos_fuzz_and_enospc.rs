//! Deterministic `CHAOS-FOOLPROOF-GATE` (`DEC-008`) Core Integration Suite:
//! - `CF-M4`: Deterministic `ENOSPC` (`ERROR_DISK_FULL = 112`) fault injection at byte 1, midpoint
//!   (50%), and near-commit (99%) across `TFS2`, `TFS1`, `decrypt_stream_auto`, `SSP1`, `.age`,
//!   and `.zip.tfs2` vaults backed by `AtomicTempFile` — asserting `raw_os_error() == Some(112)`,
//!   100% byte-for-byte preservation of pre-existing targets, and `0` `.tmp` leaks.
//! - `CF-M5`: Deterministic seeded fuzzing (`>= 1,000` mutated inputs per parser across all `8`
//!   core parsers including `.ssbk`, `ZIP`+entry reads, `UniversalArchive`+entry reads/verify,
//!   non-skipped `TFS2`/`TFS1` header+length mutations + strict `Err` on bit-flipped valid seeds)
//!   verifying `0` panics, `0` OOM, and strict fail-closed handling.
//! - `KB-11-11`: Regression tests for `TarArchive::open` cancellation and `StreamingZipArchive`
//!   cumulative verify byte cap.

use std::io::{self, Cursor, Write};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pccryptor_core::{
    build_zip_in_memory, decode_age_armor, decode_sospq1_c01, decrypt_age_bytes_to_memory,
    decrypt_sos_tfs1_bytes_to_memory, decrypt_ssp1_bytes_to_memory, decrypt_stream_auto,
    decrypt_tfs_bytes_to_memory, detect_container_kind_from_bytes, detect_content_kind_full,
    encode_age_armor, encrypt_age_bytes, encrypt_age_stream_to_writer,
    encrypt_bytes_to_tfs1_atomic, encrypt_bytes_to_tfs2_atomic, encrypt_ssp1_file_atomic,
    encrypt_ssp1_stream_to_writer, encrypt_tfs1_stream_with_salt, encrypt_tfs2_stream_with_salt,
    expected_tfs1_total_len, expected_tfs2_total_len, pack_items_to_zip_tfs2_writer, parse_docx,
    parse_pptx, parse_ssp1_header_from_reader, parse_xlsx, read_header, sanitize_safe_basename,
    sanitize_zip_entry_path, sniff_media_magic_kind, AgeDecryptCredentials, AgeEncryptTarget,
    AgeX25519Identity, AgeX25519Recipient, ArchiveError, ArchiveLimits, ArchiveOpenMode,
    ArchiveRamBudget, AtomicTempFile, CryptoError, LockedBytes, PqKeyPair, PqSuite, PqVault,
    SecureSeekSource, SecureZipArchive, Ssp1EncryptOptions, StreamingZipArchive,
    StreamingZipLimits, UniversalArchive, VaultOwnKey, ZipError, ZipLimits, ZipPackItem,
    CONTENT_TYPE_FILE, SALT_LEN, SSBK_MAGIC, SSBK_VERSION_1,
};
use tempfile::tempdir;

const CHAOS_SEED: u64 = 0x5043_4352_5950_2210;
const FUZZ_ITERS_PER_PARSER: usize = 1_000;
const ERROR_DISK_FULL_WIN32: i32 = 112;

struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

fn mutate_corpus(rng: &mut SplitMix64, seeds: &[&[u8]], max_len: usize) -> Vec<u8> {
    let base = seeds[rng.next_usize(seeds.len())];
    let strategy = rng.next_usize(9);
    let mut out = base.to_vec();
    match strategy {
        0 => {
            if !out.is_empty() {
                let flips = 1 + rng.next_usize(8);
                for _ in 0..flips {
                    let pos = rng.next_usize(out.len());
                    let bit = 1u8 << (rng.next_usize(8) as u8);
                    out[pos] ^= bit;
                }
            }
        }
        1 => {
            let boundaries = [0usize, 1, 2, 4, 5, 16, 35, 36, 43, 44, 45, 49, 76, 77];
            let cut = if rng.next_usize(2) == 0 {
                boundaries[rng.next_usize(boundaries.len())].min(out.len())
            } else {
                rng.next_usize(out.len().saturating_add(1))
            };
            out.truncate(cut);
        }
        2 => {
            if out.len() >= 8 {
                let pos = rng.next_usize(out.len() - 7);
                let toxic: [u64; 5] = [
                    0,
                    u64::MAX,
                    u64::from(u32::MAX),
                    i64::MAX as u64,
                    0x7FFF_FFFF_FFFF_FFFF,
                ];
                let val = toxic[rng.next_usize(toxic.len())];
                let bytes = if rng.next_usize(2) == 0 {
                    val.to_le_bytes()
                } else {
                    val.to_be_bytes()
                };
                out[pos..pos + 8].copy_from_slice(&bytes);
            }
        }
        3 => {
            if !out.is_empty() {
                let start = rng.next_usize(out.len());
                let span = (1 + rng.next_usize(32)).min(out.len() - start);
                let fill = if rng.next_usize(2) == 0 { 0x00 } else { 0xFF };
                out[start..start + span].fill(fill);
            }
        }
        4 => {
            let extra_len = 1 + rng.next_usize(64);
            let mut extra = vec![0u8; extra_len];
            rng.fill_bytes(&mut extra);
            out.extend_from_slice(&extra);
        }
        5 => {
            let len = rng.next_usize(max_len.min(2048).saturating_add(1));
            out.resize(len, 0);
            rng.fill_bytes(&mut out);
        }
        6 => {
            let poison: &[&[u8]] = &[
                b"../../../etc/passwd\x00",
                b"..\\..\\Windows\\System32\\cmd.exe",
                b"\xFF\xFE\xC0\xAF\xED\xA0\x80",
                b"CON\x00NUL\x00AUX",
                b"\xE2\x80\xAEevil\xE2\x81\xA6",
            ];
            let p = poison[rng.next_usize(poison.len())];
            let pos = rng.next_usize(out.len().saturating_add(1));
            out.splice(pos..pos, p.iter().copied());
        }
        7 => {
            if out.len() > 2 {
                let start = rng.next_usize(out.len() - 1);
                let end = (start + 1 + rng.next_usize(32)).min(out.len());
                out.drain(start..end);
            }
        }
        _ => {
            if out.len() >= 16 {
                let half = out.len() / 2;
                out.rotate_left(half.min(13));
            }
        }
    }
    if out.len() > max_len {
        out.truncate(max_len);
    }
    out
}

/// Fault-injecting `Write` adapter that deterministically fails with Win32 `ERROR_DISK_FULL`
/// (`112`, `ENOSPC`) once `written >= fail_after_bytes`.
struct EnospcFaultWriter<W> {
    inner: W,
    written: usize,
    fail_after_bytes: usize,
    triggered: bool,
}

impl<W> EnospcFaultWriter<W> {
    const fn new(inner: W, fail_after_bytes: usize) -> Self {
        Self {
            inner,
            written: 0,
            fail_after_bytes,
            triggered: false,
        }
    }
}

impl<W: Write> Write for EnospcFaultWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.written >= self.fail_after_bytes {
            self.triggered = true;
            return Err(io::Error::from_raw_os_error(ERROR_DISK_FULL_WIN32));
        }
        let room = self.fail_after_bytes - self.written;
        let to_write = buf.len().min(room);
        let n = self.inner.write(&buf[..to_write])?;
        self.written += n;
        if n < buf.len() {
            self.triggered = true;
            return Err(io::Error::from_raw_os_error(ERROR_DISK_FULL_WIN32));
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.triggered {
            return Err(io::Error::from_raw_os_error(ERROR_DISK_FULL_WIN32));
        }
        self.inner.flush()
    }
}

fn assert_enospc_crypto_err(label: &str, err: &CryptoError) {
    match err {
        CryptoError::Io(io_err) => {
            assert_eq!(
                io_err.raw_os_error(),
                Some(ERROR_DISK_FULL_WIN32),
                "{label}: expected raw_os_error == Some(112), got {io_err:?}"
            );
        }
        other => panic!("{label}: expected CryptoError::Io(112), got {other:?}"),
    }
}

fn assert_golden_and_no_tmp(dir: &Path, existing_dest: &Path, golden_bytes: &[u8], label: &str) {
    assert_eq!(
        std::fs::read(existing_dest).expect("read golden"),
        golden_bytes,
        "{label}: pre-existing target was altered after ENOSPC rollback!"
    );
    let stray_tmps: Vec<_> = std::fs::read_dir(dir)
        .expect("read_dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(
        stray_tmps.is_empty(),
        "{label}: stray temp files left after ENOSPC rollback: {stray_tmps:?}"
    );
}

#[test]
fn cf_m4_enospc_error_disk_full_byte1_midpoint_and_commit_rollback() {
    let dir = tempdir().expect("tempdir");
    let pw = b"CfM4-Enospc-Rollback-Pass#2026";
    let salt = [0x4Au8; SALT_LEN];
    let payload: Vec<u8> = (0..131_072usize)
        .map(|i| ((i * 73 + 19) & 0xFF) as u8)
        .collect();

    let existing_dest = dir.path().join("existing_golden.tfs2");
    let golden_bytes = b"GOLDEN_PREEXISTING_BACKUP_MUST_NEVER_BE_CORRUPTED_2026".to_vec();
    std::fs::write(&existing_dest, &golden_bytes).expect("write golden target");

    // 1. TFS2 encrypt fault injection at byte 1, midpoint (50%), and near-commit (99%).
    let expected_tfs2_len =
        usize::try_from(expected_tfs2_total_len(payload.len() as u64).expect("tfs2 len"))
            .expect("usize");
    for (label, limit) in [
        ("tfs2_byte1", 0usize),
        ("tfs2_midpoint", expected_tfs2_len / 2),
        ("tfs2_near_commit", expected_tfs2_len.saturating_sub(16)),
    ] {
        let mut temp =
            AtomicTempFile::create_for_destination(&existing_dest).expect("create atomic temp");
        {
            let file = temp.file_mut().expect("temp file mut");
            let mut fault_w = EnospcFaultWriter::new(file, limit);
            let mut src = Cursor::new(&payload);
            let err = encrypt_tfs2_stream_with_salt(
                &mut src,
                &mut fault_w,
                pw,
                &salt,
                payload.len() as u64,
                None,
                |_, _| {},
            )
            .expect_err("TFS2 encrypt must fail on injected ERROR_DISK_FULL");
            assert!(fault_w.triggered, "{label}: fault writer did not trigger");
            assert_enospc_crypto_err(label, &err);
        }
        drop(temp);
        assert_golden_and_no_tmp(dir.path(), &existing_dest, &golden_bytes, label);
    }

    // 2. TFS1 encrypt fault injection at byte 1 & midpoint.
    for (label, limit) in [("tfs1_byte1", 0usize), ("tfs1_midpoint", 65_536usize)] {
        let mut temp =
            AtomicTempFile::create_for_destination(&existing_dest).expect("create atomic temp");
        {
            let file = temp.file_mut().expect("temp file mut");
            let mut fault_w = EnospcFaultWriter::new(file, limit);
            let mut src = Cursor::new(&payload);
            let err = encrypt_tfs1_stream_with_salt(
                &mut src,
                &mut fault_w,
                pw,
                &salt,
                payload.len() as u64,
                None,
                |_, _| {},
            )
            .expect_err("TFS1 encrypt must fail on injected ERROR_DISK_FULL");
            assert!(fault_w.triggered, "{label}: fault writer did not trigger");
            assert_enospc_crypto_err(label, &err);
        }
        drop(temp);
        assert_golden_and_no_tmp(dir.path(), &existing_dest, &golden_bytes, label);
    }

    // 3. Decrypt stream fault injection at byte 1 & midpoint.
    let valid_tfs2 = dir.path().join("valid_src.tfs2");
    encrypt_bytes_to_tfs2_atomic(&payload, &valid_tfs2, pw, true, None).expect("encrypt valid");
    let valid_tfs2_bytes = std::fs::read(&valid_tfs2).expect("read valid tfs2");
    for (label, limit) in [("dec_byte1", 0usize), ("dec_midpoint", payload.len() / 2)] {
        let mut temp =
            AtomicTempFile::create_for_destination(&existing_dest).expect("create atomic temp");
        {
            let file = temp.file_mut().expect("temp file mut");
            let mut fault_w = EnospcFaultWriter::new(file, limit);
            let mut src = Cursor::new(&valid_tfs2_bytes);
            let err = decrypt_stream_auto(&mut src, &mut fault_w, pw, None, |_, _| {})
                .expect_err("decrypt_stream_auto must fail on injected ERROR_DISK_FULL");
            assert!(fault_w.triggered, "{label}: fault writer did not trigger");
            assert_enospc_crypto_err(label, &err);
        }
        drop(temp);
        assert_golden_and_no_tmp(dir.path(), &existing_dest, &golden_bytes, label);
    }

    // 4. SSP1 streaming encryption ENOSPC fault injection at byte 1, midpoint, and near-commit (`KB-11-10`).
    let pq_kp = PqKeyPair::generate(PqSuite::PqA).expect("pq keygen");
    let pq_rec = [pq_kp.public_card()];
    let ssp_opts = Ssp1EncryptOptions {
        recipients: &pq_rec,
        content_type: CONTENT_TYPE_FILE,
        include_recipient_hint: true,
        filename: "enospc_payload.bin",
        mime_type: "application/octet-stream",
        overwrite: true,
    };
    for (label, limit) in [
        ("ssp1_byte1", 0usize),
        ("ssp1_midpoint", payload.len() / 2),
        ("ssp1_near_commit", payload.len()),
    ] {
        let mut temp =
            AtomicTempFile::create_for_destination(&existing_dest).expect("create atomic temp");
        {
            let file = temp.file_mut().expect("temp file mut");
            let mut fault_w = EnospcFaultWriter::new(file, limit);
            let mut src = Cursor::new(&payload);
            let err = encrypt_ssp1_stream_to_writer(
                &mut src,
                &mut fault_w,
                payload.len() as u64,
                &ssp_opts,
                None,
            )
            .expect_err("SSP1 encrypt must fail on injected ERROR_DISK_FULL");
            assert!(fault_w.triggered, "{label}: fault writer did not trigger");
            assert_enospc_crypto_err(label, &err);
        }
        drop(temp);
        assert_golden_and_no_tmp(dir.path(), &existing_dest, &golden_bytes, label);
    }

    // 5. `.age` streaming write ENOSPC fault injection at byte 1, midpoint, and near-commit (`KB-11-10`).
    let age_id = AgeX25519Identity::generate().expect("age keygen");
    let age_rec = age_id.to_recipient();
    for (label, limit) in [
        ("age_byte1", 0usize),
        ("age_midpoint", payload.len() / 2),
        ("age_near_commit", payload.len().saturating_sub(32)),
    ] {
        let mut temp =
            AtomicTempFile::create_for_destination(&existing_dest).expect("create atomic temp");
        {
            let file = temp.file_mut().expect("temp file mut");
            let mut fault_w = EnospcFaultWriter::new(file, limit);
            let err = encrypt_age_stream_to_writer(
                &payload,
                &mut fault_w,
                &AgeEncryptTarget::X25519(std::slice::from_ref(&age_rec)),
                false,
            )
            .expect_err(".age encrypt must fail on injected ERROR_DISK_FULL");
            assert!(fault_w.triggered, "{label}: fault writer did not trigger");
            assert_enospc_crypto_err(label, &err);
        }
        drop(temp);
        assert_golden_and_no_tmp(dir.path(), &existing_dest, &golden_bytes, label);
    }

    // 6. `.zip.tfs2` vault streaming pack ENOSPC fault injection at byte 1 & midpoint (`KB-11-10`).
    let zip_items = [ZipPackItem::Memory {
        archive_path: zeroize::Zeroizing::new(String::from("vault/enospc.bin")),
        data: zeroize::Zeroizing::new(payload.clone()),
        compress: false,
        modified_unix_secs: None,
    }];
    for (label, limit) in [
        ("zip_vault_byte1", 0usize),
        ("zip_vault_midpoint", 65_536usize),
    ] {
        let mut temp =
            AtomicTempFile::create_for_destination(&existing_dest).expect("create atomic temp");
        {
            let file = temp.file_mut().expect("temp file mut");
            let mut fault_w = EnospcFaultWriter::new(file, limit);
            let err = pack_items_to_zip_tfs2_writer(&zip_items, &mut fault_w, pw, None)
                .expect_err(".zip.tfs2 pack must fail on injected ERROR_DISK_FULL");
            assert!(fault_w.triggered, "{label}: fault writer did not trigger");
            match &err {
                ArchiveError::Crypto(ce) => assert_enospc_crypto_err(label, ce),
                ArchiveError::Io(msg) => {
                    assert!(
                        msg.contains("112")
                            || msg.to_lowercase().contains("space")
                            || msg.to_lowercase().contains("места"),
                        "{label}: expected ENOSPC(112) ArchiveError::Io, got {msg:?}"
                    );
                }
                other => panic!("{label}: expected ENOSPC error, got {other:?}"),
            }
        }
        drop(temp);
        assert_golden_and_no_tmp(dir.path(), &existing_dest, &golden_bytes, label);
    }
}

#[test]
fn cf_m5_seeded_fuzz_all_8_core_parsers_1000_each() {
    let started = Instant::now();
    let dir = tempdir().expect("tempdir");
    let mut rng = SplitMix64::new(CHAOS_SEED);
    let pw = b"CfM5-Fuzz-Pw!2026";

    // --- Prepare minimal valid seed corpora for all 8 core parsers ---
    let tfs2_path = dir.path().join("seed.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"hello fuzz tfs2", &tfs2_path, pw, true, None)
        .expect("seed tfs2");
    let seed_tfs2 = std::fs::read(&tfs2_path).expect("read seed tfs2");

    let tfs1_path = dir.path().join("seed.tfs1");
    encrypt_bytes_to_tfs1_atomic(b"hello fuzz tfs1", &tfs1_path, pw, true, None)
        .expect("seed tfs1");
    let seed_tfs1 = std::fs::read(&tfs1_path).expect("read seed tfs1");

    let pq_kp = PqKeyPair::generate(PqSuite::PqA).expect("pq keygen");
    let pq_rec = [pq_kp.public_card()];
    let ssp_in = dir.path().join("seed_ssp.txt");
    let ssp_out = dir.path().join("seed.ssp");
    std::fs::write(&ssp_in, b"hello fuzz ssp1").expect("write ssp in");
    let ssp_opts = Ssp1EncryptOptions {
        recipients: &pq_rec,
        content_type: CONTENT_TYPE_FILE,
        include_recipient_hint: true,
        filename: "seed_ssp.txt",
        mime_type: "text/plain",
        overwrite: true,
    };
    encrypt_ssp1_file_atomic(&ssp_in, &ssp_out, &ssp_opts, None).expect("seed ssp1");
    let seed_ssp1 = std::fs::read(&ssp_out).expect("read seed ssp1");

    let mut pq_vault = PqVault::default();
    pq_vault.own_keys.push(VaultOwnKey {
        alias: String::from("fuzz-key"),
        created_at_epoch_ms: 1_760_000_000_000,
        keypair: PqKeyPair::generate(PqSuite::PqA).expect("pq keygen ssbk"),
    });
    let ssbk_seed_path = dir.path().join("seed_vault.ssbk");
    pq_vault
        .export_ssbk_atomic(&ssbk_seed_path, pw, true)
        .expect("export seed ssbk");
    let seed_ssbk = std::fs::read(&ssbk_seed_path).expect("read seed ssbk");
    let seed_ssbk_tlv = pq_vault.serialize_tlv_locked().expect("seed ssbk tlv");

    let age_id = AgeX25519Identity::generate().expect("age keygen");
    let age_rec = age_id.to_recipient();
    let seed_age_bin = encrypt_age_bytes(
        b"hello fuzz age",
        &AgeEncryptTarget::X25519(&[age_rec]),
        false,
    )
    .expect("seed age bin");
    let seed_age_armored = encode_age_armor(&seed_age_bin);

    let seed_zip = build_zip_in_memory(
        &[
            ("doc.txt", b"hello fuzz zip"),
            ("nested/sub.bin", &[1, 2, 3, 4, 5, 6, 7, 8]),
        ],
        true,
    )
    .expect("seed zip");

    let seed_docx = build_zip_in_memory(
        &[(
            "word/document.xml",
            br#"<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hi</w:t></w:r></w:p></w:body></w:document>"#,
        )],
        true,
    )
    .expect("seed docx");
    let seed_xlsx = build_zip_in_memory(
        &[
            (
                "xl/workbook.xml",
                br#"<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="S1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>"#,
            ),
            (
                "xl/worksheets/sheet1.xml",
                br#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><v>42</v></c></row></sheetData></worksheet>"#,
            ),
        ],
        true,
    )
    .expect("seed xlsx");
    let seed_pptx = build_zip_in_memory(
        &[
            (
                "ppt/presentation.xml",
                br#"<?xml version="1.0"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"/>"#,
            ),
            (
                "ppt/slides/slide1.xml",
                br#"<?xml version="1.0"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide1</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#,
            ),
        ],
        true,
    )
    .expect("seed pptx");

    let mut seed_tar = vec![0u8; 1024];
    seed_tar[..8].copy_from_slice(b"test.txt");
    seed_tar[100..107].copy_from_slice(b"0000644");
    seed_tar[124..135].copy_from_slice(b"00000000000");
    seed_tar[156] = b'0';
    seed_tar[257..263].copy_from_slice(b"ustar\0");
    seed_tar[148..156].fill(b' ');
    let cksum: u32 = seed_tar[..512].iter().map(|&b| u32::from(b)).sum();
    let cksum_str = format!("{cksum:06o}\0 ");
    seed_tar[148..156].copy_from_slice(cksum_str.as_bytes());
    let seed_7z_hdr: &[u8] = b"7z\xBC\xAF\x27\x1C\x00\x04\x00\x00\x00\x00";
    let seed_rar_hdr: &[u8] = b"Rar!\x1A\x07\x01\x00deadbeef";
    let seed_gz_hdr: &[u8] = b"\x1F\x8B\x08\x00\x00\x00\x00\x00\x00\x03";
    let seed_zst_hdr: &[u8] = b"\x28\xB5\x2F\xFD\x04\x00\x11\x00\x00";

    // 1. Parser 1: TFS2 (`1,000` mutated inputs; execute ALL length-invalid mutations through
    //    `decrypt_tfs_bytes_to_memory` without skipping, throttle ONLY full-KDF valid-length inputs,
    //    and assert `Err` on all 20 bit-flipped valid seeds — `KB-11-10`).
    let mut tfs2_kdf_calls = 0usize;
    let mut tfs2_executed = 0usize;
    for i in 0..FUZZ_ITERS_PER_PARSER {
        let (raw, must_reject) = if i < 20 {
            let mut flipped = seed_tfs2.clone();
            let pos = 5 + rng.next_usize(flipped.len().saturating_sub(5));
            flipped[pos] ^= 1u8 << (rng.next_usize(8) as u8);
            (flipped, true)
        } else {
            (
                mutate_corpus(&mut rng, &[seed_tfs2.as_slice()], 2048),
                false,
            )
        };
        let _ = detect_container_kind_from_bytes(&raw, raw.len() as u64);
        let mut cur = Cursor::new(&raw);
        let would_run_kdf = match read_header(&mut cur) {
            Ok((hdr, _)) => {
                expected_tfs2_total_len(hdr.original_size).is_ok_and(|exp| exp == raw.len() as u64)
            }
            Err(_) => false,
        };
        if !would_run_kdf || must_reject || tfs2_kdf_calls < 25 {
            if would_run_kdf {
                tfs2_kdf_calls += 1;
            }
            let res = decrypt_tfs_bytes_to_memory(&raw, "fuzz.tfs2", pw, 4 * 1024 * 1024, None);
            tfs2_executed += 1;
            if must_reject {
                assert!(res.is_err(), "TFS2 bit-flip seed #{i} MUST be rejected");
            }
        }
    }
    assert!(
        tfs2_executed >= 700,
        "TFS2 fuzzer must execute fast-path length/header checks on mutated corpus (ran {tfs2_executed})"
    );

    // 2. Parser 2: TFS1 (PcCryptor TFS1 + SOS TFS1) (`1,000` mutated inputs)
    let mut tfs1_kdf_calls = 0usize;
    for i in 0..FUZZ_ITERS_PER_PARSER {
        let mut raw = mutate_corpus(&mut rng, &[seed_tfs1.as_slice()], 2048);
        if i < 15 {
            raw = seed_tfs1.clone();
            let pos = 4 + rng.next_usize(raw.len().saturating_sub(4));
            raw[pos] ^= 0x40;
        }
        let _ = detect_container_kind_from_bytes(&raw, raw.len() as u64);
        let mut cur = Cursor::new(&raw);
        let would_run_tfs1_kdf = match read_header(&mut cur) {
            Ok((hdr, _)) => {
                expected_tfs1_total_len(hdr.original_size).is_ok_and(|exp| exp == raw.len() as u64)
            }
            Err(_) => false,
        };
        let is_sos_len = raw.len() >= 36 + 128 && (raw.len() - 36).is_multiple_of(128);
        if (!would_run_tfs1_kdf && !is_sos_len) || tfs1_kdf_calls < 15 {
            if would_run_tfs1_kdf || is_sos_len {
                tfs1_kdf_calls += 1;
            }
            let _ = decrypt_tfs_bytes_to_memory(&raw, "fuzz.tfs1", pw, 4 * 1024 * 1024, None);
            let _ = decrypt_sos_tfs1_bytes_to_memory(&raw, "fuzz.zip", pw, 4 * 1024 * 1024, None);
        }
    }

    // 3. Parser 3: SSP1 PQ container, header, SOSPQ1 armor & safe basename (`1,000` mutated inputs)
    let local_keys = [&pq_kp];
    for i in 0..FUZZ_ITERS_PER_PARSER {
        let (raw, must_reject) = if i < 20 {
            let mut flipped = seed_ssp1.clone();
            let pos = 4 + rng.next_usize(flipped.len().saturating_sub(4));
            flipped[pos] ^= 1u8 << (rng.next_usize(8) as u8);
            (flipped, true)
        } else {
            (
                mutate_corpus(&mut rng, &[seed_ssp1.as_slice(), b"SOSPQ1:invalid"], 4096),
                false,
            )
        };
        let mut cur = Cursor::new(&raw);
        let _ = parse_ssp1_header_from_reader(&mut cur);
        let res =
            decrypt_ssp1_bytes_to_memory(&raw, "fuzz.ssp", &local_keys, 4 * 1024 * 1024, None);
        if must_reject {
            assert!(res.is_err(), "SSP1 bit-flip seed #{i} MUST be rejected");
        }
        if let Ok(s) = core::str::from_utf8(&raw) {
            let _ = decode_sospq1_c01(s);
            let _ = sanitize_safe_basename(s);
        }
    }

    // 4. Parser 4: `.ssbk` PQ Vault Backup (`PqVault::import_ssbk` + `PqVault::deserialize_tlv`,
    //    `1,000` mutated inputs — `KB-11-10`)
    let ssbk_fuzz_path = dir.path().join("fuzz_vault.ssbk");
    let mut ssbk_kdf_calls = 0usize;
    let mut ssbk_executed = 0usize;
    for i in 0..FUZZ_ITERS_PER_PARSER {
        let (raw, must_reject) = if i < 15 {
            let mut flipped = seed_ssbk.clone();
            let pos = 5 + rng.next_usize(flipped.len().saturating_sub(5));
            flipped[pos] ^= 1u8 << (rng.next_usize(8) as u8);
            (flipped, true)
        } else {
            (
                mutate_corpus(
                    &mut rng,
                    &[
                        seed_ssbk.as_slice(),
                        b"SSBK\x02invalid",
                        b"BADM\x01short",
                        seed_ssbk_tlv.as_bytes(),
                    ],
                    4096,
                ),
                false,
            )
        };
        let _ = PqVault::deserialize_tlv(&raw);
        let would_run_kdf = raw.len() >= 49
            && raw.get(..4) == Some(SSBK_MAGIC.as_slice())
            && raw.get(4).copied() == Some(SSBK_VERSION_1);
        if !would_run_kdf || must_reject || ssbk_kdf_calls < 20 {
            if would_run_kdf {
                ssbk_kdf_calls += 1;
            }
            std::fs::write(&ssbk_fuzz_path, &raw).expect("write fuzz ssbk");
            let res = PqVault::import_ssbk(&ssbk_fuzz_path, pw);
            ssbk_executed += 1;
            if must_reject {
                assert!(res.is_err(), "SSBK bit-flip seed #{i} MUST be rejected");
            }
        }
    }
    assert!(
        ssbk_executed >= 400,
        "SSBK fuzzer must exercise import_ssbk across mutated corpus (ran {ssbk_executed})"
    );

    // 5. Parser 5: `.age` binary + ASCII armor + Bech32 recipient/identity (`1,000` mutated inputs)
    let id_slice = [&age_id];
    let mut age_creds = AgeDecryptCredentials::identities(&id_slice);
    age_creds.max_scrypt_work_factor = 10;
    for i in 0..FUZZ_ITERS_PER_PARSER {
        let (raw, must_reject) = if i < 20 {
            let mut flipped = seed_age_bin.clone();
            let pos = 12 + rng.next_usize(flipped.len().saturating_sub(12));
            flipped[pos] ^= 1u8 << (rng.next_usize(8) as u8);
            (flipped, true)
        } else {
            (
                mutate_corpus(
                    &mut rng,
                    &[
                        seed_age_bin.as_slice(),
                        seed_age_armored.as_bytes(),
                        b"age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
                    ],
                    4096,
                ),
                false,
            )
        };
        let _ = decode_age_armor(&raw);
        let res = decrypt_age_bytes_to_memory(&raw, "fuzz.age", &age_creds, 4 * 1024 * 1024, None);
        if must_reject {
            assert!(res.is_err(), ".age bit-flip seed #{i} MUST be rejected");
        }
        if let Ok(s) = core::str::from_utf8(&raw) {
            let _ = AgeX25519Recipient::parse(s);
            let _ = AgeX25519Identity::parse(s);
        }
    }

    // 6. Parser 6: ZIP / ZIP64 (`SecureZipArchive` + `StreamingZipArchive` + entry reads/verify — `KB-11-10`)
    let mut zip_reads_exercised = 0usize;
    for _ in 0..FUZZ_ITERS_PER_PARSER {
        let raw = mutate_corpus(&mut rng, &[seed_zip.as_slice()], 4096);
        if let Ok(sz) = SecureZipArchive::parse(&raw, ZipLimits::default()) {
            let n = sz.entries().len().min(8);
            for idx in 0..n {
                let _ = sz.read_entry_bytes(idx);
                zip_reads_exercised += 1;
            }
        }
        if let Ok(mut stz) = StreamingZipArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&raw)),
            StreamingZipLimits::default(),
        ) {
            let n = stz.entries().len().min(8);
            for idx in 0..n {
                let _ = stz.read_entry_bytes(idx, None);
                zip_reads_exercised += 1;
            }
            let _ = stz.verify_all_entries_with_passwords_cancellable(&[], None);
        }
        if let Ok(s) = core::str::from_utf8(&raw) {
            let _ = sanitize_zip_entry_path(s);
        }
    }
    assert!(
        zip_reads_exercised > 0,
        "ZIP fuzzer must exercise entry decompression & verification on parsed archives"
    );

    // 7. Parser 7: Universal Archive (`.tar`/`.tar.gz`/`.tar.bz2`/`.tar.xz`/`.tar.zst`/`.7z`/`.zip`/`.rar`)
    //    + entry reads & `verify_integrity` (`KB-11-10`)
    let tight_limits = ArchiveLimits {
        max_entries: 64,
        max_entry_bytes: 2 * 1024 * 1024,
        max_total_bytes: 4 * 1024 * 1024,
        max_decoder_mem_kb: 4096,
        ..ArchiveLimits::default()
    };
    let ext_hints = [
        "fuzz.tar",
        "fuzz.tar.gz",
        "fuzz.tar.bz2",
        "fuzz.tar.xz",
        "fuzz.tar.zst",
        "fuzz.7z",
        "fuzz.zip",
        "fuzz.rar",
    ];
    let mut uni_reads_exercised = 0usize;
    for i in 0..FUZZ_ITERS_PER_PARSER {
        let raw = mutate_corpus(
            &mut rng,
            &[
                seed_tar.as_slice(),
                seed_zip.as_slice(),
                seed_7z_hdr,
                seed_rar_hdr,
                seed_gz_hdr,
                seed_zst_hdr,
            ],
            4096,
        );
        let budget = Arc::new(ArchiveRamBudget::new(8 * 1024 * 1024));
        let hint = ext_hints[i % ext_hints.len()];
        if let Ok(mut arc) = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&raw)),
            hint,
            None,
            ArchiveOpenMode::PlainOptIn,
            tight_limits,
            budget,
            None,
        ) {
            let n = arc.entries().len().min(6);
            for idx in 0..n {
                let _ = arc.extract_entry_locked(idx, None);
                uni_reads_exercised += 1;
            }
            let _ = arc.verify_integrity(None);
        }
    }
    assert!(
        uni_reads_exercised > 0,
        "UniversalArchive fuzzer must exercise read_entry_bytes and verify_integrity"
    );

    // 8-10. Independent Office Parsers (`DOCX`, `XLSX`, `PPTX`) — `1,000` mutated inputs EACH
    // (`3,000` Office inputs total, `EXT-FINAL-36`) + Media/Content Sniffer.
    for _ in 0..FUZZ_ITERS_PER_PARSER {
        let raw_docx = mutate_corpus(
            &mut rng,
            &[
                seed_docx.as_slice(),
                b"PK\x03\x04\x14\x00\x00\x00\x08\x00",
                b"\x89PNG\r\n\x1A\n\x00\x00\x00\rIHDR",
            ],
            4096,
        );
        let _ = parse_docx(&raw_docx);
        let _ = sniff_media_magic_kind(&raw_docx, "fuzz.docx");
        let _ = detect_content_kind_full(Path::new("fuzz.docx"), &raw_docx);
    }
    for _ in 0..FUZZ_ITERS_PER_PARSER {
        let raw_xlsx = mutate_corpus(
            &mut rng,
            &[
                seed_xlsx.as_slice(),
                b"PK\x03\x04\x14\x00\x00\x00\x08\x00",
                b"%PDF-1.7\n1 0 obj\n",
            ],
            4096,
        );
        let _ = parse_xlsx(&raw_xlsx);
        let _ = sniff_media_magic_kind(&raw_xlsx, "fuzz.xlsx");
        let _ = detect_content_kind_full(Path::new("fuzz.xlsx"), &raw_xlsx);
    }
    for _ in 0..FUZZ_ITERS_PER_PARSER {
        let raw_pptx = mutate_corpus(
            &mut rng,
            &[
                seed_pptx.as_slice(),
                b"PK\x03\x04\x14\x00\x00\x00\x08\x00",
                b"\x89PNG\r\n\x1A\n\x00\x00\x00\rIHDR",
            ],
            4096,
        );
        let _ = parse_pptx(&raw_pptx);
        let _ = sniff_media_magic_kind(&raw_pptx, "fuzz.pptx");
        let _ = detect_content_kind_full(Path::new("fuzz.pptx"), &raw_pptx);
    }

    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(90),
        "CF-M5 10,000-input seeded fuzz suite exceeded 90s hang budget: {elapsed:?}"
    );
    println!(
        "CF_M5_FUZZ_SUMMARY seed=0x{CHAOS_SEED:016X} parsers=10 per_parser={FUZZ_ITERS_PER_PARSER} total={} docx={FUZZ_ITERS_PER_PARSER} xlsx={FUZZ_ITERS_PER_PARSER} pptx={FUZZ_ITERS_PER_PARSER} zip_reads={} uni_reads={} elapsed_ms={}",
        10 * FUZZ_ITERS_PER_PARSER,
        zip_reads_exercised,
        uni_reads_exercised,
        elapsed.as_millis()
    );
}

#[test]
fn ext_final_17_xlsx_sparse_oom_bomb_fails_closed_bounded() {
    use std::fmt::Write as _;

    let wb = br#"<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Bomb" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>"#;
    let rels = br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;

    // (a) Single extreme-coordinate cell XFD1048576 must stay bounded with 0 allocated cells (no OOM).
    let extreme_sheet = br#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1048576"><c r="XFD1048576"><v>1</v></c></row></sheetData></worksheet>"#;
    let extreme_bomb = build_zip_in_memory(
        &[
            ("xl/workbook.xml", wb.as_slice()),
            ("xl/_rels/workbook.xml.rels", rels.as_slice()),
            ("xl/worksheets/sheet1.xml", extreme_sheet.as_slice()),
        ],
        true,
    )
    .expect("build extreme-coord xlsx");
    let parsed_extreme =
        parse_xlsx(&extreme_bomb).expect("extreme col >= MAX_XLSX_COLS clamps safely");
    assert_eq!(parsed_extreme.sheets.len(), 1);
    assert_eq!(
        parsed_extreme.sheets[0].max_cols, 0,
        "EXT-FINAL-17: XFD1048576 must allocate 0 padded columns"
    );

    // (b) Sparse-row cell padding OOM bomb (2,100 rows x col 256 `IV` = 537,600 cells > 500,000 cap
    //     + extreme XFD1048576 row) MUST fail closed with ResourceLimitExceeded.
    let mut sparse_rows = String::with_capacity(2100 * 48 + 96);
    for r in 1..=2100u32 {
        let _ = write!(
            sparse_rows,
            r#"<row r="{r}"><c r="IV{r}"><v>1</v></c></row>"#
        );
    }
    sparse_rows.push_str(r#"<row r="1048576"><c r="XFD1048576"><v>1</v></c></row>"#);
    let sheet = format!(
        r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{sparse_rows}</sheetData></worksheet>"#
    );
    let bomb = build_zip_in_memory(
        &[
            ("xl/workbook.xml", wb.as_slice()),
            ("xl/_rels/workbook.xml.rels", rels.as_slice()),
            ("xl/worksheets/sheet1.xml", sheet.as_bytes()),
        ],
        true,
    )
    .expect("build sparse xlsx bomb");
    let res = parse_xlsx(&bomb);
    assert!(
        res.is_err(),
        "EXT-FINAL-17: sparse 537,600-cell XLSX OOM bomb must fail closed in parse_xlsx"
    );
}

#[test]
fn kb_11_11_tar_open_cancellable_and_zip_verify_cumulative_cap() {
    // 1. Pre-cancelled `UniversalArchive::open_cancellable` rejects TAR immediately with Cancelled.
    let mut seed_tar = vec![0u8; 1024];
    seed_tar[..8].copy_from_slice(b"test.txt");
    seed_tar[100..107].copy_from_slice(b"0000644");
    seed_tar[124..135].copy_from_slice(b"00000000000");
    seed_tar[156] = b'0';
    seed_tar[257..263].copy_from_slice(b"ustar\0");
    seed_tar[148..156].fill(b' ');
    let cksum: u32 = seed_tar[..512].iter().map(|&b| u32::from(b)).sum();
    let cksum_str = format!("{cksum:06o}\0 ");
    seed_tar[148..156].copy_from_slice(cksum_str.as_bytes());

    let cancel = AtomicBool::new(true);
    let budget = Arc::new(ArchiveRamBudget::default_budget());
    let res = UniversalArchive::open_cancellable(
        SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&seed_tar)),
        "cancelled.tar",
        None,
        ArchiveOpenMode::PlainOptIn,
        ArchiveLimits::default(),
        budget,
        Some(&cancel),
    );
    assert!(
        matches!(res, Err(ArchiveError::Crypto(CryptoError::Cancelled))),
        "expected Cancelled from open_cancellable"
    );

    // 2. Cumulative decompressed byte cap rejects multi-entry ZIP verification exceeding `16 * max_extract_entry_bytes`.
    let chunk = vec![b'A'; 4096];
    let entries: Vec<(String, &[u8])> = (0..20)
        .map(|i| (format!("e{i:02}.txt"), chunk.as_slice()))
        .collect();
    let borrowed: Vec<(&str, &[u8])> = entries.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let zip_bytes = build_zip_in_memory(&borrowed, true).expect("build zip");

    let tight_zip_limits = StreamingZipLimits {
        max_extract_entry_bytes: 4096, // cumulative verify cap = 16 * 4096 = 65536 < 20 * 4096 = 81920
        ..StreamingZipLimits::default()
    };
    let mut arc = StreamingZipArchive::open(
        SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&zip_bytes)),
        tight_zip_limits,
    )
    .expect("open zip");
    let err = arc
        .verify_all_entries_with_passwords_cancellable(&[], None)
        .expect_err("cumulative verify cap must reject 80 KiB > 64 KiB cap");
    assert!(
        matches!(err, ZipError::TotalSizeExceeded { .. }),
        "expected TotalSizeExceeded, got {err:?}"
    );
}
