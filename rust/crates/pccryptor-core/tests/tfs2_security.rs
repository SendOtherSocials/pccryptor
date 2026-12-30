use std::fs::{self, OpenOptions};
use std::io::{self, Cursor, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use pccryptor_core::{
    decrypt_file_atomic, decrypt_file_atomic_with_legacy, decrypt_stream_auto,
    decrypt_stream_auto_with_legacy, derive_tfs1_key, derive_tfs2_keys, encrypt_file_atomic,
    encrypt_stream, encrypt_tfs1_stream_with_salt, encrypt_tfs2_stream_with_salt,
    expected_tfs2_total_len, CryptoError, FileFormat, LockedBytes, LockedSecret, Threefish1024,
    MAGIC_TFS1, TFS1_HEADER_LEN, TFS2_HEADER_LEN,
};

struct ChunkedReader<'a> {
    data: &'a [u8],
    pos: usize,
    max_chunk: usize,
}

impl<'a> Read for ChunkedReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let take = buf
            .len()
            .min(self.max_chunk)
            .min(self.data.len() - self.pos);
        buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
        self.pos += take;
        Ok(take)
    }
}

fn deterministic_bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(73).wrapping_add(41)) & 0xFF) as u8)
        .collect()
}

fn count_tmp_files(dir: &std::path::Path) -> usize {
    if !dir.exists() {
        return 0;
    }
    fs::read_dir(dir)
        .expect("read dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .count()
}

#[test]
fn tfs2_is_default_format_and_keys_are_domain_separated() {
    assert_eq!(FileFormat::default(), FileFormat::Tfs2);

    let salt = [0xA5u8; 32];
    let pwd = "DomainSep-Пароль-2026!".as_bytes();
    let tfs1 = derive_tfs1_key(pwd, &salt).expect("derive TFS1");
    let tfs2 = derive_tfs2_keys(pwd, &salt).expect("derive TFS2");

    assert_ne!(
        tfs1.as_slice(),
        tfs2.enc_key.as_slice(),
        "TFS2 enc_key must be domain-separated from TFS1 key"
    );
    assert_ne!(
        &tfs2.enc_key.as_slice()[..64],
        tfs2.mac_key.as_slice(),
        "TFS2 enc_key and mac_key must be independent"
    );
    assert_ne!(
        &tfs2.enc_key.as_slice()[64..128],
        tfs2.mac_key.as_slice(),
        "TFS2 enc_key tail and mac_key must be independent"
    );

    #[cfg(windows)]
    {
        assert!(
            tfs1.is_locked(),
            "Win32 VirtualLock expected on LockedSecret"
        );
        assert!(
            tfs2.enc_key.is_locked(),
            "Win32 VirtualLock expected on TFS2 enc_key"
        );
        assert!(
            tfs2.mac_key.is_locked(),
            "Win32 VirtualLock expected on TFS2 mac_key"
        );
        let cipher = Threefish1024::new(tfs2.enc_key.as_array());
        assert!(
            cipher.is_key_schedule_locked(),
            "Win32 VirtualLock expected on Threefish1024 key schedule"
        );
        let pwd_buf = LockedBytes::from_str_secret("secret");
        assert!(
            pwd_buf.is_locked(),
            "Win32 VirtualLock expected on LockedBytes"
        );
        let fixed = LockedSecret::<32>::from_array([0x42; 32]);
        assert!(fixed.is_locked());

        // Verify disjoint non-overlapping locked allocations across derived keys (`CRT-01` slab pool).
        let p_tfs1 = tfs1.as_slice().as_ptr() as usize;
        let p_enc = tfs2.enc_key.as_slice().as_ptr() as usize;
        let p_mac = tfs2.mac_key.as_slice().as_ptr() as usize;
        assert!(p_tfs1.abs_diff(p_enc) >= 128);
        assert!(p_enc.abs_diff(p_mac) >= 64);
        assert!(p_tfs1.abs_diff(p_mac) >= 64);
    }
}

#[test]
fn tfs2_roundtrip_all_boundary_sizes_and_short_reads() {
    let sizes = [0usize, 1, 127, 128, 129, 4096, 16_389];
    let password = "🔐Облачный-Бэкап-TFS2!".as_bytes();
    let salt = [0x3Cu8; 32];

    for &len in &sizes {
        let plain = deterministic_bytes(len);

        // Encrypt using a deliberately short-reading ChunkedReader (7 bytes/read) to prove AUD-04 fix.
        let mut chunked_in = ChunkedReader {
            data: &plain,
            pos: 0,
            max_chunk: 7,
        };
        let mut ct_chunked = Vec::new();
        encrypt_tfs2_stream_with_salt(
            &mut chunked_in,
            &mut ct_chunked,
            password,
            &salt,
            len as u64,
            None,
            |_, _| {},
        )
        .expect("encrypt chunked TFS2");

        // Compare with normal Cursor read — must be byte-for-byte identical.
        let mut ct_normal = Vec::new();
        encrypt_tfs2_stream_with_salt(
            &mut Cursor::new(&plain),
            &mut ct_normal,
            password,
            &salt,
            len as u64,
            None,
            |_, _| {},
        )
        .expect("encrypt normal TFS2");
        assert_eq!(ct_chunked, ct_normal, "short-read mismatch at len={len}");
        assert_eq!(
            ct_normal.len() as u64,
            expected_tfs2_total_len(len as u64).expect("total len"),
            "unexpected TFS2 output length at len={len}"
        );

        let mut decrypted = Vec::new();
        let summary = decrypt_stream_auto(
            &mut Cursor::new(&ct_normal),
            &mut decrypted,
            password,
            None,
            |_, _| {},
        )
        .expect("decrypt TFS2");
        assert_eq!(summary.format, FileFormat::Tfs2);
        assert_eq!(summary.original_size, len as u64);
        assert_eq!(decrypted, plain, "roundtrip payload mismatch at len={len}");
    }
}

#[test]
fn tfs2_negative_wrong_password_and_tampering_produce_zero_output() {
    let plain = deterministic_bytes(513);
    let good_pwd = b"Correct-Cloud-Password-2026";
    let bad_pwd = b"Wrong-Cloud-Password-2026";

    let mut enc = Vec::new();
    encrypt_stream(
        &mut Cursor::new(&plain),
        &mut enc,
        good_pwd,
        plain.len() as u64,
        FileFormat::Tfs2,
        None,
        |_, _| {},
    )
    .expect("encrypt TFS2");

    // 1. Wrong password -> AuthenticationFailed + 0 bytes written.
    let mut out = Vec::new();
    let err = decrypt_stream_auto(&mut Cursor::new(&enc), &mut out, bad_pwd, None, |_, _| {})
        .expect_err("wrong password must fail");
    assert!(
        matches!(err, CryptoError::AuthenticationFailed),
        "got {err:?}"
    );
    assert!(
        out.is_empty(),
        "must write 0 plaintext bytes on auth failure"
    );

    // 2. Flip bit in magic -> InvalidMagic.
    let mut bad_magic = enc.clone();
    bad_magic[0] ^= 0x01;
    let err = decrypt_stream_auto(
        &mut Cursor::new(&bad_magic),
        &mut out,
        good_pwd,
        None,
        |_, _| {},
    )
    .expect_err("bad magic must fail");
    assert!(
        matches!(err, CryptoError::InvalidMagic { .. }),
        "got {err:?}"
    );
    assert!(out.is_empty());

    // 3. Flip version byte -> UnsupportedVersion.
    let mut bad_ver = enc.clone();
    bad_ver[4] = 0x02;
    let err = decrypt_stream_auto(
        &mut Cursor::new(&bad_ver),
        &mut out,
        good_pwd,
        None,
        |_, _| {},
    )
    .expect_err("bad version must fail");
    assert!(
        matches!(err, CryptoError::UnsupportedVersion { version: 2, .. }),
        "got {err:?}"
    );
    assert!(out.is_empty());

    // 4. Flip 1 bit in salt (header) -> AuthenticationFailed.
    let mut bad_salt = enc.clone();
    bad_salt[10] ^= 0x80;
    let err = decrypt_stream_auto(
        &mut Cursor::new(&bad_salt),
        &mut out,
        good_pwd,
        None,
        |_, _| {},
    )
    .expect_err("tampered salt must fail MAC");
    assert!(
        matches!(err, CryptoError::AuthenticationFailed),
        "got {err:?}"
    );
    assert!(out.is_empty());

    // 5a. Flip 1 bit in original_size within the same block count (513 -> 515, still 5 blocks) -> AuthenticationFailed.
    let mut bad_size_same_blocks = enc.clone();
    bad_size_same_blocks[TFS2_HEADER_LEN - 1] ^= 0x02;
    let err = decrypt_stream_auto(
        &mut Cursor::new(&bad_size_same_blocks),
        &mut out,
        good_pwd,
        None,
        |_, _| {},
    )
    .expect_err("tampered original_size within same block count must fail MAC");
    assert!(
        matches!(err, CryptoError::AuthenticationFailed),
        "got {err:?}"
    );
    assert!(out.is_empty());

    // 5b. Flip 1 bit in original_size across block boundary (513 -> 512, 4 blocks) -> TrailingBytes.
    let mut bad_size_cross_block = enc.clone();
    bad_size_cross_block[TFS2_HEADER_LEN - 1] ^= 0x01;
    let err = decrypt_stream_auto(
        &mut Cursor::new(&bad_size_cross_block),
        &mut out,
        good_pwd,
        None,
        |_, _| {},
    )
    .expect_err("tampered original_size across block boundary must fail length check");
    assert!(
        matches!(err, CryptoError::TrailingBytes { .. }),
        "got {err:?}"
    );
    assert!(out.is_empty());

    // 6. Flip 1 bit in ciphertext (first byte, middle, last byte) -> AuthenticationFailed.
    let ct_start = TFS2_HEADER_LEN;
    let ct_end = enc.len() - 32;
    for &idx in &[ct_start, (ct_start + ct_end) / 2, ct_end - 1] {
        let mut tampered = enc.clone();
        tampered[idx] ^= 0x01;
        let err = decrypt_stream_auto(
            &mut Cursor::new(&tampered),
            &mut out,
            good_pwd,
            None,
            |_, _| {},
        )
        .expect_err("tampered ciphertext must fail MAC");
        assert!(
            matches!(err, CryptoError::AuthenticationFailed),
            "idx={idx}, got {err:?}"
        );
        assert!(
            out.is_empty(),
            "must write 0 bytes when ciphertext tampered at {idx}"
        );
    }

    // 7. Flip 1 bit in HMAC tag -> AuthenticationFailed.
    let mut bad_tag = enc.clone();
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 0x01;
    let err = decrypt_stream_auto(
        &mut Cursor::new(&bad_tag),
        &mut out,
        good_pwd,
        None,
        |_, _| {},
    )
    .expect_err("tampered tag must fail MAC");
    assert!(
        matches!(err, CryptoError::AuthenticationFailed),
        "got {err:?}"
    );
    assert!(out.is_empty());

    // 8. Truncated file (tag truncated by 1 byte, body truncated, header truncated) -> TruncatedFile.
    for cut in [1usize, 16, 128, enc.len() - 10] {
        let truncated = &enc[..enc.len() - cut];
        let err = decrypt_stream_auto(
            &mut Cursor::new(truncated),
            &mut out,
            good_pwd,
            None,
            |_, _| {},
        )
        .expect_err("truncated file must fail");
        assert!(
            matches!(err, CryptoError::TruncatedFile { .. }),
            "cut={cut}, got {err:?}"
        );
        assert!(out.is_empty());
    }

    // 9. Trailing byte appended -> TrailingBytes.
    let mut trailing = enc.clone();
    trailing.push(0x00);
    let err = decrypt_stream_auto(
        &mut Cursor::new(&trailing),
        &mut out,
        good_pwd,
        None,
        |_, _| {},
    )
    .expect_err("trailing byte must fail");
    assert!(
        matches!(err, CryptoError::TrailingBytes { .. }),
        "got {err:?}"
    );
    assert!(out.is_empty());

    // 10. Invalid UTF-8 password -> InvalidPasswordUtf8.
    let err = decrypt_stream_auto(
        &mut Cursor::new(&enc),
        &mut out,
        &[0xFF, 0xFE, 0xFD],
        None,
        |_, _| {},
    )
    .expect_err("invalid UTF-8 password must fail");
    assert!(
        matches!(err, CryptoError::InvalidPasswordUtf8),
        "got {err:?}"
    );
}

#[test]
fn tfs1_negative_cases_rejected_cleanly() {
    let plain = deterministic_bytes(257);
    let salt = [0x19u8; 32];
    let pwd = b"LegacyTfs1Password";

    let mut enc = Vec::new();
    encrypt_tfs1_stream_with_salt(
        &mut Cursor::new(&plain),
        &mut enc,
        pwd,
        &salt,
        plain.len() as u64,
        None,
        |_, _| {},
    )
    .expect("encrypt TFS1");

    // 0. CRT-03: Default decrypt_stream_auto fails closed on valid legacy TFS1; forged `.tfs2`
    //    extension carrying `TFS1` magic is ALWAYS rejected even with allow_legacy_tfs1 = true.
    let mut out = Vec::new();
    let err = decrypt_stream_auto(&mut Cursor::new(&enc), &mut out, pwd, None, |_, _| {})
        .expect_err("default decrypt_stream_auto must reject TFS1 without opt-in");
    assert!(matches!(
        err,
        CryptoError::LegacyFormatOptInRequired { format: "TFS1" }
    ));
    assert!(out.is_empty());

    let forged_dir = tempfile::tempdir().expect("tempdir");
    let forged_tfs2 = forged_dir.path().join("forged.tfs2");
    let forged_out = forged_dir.path().join("forged.out");
    fs::write(&forged_tfs2, &enc).expect("write forged tfs2");
    let forged_err = decrypt_file_atomic_with_legacy(
        &forged_tfs2,
        &forged_out,
        pwd,
        false,
        true,
        None,
        |_, _| {},
    )
    .expect_err("forged .tfs2 carrying TFS1 magic MUST fail even with allow_legacy_tfs1=true");
    assert!(matches!(forged_err, CryptoError::InvalidFormat { .. }));
    assert!(!forged_out.exists());

    // 1. Negative original_size in TFS1 header -> InvalidOriginalSize.
    let mut neg_size = [0u8; TFS1_HEADER_LEN];
    neg_size[..4].copy_from_slice(&MAGIC_TFS1);
    neg_size[4..36].copy_from_slice(&salt);
    neg_size[36..44].copy_from_slice(&(-1i64).to_be_bytes());
    let err = decrypt_stream_auto_with_legacy(
        &mut Cursor::new(&neg_size),
        &mut out,
        pwd,
        true,
        None,
        |_, _| {},
    )
    .expect_err("negative TFS1 originalSize must fail");
    assert!(matches!(err, CryptoError::InvalidOriginalSize { size: -1 }));
    assert!(out.is_empty());

    // 2. Truncated TFS1 header & ciphertext -> TruncatedFile.
    for cut in [1usize, 128, enc.len() - 10] {
        let truncated = &enc[..enc.len() - cut];
        let err = decrypt_stream_auto_with_legacy(
            &mut Cursor::new(truncated),
            &mut out,
            pwd,
            true,
            None,
            |_, _| {},
        )
        .expect_err("truncated TFS1 must fail");
        assert!(matches!(err, CryptoError::TruncatedFile { .. }));
        assert!(out.is_empty());
    }

    // 3. Trailing byte on TFS1 -> TrailingBytes.
    let mut trailing = enc.clone();
    trailing.push(0xAA);
    let err = decrypt_stream_auto_with_legacy(
        &mut Cursor::new(&trailing),
        &mut out,
        pwd,
        true,
        None,
        |_, _| {},
    )
    .expect_err("trailing byte on TFS1 must fail");
    assert!(matches!(err, CryptoError::TrailingBytes { .. }));
    assert!(out.is_empty());

    // 4. Invalid UTF-8 password -> InvalidPasswordUtf8.
    let err = decrypt_stream_auto_with_legacy(
        &mut Cursor::new(&enc),
        &mut out,
        &[0xC0, 0xAF],
        true,
        None,
        |_, _| {},
    )
    .expect_err("invalid UTF-8 password must fail on TFS1");
    assert!(matches!(err, CryptoError::InvalidPasswordUtf8));
    assert!(out.is_empty());

    // 5. Cancellation mid-TFS1 stream -> Cancelled.
    let cancel = AtomicBool::new(true);
    let err = decrypt_stream_auto_with_legacy(
        &mut Cursor::new(&enc),
        &mut out,
        pwd,
        true,
        Some(&cancel),
        |_, _| {},
    )
    .expect_err("cancelled TFS1 decrypt must fail");
    assert!(matches!(err, CryptoError::Cancelled));
    assert!(out.is_empty());
}

#[test]
fn atomic_file_operations_guards_no_dir_on_bad_mac_and_growth_detection() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let plain_path = dir.path().join("backup.bin");
    let enc_path = dir.path().join("backup.tfs2");
    let dec_path = dir.path().join("restored.bin");

    let payload = deterministic_bytes(2049);
    fs::write(&plain_path, &payload).expect("write plain");

    // 1. Guard: canonicalized in == out MUST fail with SameInputAndOutput (both overwrite=false & true).
    for overwrite in [false, true] {
        let err = encrypt_file_atomic(
            &plain_path,
            &plain_path,
            b"AtomicPwd#1",
            FileFormat::Tfs2,
            overwrite,
            None,
            |_, _| {},
        )
        .expect_err("in == out encrypt must fail");
        assert!(matches!(err, CryptoError::SameInputAndOutput));
        assert_eq!(fs::read(&plain_path).expect("read plain"), payload);
    }

    #[cfg(windows)]
    {
        // Case-insensitive alias on Windows NTFS must also be rejected as SameInputAndOutput.
        let alias_path = dir.path().join("BACKUP.BIN");
        let err = encrypt_file_atomic(
            &plain_path,
            &alias_path,
            b"AtomicPwd#1",
            FileFormat::Tfs2,
            true,
            None,
            |_, _| {},
        )
        .expect_err("Windows case-alias in == out must fail");
        assert!(matches!(err, CryptoError::SameInputAndOutput));
        assert_eq!(fs::read(&plain_path).expect("read plain intact"), payload);
    }

    // 2. Guard: non-regular input (directory) MUST fail with NotARegularFile.
    let err = encrypt_file_atomic(
        dir.path(),
        &enc_path,
        b"AtomicPwd#1",
        FileFormat::Tfs2,
        false,
        None,
        |_, _| {},
    )
    .expect_err("directory input must fail");
    assert!(matches!(err, CryptoError::NotARegularFile));
    assert!(!enc_path.exists());

    // 3. Encrypt atomically (default TFS2).
    encrypt_file_atomic(
        &plain_path,
        &enc_path,
        b"AtomicPwd#1",
        FileFormat::Tfs2,
        false,
        None,
        |_, _| {},
    )
    .expect("atomic encrypt");
    assert!(enc_path.is_file());
    assert_eq!(count_tmp_files(dir.path()), 0);

    // 4. Guard: in == out on decrypt MUST fail with SameInputAndOutput.
    let err = decrypt_file_atomic(&enc_path, &enc_path, b"AtomicPwd#1", true, None, |_, _| {})
        .expect_err("in == out decrypt must fail");
    assert!(matches!(err, CryptoError::SameInputAndOutput));

    // 5. KB-03: Wrong password with non-existent nested destination directory MUST NOT create the
    //    parent directory or any .tmp file (verify MAC BEFORE create_dir_all / .tmp).
    let uncreated_dir = dir.path().join("never_created_parent").join("nested");
    let nested_out = uncreated_dir.join("restored.bin");
    let err = decrypt_file_atomic(&enc_path, &nested_out, b"WrongPwd", false, None, |_, _| {})
        .expect_err("wrong password atomic decrypt must fail");
    assert!(matches!(err, CryptoError::AuthenticationFailed));
    assert!(
        !dir.path().join("never_created_parent").exists(),
        "destination parent dir MUST NOT be created when TFS2 MAC fails"
    );
    assert_eq!(count_tmp_files(dir.path()), 0);

    // 6. KB-03: Tampered TFS2 file & invalid TFS1 header MUST NOT create parent dir or .tmp.
    let bad_file = dir.path().join("corrupt.bin");
    fs::write(&bad_file, b"NOPE_NOT_TFS").expect("write bad");
    let err = decrypt_file_atomic(
        &bad_file,
        &nested_out,
        b"AtomicPwd#1",
        false,
        None,
        |_, _| {},
    )
    .expect_err("invalid magic must fail before touching destination");
    assert!(matches!(err, CryptoError::InvalidMagic { .. }));
    assert!(!dir.path().join("never_created_parent").exists());

    // 7. Cancelled atomic decrypt (pre-auth AND mid-decrypt) -> Cancelled, no dest file, no .tmp.
    let cancel = AtomicBool::new(true);
    let err = decrypt_file_atomic(
        &enc_path,
        &nested_out,
        b"AtomicPwd#1",
        false,
        Some(&cancel),
        |_, _| {},
    )
    .expect_err("pre-cancelled decrypt must fail");
    assert!(matches!(err, CryptoError::Cancelled));
    assert!(!dir.path().join("never_created_parent").exists());

    cancel.store(false, Ordering::Relaxed);
    let err = decrypt_file_atomic(
        &enc_path,
        &dec_path,
        b"AtomicPwd#1",
        false,
        Some(&cancel),
        |done, _| {
            if done >= 128 {
                cancel.store(true, Ordering::Relaxed);
            }
        },
    )
    .expect_err("mid-decrypt cancel must fail");
    assert!(matches!(err, CryptoError::Cancelled));
    assert!(!dec_path.exists());
    assert_eq!(count_tmp_files(dir.path()), 0);

    // 8. Valid atomic decrypt succeeds cleanly.
    cancel.store(false, Ordering::Relaxed);
    let summary = decrypt_file_atomic(
        &enc_path,
        &dec_path,
        b"AtomicPwd#1",
        false,
        Some(&cancel),
        |_, _| {},
    )
    .expect("valid atomic decrypt");
    assert_eq!(summary.format, FileFormat::Tfs2);
    assert_eq!(fs::read(&dec_path).expect("read restored"), payload);
    assert_eq!(count_tmp_files(dir.path()), 0);

    // 9. Overwrite guard (overwrite = false) preserves existing file intact; overwrite = true replaces cleanly.
    let sentinel = b"DO_NOT_OVERWRITE_ME";
    fs::write(&dec_path, sentinel).expect("write sentinel");
    let err = decrypt_file_atomic(&enc_path, &dec_path, b"AtomicPwd#1", false, None, |_, _| {})
        .expect_err("overwrite=false must reject existing destination");
    assert!(
        matches!(err, CryptoError::Io(ref io_e) if io_e.kind() == io::ErrorKind::AlreadyExists)
    );
    assert_eq!(fs::read(&dec_path).expect("read sentinel"), sentinel);
    assert_eq!(count_tmp_files(dir.path()), 0);

    let summary2 = decrypt_file_atomic(&enc_path, &dec_path, b"AtomicPwd#1", true, None, |_, _| {})
        .expect("overwrite=true must replace existing file cleanly");
    assert_eq!(summary2.format, FileFormat::Tfs2);
    assert_eq!(fs::read(&dec_path).expect("read overwritten"), payload);
    assert_eq!(count_tmp_files(dir.path()), 0);

    // 10. KB-03: Detect input file growth mid-encryption (append byte during on_progress) -> InputFileModified,
    //     zero destination file and zero .tmp files.
    let growing_in = dir.path().join("growing.bin");
    let growing_out = dir.path().join("growing.tfs2");
    fs::write(&growing_in, deterministic_bytes(512)).expect("write growing");
    let appended = AtomicBool::new(false);
    let err = encrypt_file_atomic(
        &growing_in,
        &growing_out,
        b"AtomicPwd#1",
        FileFormat::Tfs2,
        false,
        None,
        |done, _| {
            if done == 0 && !appended.swap(true, Ordering::Relaxed) {
                let mut f = OpenOptions::new()
                    .append(true)
                    .open(&growing_in)
                    .expect("open for append");
                f.write_all(b"EXTRA_BYTE").expect("append extra data");
                f.sync_all().expect("sync append");
            }
        },
    )
    .expect_err("input file growth during encryption must be rejected");
    assert!(matches!(
        err,
        CryptoError::InputFileModified {
            expected_bytes: 512
        }
    ));
    assert!(
        !growing_out.exists(),
        "output file must not exist when input grew mid-encryption"
    );
    assert_eq!(count_tmp_files(dir.path()), 0);
}
