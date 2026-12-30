//! Dedicated `BLK-14` (`CRYPTO-RED-TEAM-SWARM`) regression tests for `pccryptor-core`.
//!
//! Covers `CRT-01`, `CRT-03`, `CRT-06`, `CRT-13`, `CRT-14`, `CRT-16`, `CRT-17`, `CRT-22`,
//! `CRT-25`, `CRT-26`, `CRT-27`, `CRT-31`, and `CRT-32`.

use std::fs;
use std::io::Cursor;

use pccryptor_core::vault_ops::{audit_vault_path, VaultAuditCredentials};
use pccryptor_core::{
    build_zip_in_memory, decrypt_ssp1_text, encrypt_age_bytes, encrypt_bytes_to_tfs1_atomic,
    encrypt_bytes_to_tfs2_atomic, encrypt_file_atomic, encrypt_ssp1_text, generate_password,
    init_secure_memory, last_virtual_lock_os_error, sanitize_zip_entry_path,
    shred_file_best_effort, verify_committed_tfs_and_shred_with_hash, virtual_lock_failure_count,
    AgeEncryptTarget, AgeX25519Identity, AgeX25519Recipient, CryptoError, FileFormat,
    HpkeBaseContext, LockedBytes, LockedSecret, PasswordCharset, PasswordGenOptions, PasswordStyle,
    PqKeyPair, PqSuite, PqVault, SecureZipArchive, StreamingZipArchive, StreamingZipLimits,
    Threefish1024, VaultOwnKey, ZipError, ZipLimits, CONTENT_TYPE_TEXT, MIN_AGE_SCRYPT_WORK_FACTOR,
};
use tempfile::tempdir;

#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
#[used]
#[link_section = ".CRT$XLB"]
static PCCRYPTOR_TEST_TLS_THREAD_DACL_CALLBACK: unsafe extern "system" fn(
    *mut core::ffi::c_void,
    u32,
    *mut core::ffi::c_void,
) = pccryptor_core::pccryptor_tls_thread_dacl_callback;

#[test]
fn crt01_virtual_lock_working_set_and_128_concurrent_secrets() {
    let ws = init_secure_memory();
    let before_failures = virtual_lock_failure_count();

    let big_2mib = LockedBytes::new_zeroed(2 * 1024 * 1024);
    let mut keys: Vec<LockedSecret<64>> = Vec::with_capacity(128);
    for idx in 0u8..128 {
        keys.push(LockedSecret::<64>::from_array([idx.wrapping_add(1); 64]));
    }

    #[cfg(windows)]
    {
        assert!(ws.raised && ws.min_bytes >= 16 * 1024 * 1024);
        assert!(
            big_2mib.is_locked(),
            "2 MiB LockedBytes must hold VirtualLock (err={})",
            last_virtual_lock_os_error()
        );
        for (i, k) in keys.iter().enumerate() {
            assert!(k.is_locked(), "concurrent key #{i} must hold VirtualLock");
        }
        assert_eq!(virtual_lock_failure_count(), before_failures);
    }
    drop(keys);
    drop(big_2mib);
}

#[test]
fn crt03_forged_tfs2_carrying_tfs1_magic_is_corrupted_in_vault_audit() {
    let dir = tempdir().expect("tempdir");
    let pw = b"AuditForgedTfs2#2026";
    let real_tfs1 = dir.path().join("legit.tfs1");
    let forged_tfs2 = dir.path().join("forged.tfs2");

    encrypt_bytes_to_tfs1_atomic(b"legacy body", &real_tfs1, pw, false, None).expect("enc tfs1");
    fs::copy(&real_tfs1, &forged_tfs2).expect("copy as forged .tfs2");

    let locked_pw = [LockedBytes::from_slice(pw)];
    let creds = VaultAuditCredentials {
        passwords: &locked_pw,
        pq_vault: None,
        age_identities: &[],
        verify_inner_archives: false,
        skip_symlinks: false,
        allow_weak_zipcrypto: false,
        max_ram_bytes: 16 * 1024 * 1024,
    };
    let summary = audit_vault_path(dir.path(), &creds, None).expect("audit vault");
    assert_eq!(
        summary.corrupted_count, 1,
        "forged .tfs2 must count as corrupted"
    );
    assert!(
        summary.has_failures(),
        "audit must report failure on forged .tfs2"
    );
}

#[test]
fn crt06_sub_1mib_cumulative_zip_bomb_and_overlapping_lfh_rejected() {
    // 1. Sub-1 MiB multi-entry zip bomb: 200 entries of 12 KiB zeroes = 2.4 MiB uncompressed
    //    inside a tiny ~6 KiB compressed ZIP -> each entry is 12 KiB (< 1 MiB threshold),
    //    so cumulative ratio check MUST catch it!
    let zero_chunk = vec![0u8; 12 * 1024];
    let mut owned_names: Vec<String> = Vec::with_capacity(200);
    for i in 0..200 {
        owned_names.push(format!("sub/e_{i:03}.bin"));
    }
    let pairs: Vec<(&str, &[u8])> = owned_names
        .iter()
        .map(|n| (n.as_str(), zero_chunk.as_slice()))
        .collect();
    let bomb_zip = build_zip_in_memory(&pairs, true).expect("build sub-1mib bomb zip");
    assert!(
        bomb_zip.len() < 32 * 1024,
        "sanity: compressed bomb should be compact, got {} B",
        bomb_zip.len()
    );

    let err_stream = StreamingZipArchive::open(
        Cursor::new(bomb_zip.clone()),
        StreamingZipLimits {
            max_compression_ratio: 50,
            ..StreamingZipLimits::default()
        },
    )
    .err()
    .expect("StreamingZipArchive MUST reject sub-1MiB cumulative ratio bomb");
    assert!(
        matches!(err_stream, ZipError::CompressionRatioExceeded { .. }),
        "expected CompressionRatioExceeded, got {err_stream:?}"
    );

    let err_mem = SecureZipArchive::parse(
        &bomb_zip,
        ZipLimits {
            max_compression_ratio: 50,
            ..ZipLimits::default()
        },
    )
    .err()
    .expect("SecureZipArchive MUST reject sub-1MiB cumulative ratio bomb");
    assert!(
        matches!(err_mem, ZipError::CompressionRatioExceeded { .. }),
        "expected CompressionRatioExceeded, got {err_mem:?}"
    );

    // 2. Overlapping LFH / data-past-CD-offset rejection: tamper CD entry 0's local header
    //    offset so its payload span collides with entry 1's local header.
    let two_zip = build_zip_in_memory(&[("a.txt", b"AAAA1111"), ("b.txt", b"BBBB2222")], false)
        .expect("build two-entry zip");
    let mut overlap = two_zip.clone();
    // Locate first CD header signature `PK\x01\x02` and point entry 1's local header offset to 0
    // (same offset as entry 0) -> overlapping LFH spans MUST be rejected!
    let cd1_pos = overlap
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .expect("first CD");
    let cd2_rel = overlap[cd1_pos + 4..]
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .expect("second CD");
    let cd2_pos = cd1_pos + 4 + cd2_rel;
    overlap[cd2_pos + 42..cd2_pos + 46].copy_from_slice(&0u32.to_le_bytes());

    let err_overlap =
        StreamingZipArchive::open(Cursor::new(overlap), StreamingZipLimits::default())
            .err()
            .expect("overlapping LFH spans MUST be rejected");
    assert!(
        matches!(err_overlap, ZipError::CorruptedStructure),
        "expected CorruptedStructure on overlapping LFH, got {err_overlap:?}"
    );
}

#[test]
fn crt13_and_crt17_age_min_scrypt_floor_and_constant_time_bech32() {
    // CRT-13: work_factor < 16 rejected on encrypt.
    for bad_wf in [1u32, 10, 15] {
        let err = encrypt_age_bytes(
            b"floor test",
            &AgeEncryptTarget::Passphrase {
                passphrase: b"pw",
                work_factor: bad_wf,
            },
            false,
        )
        .expect_err("scrypt work_factor below floor must fail");
        assert!(matches!(err, CryptoError::InvalidFormat { .. }));
    }
    assert_eq!(MIN_AGE_SCRYPT_WORK_FACTOR, 16);

    // CRT-17 + CRT-13: constant-time Bech32 roundtrip + strict case rules.
    let id = AgeX25519Identity::generate().expect("generate id");
    let encoded_id = id.to_bech32_zeroizing();
    assert!(encoded_id.starts_with("AGE-SECRET-KEY-1"));
    let parsed_id = AgeX25519Identity::parse(&encoded_id).expect("parse valid uppercase id");
    assert_eq!(
        parsed_id.to_recipient().to_bech32(),
        id.to_recipient().to_bech32()
    );
    assert!(
        AgeX25519Identity::parse(&encoded_id.to_ascii_lowercase()).is_err(),
        "lowercase identity must be rejected"
    );

    let rec_str = id.to_recipient().to_bech32();
    assert!(rec_str.starts_with("age1"));
    assert!(AgeX25519Recipient::parse(&rec_str).is_ok());
    // Flip a checksum character -> must fail.
    let mut bad_rec = rec_str.clone();
    let last_ch = if bad_rec.ends_with('q') { 'p' } else { 'q' };
    bad_rec.pop();
    bad_rec.push(last_ch);
    assert!(AgeX25519Recipient::parse(&bad_rec).is_err());
}

#[test]
fn crt14_pkware_strong_encryption_bit_0040_rejected_not_misclassified_as_zipcrypto() {
    // Build a normal 1-entry ZIP and set BOTH bit 0 (0x0001 encrypted) and bit 6 (0x0040 strong
    // encryption) in both LFH and CD flags.
    let mut raw = build_zip_in_memory(&[("strong.txt", b"STRONG_ENC_TEST")], false).expect("zip");
    // LFH flags at offset 6..8
    let flags: u16 = 0x0001 | 0x0040;
    raw[6..8].copy_from_slice(&flags.to_le_bytes());
    // CD flags at cd_pos + 8..10
    let cd_pos = raw
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .expect("cd pos");
    raw[cd_pos + 8..cd_pos + 10].copy_from_slice(&flags.to_le_bytes());

    let res = StreamingZipArchive::open(
        Cursor::new(raw),
        StreamingZipLimits {
            allow_weak_zipcrypto: true,
            ..StreamingZipLimits::default()
        },
    );
    assert!(
        matches!(res, Err(ZipError::EncryptedEntryUnsupported { .. })),
        "bit 0x0040 MUST be rejected as EncryptedEntryUnsupported, got {:?}",
        res.err()
    );
}

#[test]
fn crt16_decrypted_ssp1_text_debug_is_redacted() {
    let kp = PqKeyPair::generate(PqSuite::PqA).expect("keygen");
    let card = kp.public_card().clone();
    let mut vault = PqVault::default();
    vault.own_keys.push(VaultOwnKey {
        alias: String::from("RedTeamSelf"),
        created_at_epoch_ms: 1_798_122_620_000,
        keypair: kp,
    });

    let canary = "TOP_SECRET_SSP1_CANARY_991188";
    let armored =
        encrypt_ssp1_text(&card, canary, CONTENT_TYPE_TEXT, true, 0).expect("encrypt ssp1 text");
    let key_refs = vault.own_keypairs();
    let dec = decrypt_ssp1_text(&armored, &key_refs).expect("decrypt ssp1 text");
    let dbg_str = format!("{dec:?}");
    assert!(
        !dbg_str.contains(canary),
        "CRT-16: Debug output leaked plaintext canary: {dbg_str}"
    );
    assert!(
        dbg_str.contains("[REDACTED]"),
        "CRT-16: Debug output must explicitly redact fields: {dbg_str}"
    );
}

#[cfg(windows)]
#[test]
fn crt22_ntfs_ads_and_long_filename_shred_removes_all_streams_cleanly() {
    let dir = tempdir().expect("tempdir");
    // Filename > 32 chars exercises full-length MFT rename (CRT-22).
    let target = dir
        .path()
        .join("very_long_sensitive_backup_document_2026_confidential.txt");
    fs::write(&target, b"SENSITIVE_PRIMARY_DATA_2026").expect("write primary");

    // Attach an NTFS Alternate Data Stream (`:Zone.Identifier`) carrying sensitive metadata.
    let ads_path = format!("{}:Zone.Identifier", target.display());
    fs::write(
        &ads_path,
        b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://secret.example/\r\n",
    )
    .expect("write NTFS ADS");
    assert!(fs::read(&ads_path).is_ok(), "ADS must exist prior to shred");

    shred_file_best_effort(&target).expect("shred file + NTFS ADS");
    assert!(!target.exists(), "primary file must be deleted after shred");
    assert!(
        fs::read(&ads_path).is_err(),
        "NTFS ADS must be gone after shred"
    );
    // Directory must be completely empty (0 leftover MFT renamed files).
    assert_eq!(fs::read_dir(dir.path()).expect("read_dir").count(), 0);
}

#[test]
fn crt25_password_gen_uniform_rejection_sampling_all_classes() {
    let opts = PasswordGenOptions {
        length: 24,
        style: PasswordStyle::Random,
        charset: PasswordCharset::all(),
    };
    let pw = generate_password(&opts).expect("generate password");
    let s = pw.as_str();
    assert_eq!(s.len(), 24);
    assert!(s.chars().any(|c| c.is_ascii_uppercase()));
    assert!(s.chars().any(|c| c.is_ascii_lowercase()));
    assert!(s.chars().any(|c| c.is_ascii_digit()));
    assert!(pw.entropy_bits() >= 100);
}

#[test]
fn crt26_hpke_monotonic_seq_and_threefish_counter_overflow() {
    let shared_secret = [0x33u8; 32];
    let mut hpke = HpkeBaseContext::setup_with_ids(0x0041, 0x0001, 0x0002, &shared_secret, b"info")
        .expect("setup hpke");
    let ct0 = hpke.seal(b"aad0", b"msg0").expect("seal 0");
    let ct1 = hpke.seal(b"aad1", b"msg1").expect("seal 1");
    assert_ne!(ct0, ct1);
    assert_eq!(
        hpke.open(0, b"aad0", &ct0).expect("open 0").as_slice(),
        b"msg0"
    );
    assert_eq!(
        hpke.open(1, b"aad1", &ct1).expect("open 1").as_slice(),
        b"msg1"
    );

    // Threefish block counter overflow check (`start_block = u64::MAX`, 2 blocks -> SizeOverflow).
    let key = [0x11u8; 128];
    let cipher = Threefish1024::new(&key);
    let mut two_blocks = [0u8; 256];
    let err = cipher
        .encrypt_blocks_in_place(&mut two_blocks, u64::MAX)
        .expect_err("block counter overflow must return SizeOverflow");
    assert!(matches!(err, CryptoError::SizeOverflow));
}

#[test]
fn crt27_tfs1_shred_rejects_ciphertext_sha256_mismatch_and_preserves_source() {
    let dir = tempdir().expect("tempdir");
    let src = dir.path().join("source.bin");
    let dst = dir.path().join("dest.tfs1");
    let pw = b"Crt27ShredPw#2026";
    fs::write(&src, b"SOURCE_MUST_SURVIVE_HASH_MISMATCH").expect("write src");

    encrypt_file_atomic(&src, &dst, pw, FileFormat::Tfs1, false, None, |_, _| {})
        .expect("encrypt tfs1");

    // Pass a deliberately wrong expected ciphertext SHA-256 -> MUST fail & preserve `src` intact!
    let wrong_hash = [0xFFu8; 32];
    let err = verify_committed_tfs_and_shred_with_hash(
        &src,
        &dst,
        pw,
        FileFormat::Tfs1,
        33,
        Some(&wrong_hash),
        None,
    )
    .expect_err("mismatched ciphertext SHA-256 must abort shred");
    assert!(matches!(err, CryptoError::AuthenticationFailed));
    assert_eq!(
        fs::read(&src).expect("source must remain intact"),
        b"SOURCE_MUST_SURVIVE_HASH_MISMATCH"
    );
}

#[test]
fn crt31_and_crt32_reserved_names_ads_and_audit_ram_cap() {
    // CRT-31: Reject `:` ADS and newly added Windows device names + trailing space before ext.
    for bad in [
        "file.txt:Zone.Identifier",
        "CON .txt",
        "CONIN$.txt",
        "CONOUT$.log",
        "CLOCK$.dat",
    ] {
        assert!(
            sanitize_zip_entry_path(bad).is_err(),
            "CRT-31: unsafe entry `{bad}` must be rejected"
        );
    }

    // CRT-32: `VaultAuditCredentials::max_ram_bytes` is actively wired into archive budget & limits.
    let dir = tempdir().expect("tempdir");
    let vault = dir.path().join("tiny_cap.zip.tfs2");
    let big_entry = vec![b'X'; 64 * 1024];
    // Use Deflate compression so `StreamingZipArchive` decompression-cap enforcement (`max_ram_bytes`)
    // applies cleanly without clashing with `EXT-FINAL-26` (1:1 Store streaming exemption).
    let raw_zip = build_zip_in_memory(&[("big.bin", big_entry.as_slice())], true).expect("zip");
    encrypt_bytes_to_tfs2_atomic(&raw_zip, &vault, b"pw", false, None).expect("enc zip tfs2");

    let tight_pw = [LockedBytes::from_slice(b"pw")];
    let tight_creds = VaultAuditCredentials {
        passwords: &tight_pw,
        pq_vault: None,
        age_identities: &[],
        verify_inner_archives: true,
        skip_symlinks: false,
        allow_weak_zipcrypto: false,
        max_ram_bytes: 1024, // Smaller than 64 KiB Deflate entry (cap = 16 KiB)!
    };
    let report = audit_vault_path(&vault, &tight_creds, None).expect("audit tight");
    assert_eq!(
        report.corrupted_count, 1,
        "CRT-32: max_ram_bytes cap must be honored during archive audit"
    );

    // Same vault MUST pass cleanly once `max_ram_bytes` is sufficient.
    let generous_creds = VaultAuditCredentials {
        max_ram_bytes: 1024 * 1024,
        ..tight_creds
    };
    let ok_report = audit_vault_path(&vault, &generous_creds, None).expect("audit generous");
    assert_eq!(ok_report.ok_count, 1);
    assert_eq!(ok_report.corrupted_count, 0);
}

#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
#[test]
fn crt5_01_protected_process_dacl_denies_same_user_vm_read_and_write_dac() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::{Command, Stdio};

    use pccryptor_core::{
        harden_process_startup, last_process_dacl_os_error, last_thread_dacl_os_error,
        process_dacl_hardened, process_dacl_hardening_failed, thread_dacl_failure_count,
    };
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::System::Threading::{GetCurrentThreadId, OpenProcess, OpenThread};

    if std::env::var_os("PCCRYPTOR_CRT5_01_TEST_CHILD_ONLY").is_some() {
        let report = harden_process_startup(true);
        assert!(
            report.process_dacl_hardened(),
            "CRT5-01 child failed to install protected process DACL (err={})",
            last_process_dacl_os_error()
        );
        assert!(
            report.thread_dacl_hardened(),
            "CRT5-01 child failed to install protected thread DACL (err={})",
            last_thread_dacl_os_error()
        );
        assert!(process_dacl_hardened());
        assert!(!process_dacl_hardening_failed());
        assert_eq!(last_process_dacl_os_error(), 0);
        assert_eq!(thread_dacl_failure_count(), 0);
        assert_eq!(last_thread_dacl_os_error(), 0);
        // SAFETY: Pure query of calling thread ID.
        let tid = unsafe { GetCurrentThreadId() };
        println!("PCCRYPTOR_CRT5_01_DACL_READY {tid}");
        let _ = std::io::stdout().flush();
        let mut buf = [0u8; 1];
        let _ = std::io::stdin().read(&mut buf);
        return;
    }

    let exe = std::env::current_exe().expect("current_exe");
    let mut child = Command::new(exe)
        .arg("--exact")
        .arg("crt5_01_protected_process_dacl_denies_same_user_vm_read_and_write_dac")
        .arg("--nocapture")
        .env("PCCRYPTOR_CRT5_01_TEST_CHILD_ONLY", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn CRT5-01 DACL child");

    let child_pid = child.id();
    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout);
    let mut child_tid: Option<u32> = None;
    let mut line = String::new();
    while reader.read_line(&mut line).expect("read child line") > 0 {
        if let Some(rest) = line.trim().strip_prefix("PCCRYPTOR_CRT5_01_DACL_READY ") {
            child_tid = rest.trim().parse::<u32>().ok();
            break;
        }
        line.clear();
    }
    let child_tid = child_tid.expect("CRT5-01 child exited before signaling DACL_READY <tid>");

    let denied_masks: &[(&str, u32)] = &[
        ("PROCESS_VM_READ", 0x0010),
        ("PROCESS_VM_WRITE", 0x0020),
        ("PROCESS_VM_OPERATION", 0x0008),
        ("PROCESS_DUP_HANDLE", 0x0040),
        ("PROCESS_CREATE_THREAD", 0x0002),
        ("PROCESS_CREATE_PROCESS", 0x0080),
        ("PROCESS_SET_INFORMATION", 0x0200),
        ("PROCESS_SUSPEND_RESUME", 0x0800),
        ("PROCESS_QUERY_INFORMATION", 0x0400),
        ("READ_CONTROL", 0x0002_0000),
        ("WRITE_DAC", 0x0004_0000),
        ("WRITE_OWNER", 0x0008_0000),
    ];
    for &(name, mask) in denied_masks {
        // SAFETY: Queries kernel access check against live child PID owned by this test.
        let handle = unsafe { OpenProcess(mask, 0, child_pid) };
        if !handle.is_null() {
            // SAFETY: Close unexpected handle cleanly before failing.
            unsafe {
                let _ = CloseHandle(handle);
            }
            panic!("CRT5-01 violation: OpenProcess({name} = 0x{mask:08X}) unexpectedly succeeded");
        }
        // SAFETY: Reads last error immediately after failed `OpenProcess`.
        let err = unsafe { GetLastError() };
        assert_eq!(
            err, ERROR_ACCESS_DENIED,
            "CRT5-01: OpenProcess({name} = 0x{mask:08X}) expected ERROR_ACCESS_DENIED (5), got {err}"
        );
    }

    let allowed_masks: &[(&str, u32)] = &[
        ("SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION", 0x0010_1000),
        ("PROCESS_TERMINATE", 0x0001),
    ];
    for &(name, mask) in allowed_masks {
        // SAFETY: Queries allowed minimal monitoring/termination rights on child PID.
        let handle = unsafe { OpenProcess(mask, 0, child_pid) };
        assert!(
            !handle.is_null(),
            "CRT5-01: OpenProcess({name} = 0x{mask:08X}) must remain allowed (err={})",
            // SAFETY: Reads thread-local error code on failure.
            unsafe { GetLastError() }
        );
        // SAFETY: `handle` is non-null from `OpenProcess`.
        unsafe {
            let _ = CloseHandle(handle);
        }
    }

    // Also prove Protected Thread DACL blocks same-user OpenThread register/APC/suspend/DACL access.
    let denied_thread_masks: &[(&str, u32)] = &[
        ("THREAD_TERMINATE", 0x0001),
        ("THREAD_SUSPEND_RESUME", 0x0002),
        ("THREAD_GET_CONTEXT", 0x0008),
        ("THREAD_SET_CONTEXT", 0x0010),
        ("THREAD_SET_INFORMATION", 0x0020),
        ("THREAD_QUERY_INFORMATION", 0x0040),
        ("THREAD_SET_THREAD_TOKEN", 0x0080),
        ("THREAD_IMPERSONATE", 0x0100),
        ("THREAD_DIRECT_IMPERSONATION", 0x0200),
        ("READ_CONTROL", 0x0002_0000),
        ("WRITE_DAC", 0x0004_0000),
        ("WRITE_OWNER", 0x0008_0000),
    ];
    for &(name, mask) in denied_thread_masks {
        // SAFETY: Queries kernel access check against live child main TID owned by this test.
        let handle = unsafe { OpenThread(mask, 0, child_tid) };
        if !handle.is_null() {
            // SAFETY: Close unexpected handle cleanly before failing.
            unsafe {
                let _ = CloseHandle(handle);
            }
            panic!("CRT5-01 violation: OpenThread({name} = 0x{mask:08X}) unexpectedly succeeded");
        }
        // SAFETY: Reads last error immediately after failed `OpenThread`.
        let err = unsafe { GetLastError() };
        assert_eq!(
            err, ERROR_ACCESS_DENIED,
            "CRT5-01: OpenThread({name} = 0x{mask:08X}) expected ERROR_ACCESS_DENIED (5), got {err}"
        );
    }

    // SAFETY: Queries allowed minimal monitoring/wait right on child main TID.
    let allowed_th = unsafe { OpenThread(0x0010_0800, 0, child_tid) };
    assert!(
        !allowed_th.is_null(),
        "CRT5-01: OpenThread(SYNCHRONIZE|THREAD_QUERY_LIMITED_INFORMATION) must remain allowed (err={})",
        // SAFETY: Reads thread-local error code on failure.
        unsafe { GetLastError() }
    );
    // SAFETY: `allowed_th` is non-null from `OpenThread`.
    unsafe {
        let _ = CloseHandle(allowed_th);
    }

    drop(child.stdin.take());
    let status = child.wait().expect("wait CRT5-01 child");
    assert!(
        status.success(),
        "CRT5-01 child exited with non-zero status: {status}"
    );
}

#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
#[test]
fn crt5_01_rayon_global_and_custom_pool_workers_enforce_protected_thread_dacl() {
    use std::collections::BTreeSet;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::{Command, Stdio};
    use std::sync::Mutex;

    use pccryptor_core::{
        derive_tfs2_keys, harden_process_startup, last_process_dacl_os_error,
        last_thread_dacl_os_error, process_path, thread_dacl_failure_count, BatchOptions,
        OperationMode,
    };
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::System::Threading::{GetCurrentThreadId, OpenThread};

    fn assert_tid_hardened(tid: u32, label: &str) {
        let denied_thread_masks: &[(&str, u32)] = &[
            ("THREAD_TERMINATE", 0x0001),
            ("THREAD_SUSPEND_RESUME", 0x0002),
            ("THREAD_GET_CONTEXT", 0x0008),
            ("THREAD_SET_CONTEXT", 0x0010),
            ("THREAD_SET_INFORMATION", 0x0020),
            ("THREAD_QUERY_INFORMATION", 0x0040),
            ("THREAD_SET_THREAD_TOKEN", 0x0080),
            ("THREAD_IMPERSONATE", 0x0100),
            ("THREAD_DIRECT_IMPERSONATION", 0x0200),
            ("READ_CONTROL", 0x0002_0000),
            ("WRITE_DAC", 0x0004_0000),
            ("WRITE_OWNER", 0x0008_0000),
        ];
        for &(name, mask) in denied_thread_masks {
            // SAFETY: Queries kernel access check against live child rayon worker TID.
            let handle = unsafe { OpenThread(mask, 0, tid) };
            if !handle.is_null() {
                // SAFETY: Close unexpected handle cleanly before failing.
                unsafe {
                    let _ = CloseHandle(handle);
                }
                panic!(
                    "KB-14E-01 violation ({label}, tid={tid}): OpenThread({name}=0x{mask:08X}) unexpectedly succeeded"
                );
            }
            // SAFETY: Reads thread-local error code immediately after failed `OpenThread`.
            let err = unsafe { GetLastError() };
            assert_eq!(
                err, ERROR_ACCESS_DENIED,
                "KB-14E-01 ({label}, tid={tid}): OpenThread({name}=0x{mask:08X}) expected ERROR_ACCESS_DENIED (5), got {err}"
            );
        }

        // SAFETY: Queries allowed minimal monitoring/wait right on child rayon worker TID.
        let allowed_th = unsafe { OpenThread(0x0010_0800, 0, tid) };
        assert!(
            !allowed_th.is_null(),
            "KB-14E-01 ({label}, tid={tid}): OpenThread(SYNCHRONIZE|THREAD_QUERY_LIMITED_INFORMATION) must remain allowed (err={})",
            // SAFETY: Reads thread-local error code on failure.
            unsafe { GetLastError() }
        );
        // SAFETY: `allowed_th` is non-null from `OpenThread`.
        unsafe {
            let _ = CloseHandle(allowed_th);
        }
    }

    if std::env::var_os("PCCRYPTOR_CRT5_01_RAYON_CHILD_ONLY").is_some() {
        let report = harden_process_startup(true);
        assert!(
            report.process_dacl_hardened(),
            "KB-14E-01 child process DACL failed (err={})",
            last_process_dacl_os_error()
        );
        assert!(
            report.thread_dacl_hardened(),
            "KB-14E-01 child main thread DACL failed (err={})",
            last_thread_dacl_os_error()
        );

        // 1. Trigger real global rayon pool via production `kdf.rs` & `threefish.rs` paths.
        let keys =
            derive_tfs2_keys(b"KB14E_RAYON_GLOBAL_PW", &[0x5Au8; 32]).expect("derive_tfs2_keys");
        let cipher = Threefish1024::new(keys.enc_key.as_array());
        let mut stripe_buf = vec![0x33u8; 128 * 1024];
        cipher
            .encrypt_blocks_in_place(&mut stripe_buf, 0)
            .expect("encrypt_blocks_in_place");

        // SAFETY: Pure query of calling thread ID.
        let main_tid = unsafe { GetCurrentThreadId() };
        let global_tids: BTreeSet<u32> = rayon::broadcast(|_| {
            // SAFETY: Pure query of calling rayon worker thread ID.
            unsafe { GetCurrentThreadId() }
        })
        .into_iter()
        .filter(|&tid| tid != main_tid)
        .collect();
        assert!(
            !global_tids.is_empty(),
            "KB-14E-01 child expected >=1 global rayon worker thread"
        );
        let joined = global_tids
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        println!("PCCRYPTOR_RAYON_GLOBAL_TIDS {joined}");
        let _ = std::io::stdout().flush();

        let mut ack = [0u8; 1];
        std::io::stdin()
            .read_exact(&mut ack)
            .expect("read global ack");

        // 2. Trigger real custom `engine.rs` ThreadPoolBuilder (`threads: Some(2)`) and pause each
        //    distinct custom worker TID via `on_progress` so parent probes live custom threads.
        let dir = tempdir().expect("tempdir");
        let in_dir = dir.path().join("in");
        let out_dir = dir.path().join("out");
        fs::create_dir_all(&in_dir).expect("create in_dir");
        fs::write(in_dir.join("a.bin"), vec![0x11u8; 256]).expect("write a.bin");
        fs::write(in_dir.join("b.bin"), vec![0x22u8; 256]).expect("write b.bin");

        let probed_custom: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());
        let io_gate: Mutex<()> = Mutex::new(());
        let pw = LockedBytes::from_slice(b"KB14E_RAYON_CUSTOM_PW");
        let opts = BatchOptions {
            mode: OperationMode::Encrypt,
            format: FileFormat::Tfs2,
            overwrite: true,
            threads: Some(2),
            ..BatchOptions::encrypt_default()
        };
        let summary = process_path(&in_dir, &out_dir, &pw, &opts, None, |_| {
            if rayon::current_thread_index().is_some() {
                // SAFETY: Pure query of calling custom rayon worker thread ID.
                let tid = unsafe { GetCurrentThreadId() };
                let is_new = probed_custom
                    .lock()
                    .expect("lock probed_custom")
                    .insert(tid);
                if is_new {
                    let _guard = io_gate.lock().expect("lock io_gate");
                    println!("PCCRYPTOR_RAYON_CUSTOM_TID {tid}");
                    let _ = std::io::stdout().flush();
                    let mut b = [0u8; 1];
                    std::io::stdin()
                        .read_exact(&mut b)
                        .expect("read custom ack");
                }
            }
        })
        .expect("process_path custom pool");
        assert_eq!(summary.files_processed, 2);
        assert_eq!(thread_dacl_failure_count(), 0);
        assert_eq!(last_thread_dacl_os_error(), 0);
        println!("PCCRYPTOR_RAYON_DONE");
        let _ = std::io::stdout().flush();
        return;
    }

    let exe = std::env::current_exe().expect("current_exe");
    let mut child = Command::new(exe)
        .arg("--exact")
        .arg("crt5_01_rayon_global_and_custom_pool_workers_enforce_protected_thread_dacl")
        .arg("--nocapture")
        .env("PCCRYPTOR_CRT5_01_RAYON_CHILD_ONLY", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn KB-14E-01 rayon child");

    let mut child_stdin = child.stdin.take().expect("child stdin");
    let child_stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(child_stdout);
    let mut line = String::new();
    let mut global_probed = 0usize;
    let mut custom_probed = 0usize;
    let mut saw_done = false;

    while reader.read_line(&mut line).expect("read child line") > 0 {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("PCCRYPTOR_RAYON_GLOBAL_TIDS ") {
            for tok in rest.split(',').filter(|s| !s.is_empty()) {
                let tid = tok.parse::<u32>().expect("parse global rayon tid");
                assert_tid_hardened(tid, "global rayon worker");
                global_probed += 1;
            }
            child_stdin.write_all(b"G").expect("ack global");
            child_stdin.flush().expect("flush global ack");
        } else if let Some(rest) = trimmed.strip_prefix("PCCRYPTOR_RAYON_CUSTOM_TID ") {
            let tid = rest.parse::<u32>().expect("parse custom rayon tid");
            assert_tid_hardened(tid, "custom engine rayon worker");
            custom_probed += 1;
            child_stdin.write_all(b"C").expect("ack custom");
            child_stdin.flush().expect("flush custom ack");
        } else if trimmed == "PCCRYPTOR_RAYON_DONE" {
            saw_done = true;
            break;
        }
        line.clear();
    }

    drop(child_stdin);
    let output = child.wait_with_output().expect("wait KB-14E-01 child");
    assert!(
        output.status.success(),
        "KB-14E-01 child failed: status={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        saw_done,
        "KB-14E-01 child exited before PCCRYPTOR_RAYON_DONE"
    );
    assert!(
        global_probed >= 1,
        "expected >=1 global rayon worker TID probed, got {global_probed}"
    );
    assert!(
        custom_probed >= 1,
        "expected >=1 custom engine rayon worker TID probed, got {custom_probed}"
    );
}

#[test]
fn crt6_l07_rejects_unicode_superscript_dos_device_stems() {
    for bad in [
        "COM\u{00B9}",
        "COM\u{00B2}",
        "COM\u{00B3}",
        "LPT\u{00B9}",
        "LPT\u{00B2}",
        "LPT\u{00B3}",
        "com\u{00B9}.txt",
        "Com\u{00B2}.log",
        "lpt\u{00B3}.dat",
        "nested/Lpt\u{00B2}.bin",
        "COM\u{00B9} .txt",
    ] {
        assert!(
            sanitize_zip_entry_path(bad).is_err(),
            "CRT6-L07: Unicode superscript DOS device stem `{bad}` must be rejected"
        );
    }
    // Control: non-reserved COM10 or ordinary names with superscript suffix must remain valid.
    assert!(sanitize_zip_entry_path("COM10.txt").is_ok());
    assert!(sanitize_zip_entry_path("notes\u{00B9}.txt").is_ok());
}

#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
#[test]
fn crt6_h1_pe_tls_callback_hardens_100_percent_all_tids_including_os_threadpool() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::time::Duration;

    use pccryptor_core::{
        harden_process_startup, last_process_dacl_os_error, last_thread_dacl_os_error,
        thread_dacl_failure_count,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentThreadId, OpenThread, QueueUserWorkItem, WT_EXECUTEDEFAULT,
    };

    static OS_POOL_TID: AtomicU32 = AtomicU32::new(0);
    static OS_POOL_RELEASE: AtomicBool = AtomicBool::new(false);

    unsafe extern "system" fn os_pool_worker(_ctx: *mut core::ffi::c_void) -> u32 {
        // SAFETY: Pure query of calling OS threadpool worker thread ID.
        let tid = unsafe { GetCurrentThreadId() };
        OS_POOL_TID.store(tid, Ordering::Release);
        while !OS_POOL_RELEASE.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(10));
        }
        0
    }

    if std::env::var_os("PCCRYPTOR_CRT6_H1_TEST_CHILD_ONLY").is_some() {
        let report = harden_process_startup(true);
        assert!(
            report.process_dacl_hardened(),
            "CRT6-H1 child process DACL failed (err={})",
            last_process_dacl_os_error()
        );
        assert!(
            report.thread_dacl_hardened(),
            "CRT6-H1 child thread DACL failed (err={})",
            last_thread_dacl_os_error()
        );
        assert_eq!(thread_dacl_failure_count(), 0);

        // Spawn a genuine Windows OS threadpool thread (`ntdll!TppWorkerThread`) that NEVER calls
        // `harden_current_thread_dacl()` itself — relying strictly on the `.CRT$XLB` PE TLS callback!
        // SAFETY: `os_pool_worker` matches `LPTHREAD_START_ROUTINE` ABI and touches only statics.
        let queued = unsafe {
            QueueUserWorkItem(Some(os_pool_worker), core::ptr::null(), WT_EXECUTEDEFAULT)
        };
        assert_ne!(
            queued,
            0,
            "QueueUserWorkItem failed (err={})",
            // SAFETY: Reads thread-local Win32 error code immediately after failed API call.
            unsafe { GetLastError() }
        );

        let mut pool_tid = 0u32;
        for _ in 0..200 {
            pool_tid = OS_POOL_TID.load(Ordering::Acquire);
            if pool_tid != 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_ne!(pool_tid, 0, "OS threadpool worker did not start in time");
        assert_eq!(
            thread_dacl_failure_count(),
            0,
            "TLS callback recorded thread DACL failure (err={})",
            last_thread_dacl_os_error()
        );

        println!("PCCRYPTOR_CRT6_H1_READY {pool_tid}");
        let _ = std::io::stdout().flush();

        let mut buf = [0u8; 1];
        let _ = std::io::stdin().read(&mut buf);
        OS_POOL_RELEASE.store(true, Ordering::Release);
        std::thread::sleep(Duration::from_millis(30));
        return;
    }

    let exe = std::env::current_exe().expect("current_exe");
    let mut child = Command::new(exe)
        .arg("--exact")
        .arg("crt6_h1_pe_tls_callback_hardens_100_percent_all_tids_including_os_threadpool")
        .arg("--nocapture")
        .env("PCCRYPTOR_CRT6_H1_TEST_CHILD_ONLY", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn CRT6-H1 child");

    let child_pid = child.id();
    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout);
    let mut os_pool_tid: Option<u32> = None;
    let mut line = String::new();
    while reader.read_line(&mut line).expect("read child line") > 0 {
        if let Some(rest) = line.trim().strip_prefix("PCCRYPTOR_CRT6_H1_READY ") {
            os_pool_tid = rest.trim().parse::<u32>().ok();
            break;
        }
        line.clear();
    }
    let os_pool_tid = os_pool_tid.expect("CRT6-H1 child exited before PCCRYPTOR_CRT6_H1_READY");

    // Enumerate 100% of ALL live TIDs belonging to `child_pid` via ToolHelp snapshot.
    // SAFETY: Standard ToolHelp snapshot for live child process verification.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    assert!(
        !snap.is_null() && snap != INVALID_HANDLE_VALUE,
        "CreateToolhelp32Snapshot failed"
    );
    let entry_size = u32::try_from(core::mem::size_of::<THREADENTRY32>()).unwrap_or(28);
    let mut entry = THREADENTRY32 {
        dwSize: entry_size,
        cntUsage: 0,
        th32ThreadID: 0,
        th32OwnerProcessID: 0,
        tpBasePri: 0,
        tpDeltaPri: 0,
        dwFlags: 0,
    };
    let mut all_tids: Vec<u32> = Vec::new();
    // SAFETY: `snap` is valid and `entry.dwSize` is initialized.
    let mut has = unsafe { Thread32First(snap, &raw mut entry) } != 0;
    while has {
        if entry.dwSize >= 16 && entry.th32OwnerProcessID == child_pid {
            all_tids.push(entry.th32ThreadID);
        }
        entry.dwSize = entry_size;
        // SAFETY: Advances iteration over valid `snap`.
        has = unsafe { Thread32Next(snap, &raw mut entry) } != 0;
    }
    // SAFETY: Closes ToolHelp snapshot handle.
    unsafe {
        let _ = CloseHandle(snap);
    }

    assert!(
        all_tids.len() >= 2,
        "CRT6-H1 expected >=2 enumerated TIDs (main + OS threadpool), got {all_tids:?}"
    );
    assert!(
        all_tids.contains(&os_pool_tid),
        "CRT6-H1 OS threadpool TID {os_pool_tid} not found in snapshot {all_tids:?}"
    );

    let denied_thread_masks: &[(&str, u32)] = &[
        ("THREAD_ALL_ACCESS", 0x001F_FFFF),
        ("THREAD_TERMINATE", 0x0001),
        ("THREAD_SUSPEND_RESUME", 0x0002),
        ("THREAD_GET_CONTEXT", 0x0008),
        ("THREAD_SET_CONTEXT", 0x0010),
        ("WRITE_DAC", 0x0004_0000),
    ];
    for &tid in &all_tids {
        for &(name, mask) in denied_thread_masks {
            // SAFETY: Probes live child TID for unauthorized same-user access.
            let h = unsafe { OpenThread(mask, 0, tid) };
            if !h.is_null() {
                // SAFETY: Closes unexpected handle cleanly before failing.
                unsafe {
                    let _ = CloseHandle(h);
                }
                panic!(
                    "CRT6-H1 violation: unhardened TID={tid} (os_pool_tid={os_pool_tid}) allowed OpenThread({name}=0x{mask:08X})"
                );
            }
            // SAFETY: Reads last error immediately after failed `OpenThread`.
            let err = unsafe { GetLastError() };
            assert_eq!(
                err, ERROR_ACCESS_DENIED,
                "CRT6-H1 TID={tid}: OpenThread({name}) expected ERROR_ACCESS_DENIED (5), got {err}"
            );
        }
        // SAFETY: Minimal monitoring rights must remain allowed on every thread.
        let allowed = unsafe { OpenThread(0x0010_0800, 0, tid) };
        assert!(
            !allowed.is_null(),
            "CRT6-H1 TID={tid}: SYNCHRONIZE|THREAD_QUERY_LIMITED_INFORMATION must remain allowed"
        );
        // SAFETY: Closes allowed handle.
        unsafe {
            let _ = CloseHandle(allowed);
        }
    }

    drop(child.stdin.take());
    let output = child.wait_with_output().expect("wait CRT6-H1 child");
    assert!(
        output.status.success(),
        "CRT6-H1 child failed: status={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
#[test]
fn kb_14i_01_ldr_dll_notification_and_sweep_harden_dynamic_load_threads() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::{Command, Stdio};

    use pccryptor_core::{
        dll_load_notification_registered, harden_process_startup, last_process_dacl_os_error,
        last_thread_dacl_os_error, sweep_process_threads_dacl,
        sweep_process_threads_dacl_if_dll_loaded, thread_dacl_failure_count,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, FreeLibrary, GetLastError, ERROR_ACCESS_DENIED, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleHandleW, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    use windows_sys::Win32::System::Threading::OpenThread;

    if std::env::var_os("PCCRYPTOR_KB14I_01_TEST_CHILD_ONLY").is_some() {
        let report = harden_process_startup(true);
        assert!(
            report.process_dacl_hardened(),
            "KB-14I-01 child process DACL failed (err={})",
            last_process_dacl_os_error()
        );
        assert!(
            report.thread_dacl_hardened(),
            "KB-14I-01 child thread DACL failed (err={})",
            last_thread_dacl_os_error()
        );
        assert!(
            dll_load_notification_registered(),
            "KB-14I-01: LdrRegisterDllNotification must be registered on startup"
        );
        assert_eq!(thread_dacl_failure_count(), 0);
        // Clean fast-path after startup sweep: pending flag must be false.
        assert!(!sweep_process_threads_dacl_if_dll_loaded());

        // Dynamically load a fresh System32 DLL not yet mapped in this CLI test process so
        // `ntdll!LdrRegisterDllNotification` fires `LDR_DLL_NOTIFICATION_REASON_LOADED (1)` and
        // activates Windows `LdrpThreadPool` (`THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH`).
        let candidates = [
            "mfplat.dll",
            "combase.dll",
            "cabinet.dll",
            "version.dll",
            "winmm.dll",
            "msimg32.dll",
        ];
        let mut loaded_handles = Vec::new();
        let mut triggered_fresh_load = false;
        for dll_name in candidates {
            let wide: Vec<u16> = dll_name.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: Static NUL-terminated UTF-16 system DLL name.
            let already = unsafe { GetModuleHandleW(wide.as_ptr()) };
            if !already.is_null() {
                continue;
            }
            // SAFETY: Loads standard Windows system DLL strictly from System32.
            let hmod = unsafe {
                LoadLibraryExW(
                    wide.as_ptr(),
                    core::ptr::null_mut(),
                    LOAD_LIBRARY_SEARCH_SYSTEM32,
                )
            };
            if hmod.is_null() {
                continue;
            }
            loaded_handles.push(hmod);
            assert!(
                sweep_process_threads_dacl_if_dll_loaded(),
                "KB-14I-01: sweep_process_threads_dacl_if_dll_loaded() MUST observe and drain LdrRegisterDllNotification after loading {dll_name}"
            );
            assert!(
                !sweep_process_threads_dacl_if_dll_loaded(),
                "KB-14I-01: second immediate sweep_process_threads_dacl_if_dll_loaded() must return false on clean path"
            );
            triggered_fresh_load = true;
            // Load at least 2 distinct System32 DLLs (including mfplat/combase) to guarantee
            // parallel loader `LdrpThreadPool` workers are active.
            if loaded_handles.len() >= 2 {
                break;
            }
        }
        assert!(
            triggered_fresh_load,
            "KB-14I-01 test expected at least one fresh System32 DLL load"
        );
        assert!(sweep_process_threads_dacl());
        assert_eq!(
            thread_dacl_failure_count(),
            0,
            "KB-14I-01 thread DACL failure recorded (err={})",
            last_thread_dacl_os_error()
        );

        println!("PCCRYPTOR_KB14I_01_READY");
        let _ = std::io::stdout().flush();

        let mut buf = [0u8; 1];
        let _ = std::io::stdin().read(&mut buf);

        for hmod in loaded_handles {
            // SAFETY: Releases handle obtained from `LoadLibraryExW`.
            unsafe {
                let _ = FreeLibrary(hmod);
            }
        }
        return;
    }

    let exe = std::env::current_exe().expect("current_exe");
    let mut child = Command::new(exe)
        .arg("--exact")
        .arg("kb_14i_01_ldr_dll_notification_and_sweep_harden_dynamic_load_threads")
        .arg("--nocapture")
        .env("PCCRYPTOR_KB14I_01_TEST_CHILD_ONLY", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn KB-14I-01 child");

    let child_pid = child.id();
    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout);
    let mut saw_ready = false;
    let mut line = String::new();
    while reader.read_line(&mut line).expect("read child line") > 0 {
        if line.trim() == "PCCRYPTOR_KB14I_01_READY" {
            saw_ready = true;
            break;
        }
        line.clear();
    }
    assert!(
        saw_ready,
        "KB-14I-01 child exited before PCCRYPTOR_KB14I_01_READY"
    );

    // SAFETY: Standard ToolHelp snapshot enumerating 100% of ALL live child TIDs.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    assert!(
        !snap.is_null() && snap != INVALID_HANDLE_VALUE,
        "CreateToolhelp32Snapshot failed"
    );
    let entry_size = u32::try_from(core::mem::size_of::<THREADENTRY32>()).unwrap_or(28);
    let mut entry = THREADENTRY32 {
        dwSize: entry_size,
        cntUsage: 0,
        th32ThreadID: 0,
        th32OwnerProcessID: 0,
        tpBasePri: 0,
        tpDeltaPri: 0,
        dwFlags: 0,
    };
    let mut all_tids: Vec<u32> = Vec::new();
    // SAFETY: `snap` is valid and `entry.dwSize` is initialized.
    let mut has = unsafe { Thread32First(snap, &raw mut entry) } != 0;
    while has {
        if entry.dwSize >= 16 && entry.th32OwnerProcessID == child_pid {
            all_tids.push(entry.th32ThreadID);
        }
        entry.dwSize = entry_size;
        // SAFETY: Advances iteration over valid `snap`.
        has = unsafe { Thread32Next(snap, &raw mut entry) } != 0;
    }
    // SAFETY: Closes ToolHelp snapshot handle.
    unsafe {
        let _ = CloseHandle(snap);
    }

    assert!(
        all_tids.len() >= 2,
        "KB-14I-01 expected >=2 enumerated TIDs (main + LdrpThreadPool), got {all_tids:?}"
    );

    let denied_thread_masks: &[(&str, u32)] = &[
        ("THREAD_ALL_ACCESS", 0x001F_FFFF),
        ("THREAD_TERMINATE", 0x0001),
        ("THREAD_SUSPEND_RESUME", 0x0002),
        ("THREAD_GET_CONTEXT", 0x0008),
        ("THREAD_SET_CONTEXT", 0x0010),
        ("WRITE_DAC", 0x0004_0000),
    ];
    for &tid in &all_tids {
        for &(name, mask) in denied_thread_masks {
            // SAFETY: Probes live child TID for unauthorized same-user access.
            let h = unsafe { OpenThread(mask, 0, tid) };
            if !h.is_null() {
                // SAFETY: Closes unexpected handle cleanly before failing.
                unsafe {
                    let _ = CloseHandle(h);
                }
                panic!(
                    "KB-14I-01 violation: unhardened TID={tid} allowed OpenThread({name}=0x{mask:08X}) after dynamic DLL load"
                );
            }
            // SAFETY: Reads last error immediately after failed `OpenThread`.
            let err = unsafe { GetLastError() };
            assert_eq!(
                err, ERROR_ACCESS_DENIED,
                "KB-14I-01 TID={tid}: OpenThread({name}) expected ERROR_ACCESS_DENIED (5), got {err}"
            );
        }
        // SAFETY: Minimal monitoring rights must remain allowed on every thread.
        let allowed = unsafe { OpenThread(0x0010_0800, 0, tid) };
        assert!(
            !allowed.is_null(),
            "KB-14I-01 TID={tid}: SYNCHRONIZE|THREAD_QUERY_LIMITED_INFORMATION must remain allowed"
        );
        // SAFETY: Closes allowed handle.
        unsafe {
            let _ = CloseHandle(allowed);
        }
    }

    drop(child.stdin.take());
    let output = child.wait_with_output().expect("wait KB-14I-01 child");
    assert!(
        output.status.success(),
        "KB-14I-01 child failed: status={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}
