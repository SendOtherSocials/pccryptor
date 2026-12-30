use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use pccryptor_core::{
    decrypt_age_file_atomic, decrypt_file_atomic, decrypt_file_atomic_with_legacy,
    decrypt_sos_tfs1_to_memory, decrypt_ssp1_to_memory, encrypt_age_file_atomic_with_shred,
    encrypt_file_atomic, encrypt_file_to_sos_tfs1_compat_atomic_with_shred,
    encrypt_ssp1_file_atomic_with_shred, ensure_distinct_source_and_dest,
    pack_paths_to_zip_tfs2_atomic, pack_paths_to_zip_tfs2_atomic_with_shred, process_path,
    remove_empty_source_tree_safe, shred_file_best_effort, update_tfs2_zip_atomic_with_shred,
    verify_age_file, verify_committed_tfs_and_shred, verify_dest_then_shred_source, verify_file,
    verify_ssp1_file, AgeDecryptCredentials, AgeEncryptTarget, AgeX25519Identity, BatchOptions,
    CryptoError, FileFormat, LockedBytes, PqKeyPair, PqSuite, SecureRandomAccessReader,
    SecureSeekSource, SecureZipArchive, Ssp1EncryptOptions, StreamingZipArchive,
    StreamingZipLimits, SymlinkPolicy, ZipLimits, ZipVaultMutation, CONTENT_TYPE_FILE,
    DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES, DEFAULT_VIEWER_MAX_RAM_BYTES,
    LEGACY_TFS1_NO_MAC_SHRED_NOTICE_RU, SHRED_STORAGE_NOTICE_SHORT_RU, SSD_WEAR_LEVELING_NOTICE_RU,
};
use tempfile::tempdir;
use zeroize::Zeroizing;

#[test]
fn notices_are_honest_and_never_claim_100_percent_physical_ssd_destruction() {
    for notice in [SSD_WEAR_LEVELING_NOTICE_RU, SHRED_STORAGE_NOTICE_SHORT_RU] {
        let lower = notice.to_lowercase();
        assert!(lower.contains("ssd") && lower.contains("wear-leveling"));
        assert!(lower.contains("ntfs") && lower.contains("vss"));
        assert!(lower.contains("ram") && lower.contains("ctrl+n"));
        assert!(!lower.contains("100%"));
        assert!(!lower.contains("гарантированное физическое"));
    }
    assert!(LEGACY_TFS1_NO_MAC_SHRED_NOTICE_RU.contains("MAC"));
}

#[test]
fn default_options_never_shred_originals_and_decrypt_rejects_shred_flag() {
    let dir = tempdir().expect("tempdir");
    let src = dir.path().join("keep_me.txt");
    let dst = dir.path().join("keep_me.txt.tfs2");
    let payload = b"DEFAULT_OFF_ORIGINAL_MUST_REMAIN_INTACT";
    fs::write(&src, payload).expect("write src");

    let pw = LockedBytes::from_str_secret("DefaultOffPass#2026");
    let opts = BatchOptions::encrypt_default();
    assert!(!opts.delete_source_after_verify, "must be OFF by default");

    let summary = process_path(&src, &dst, &pw, &opts, None, |_| {}).expect("encrypt");
    assert_eq!(summary.shredded_sources, 0);
    assert_eq!(fs::read(&src).expect("read src"), payload);

    // Defense-in-depth: Decrypt mode MUST reject delete_source_after_verify=true without touching files.
    let dec_out = dir.path().join("out.txt");
    let bad_dec_opts = BatchOptions {
        delete_source_after_verify: true,
        ..BatchOptions::decrypt_default()
    };
    let err = process_path(&dst, &dec_out, &pw, &bad_dec_opts, None, |_| {})
        .expect_err("decrypt must reject shred flag");
    assert!(matches!(err, CryptoError::InvalidDestinationType { .. }));
    assert!(dst.is_file());
    assert!(!dec_out.exists());
}

#[test]
fn tfs2_and_legacy_tfs1_single_file_verified_shred_and_tamper_failsafe() {
    let dir = tempdir().expect("tempdir");
    let pw = LockedBytes::from_str_secret("TfsVerifiedShred#2026");
    let payload = vec![0x4Bu8; 131_072 + 53];

    // 1. TFS2 positive: encrypt + verify HMAC on disk + shred source + decrypt byte-identical.
    let src_tfs2 = dir.path().join("doc_tfs2.bin");
    let enc_tfs2 = dir.path().join("doc_tfs2.bin.tfs2");
    let dec_tfs2 = dir.path().join("doc_tfs2_restored.bin");
    fs::write(&src_tfs2, &payload).expect("write src_tfs2");

    let opts = BatchOptions {
        delete_source_after_verify: true,
        ..BatchOptions::encrypt_default()
    };
    let sum = process_path(&src_tfs2, &enc_tfs2, &pw, &opts, None, |_| {}).expect("tfs2 shred");
    assert_eq!(sum.files_processed, 1);
    assert_eq!(sum.tfs2_files, 1);
    assert_eq!(sum.shredded_sources, 1);
    assert!(!src_tfs2.exists(), "verified TFS2 source must be shredded");
    assert!(enc_tfs2.is_file());
    decrypt_file_atomic(&enc_tfs2, &dec_tfs2, pw.as_bytes(), false, None, |_, _| {})
        .expect("decrypt tfs2");
    assert_eq!(fs::read(&dec_tfs2).expect("read dec"), payload);

    // 2. Legacy TFS1 positive: encrypt + inspect/size verify + shred source + decrypt byte-identical.
    let src_tfs1 = dir.path().join("doc_tfs1.bin");
    let enc_tfs1 = dir.path().join("doc_tfs1.bin.tfs1");
    let dec_tfs1 = dir.path().join("doc_tfs1_restored.bin");
    fs::write(&src_tfs1, &payload).expect("write src_tfs1");

    let opts_tfs1 = BatchOptions {
        format: FileFormat::Tfs1,
        delete_source_after_verify: true,
        ..BatchOptions::encrypt_default()
    };
    let sum1 = process_path(&src_tfs1, &enc_tfs1, &pw, &opts_tfs1, None, |_| {}).expect("tfs1");
    assert_eq!(sum1.tfs1_files, 1);
    assert_eq!(sum1.shredded_sources, 1);
    assert!(!src_tfs1.exists());
    decrypt_file_atomic_with_legacy(
        &enc_tfs1,
        &dec_tfs1,
        pw.as_bytes(),
        false,
        true,
        None,
        |_, _| {},
    )
    .expect("decrypt tfs1");
    assert_eq!(fs::read(&dec_tfs1).expect("read dec1"), payload);

    // 3. Fail-safe: tampered on-disk TFS2 destination -> verify fails, source 100% byte-identical!
    let src_keep = dir.path().join("untouched_on_tamper.bin");
    let enc_tamper = dir.path().join("tampered.bin.tfs2");
    fs::write(&src_keep, &payload).expect("write src_keep");
    encrypt_file_atomic(
        &src_keep,
        &enc_tamper,
        pw.as_bytes(),
        FileFormat::Tfs2,
        false,
        None,
        |_, _| {},
    )
    .expect("encrypt tamper fixture");
    let mut raw = fs::read(&enc_tamper).expect("read tamper");
    let last_idx = raw.len() - 1;
    raw[last_idx] ^= 0x01;
    fs::write(&enc_tamper, &raw).expect("write tampered");

    let err = verify_committed_tfs_and_shred(
        &src_keep,
        &enc_tamper,
        pw.as_bytes(),
        FileFormat::Tfs2,
        payload.len() as u64,
        None,
    )
    .expect_err("tampered TFS2 must reject shred");
    assert!(matches!(err, CryptoError::AuthenticationFailed));
    assert_eq!(
        fs::read(&src_keep).expect("read src_keep"),
        payload,
        "source must remain 100% byte-identical when verification fails"
    );

    // 4. Fail-safe: cancelled gate leaves source 100% byte-identical.
    let cancel = AtomicBool::new(true);
    let err_cancel = verify_dest_then_shred_source(&src_keep, &enc_tfs2, Some(&cancel), || Ok(()))
        .expect_err("cancelled gate must reject");
    assert!(matches!(err_cancel, CryptoError::Cancelled));
    assert_eq!(fs::read(&src_keep).expect("read src_keep"), payload);

    // 5. Fail-safe: source == dest rejected with SameInputAndOutput, 0 bytes touched.
    let err_same = verify_dest_then_shred_source(&src_keep, &src_keep, None, || Ok(()))
        .expect_err("source == dest must reject");
    assert!(matches!(err_same, CryptoError::SameInputAndOutput));
    assert_eq!(fs::read(&src_keep).expect("read src_keep"), payload);
}

#[cfg(windows)]
#[test]
fn windows_hardlink_and_junction_guards_never_touch_targets() {
    let dir = tempdir().expect("tempdir");

    // 1. Hard link identity guard (`GetFileInformationByHandle`): source & hardlink alias rejected!
    let orig = dir.path().join("real_vault.tfs2");
    let hardlink = dir.path().join("alias_vault.tfs2");
    let content = b"HARDLINK_CANARY_MUST_STAY_INTACT";
    fs::write(&orig, content).expect("write orig");
    fs::hard_link(&orig, &hardlink).expect("create hard_link");

    let err = ensure_distinct_source_and_dest(&orig, &hardlink)
        .expect_err("NTFS hard link to same inode must be rejected as SameInputAndOutput");
    assert!(matches!(err, CryptoError::SameInputAndOutput));
    assert_eq!(fs::read(&orig).expect("orig intact"), content);

    // 1b. Upfront hardlink guard during full process_path(overwrite=true, shred=true):
    // MUST reject BEFORE atomic replace so hardlink alias cannot break inode identity and shred orig!
    let pw = LockedBytes::from_str_secret("HardlinkGuard#09");
    let hl_opts = BatchOptions {
        overwrite: true,
        delete_source_after_verify: true,
        ..BatchOptions::encrypt_default()
    };
    let err_hl_enc = process_path(&orig, &hardlink, &pw, &hl_opts, None, |_| {})
        .expect_err("process_path onto NTFS hardlink alias must reject upfront");
    assert!(matches!(err_hl_enc, CryptoError::SameInputAndOutput));
    assert_eq!(
        fs::read(&orig).expect("orig intact after process_path"),
        content
    );
    assert_eq!(fs::read(&hardlink).expect("hardlink intact"), content);

    // 2. NTFS directory junction rejected by shred_file_best_effort and remove_empty_source_tree_safe!
    let target_dir = dir.path().join("outside_secret_dir");
    let target_file = target_dir.join("precious.txt");
    fs::create_dir_all(&target_dir).expect("mkdir target_dir");
    fs::write(&target_file, b"PRECIOUS_OUTSIDE_DATA").expect("write precious");

    let parent_with_junc = dir.path().join("tree_with_junction");
    fs::create_dir_all(&parent_with_junc).expect("mkdir parent");
    let junction_path = parent_with_junc.join("junc_link");
    let out = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            junction_path.to_str().expect("utf8"),
            target_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("mklink /J");
    assert!(out.status.success(), "mklink /J failed");

    let shred_err =
        shred_file_best_effort(&junction_path).expect_err("junction must be rejected by shred");
    assert!(matches!(shred_err, CryptoError::SymlinkRejected { .. }));

    // remove_empty_source_tree_safe on root junction -> SymlinkRejected; on parent containing junction -> preserves both!
    let root_junc_err =
        remove_empty_source_tree_safe(&junction_path).expect_err("root junction must be rejected");
    assert!(matches!(root_junc_err, CryptoError::SymlinkRejected { .. }));

    let removed = remove_empty_source_tree_safe(&parent_with_junc).expect("safe tree cleanup");
    assert_eq!(removed, 0, "parent containing junction must NOT be removed");
    assert!(parent_with_junc.is_dir());
    assert!(junction_path.exists());
    assert_eq!(
        fs::read(&target_file).expect("outside target untouched"),
        b"PRECIOUS_OUTSIDE_DATA"
    );

    let _ = fs::remove_dir(&junction_path);
}

#[cfg(windows)]
#[test]
fn folder_verified_shred_cleans_empty_dirs_only_when_zero_skipped_and_zero_failed() {
    let dir = tempdir().expect("tempdir");
    let pw = LockedBytes::from_str_secret("FolderShredPass#2026");

    // Case A: Clean folder -> all files encrypted, verified, shredded, and source dirs removed.
    let src_clean = dir.path().join("src_clean");
    let dst_clean = dir.path().join("dst_clean");
    fs::create_dir_all(src_clean.join("sub/nested")).expect("mkdir clean");
    fs::create_dir_all(src_clean.join("empty_only")).expect("mkdir empty_only");
    fs::write(src_clean.join("a.txt"), b"FILE_A_CONTENT").expect("write a");
    fs::write(src_clean.join("sub/nested/b.txt"), b"FILE_B_CONTENT").expect("write b");

    let shred_opts = BatchOptions {
        delete_source_after_verify: true,
        threads: Some(2),
        ..BatchOptions::encrypt_default()
    };
    let sum = process_path(&src_clean, &dst_clean, &pw, &shred_opts, None, |_| {})
        .expect("clean folder verified shred");
    assert_eq!(sum.files_processed, 2);
    assert_eq!(sum.shredded_sources, 2);
    assert!(sum.removed_source_dirs >= 4);
    assert!(
        !src_clean.exists(),
        "empty source tree must be removed when 0 failed and 0 skipped"
    );
    verify_file(&dst_clean.join("a.txt"), pw.as_bytes(), None).expect("verify a");
    verify_file(&dst_clean.join("sub/nested/b.txt"), pw.as_bytes(), None).expect("verify b");
    assert!(dst_clean.join("empty_only").is_dir());

    // Case B: Folder with skipped NTFS junction -> regular file shredded, parent dir PRESERVED!
    let outside = dir.path().join("outside_keep");
    fs::create_dir_all(&outside).expect("mkdir outside");
    fs::write(outside.join("keep.txt"), b"KEEP_OUTSIDE").expect("write keep");

    let src_skip = dir.path().join("src_skip");
    let dst_skip = dir.path().join("dst_skip");
    fs::create_dir_all(src_skip.join("sub")).expect("mkdir src_skip");
    fs::write(src_skip.join("sub/ok.txt"), b"REGULAR_FILE_OK").expect("write ok");
    let junc = src_skip.join("junc");
    let mk = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            junc.to_str().expect("utf8"),
            outside.to_str().expect("utf8"),
        ])
        .output()
        .expect("mklink /J");
    assert!(mk.status.success());

    let skip_shred_opts = BatchOptions {
        symlink_policy: SymlinkPolicy::Skip,
        delete_source_after_verify: true,
        ..BatchOptions::encrypt_default()
    };
    let sum_skip = process_path(&src_skip, &dst_skip, &pw, &skip_shred_opts, None, |_| {})
        .expect("skip folder verified shred");
    assert_eq!(sum_skip.files_processed, 1);
    assert_eq!(sum_skip.shredded_sources, 1);
    assert_eq!(sum_skip.skipped_symlinks, 1);
    assert_eq!(
        sum_skip.removed_source_dirs, 0,
        "source dirs must NOT be removed when skipped_symlinks > 0"
    );
    assert!(!src_skip.join("sub/ok.txt").exists());
    assert!(src_skip.is_dir());
    assert!(src_skip.join("sub").is_dir());
    assert_eq!(
        fs::read(outside.join("keep.txt")).expect("read keep"),
        b"KEEP_OUTSIDE"
    );
    let _ = fs::remove_dir(&junc);

    // Case C: Pre-flight error (existing dest without overwrite) -> 0 sources touched, dirs intact!
    let src_fail = dir.path().join("src_fail");
    let dst_fail = dir.path().join("dst_fail");
    fs::create_dir_all(&src_fail).expect("mkdir src_fail");
    fs::create_dir_all(&dst_fail).expect("mkdir dst_fail");
    fs::write(src_fail.join("one.txt"), b"ONE_INTACT").expect("write one");
    fs::write(dst_fail.join("one.txt"), b"EXISTING").expect("write existing");
    let err = process_path(&src_fail, &dst_fail, &pw, &shred_opts, None, |_| {})
        .expect_err("must fail on existing dest");
    assert!(matches!(err, CryptoError::DestinationExists { .. }));
    assert_eq!(
        fs::read(src_fail.join("one.txt")).expect("read one"),
        b"ONE_INTACT"
    );
    assert!(src_fail.is_dir());
}

#[test]
fn companion_ssp1_age_and_sos_tfs1_verified_shred_roundtrips_and_peer_key_support() {
    let dir = tempdir().expect("tempdir");
    let payload = vec![0x73u8; 98_304 + 19];

    // 1. SSP1 v1 single-recipient (external peer public key card ONLY — verifying without peer private key!)
    let peer_kp = PqKeyPair::generate(PqSuite::PqA).expect("gen peer kp");
    let peer_card = peer_kp.public_card();
    let ssp1_src = dir.path().join("peer_secret.bin");
    let ssp1_out = dir.path().join("peer_secret.ssp");
    fs::write(&ssp1_src, &payload).expect("write ssp1_src");
    let ssp_opts = Ssp1EncryptOptions {
        recipients: &[peer_card],
        content_type: CONTENT_TYPE_FILE,
        include_recipient_hint: true,
        filename: "peer_secret.bin",
        mime_type: "application/octet-stream",
        overwrite: false,
    };
    encrypt_ssp1_file_atomic_with_shred(&ssp1_src, &ssp1_out, &ssp_opts, true, None)
        .expect("ssp1 v1 verified shred");
    assert!(!ssp1_src.exists(), "SSP1 v1 source must be shredded");
    let meta = verify_ssp1_file(&ssp1_out, &[&peer_kp], None).expect("verify ssp1");
    assert_eq!(meta.declared_file_size, payload.len() as u64);
    let (mem, _) =
        decrypt_ssp1_to_memory(&ssp1_out, &[&peer_kp], DEFAULT_VIEWER_MAX_RAM_BYTES, None)
            .expect("decrypt ssp1");
    assert_eq!(mem.as_bytes(), payload.as_slice());

    // 1b. Negative: tampered .ssp fails verify_ssp1_file & leaves source 100% untouched!
    let ssp_keep = dir.path().join("ssp_keep.bin");
    fs::write(&ssp_keep, b"SSP_KEEP_ON_TAMPER").expect("write ssp_keep");
    let ssp_bad = dir.path().join("tampered.ssp");
    let mut ssp_raw = fs::read(&ssp1_out).expect("read ssp");
    let last_i = ssp_raw.len() - 1;
    ssp_raw[last_i] ^= 0xFF;
    fs::write(&ssp_bad, &ssp_raw).expect("write tampered ssp");
    let err_ssp = verify_dest_then_shred_source(&ssp_keep, &ssp_bad, None, || {
        verify_ssp1_file(&ssp_bad, &[&peer_kp], None).map(|_| ())
    })
    .expect_err("tampered .ssp must reject shred");
    assert!(matches!(err_ssp, CryptoError::AuthenticationFailed));
    assert_eq!(
        fs::read(&ssp_keep).expect("ssp_keep intact"),
        b"SSP_KEEP_ON_TAMPER"
    );

    // 2. SSP1 v2 NF-20 multi-recipient (2 peers)
    let peer2_kp = PqKeyPair::generate(PqSuite::PqB).expect("gen peer2 kp");
    let peer2_card = peer2_kp.public_card();
    let ssp2_src = dir.path().join("nf20_secret.bin");
    let ssp2_out = dir.path().join("nf20_secret.ssp");
    fs::write(&ssp2_src, &payload).expect("write ssp2_src");
    let nf20_opts = Ssp1EncryptOptions {
        recipients: &[peer_card, peer2_card],
        content_type: CONTENT_TYPE_FILE,
        include_recipient_hint: true,
        filename: "nf20_secret.bin",
        mime_type: "application/octet-stream",
        overwrite: false,
    };
    encrypt_ssp1_file_atomic_with_shred(&ssp2_src, &ssp2_out, &nf20_opts, true, None)
        .expect("ssp1 v2 nf20 verified shred");
    assert!(!ssp2_src.exists(), "SSP1 v2 source must be shredded");
    let (mem2, _) =
        decrypt_ssp1_to_memory(&ssp2_out, &[&peer2_kp], DEFAULT_VIEWER_MAX_RAM_BYTES, None)
            .expect("decrypt ssp2");
    assert_eq!(mem2.as_bytes(), payload.as_slice());

    // 3. .age external X25519 recipient (ASCII armored) + passphrase (binary)
    let age_id = AgeX25519Identity::generate().expect("gen x25519");
    let age_recip = age_id.to_recipient();
    let age_x_src = dir.path().join("age_x25519.bin");
    let age_x_out = dir.path().join("age_x25519.age");
    let age_x_dec = dir.path().join("age_x25519.dec");
    fs::write(&age_x_src, &payload).expect("write age_x_src");
    let target_x = AgeEncryptTarget::X25519(&[age_recip]);
    encrypt_age_file_atomic_with_shred(&age_x_src, &age_x_out, &target_x, true, false, true, None)
        .expect("age x25519 verified shred");
    assert!(!age_x_src.exists(), "age X25519 source must be shredded");
    let id_refs = [&age_id];
    let creds_x = AgeDecryptCredentials::identities(&id_refs);
    assert_eq!(
        verify_age_file(&age_x_out, &creds_x, None).expect("verify age x25519"),
        payload.len() as u64
    );
    decrypt_age_file_atomic(&age_x_out, &age_x_dec, &creds_x, false, None).expect("dec age x");
    assert_eq!(fs::read(&age_x_dec).expect("read age x"), payload);

    let age_pw_src = dir.path().join("age_pw.bin");
    let age_pw_out = dir.path().join("age_pw.age");
    fs::write(&age_pw_src, &payload).expect("write age_pw_src");
    let target_pw = AgeEncryptTarget::Passphrase {
        passphrase: b"AgeShredPass#2026",
        work_factor: 16,
    };
    encrypt_age_file_atomic_with_shred(
        &age_pw_src,
        &age_pw_out,
        &target_pw,
        false,
        false,
        true,
        None,
    )
    .expect("age passphrase verified shred");
    assert!(!age_pw_src.exists());
    let creds_pw = AgeDecryptCredentials::passphrase(b"AgeShredPass#2026");
    assert_eq!(
        verify_age_file(&age_pw_out, &creds_pw, None).expect("verify age pw"),
        payload.len() as u64
    );

    // 3b. Negative: tampered .age fails verify_age_file & leaves source 100% untouched!
    let age_keep = dir.path().join("age_keep.bin");
    fs::write(&age_keep, b"AGE_KEEP_ON_TAMPER").expect("write age_keep");
    let age_bad = dir.path().join("tampered.age");
    let mut age_raw = fs::read(&age_pw_out).expect("read age");
    let age_last = age_raw.len() - 1;
    age_raw[age_last] ^= 0xFF;
    fs::write(&age_bad, &age_raw).expect("write bad age");
    let err_age = verify_dest_then_shred_source(&age_keep, &age_bad, None, || {
        verify_age_file(&age_bad, &creds_pw, None).map(|_| ())
    })
    .expect_err("tampered .age must reject shred");
    assert!(matches!(err_age, CryptoError::AuthenticationFailed));
    assert_eq!(
        fs::read(&age_keep).expect("age_keep intact"),
        b"AGE_KEEP_ON_TAMPER"
    );

    // 4. SendOtherSocials legacy TFS1 verified shred
    let sos_src = dir.path().join("sos_legacy.txt");
    let sos_out = dir.path().join("sos_legacy.tfs1");
    fs::write(&sos_src, b"SOS_LEGACY_PAYLOAD_SHRED_TEST").expect("write sos_src");
    encrypt_file_to_sos_tfs1_compat_atomic_with_shred(
        &sos_src,
        &sos_out,
        b"SosPass#2026",
        false,
        true,
        None,
    )
    .expect("sos tfs1 verified shred");
    assert!(!sos_src.exists(), "SOS TFS1 source must be shredded");
    let sos_mem = decrypt_sos_tfs1_to_memory(
        &sos_out,
        b"SosPass#2026",
        DEFAULT_VIEWER_MAX_RAM_BYTES,
        None,
    )
    .expect("decrypt sos");
    let sos_zip =
        SecureZipArchive::parse(sos_mem.as_bytes(), ZipLimits::default()).expect("parse sos zip");
    assert_eq!(sos_zip.entries().len(), 1);
    let inner_bytes = sos_zip.read_entry_bytes(0).expect("read sos entry");
    assert_eq!(inner_bytes.as_bytes(), b"SOS_LEGACY_PAYLOAD_SHRED_TEST");
}

#[test]
fn zip_vault_pack_and_update_verified_shred_verify_hmac_and_entries_before_shredding() {
    let dir = tempdir().expect("tempdir");
    let pw = b"ZipVaultShred#2026";

    // 1. pack_paths_to_zip_tfs2_atomic_with_shred (file + folder)
    let f1 = dir.path().join("note.txt");
    let folder = dir.path().join("docs");
    fs::create_dir_all(folder.join("deep")).expect("mkdir docs");
    fs::write(&f1, b"TOP_LEVEL_NOTE").expect("write f1");
    fs::write(folder.join("deep/report.txt"), b"DEEP_REPORT_BYTES").expect("write report");

    let vault = dir.path().join("bundle.zip.tfs2");
    let summary = pack_paths_to_zip_tfs2_atomic_with_shred(
        &[f1.clone(), folder.clone()],
        &vault,
        pw,
        true,
        false,
        true,
        None,
    )
    .expect("pack zip verified shred");
    assert_eq!(summary.entry_count, 2);
    assert_eq!(summary.shredded_sources, 2);
    assert!(summary.removed_source_dirs >= 2);
    assert!(!f1.exists());
    assert!(!folder.exists());

    // 2. update_tfs2_zip_atomic_with_shred (AddDiskFile into existing TFS2 .zip vault)
    let extra = dir.path().join("added_later.txt");
    let extra_bytes = b"ADDED_VIA_EXPLORER_SHRED_TEST_12345";
    fs::write(&extra, extra_bytes).expect("write extra");

    let upd = update_tfs2_zip_atomic_with_shred(
        &vault,
        pw,
        &[ZipVaultMutation::AddDiskFile {
            archive_path: Zeroizing::new(String::from("inbox/added_later.txt")),
            disk_path: extra.clone(),
            compress: true,
        }],
        DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES,
        true,
        None,
    )
    .expect("update zip verified shred");
    assert_eq!(upd.entry_count, 3);
    assert_eq!(upd.shredded_sources, 1);
    assert!(
        !extra.exists(),
        "added disk file must be shredded after verify"
    );

    // Verify final vault contents byte-identically in RAM.
    verify_file(&vault, pw, None).expect("verify final vault hmac");
    let ra = SecureRandomAccessReader::open(&vault, pw, None).expect("open ra");
    let mut zip = StreamingZipArchive::open(
        SecureSeekSource::from_random_access(ra),
        StreamingZipLimits::default(),
    )
    .expect("open zip");
    assert_eq!(zip.entries().len(), 3);
    let idx = zip
        .entries()
        .iter()
        .position(|e| e.name.as_str() == "inbox/added_later.txt")
        .expect("find added entry");
    let extracted = zip.read_entry_bytes(idx, None).expect("extract added");
    assert_eq!(extracted.as_bytes(), extra_bytes);

    // 3. Negative: pack_paths_to_zip_tfs2_atomic default (without shred) keeps original intact.
    let keep = dir.path().join("keep_zip_src.txt");
    fs::write(&keep, b"KEEP_ME").expect("write keep");
    let vault2 = dir.path().join("keep_bundle.zip.tfs2");
    let s2 =
        pack_paths_to_zip_tfs2_atomic(std::slice::from_ref(&keep), &vault2, pw, true, false, None)
            .expect("pack default");
    assert_eq!(s2.shredded_sources, 0);
    assert!(Path::new(&keep).is_file());
}

#[cfg(windows)]
#[test]
fn kb09_02_folder_encrypt_shred_handles_ntfs_hardlink_siblings_at_1_and_4_threads() {
    let payload: Vec<u8> = (0..131_211usize)
        .map(|i| u8::try_from((i * 41 + 17) % 256).expect("byte"))
        .collect();
    let pw = LockedBytes::from_str_secret("Kb0902HardlinkPass#2026");

    for threads in [1usize, 4usize] {
        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("src_hl");
        let dst = dir.path().join("dst_hl");
        fs::create_dir_all(src.join("sub")).expect("mkdir src_hl");

        let a = src.join("a.bin");
        let b = src.join("b.bin");
        let c = src.join("sub").join("c.bin");
        let unique = src.join("unique.txt");
        fs::write(&a, &payload).expect("write a");
        fs::hard_link(&a, &b).expect("hard_link b");
        fs::hard_link(&a, &c).expect("hard_link c");
        fs::write(&unique, b"UNIQUE_SIBLING_DATA").expect("write unique");

        let opts = BatchOptions {
            threads: Some(threads),
            delete_source_after_verify: true,
            ..BatchOptions::encrypt_default()
        };
        let sum = process_path(&src, &dst, &pw, &opts, None, |_| {})
            .expect("folder encrypt with hardlink siblings must succeed");
        assert_eq!(sum.files_processed, 4, "threads={threads}");
        assert_eq!(sum.shredded_sources, 4, "threads={threads}");
        assert!(
            !src.exists(),
            "empty source tree must be removed cleanly (threads={threads})"
        );

        // Every destination file (all 3 hardlink siblings + unique file) must decrypt byte-identically!
        for rel in ["a.bin", "b.bin", "sub/c.bin"] {
            let dec = dir
                .path()
                .join(format!("dec_{threads}_{}.bin", rel.replace('/', "_")));
            decrypt_file_atomic(&dst.join(rel), &dec, pw.as_bytes(), false, None, |_, _| {})
                .expect("decrypt sibling");
            assert_eq!(
                fs::read(&dec).expect("read dec"),
                payload,
                "sibling {rel} corrupted at threads={threads}"
            );
        }
        let dec_u = dir.path().join(format!("dec_u_{threads}.txt"));
        decrypt_file_atomic(
            &dst.join("unique.txt"),
            &dec_u,
            pw.as_bytes(),
            false,
            None,
            |_, _| {},
        )
        .expect("decrypt unique");
        assert_eq!(
            fs::read(&dec_u).expect("read unique"),
            b"UNIQUE_SIBLING_DATA"
        );
    }
}

#[test]
fn kb09_03_zip_vault_overlapping_inputs_duplicate_disk_paths_empty_dirs_and_zero_entries() {
    let dir = tempdir().expect("tempdir");
    let pw = b"Kb0903ZipVault#2026";

    // 1. Overlapping `[dir, dir/a.txt]` with --shred-source must NOT crash with NotFound mid-shred!
    let p1a = dir.path().join("p1a_dir");
    fs::create_dir_all(&p1a).expect("mkdir p1a");
    let p1a_a = p1a.join("a.txt");
    let p1a_b = p1a.join("b.txt");
    fs::write(&p1a_a, b"OVERLAP_FILE_A").expect("write a");
    fs::write(&p1a_b, b"OVERLAP_FILE_B").expect("write b");

    let v1a = dir.path().join("v1a.zip.tfs2");
    let sum1a = pack_paths_to_zip_tfs2_atomic_with_shred(
        &[p1a.clone(), p1a_a.clone()],
        &v1a,
        pw,
        true,
        false,
        true,
        None,
    )
    .expect("overlapping [dir, dir/a.txt] must succeed cleanly");
    assert_eq!(sum1a.entry_count, 3);
    assert_eq!(sum1a.shredded_sources, 2, "2 distinct disk files shredded");
    assert!(!p1a.exists(), "overlapping source dir must be removed");

    let ra1a = SecureRandomAccessReader::open(&v1a, pw, None).expect("open v1a");
    let mut z1a = StreamingZipArchive::open(
        SecureSeekSource::from_random_access(ra1a),
        StreamingZipLimits::default(),
    )
    .expect("zip v1a");
    for (name, expected) in [
        ("p1a_dir/a.txt", b"OVERLAP_FILE_A".as_slice()),
        ("p1a_dir/b.txt", b"OVERLAP_FILE_B".as_slice()),
        ("a.txt", b"OVERLAP_FILE_A".as_slice()),
    ] {
        let idx = z1a
            .entries()
            .iter()
            .position(|e| !e.is_dir && e.name.as_str() == name)
            .expect("entry present");
        assert_eq!(
            z1a.read_entry_bytes(idx, None).expect("read").as_bytes(),
            expected
        );
    }
    drop(z1a);

    // 2. Overlapping nested source_dirs `[parent, parent/sub]` must clean deepest-first without NotFound!
    let parent = dir.path().join("parent_nest");
    let child = parent.join("sub");
    fs::create_dir_all(&child).expect("mkdir parent/sub");
    fs::write(child.join("x.txt"), b"NESTED_OVERLAP_X").expect("write x");
    let v_nest = dir.path().join("v_nest.zip.tfs2");
    let sum_nest = pack_paths_to_zip_tfs2_atomic_with_shred(
        &[parent.clone(), child.clone()],
        &v_nest,
        pw,
        true,
        false,
        true,
        None,
    )
    .expect("overlapping [parent, parent/sub] must succeed");
    assert_eq!(sum_nest.entry_count, 2);
    assert_eq!(sum_nest.shredded_sources, 1);
    assert!(!parent.exists());

    // 3. Empty dir tree (`p1b_empty/nested_empty`) preserved losslessly as verified ZIP dir entry!
    let empty_root = dir.path().join("p1b_empty");
    fs::create_dir_all(empty_root.join("nested_empty")).expect("mkdir empty");
    let v1b = dir.path().join("v1b.zip.tfs2");
    let sum1b = pack_paths_to_zip_tfs2_atomic_with_shred(
        std::slice::from_ref(&empty_root),
        &v1b,
        pw,
        true,
        false,
        true,
        None,
    )
    .expect("empty dir must be archived as verified ZIP directory entry");
    assert_eq!(sum1b.entry_count, 1);
    assert!(!empty_root.exists());
    let ra1b = SecureRandomAccessReader::open(&v1b, pw, None).expect("open v1b");
    let z1b = StreamingZipArchive::open(
        SecureSeekSource::from_random_access(ra1b),
        StreamingZipLimits::default(),
    )
    .expect("zip v1b");
    assert_eq!(z1b.entries().len(), 1);
    assert!(z1b.entries()[0].is_dir);
    assert_eq!(z1b.entries()[0].name.as_str(), "p1b_empty/nested_empty/");
    drop(z1b);

    // 4. Mixed dir (`file.txt` + `keep_empty_sub/`) preserves BOTH file AND empty subdir losslessly,
    //    AND subsequent update_tfs2_zip_atomic_with_shred with duplicate `AddDiskFile` `disk_path`
    //    preserves the empty subdir AND shreds the duplicate disk_path ONCE without NotFound!
    let mixed = dir.path().join("mixed_dir");
    fs::create_dir_all(mixed.join("keep_empty_sub")).expect("mkdir mixed");
    fs::write(mixed.join("file.txt"), b"MIXED_FILE_DATA").expect("write file");
    let v1c = dir.path().join("v1c.zip.tfs2");
    let sum1c = pack_paths_to_zip_tfs2_atomic_with_shred(
        std::slice::from_ref(&mixed),
        &v1c,
        pw,
        true,
        false,
        true,
        None,
    )
    .expect("mixed dir pack-zip with empty sub");
    assert_eq!(sum1c.entry_count, 2);
    assert_eq!(sum1c.shredded_sources, 1);
    assert!(!mixed.exists());

    let dup_src = dir.path().join("dup_add.txt");
    fs::write(&dup_src, b"DUP_ADD_DISK_PATH").expect("write dup_add");
    let upd = update_tfs2_zip_atomic_with_shred(
        &v1c,
        pw,
        &[
            ZipVaultMutation::AddDiskFile {
                archive_path: Zeroizing::new(String::from("copies/one.txt")),
                disk_path: dup_src.clone(),
                compress: true,
            },
            ZipVaultMutation::AddDiskFile {
                archive_path: Zeroizing::new(String::from("copies/two.txt")),
                disk_path: dup_src.clone(),
                compress: true,
            },
        ],
        DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES,
        true,
        None,
    )
    .expect("duplicate AddDiskFile disk_path must succeed without NotFound");
    assert_eq!(upd.entry_count, 4);
    assert_eq!(upd.shredded_sources, 1);
    assert!(!dup_src.exists());

    let ra1c = SecureRandomAccessReader::open(&v1c, pw, None).expect("open v1c");
    let z1c = StreamingZipArchive::open(
        SecureSeekSource::from_random_access(ra1c),
        StreamingZipLimits::default(),
    )
    .expect("zip v1c");
    assert!(
        z1c.entries()
            .iter()
            .any(|e| e.is_dir && e.name.as_str() == "mixed_dir/keep_empty_sub/"),
        "empty subdir entry must be preserved across pack and atomic update"
    );
    assert!(z1c
        .entries()
        .iter()
        .any(|e| !e.is_dir && e.name.as_str() == "copies/one.txt"));
    assert!(z1c
        .entries()
        .iter()
        .any(|e| !e.is_dir && e.name.as_str() == "copies/two.txt"));
    drop(z1c);

    // 5. Reject 0-entry empty archive creation cleanly.
    let v_empty = dir.path().join("zero_entries.zip.tfs2");
    let err_zero = pccryptor_core::pack_items_to_zip_tfs2_atomic(&[], &v_empty, pw, false, None)
        .expect_err("0-entry ZIP archive creation must be rejected");
    assert!(matches!(
        err_zero,
        pccryptor_core::ArchiveError::CorruptedArchive { .. }
    ));
    assert!(!v_empty.exists());
}

#[cfg(windows)]
#[test]
fn ext01_ntfs_junction_ancestors_rejected_across_all_6_pipelines() {
    let dir = tempdir().expect("tempdir");
    let outside = dir.path().join("outside_secret");
    let safe_dir = dir.path().join("safe_dir");
    fs::create_dir_all(&outside).expect("mkdir outside");
    fs::create_dir_all(&safe_dir).expect("mkdir safe");

    let victim = outside.join("victim.txt");
    let victim_bytes = b"EXT01_OUTSIDE_VICTIM_MUST_SURVIVE_100PCT";
    fs::write(&victim, victim_bytes).expect("write victim");

    let junc = dir.path().join("junc_link");
    let mk = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junc.display().to_string(),
            &outside.display().to_string(),
        ])
        .output()
        .expect("run mklink /J");
    assert!(mk.status.success(), "mklink /J failed: {mk:?}");

    struct JuncGuard(std::path::PathBuf);
    impl Drop for JuncGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir(&self.0);
        }
    }
    let _junc_guard = JuncGuard(junc.clone());

    let pw = LockedBytes::from_str_secret("Ext01JunctionPass#2026");
    let src_via_junc = junc.join("victim.txt");
    let dst_via_junc = junc.join("escaped.tfs2");
    let dst_dotdot = junc.join("..").join("safe_dir").join("dotdot_out.tfs2");
    let normal_src = safe_dir.join("normal.txt");
    fs::write(&normal_src, b"NORMAL_SRC").expect("write normal");

    // 1. TFS2 & TFS1 single file + batch (`process_path`) via junction source, junction dest, and `junc\..\safe`.
    for fmt in [FileFormat::Tfs2, FileFormat::Tfs1] {
        let opts = BatchOptions {
            format: fmt,
            delete_source_after_verify: true,
            ..BatchOptions::encrypt_default()
        };
        let e_src = process_path(
            &src_via_junc,
            &safe_dir.join("out_s.tfs"),
            &pw,
            &opts,
            None,
            |_| {},
        )
        .expect_err("junction source must fail");
        assert!(
            matches!(e_src, CryptoError::SymlinkRejected { .. }),
            "got {e_src:?}"
        );

        let e_dst = process_path(&normal_src, &dst_via_junc, &pw, &opts, None, |_| {})
            .expect_err("junction dest must fail");
        assert!(
            matches!(e_dst, CryptoError::SymlinkRejected { .. }),
            "got {e_dst:?}"
        );

        let e_dd = process_path(&normal_src, &dst_dotdot, &pw, &opts, None, |_| {})
            .expect_err("junction dot-dot traversal dest must fail");
        assert!(
            matches!(e_dd, CryptoError::SymlinkRejected { .. }),
            "got {e_dd:?}"
        );
    }

    // 2. SOS TFS1 compat via junction source & dest.
    let e_sos_s = encrypt_file_to_sos_tfs1_compat_atomic_with_shred(
        &src_via_junc,
        &safe_dir.join("out_sos.zip"),
        pw.as_bytes(),
        false,
        true,
        None,
    )
    .expect_err("sos-tfs1 junction source");
    assert!(matches!(e_sos_s, CryptoError::SymlinkRejected { .. }));
    let e_sos_d = encrypt_file_to_sos_tfs1_compat_atomic_with_shred(
        &normal_src,
        &junc.join("out_sos.zip"),
        pw.as_bytes(),
        false,
        true,
        None,
    )
    .expect_err("sos-tfs1 junction dest");
    assert!(matches!(e_sos_d, CryptoError::SymlinkRejected { .. }));

    // 3. SSP1 PQ & .ssbk export via junction source & dest.
    let kp = PqKeyPair::generate(PqSuite::PqB).expect("gen pqb");
    let card = kp.public_card();
    let recs = [card];
    let ssp_opts = Ssp1EncryptOptions {
        recipients: &recs,
        include_recipient_hint: false,
        content_type: CONTENT_TYPE_FILE,
        filename: "victim.txt",
        mime_type: "text/plain",
        overwrite: false,
    };
    let e_ssp_s = encrypt_ssp1_file_atomic_with_shred(
        &src_via_junc,
        &safe_dir.join("out.ssp"),
        &ssp_opts,
        true,
        None,
    )
    .expect_err("ssp1 junction source");
    assert!(matches!(e_ssp_s, CryptoError::SymlinkRejected { .. }));
    let e_ssp_d = encrypt_ssp1_file_atomic_with_shred(
        &normal_src,
        &junc.join("out.ssp"),
        &ssp_opts,
        true,
        None,
    )
    .expect_err("ssp1 junction dest");
    assert!(matches!(e_ssp_d, CryptoError::SymlinkRejected { .. }));

    // 4. .age via junction source & dest.
    let age_id = AgeX25519Identity::generate().expect("gen age id");
    let age_rec = age_id.to_recipient();
    let age_recs = [age_rec];
    let age_target = AgeEncryptTarget::X25519(&age_recs);
    let e_age_s = encrypt_age_file_atomic_with_shred(
        &src_via_junc,
        &safe_dir.join("out.age"),
        &age_target,
        false,
        false,
        true,
        None,
    )
    .expect_err("age junction source");
    assert!(matches!(e_age_s, CryptoError::SymlinkRejected { .. }));
    let e_age_d = encrypt_age_file_atomic_with_shred(
        &normal_src,
        &junc.join("out.age"),
        &age_target,
        false,
        false,
        true,
        None,
    )
    .expect_err("age junction dest");
    assert!(matches!(e_age_d, CryptoError::SymlinkRejected { .. }));

    // 5. pack-zip & update_tfs2_zip via junction source & dest.
    let e_zip_s = pack_paths_to_zip_tfs2_atomic_with_shred(
        std::slice::from_ref(&src_via_junc),
        &safe_dir.join("out.zip.tfs2"),
        pw.as_bytes(),
        true,
        false,
        true,
        None,
    )
    .expect_err("pack-zip junction source");
    assert!(matches!(
        e_zip_s,
        pccryptor_core::ArchiveError::Crypto(CryptoError::SymlinkRejected { .. })
    ));
    let e_zip_d = pack_paths_to_zip_tfs2_atomic_with_shred(
        std::slice::from_ref(&normal_src),
        &junc.join("out.zip.tfs2"),
        pw.as_bytes(),
        true,
        false,
        true,
        None,
    )
    .expect_err("pack-zip junction dest");
    assert!(matches!(
        e_zip_d,
        pccryptor_core::ArchiveError::Crypto(CryptoError::SymlinkRejected { .. })
    ));

    // 6. Direct shred_file_best_effort via junction ancestor.
    let e_shred = shred_file_best_effort(&src_via_junc).expect_err("shred junction source");
    assert!(matches!(e_shred, CryptoError::SymlinkRejected { .. }));

    // Victim outside junction MUST remain 100% byte-identical and no escaped files written!
    assert_eq!(fs::read(&victim).expect("read victim"), victim_bytes);
    assert!(!dst_via_junc.exists());
    assert!(!dst_dotdot.exists());
    assert_eq!(fs::read(&normal_src).expect("read normal"), b"NORMAL_SRC");
}

#[cfg(windows)]
#[test]
fn ext02_external_ntfs_hardlink_rejected_fail_closed_preserving_unselected_links() {
    let dir = tempdir().expect("tempdir");
    let selected_dir = dir.path().join("selected");
    let keep_dir = dir.path().join("keep_outside");
    let out_dir = dir.path().join("out");
    fs::create_dir_all(&selected_dir).expect("mkdir selected");
    fs::create_dir_all(&keep_dir).expect("mkdir keep");

    let sel_file = selected_dir.join("doc.txt");
    let keep_link = keep_dir.join("precious_keep.txt");
    let payload = b"EXT02_EXTERNAL_HARDLINK_MUST_SURVIVE_UNTOUCHED_2026";
    fs::write(&sel_file, payload).expect("write sel");
    fs::hard_link(&sel_file, &keep_link).expect("create external hardlink");

    // 1. Direct shred_file_best_effort refuses nNumberOfLinks > 1 fail-closed!
    let err_direct =
        shred_file_best_effort(&sel_file).expect_err("direct shred must reject external hardlink");
    assert!(
        matches!(
            err_direct,
            CryptoError::ExternalHardlinkRejected { link_count: 2, .. }
        ),
        "expected ExternalHardlinkRejected(2), got {err_direct:?}"
    );
    assert_eq!(fs::read(&keep_link).expect("keep intact"), payload);
    assert_eq!(fs::read(&sel_file).expect("sel intact"), payload);

    // 2. Single-file process_path with shred ON refuses to destroy external hardlink.
    let pw = LockedBytes::from_str_secret("Ext02HardlinkPass#2026");
    let opts = BatchOptions {
        delete_source_after_verify: true,
        ..BatchOptions::encrypt_default()
    };
    let single_dst = dir.path().join("doc.txt.tfs2");
    let err_single = process_path(&sel_file, &single_dst, &pw, &opts, None, |_| {})
        .expect_err("single file shred must reject external hardlink");
    let inner_single = match &err_single {
        CryptoError::BatchFailed { source, .. } => source.as_ref(),
        other => other,
    };
    assert!(
        matches!(
            inner_single,
            CryptoError::ExternalHardlinkRejected { link_count: 2, .. }
        ),
        "expected ExternalHardlinkRejected(2), got {err_single:?}"
    );
    assert_eq!(fs::read(&keep_link).expect("keep intact 2"), payload);
    assert_eq!(fs::read(&sel_file).expect("sel intact 2"), payload);

    // 3. Folder process_path with shred ON rejects because external link is outside batch.
    let err_dir = process_path(&selected_dir, &out_dir, &pw, &opts, None, |_| {})
        .expect_err("folder shred must reject external hardlink outside batch");
    let inner_dir = match &err_dir {
        CryptoError::BatchFailed { source, .. } => source.as_ref(),
        other => other,
    };
    assert!(
        matches!(
            inner_dir,
            CryptoError::ExternalHardlinkRejected { link_count: 2, .. }
        ),
        "expected ExternalHardlinkRejected(2), got {err_dir:?}"
    );
    assert_eq!(fs::read(&keep_link).expect("keep intact 3"), payload);
    assert_eq!(fs::read(&sel_file).expect("sel intact 3"), payload);

    // 4. pack-zip with shred ON rejects because external link is outside batch.
    let zip_dst = dir.path().join("hl_pack.zip.tfs2");
    let err_zip = pack_paths_to_zip_tfs2_atomic_with_shred(
        std::slice::from_ref(&selected_dir),
        &zip_dst,
        pw.as_bytes(),
        true,
        false,
        true,
        None,
    )
    .expect_err("pack-zip shred must reject external hardlink");
    assert!(matches!(
        err_zip,
        pccryptor_core::ArchiveError::Crypto(CryptoError::ExternalHardlinkRejected {
            link_count: 2,
            ..
        })
    ));
    assert_eq!(fs::read(&keep_link).expect("keep intact 4"), payload);
    assert_eq!(fs::read(&sel_file).expect("sel intact 4"), payload);
}

#[test]
fn ext03_zip_vault_store_mode_concurrent_mutation_never_commits_or_shreds_corrupt_crc() {
    use std::io::{Seek, SeekFrom, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let dir = tempdir().expect("tempdir");
    let src = dir.path().join("store_toctou.bin");
    // 2 MiB file packed with `compress = false` (Store mode -> streams from disk in Pass 2).
    let orig: Vec<u8> = (0..(2 * 1024 * 1024usize))
        .map(|i| u8::try_from((i * 73 + 29) % 256).expect("byte"))
        .collect();
    let pw = b"Ext03ToctouPass#2026";

    for round in 0..4usize {
        fs::write(&src, &orig).expect("write src");
        let vault = dir.path().join(format!("toctou_{round}.zip.tfs2"));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let src_bg = src.clone();

        // Concurrent same-size mutator attempts to flip a byte in-place while pack-zip runs.
        let mutator = std::thread::spawn(move || {
            let mut flip = 0u8;
            while !stop_bg.load(Ordering::Acquire) {
                if let Ok(mut f) = fs::OpenOptions::new().write(true).open(&src_bg) {
                    if f.seek(SeekFrom::Start(1_048_576)).is_ok() {
                        flip = flip.wrapping_add(1);
                        let _ = f.write_all(&[flip]);
                        let _ = f.flush();
                    }
                }
                std::thread::yield_now();
            }
        });

        let res = pack_paths_to_zip_tfs2_atomic_with_shred(
            std::slice::from_ref(&src),
            &vault,
            pw,
            false, // Store mode -> DiskFile streaming + Pass-2 CRC-32 + FILE_SHARE_READ
            false,
            true,
            None,
        );
        stop.store(true, Ordering::Release);
        let _ = mutator.join();

        match res {
            Ok(summary) => {
                // If commit succeeded, payload MUST pass full CRC-32 extraction cleanly!
                assert_eq!(summary.entry_count, 1);
                let ra = SecureRandomAccessReader::open(&vault, pw, None).expect("open ra");
                let mut zip = StreamingZipArchive::open(
                    SecureSeekSource::from_random_access(ra),
                    StreamingZipLimits::default(),
                )
                .expect("open zip");
                let extracted = zip
                    .read_entry_bytes(0, None)
                    .expect("committed ZIP entry MUST have valid CRC-32");
                assert_eq!(extracted.len(), orig.len());
            }
            Err(err) => {
                // Mutation detected or sharing violation: MUST NOT commit corrupt vault and MUST NOT shred source!
                assert!(
                    !vault.exists(),
                    "corrupt vault must NOT exist on failure (err={err:?})"
                );
                assert!(
                    src.is_file(),
                    "source must NOT be shredded when pack-zip fails (err={err:?})"
                );
            }
        }
    }
}

#[test]
fn ext08a_cwd_and_ancestor_and_root_rejected_upfront_before_write_or_shred() {
    let dir = tempdir().expect("tempdir");
    let cwd = std::env::current_dir().expect("current_dir");
    let pw = LockedBytes::from_str_secret("Ext08aCwdPass#2026");

    // 1. Direct validator rejects CWD, parent of CWD, and filesystem root.
    let e_cwd =
        pccryptor_core::validate_dir_safe_to_shred_remove(&cwd).expect_err("CWD must be rejected");
    assert!(matches!(e_cwd, CryptoError::InvalidDestinationType { .. }));

    if let Some(parent) = cwd.parent() {
        let e_parent = pccryptor_core::validate_dir_safe_to_shred_remove(parent)
            .expect_err("CWD ancestor must be rejected");
        assert!(matches!(
            e_parent,
            CryptoError::InvalidDestinationType { .. }
        ));
    }
    if let Some(root) = cwd.ancestors().last() {
        let e_root = pccryptor_core::validate_dir_safe_to_shred_remove(root)
            .expect_err("filesystem root must be rejected");
        assert!(matches!(e_root, CryptoError::InvalidDestinationType { .. }));
    }

    // 2. pack-zip with CWD and shred=true rejects upfront BEFORE writing vault or touching CWD!
    let vault = dir.path().join("cwd_pack.zip.tfs2");
    let e_pack = pack_paths_to_zip_tfs2_atomic_with_shred(
        std::slice::from_ref(&cwd),
        &vault,
        pw.as_bytes(),
        true,
        false,
        true,
        None,
    )
    .expect_err("pack-zip CWD with shred must reject upfront");
    assert!(matches!(
        e_pack,
        pccryptor_core::ArchiveError::Crypto(CryptoError::InvalidDestinationType { .. })
    ));
    assert!(
        !vault.exists(),
        "upfront rejection must write 0 output files"
    );

    // 3. process_path folder encrypt with CWD and shred=true rejects upfront BEFORE writing output!
    let out_dir = dir.path().join("cwd_out");
    let opts = BatchOptions {
        delete_source_after_verify: true,
        ..BatchOptions::encrypt_default()
    };
    let e_proc = process_path(&cwd, &out_dir, &pw, &opts, None, |_| {})
        .expect_err("process_path CWD with shred must reject upfront");
    assert!(matches!(e_proc, CryptoError::InvalidDestinationType { .. }));
    assert!(
        !out_dir.exists(),
        "upfront rejection must create 0 output dirs"
    );
}

#[test]
fn kb_09_r6_01_verify_dest_then_shred_source_and_process_path_abort_mid_shred() {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    let dir = tempdir().expect("tempdir");
    let big_len = 64 * 1024 * 1024usize;

    // 1. `verify_dest_then_shred_source`: cooperative user cancel inside Pass 1 CSPRNG loop.
    // Under `EXT-08` the shred handle holds `share_mode(0)` (so concurrent `File::open` gets
    // `ERROR_SHARING_VIOLATION`), and under `EXT-05` once Pass 1 has overwritten >= 1 byte,
    // user cancellation still finishes `<1 ms` truncate + MFT rename + unlink before returning
    // `Err(CryptoError::Cancelled)` so zero half-overwritten plaintext tail remains on disk.
    let dir1 = dir.path().join("case1");
    fs::create_dir_all(&dir1).expect("create dir1");
    let src1 = dir1.join("verify_shred_mid_cancel.bin");
    let dst1 = dir1.join("verify_shred_mid_cancel.bin.tfs2");
    fs::write(&src1, vec![0xA5u8; big_len]).expect("write src1");
    fs::write(&dst1, b"VERIFIED_DEST_STUB").expect("write dst1");

    let cancel1 = Arc::new(AtomicBool::new(false));
    let done1 = Arc::new(AtomicBool::new(false));
    let cancel1_watch = Arc::clone(&cancel1);
    let done1_watch = Arc::clone(&done1);
    let src1_watch = src1.clone();
    let mut watch_handle: Option<thread::JoinHandle<bool>> = None;

    let res1 = verify_dest_then_shred_source(&src1, &dst1, Some(cancel1.as_ref()), || {
        // Spawn watcher right as verify_dest succeeds; give `shred_file_best_effort` a generous
        // head-start + 5 ms probe cadence (matching Case 2) so our probe `File::open` NEVER
        // collides with shred's own `share_mode(0)` open, then observe `ERROR_SHARING_VIOLATION`
        // during Pass 1 and flip `cancel`.
        watch_handle = Some(thread::spawn(move || {
            thread::sleep(Duration::from_millis(15));
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline && !done1_watch.load(Ordering::Acquire) {
                if let Err(err) = fs::File::open(&src1_watch) {
                    if err.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
                        thread::sleep(Duration::from_millis(2));
                        cancel1_watch.store(true, Ordering::Release);
                        return true;
                    }
                }
                thread::sleep(Duration::from_millis(5));
            }
            cancel1_watch.store(true, Ordering::Release);
            false
        }));
        Ok(())
    });
    done1.store(true, Ordering::Release);
    let saw_pass1_v = watch_handle
        .expect("watcher spawned")
        .join()
        .expect("join watcher");
    assert!(
        saw_pass1_v,
        "KB-09-R6-01/EXT-08: watcher must observe exclusive share_mode(0) lock during Pass 1 (res1={res1:?})"
    );
    assert!(
        matches!(res1, Err(CryptoError::Cancelled)),
        "KB-09-R6-01: verify_dest_then_shred_source must abort cooperatively mid-shred, got {res1:?}"
    );
    assert!(
        !src1.exists(),
        "EXT-05: mid-Pass-1 user-cancelled shred must finish <1 ms truncate + MFT rename + unlink"
    );
    let remaining1: Vec<_> = fs::read_dir(&dir1)
        .expect("read dir1")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(
        remaining1,
        vec![dst1.file_name().expect("dst1 name").to_os_string()],
        "EXT-05: zero leftover MFT-renamed stubs may remain after mid-Pass-1 user cancel"
    );

    // 2. `process_path(..., delete_source_after_verify: true)`: cooperative cancel mid-Pass-1!
    let dir2 = dir.path().join("case2");
    fs::create_dir_all(&dir2).expect("create dir2");
    let src2 = dir2.join("engine_shred_mid_cancel.bin");
    let dst2 = dir2.join("engine_shred_mid_cancel.bin.tfs2");
    fs::write(&src2, vec![0x5Bu8; big_len]).expect("write src2");
    let pw = LockedBytes::from_str_secret("Kb09R601EngineCancel#2026");
    let opts = BatchOptions {
        delete_source_after_verify: true,
        ..BatchOptions::encrypt_default()
    };

    let cancel2 = Arc::new(AtomicBool::new(false));
    let done2 = Arc::new(AtomicBool::new(false));
    let watch_started = Arc::new(AtomicBool::new(false));
    let saw_pass1_e = Arc::new(AtomicBool::new(false));
    let cancel2_cb = Arc::clone(&cancel2);
    let done2_cb = Arc::clone(&done2);
    let watch_started_cb = Arc::clone(&watch_started);
    let saw_pass1_e_cb = Arc::clone(&saw_pass1_e);
    let src2_cb = src2.clone();
    let join_slot: std::sync::Mutex<Option<thread::JoinHandle<()>>> = std::sync::Mutex::new(None);

    let res2 = process_path(&src2, &dst2, &pw, &opts, Some(cancel2.as_ref()), |snap| {
        if snap.processed_bytes >= snap.total_bytes
            && !watch_started_cb.swap(true, Ordering::AcqRel)
        {
            let c = Arc::clone(&cancel2_cb);
            let d = Arc::clone(&done2_cb);
            let s = Arc::clone(&saw_pass1_e_cb);
            let p = src2_cb.clone();
            let h = thread::spawn(move || {
                // Wait past post-encrypt HMAC verify + shred `share_mode(0)` open before probing
                // so our probe `File::open` never races with `shred_file_best_effort`'s open.
                thread::sleep(Duration::from_millis(60));
                let deadline = Instant::now() + Duration::from_secs(15);
                while Instant::now() < deadline && !d.load(Ordering::Acquire) {
                    if let Err(err) = fs::File::open(&p) {
                        if err.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
                            thread::sleep(Duration::from_millis(2));
                            s.store(true, Ordering::Release);
                            c.store(true, Ordering::Release);
                            return;
                        }
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                c.store(true, Ordering::Release);
            });
            if let Ok(mut g) = join_slot.lock() {
                *g = Some(h);
            }
        }
    });
    done2.store(true, Ordering::Release);
    if let Some(h) = join_slot.lock().expect("lock").take() {
        h.join().expect("join engine watcher");
    }
    assert!(
        saw_pass1_e.load(Ordering::Acquire),
        "KB-09-R6-01/EXT-08: engine watcher must observe exclusive share_mode(0) lock during Pass 1 (res2={res2:?})"
    );
    assert!(
        matches!(res2, Err(CryptoError::Cancelled)),
        "KB-09-R6-01: process_path must abort cooperatively mid-shred, got {res2:?}"
    );
    assert!(
        !src2.exists(),
        "EXT-05: mid-Pass-1 user-cancelled process_path shred must finish <1 ms truncate + MFT rename + unlink"
    );
    let remaining2: Vec<_> = fs::read_dir(&dir2)
        .expect("read dir2")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(
        remaining2,
        vec![dst2.file_name().expect("dst2 name").to_os_string()],
        "EXT-05: committed verified dst2 remains and zero leftover MFT stubs exist"
    );
}
