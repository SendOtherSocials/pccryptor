use std::fs;
use std::io::{self, Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::RwLock;
use std::time::Instant;

use pccryptor_core::{
    derive_tfs2_keys, encrypt_file_atomic, inspect_file, process_path, read_full_or_eof,
    verify_file, verify_file_with_legacy, verify_path, BatchOptions, CryptoError, FileFormat,
    LegacyTfs1Policy, LockedBytes, StreamingHmacSha256, SymlinkPolicy, Threefish1024,
    VerifyOptions,
};

/// Prevents multi-threaded functional tests from contending with the throughput benchmark
/// on CPU cores and NTFS `sync_all` flush queues inside the same `cargo test` process.
static TEST_ISOLATION: RwLock<()> = RwLock::new(());

fn deterministic_bytes(len: usize, seed: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            ((i.wrapping_mul(73)
                .wrapping_add(seed.wrapping_mul(31).wrapping_add(17)))
                & 0xFF) as u8
        })
        .collect()
}

fn count_tmp_files_recursive(root: &Path) -> usize {
    if !root.exists() {
        return 0;
    }
    let mut count = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.is_dir() && !meta.file_type().is_symlink() {
                        stack.push(p);
                    } else if p
                        .file_name()
                        .map(|n| n.to_string_lossy().ends_with(".tmp"))
                        .unwrap_or(false)
                    {
                        count += 1;
                    }
                }
            }
        }
    }
    count
}

fn collect_regular_files_recursive(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !root.exists() {
        return out;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.is_dir() && !meta.file_type().is_symlink() {
                        stack.push(p);
                    } else if meta.is_file() {
                        out.push(p);
                    }
                }
            }
        }
    }
    out.sort();
    out
}

fn repo_root() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("workspace under <repo>/rust/crates/pccryptor-core")
        .to_path_buf()
}

#[test]
fn recursive_directory_encrypt_verify_decrypt_preserves_tree_and_empty_dirs() {
    let _shared = TEST_ISOLATION.read().unwrap_or_else(|e| e.into_inner());
    let work = tempfile::tempdir().expect("tempdir");
    let src_dir = work.path().join("source");
    let enc_dir = work.path().join("encrypted");
    let dec_dir = work.path().join("decrypted");

    fs::create_dir_all(src_dir.join("docs").join("nested")).expect("mkdir nested");
    fs::create_dir_all(src_dir.join("empty_folder").join("deep_empty")).expect("mkdir empty");
    fs::create_dir_all(src_dir.join("папка_кириллица")).expect("mkdir cyrillic");

    let cases: Vec<(PathBuf, Vec<u8>)> = vec![
        (PathBuf::from("empty.bin"), Vec::new()),
        (PathBuf::from("one_byte.bin"), vec![0x42]),
        (
            PathBuf::from("docs/boundary_127.dat"),
            deterministic_bytes(127, 1),
        ),
        (
            PathBuf::from("docs/exact_128.dat"),
            deterministic_bytes(128, 2),
        ),
        (
            PathBuf::from("docs/nested/boundary_129.dat"),
            deterministic_bytes(129, 3),
        ),
        (
            PathBuf::from("папка_кириллица/бэкап_🔐.bin"),
            deterministic_bytes(65_537, 4),
        ),
    ];

    for (rel, data) in &cases {
        fs::write(src_dir.join(rel), data).expect("write source file");
    }

    let password = LockedBytes::from_str_secret("🔐Бэкап-Пароль-BLK02!");
    let progress_calls = AtomicUsize::new(0);

    let enc_opts = BatchOptions {
        threads: Some(4),
        ..BatchOptions::encrypt_default()
    };
    let enc_summary = process_path(&src_dir, &enc_dir, &password, &enc_opts, None, |snap| {
        progress_calls.fetch_add(1, Ordering::Relaxed);
        assert!(snap.completed_files <= snap.total_files);
        assert!(snap.processed_bytes <= snap.total_bytes);
    })
    .expect("recursive TFS2 encrypt");

    assert_eq!(enc_summary.files_processed, cases.len() as u64);
    assert_eq!(enc_summary.tfs2_files, cases.len() as u64);
    assert_eq!(enc_summary.tfs1_files, 0);
    assert!(enc_summary.empty_dirs_created >= 1);
    assert!(progress_calls.load(Ordering::Relaxed) >= 2);
    assert!(enc_dir.join("empty_folder").join("deep_empty").is_dir());
    assert_eq!(count_tmp_files_recursive(&enc_dir), 0);

    // Add one legacy TFS1 file inside enc_dir to test mixed TFS2 + TFS1 auto-detection.
    let legacy_plain_src = work.path().join("legacy_plain.bin");
    let legacy_data = deterministic_bytes(300, 99);
    fs::write(&legacy_plain_src, &legacy_data).expect("write legacy plain");
    let legacy_enc_path = enc_dir.join("legacy_file.tfs1");
    encrypt_file_atomic(
        &legacy_plain_src,
        &legacy_enc_path,
        password.as_bytes(),
        FileFormat::Tfs1,
        false,
        None,
        |_, _| {},
    )
    .expect("encrypt legacy TFS1");

    let inspected_tfs2 = inspect_file(&enc_dir.join("docs/exact_128.dat")).expect("inspect tfs2");
    assert_eq!(inspected_tfs2.format, FileFormat::Tfs2);
    assert!(inspected_tfs2.authenticated);
    assert!(inspected_tfs2.size_valid);

    let inspected_tfs1 = inspect_file(&legacy_enc_path).expect("inspect tfs1");
    assert_eq!(inspected_tfs1.format, FileFormat::Tfs1);
    assert!(!inspected_tfs1.authenticated);
    assert!(inspected_tfs1.size_valid);

    // CRT-03: Default VerifyOptions (allow_legacy_tfs1=false) rejects mixed dir containing legacy TFS1.
    let reject_verify = verify_path(
        &enc_dir,
        &password,
        &VerifyOptions {
            symlink_policy: SymlinkPolicy::Reject,
            threads: Some(4),
            allow_legacy_tfs1: false,
        },
        None,
        |_| {},
    )
    .expect_err("default verify_path must reject unauthenticated legacy TFS1");
    assert!(matches!(
        reject_verify,
        CryptoError::BatchFailed { ref source, .. }
            if matches!(source.as_ref(), CryptoError::LegacyFormatOptInRequired { format: "TFS1" })
    ));

    let verify_summary = verify_path(
        &enc_dir,
        &password,
        &VerifyOptions {
            symlink_policy: SymlinkPolicy::Reject,
            threads: Some(4),
            allow_legacy_tfs1: true,
        },
        None,
        |_| {},
    )
    .expect("verify mixed folder");
    assert_eq!(verify_summary.files_verified, (cases.len() + 1) as u64);
    assert_eq!(verify_summary.tfs2_authenticated, cases.len() as u64);
    assert_eq!(verify_summary.tfs1_unauthenticated, 1);

    let dec_opts = BatchOptions {
        threads: Some(4),
        legacy_tfs1_policy: LegacyTfs1Policy::AllowUnauthenticated,
        ..BatchOptions::decrypt_default()
    };
    let dec_summary = process_path(&enc_dir, &dec_dir, &password, &dec_opts, None, |_| {})
        .expect("recursive mixed decrypt");
    assert_eq!(dec_summary.files_processed, (cases.len() + 1) as u64);
    assert_eq!(dec_summary.tfs2_files, cases.len() as u64);
    assert_eq!(dec_summary.tfs1_files, 1);
    assert!(dec_dir.join("empty_folder").join("deep_empty").is_dir());
    assert_eq!(count_tmp_files_recursive(&dec_dir), 0);

    for (rel, expected) in &cases {
        let restored = fs::read(dec_dir.join(rel)).expect("read restored");
        assert_eq!(&restored, expected, "mismatch for {}", rel.display());
    }
    assert_eq!(
        fs::read(dec_dir.join("legacy_file.tfs1")).expect("read restored legacy"),
        legacy_data
    );
}

#[test]
fn overlap_guards_reject_same_path_and_output_inside_input_aud06() {
    let _shared = TEST_ISOLATION.read().unwrap_or_else(|e| e.into_inner());
    let work = tempfile::tempdir().expect("tempdir");
    let in_dir = work.path().join("InFolder");
    fs::create_dir_all(in_dir.join("sub")).expect("mkdir");
    fs::write(in_dir.join("sub/file.bin"), b"important-data").expect("write");

    let password = LockedBytes::from_str_secret("OverlapGuardPwd");
    let opts = BatchOptions::encrypt_default();

    // 1. in == out
    let err = process_path(&in_dir, &in_dir, &password, &opts, None, |_| {})
        .expect_err("in == out must fail");
    assert!(
        matches!(err, CryptoError::SameInputAndOutput),
        "got {err:?}"
    );

    // 2. out inside in (non-existent nested path)
    let nested_nonexistent = in_dir.join("nested_out").join("deeper");
    let err = process_path(&in_dir, &nested_nonexistent, &password, &opts, None, |_| {})
        .expect_err("out inside in must fail");
    assert!(matches!(err, CryptoError::OutputInsideInput), "got {err:?}");
    assert!(
        !in_dir.join("nested_out").exists(),
        "nested output must never be created"
    );

    // 3. out inside in via `..` traversal
    let traversal_inside = in_dir.join("sub").join("..").join("inside_via_dotdot");
    let err = process_path(&in_dir, &traversal_inside, &password, &opts, None, |_| {})
        .expect_err("dotdot out inside in must fail");
    assert!(matches!(err, CryptoError::OutputInsideInput), "got {err:?}");

    // 4. Windows case-insensitive alias for out inside in
    #[cfg(windows)]
    {
        let case_alias = work.path().join("INFOLDER").join("Sub").join("ChildOut");
        let err = process_path(&in_dir, &case_alias, &password, &opts, None, |_| {})
            .expect_err("Windows case-alias out inside in must fail");
        assert!(matches!(err, CryptoError::OutputInsideInput), "got {err:?}");

        let same_case_alias = work.path().join("infolder");
        let err = process_path(&in_dir, &same_case_alias, &password, &opts, None, |_| {})
            .expect_err("Windows case-alias in == out must fail");
        assert!(
            matches!(err, CryptoError::SameInputAndOutput),
            "got {err:?}"
        );
    }

    // 5. Type mismatch: dir -> existing file, and file -> existing dir
    let existing_file = work.path().join("single.bin");
    fs::write(&existing_file, b"plain").expect("write single");
    let err = process_path(&in_dir, &existing_file, &password, &opts, None, |_| {})
        .expect_err("dir -> existing file must fail");
    assert!(
        matches!(err, CryptoError::InvalidDestinationType { .. }),
        "got {err:?}"
    );
    let err = process_path(&existing_file, &in_dir, &password, &opts, None, |_| {})
        .expect_err("file -> existing dir must fail");
    assert!(
        matches!(err, CryptoError::InvalidDestinationType { .. }),
        "got {err:?}"
    );
}

#[test]
fn overwrite_guard_blocks_before_mutating_and_allows_explicit_overwrite() {
    let _shared = TEST_ISOLATION.read().unwrap_or_else(|e| e.into_inner());
    let work = tempfile::tempdir().expect("tempdir");
    let in_dir = work.path().join("in");
    let out_dir = work.path().join("out");
    fs::create_dir_all(&in_dir).expect("mkdir in");
    fs::create_dir_all(&out_dir).expect("mkdir out");

    fs::write(in_dir.join("a.bin"), b"payload-A").expect("write a");
    fs::write(in_dir.join("b.bin"), b"payload-B").expect("write b");

    let sentinel = b"EXISTING_SENTINEL_UNTOUCHED";
    fs::write(out_dir.join("b.bin"), sentinel).expect("write sentinel");

    let password = LockedBytes::from_str_secret("OverwriteTestPwd");
    let err = process_path(
        &in_dir,
        &out_dir,
        &password,
        &BatchOptions::encrypt_default(),
        None,
        |_| {},
    )
    .expect_err("overwrite=false must reject existing destination");
    assert!(
        matches!(err, CryptoError::DestinationExists { .. }),
        "got {err:?}"
    );
    // Pre-flight rejection must leave BOTH existing sentinel AND non-colliding `a.bin` untouched!
    assert_eq!(fs::read(out_dir.join("b.bin")).expect("read b"), sentinel);
    assert!(
        !out_dir.join("a.bin").exists(),
        "pre-flight overwrite check must reject batch before writing any file"
    );
    assert_eq!(count_tmp_files_recursive(&out_dir), 0);

    let overwrite_opts = BatchOptions {
        overwrite: true,
        ..BatchOptions::encrypt_default()
    };
    let summary = process_path(&in_dir, &out_dir, &password, &overwrite_opts, None, |_| {})
        .expect("overwrite=true must succeed");
    assert_eq!(summary.files_processed, 2);
    assert_eq!(count_tmp_files_recursive(&out_dir), 0);
    verify_file(&out_dir.join("b.bin"), password.as_bytes(), None).expect("verify overwritten b");
}

#[cfg(windows)]
#[test]
fn symlink_and_ntfs_junction_reject_and_skip_policies_prevent_loops() {
    let _shared = TEST_ISOLATION.read().unwrap_or_else(|e| e.into_inner());
    let work = tempfile::tempdir().expect("tempdir");
    let in_dir = work.path().join("in");
    let out_dir = work.path().join("out");
    fs::create_dir_all(&in_dir).expect("mkdir in");
    fs::write(in_dir.join("real.bin"), b"safe-content").expect("write real");

    // Create a self-referencing NTFS directory junction inside `in_dir` pointing back to `in_dir`.
    // `mklink /J` works on Windows without Administrator privileges and exercises reparse-point guards!
    let loop_junction = in_dir.join("loop_junction");
    let status = Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(&loop_junction)
        .arg(&in_dir)
        .output()
        .expect("run mklink /J");
    assert!(
        status.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );

    let password = LockedBytes::from_str_secret("JunctionGuardPwd");

    // 1. Default policy (Reject) MUST fail cleanly without writing anything.
    let err = process_path(
        &in_dir,
        &out_dir,
        &password,
        &BatchOptions::encrypt_default(),
        None,
        |_| {},
    )
    .expect_err("default SymlinkPolicy::Reject must reject NTFS junction");
    assert!(
        matches!(err, CryptoError::SymlinkRejected { .. }),
        "got {err:?}"
    );
    assert!(!out_dir.exists());

    // 2. Root input junction MUST ALWAYS be rejected even with SymlinkPolicy::Skip.
    let skip_opts = BatchOptions {
        symlink_policy: SymlinkPolicy::Skip,
        ..BatchOptions::encrypt_default()
    };
    let err = process_path(
        &loop_junction,
        &out_dir,
        &password,
        &skip_opts,
        None,
        |_| {},
    )
    .expect_err("root junction must always be rejected");
    assert!(
        matches!(err, CryptoError::SymlinkRejected { .. }),
        "got {err:?}"
    );

    // 3. Nested junction with SymlinkPolicy::Skip MUST be skipped without infinite recursion.
    let summary = process_path(&in_dir, &out_dir, &password, &skip_opts, None, |_| {})
        .expect("SymlinkPolicy::Skip must succeed safely");
    assert_eq!(summary.files_processed, 1);
    assert_eq!(summary.skipped_symlinks, 1);
    assert!(out_dir.join("real.bin").is_file());
    assert!(!out_dir.join("loop_junction").exists());
    assert_eq!(count_tmp_files_recursive(&out_dir), 0);

    // Cleanup junction explicitly before tempdir drops.
    let _ = fs::remove_dir(&loop_junction);
}

#[test]
fn parallel_cancel_and_mid_batch_corruption_leave_zero_tmp_and_zero_corrupt_files() {
    let _shared = TEST_ISOLATION.read().unwrap_or_else(|e| e.into_inner());
    let work = tempfile::tempdir().expect("tempdir");
    let in_dir = work.path().join("batch_in");
    let enc_dir = work.path().join("batch_enc");
    let cancel_out = work.path().join("cancel_out");
    let fail_out = work.path().join("fail_out");
    fs::create_dir_all(&in_dir).expect("mkdir in");

    for idx in 0..8usize {
        fs::write(
            in_dir.join(format!("file_{idx:02}.bin")),
            deterministic_bytes(300 * 1024 + idx * 17, idx + 1),
        )
        .expect("write input");
    }

    let password = LockedBytes::from_str_secret("ParallelCancelPwd");

    // 1. Mid-batch cancellation across parallel rayon workers -> Cancelled, 0 .tmp, 0 corrupt targets.
    let cancel = AtomicBool::new(false);
    let enc_opts = BatchOptions {
        threads: Some(4),
        ..BatchOptions::encrypt_default()
    };
    let err = process_path(
        &in_dir,
        &cancel_out,
        &password,
        &enc_opts,
        Some(&cancel),
        |snap| {
            if snap.processed_bytes >= 256 * 1024 {
                cancel.store(true, Ordering::Relaxed);
            }
        },
    )
    .expect_err("mid-batch cancel must return Cancelled");
    assert!(matches!(err, CryptoError::Cancelled), "got {err:?}");
    assert_eq!(
        count_tmp_files_recursive(&cancel_out),
        0,
        "0 .tmp files may remain after parallel cancel"
    );
    // Every committed target file (if any completed before cancel) MUST be 100% valid & intact!
    for committed in collect_regular_files_recursive(&cancel_out) {
        verify_file(&committed, password.as_bytes(), None)
            .expect("every committed file after cancel must pass full TFS2 HMAC verification");
    }

    // 2. Encrypt cleanly, then corrupt one file and run parallel decrypt -> BatchFailed(AuthenticationFailed),
    //    0 .tmp files left, and the corrupted file produces 0 output file.
    process_path(&in_dir, &enc_dir, &password, &enc_opts, None, |_| {})
        .expect("clean parallel encrypt");

    let poisoned_rel = "file_03.bin";
    let poisoned_path = enc_dir.join(poisoned_rel);
    let mut bytes = fs::read(&poisoned_path).expect("read poisoned");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    fs::write(&poisoned_path, &bytes).expect("write poisoned");

    let dec_opts = BatchOptions {
        threads: Some(4),
        ..BatchOptions::decrypt_default()
    };
    let err = process_path(&enc_dir, &fail_out, &password, &dec_opts, None, |_| {})
        .expect_err("corrupted file in batch must fail");
    assert!(
        matches!(
            err,
            CryptoError::BatchFailed { ref source, .. }
                if matches!(source.as_ref(), CryptoError::AuthenticationFailed)
        ),
        "got {err:?}"
    );
    assert!(
        !fail_out.join(poisoned_rel).exists(),
        "corrupted TFS2 file must never write an output file"
    );
    assert_eq!(
        count_tmp_files_recursive(&fail_out),
        0,
        "0 .tmp files may remain after mid-batch failure"
    );
}

#[test]
fn rust_vs_untouched_java_throughput_speedup_at_least_10x() {
    let _exclusive = TEST_ISOLATION.write().unwrap_or_else(|e| e.into_inner());
    let root = repo_root();
    let user_profile = std::env::var("USERPROFILE").expect("USERPROFILE must be set");
    let bcprov = PathBuf::from(&user_profile)
        .join(".m2")
        .join("repository")
        .join("org")
        .join("bouncycastle")
        .join("bcprov-jdk15to18")
        .join("1.81")
        .join("bcprov-jdk15to18-1.81.jar");
    let annotations = PathBuf::from(&user_profile)
        .join(".gradle")
        .join("caches")
        .join("modules-2")
        .join("files-2.1")
        .join("org.jetbrains")
        .join("annotations")
        .join("26.1.0")
        .join("c1e9226d7ca6661020c58c94397da0cc3673d5e4")
        .join("annotations-26.1.0.jar");
    let fastutil = PathBuf::from(&user_profile)
        .join(".m2")
        .join("repository")
        .join("it")
        .join("unimi")
        .join("dsi")
        .join("fastutil")
        .join("8.5.16")
        .join("fastutil-8.5.16.jar");
    let guava = PathBuf::from(&user_profile)
        .join(".m2")
        .join("repository")
        .join("com")
        .join("google")
        .join("guava")
        .join("guava")
        .join("33.4.8-jre")
        .join("guava-33.4.8-jre.jar");

    if !bcprov.is_file() || !annotations.is_file() || !fastutil.is_file() || !guava.is_file() {
        return;
    }

    let work = tempfile::tempdir().expect("bench tempdir");
    let classes_dir = work.path().join("classes");
    fs::create_dir_all(&classes_dir).expect("mkdir classes");

    // Compile untouched Java reference classes (DEC-001) + tiny benchmark runner in tempdir ONLY.
    let bench_java = work.path().join("JavaStreamBench.java");
    fs::write(
        &bench_java,
        r#"import java.io.*;
import java.nio.file.*;

public class JavaStreamBench {
    public static void main(String[] args) throws Exception {
        Path inPath = Path.of(args[0]);
        Path outPath = Path.of(args[1]);
        byte[] pwdUtf8 = Files.readAllBytes(Path.of(args[2]));
        long origSize = Files.size(inPath);

        // Warmup small 256 KiB pass to let HotSpot JIT compile ThreefishEngine before timing.
        byte[] warmData = new byte[256 * 1024];
        byte[] warmKey = new byte[128];
        StreamEncryptor.encryptStream(
            new ByteArrayInputStream(warmData),
            OutputStream.nullOutputStream(),
            warmKey,
            warmData.length,
            p -> {}
        );

        // 1. Pure streaming cipher pass (ByteArrayInputStream -> nullOutputStream, zero disk jitter):
        //    symmetric median of 5 passes matching Rust's 5 passes, directly measuring legacy AUD-05
        //    ThreefishEngine per-block re-init overhead.
        byte[] payloadBytes = Files.readAllBytes(inPath);
        long[] javaStreamSamples = new long[5];
        for (int i = 0; i < 5; i++) {
            long ts0 = System.nanoTime();
            StreamEncryptor.encryptStream(
                new ByteArrayInputStream(payloadBytes),
                OutputStream.nullOutputStream(),
                warmKey,
                payloadBytes.length,
                p -> {}
            );
            javaStreamSamples[i] = System.nanoTime() - ts0;
        }
        java.util.Arrays.sort(javaStreamSamples);
        long javaPureStreamNs = javaStreamSamples[2];

        // 2. Full end-to-end on-disk file encrypt (PBKDF2-300k + cSHAKE256 + StreamEncryptor).
        long t0 = System.nanoTime();
        byte[] salt = ThreefishKDF.generateSalt(32);
        byte[] key = ThreefishKDF.deriveForThreefishFromPassword(pwdUtf8, salt);
        long tKdf = System.nanoTime();
        try (InputStream is = new BufferedInputStream(Files.newInputStream(inPath), 256 * 1024);
             OutputStream os = new BufferedOutputStream(Files.newOutputStream(outPath), 256 * 1024);
             DataOutputStream dos = new DataOutputStream(os)) {
            dos.write(StreamEncryptor.ENCRYPTED_FILE_SIGNATURE);
            dos.write(salt);
            dos.writeLong(origSize);
            dos.flush();
            StreamEncryptor.encryptStream(is, os, key, origSize, p -> {});
        }
        long tEnd = System.nanoTime();
        System.out.println(javaPureStreamNs + " " + (tEnd - t0) + " " + (tKdf - t0) + " " + (tEnd - tKdf));
    }
}
"#,
    )
    .expect("write JavaStreamBench.java");

    let cp = format!(
        "{};{};{};{};{}",
        bcprov.display(),
        annotations.display(),
        fastutil.display(),
        guava.display(),
        classes_dir.display()
    );
    let src_dir = root.join("src");
    let javac_out = Command::new("javac")
        .arg("-encoding")
        .arg("UTF-8")
        .arg("-cp")
        .arg(&cp)
        .arg("-d")
        .arg(&classes_dir)
        .arg(src_dir.join("SecureRandomProvider.java"))
        .arg(src_dir.join("SecureWipeUtil.java"))
        .arg(src_dir.join("ThreefishKDF.java"))
        .arg(src_dir.join("StreamEncryptor.java"))
        .arg(&bench_java)
        .output()
        .expect("run javac");
    assert!(
        javac_out.status.success(),
        "javac failed: {}",
        String::from_utf8_lossy(&javac_out.stderr)
    );

    // Representative 32 MiB binary payload (large enough that streaming cipher throughput dominates
    // 300k PBKDF2 KDF overhead fairly for both Java and Rust).
    const PAYLOAD_BYTES: usize = 32 * 1024 * 1024;
    let payload = deterministic_bytes(PAYLOAD_BYTES, 7);
    let in_file = work.path().join("bench_32m.bin");
    let pwd_file = work.path().join("bench_pwd.utf8");
    let java_out = work.path().join("java_32m.tfs1");
    let rust_tfs1_out = work.path().join("rust_32m.tfs1");
    let rust_tfs2_out = work.path().join("rust_32m.tfs2");

    let password = LockedBytes::from_str_secret("Benchmark-Password-2026!");
    fs::write(&in_file, &payload).expect("write bench payload");
    fs::write(&pwd_file, password.as_bytes()).expect("write bench pwd");

    // 1. Measure untouched Java StreamEncryptor + ThreefishKDF (end-to-end file encrypt, post-JIT warmup).
    let java_run = Command::new("java")
        .arg("-cp")
        .arg(&cp)
        .arg("JavaStreamBench")
        .arg(&in_file)
        .arg(&java_out)
        .arg(&pwd_file)
        .output()
        .expect("run java benchmark");
    assert!(
        java_run.status.success(),
        "Java benchmark failed: {}",
        String::from_utf8_lossy(&java_run.stderr)
    );
    let java_stdout = String::from_utf8_lossy(&java_run.stdout);
    let mut parts = java_stdout.split_whitespace();
    let java_pure_stream_ns: u64 = parts
        .next()
        .expect("java pure stream ns")
        .parse()
        .expect("parse Java pure stream nanos");
    let java_ns: u64 = parts
        .next()
        .expect("java total ns")
        .parse()
        .expect("parse Java elapsed nanos");
    let java_kdf_ns: u64 = parts
        .next()
        .expect("java kdf ns")
        .parse()
        .expect("parse Java KDF nanos");
    let java_disk_stream_ns: u64 = parts
        .next()
        .expect("java disk stream ns")
        .parse()
        .expect("parse Java disk stream nanos");

    // 2. Measure Rust pure streaming Threefish-1024 (2 MiB L3-resident chunked Cursor -> io::sink,
    //    matching `format.rs::STREAM_CHUNK_BYTES` and Java's ByteArrayInputStream -> nullOutputStream
    //    setup to directly measure the AUD-05 fix).
    let bench_salt = [0x5Au8; 32];
    let t_kdf = Instant::now();
    let rust_tfs2_keys = derive_tfs2_keys(password.as_bytes(), &bench_salt).expect("rust kdf");
    let rust_kdf_ms = t_kdf.elapsed().as_secs_f64() * 1000.0;

    let cipher = Threefish1024::new(rust_tfs2_keys.enc_key.as_array());
    // Symmetric 1 MiB warmup matching Java's warmup so rayon's worker pool is already initialized.
    let mut warm_buf = vec![0u8; 1024 * 1024];
    cipher
        .encrypt_blocks_in_place(&mut warm_buf, 0)
        .expect("warmup encrypt");

    // Symmetric median of 5 passes (after warmup + brief thread-pool settle) to eliminate
    // single-sample OS preemption noise without relaxing the >= 10x DoD threshold.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let mut chunk_buf = vec![0u8; 2 * 1024 * 1024];
    let mut rust_stream_samples_ns = [0u64; 5];
    for sample in &mut rust_stream_samples_ns {
        let t_stream = Instant::now();
        let mut reader = Cursor::new(payload.as_slice());
        let mut sink = io::sink();
        let mut block_counter = 0u64;
        loop {
            let n = read_full_or_eof(&mut reader, &mut chunk_buf).expect("read chunk");
            if n == 0 {
                break;
            }
            cipher
                .encrypt_blocks_in_place(&mut chunk_buf[..n], block_counter)
                .expect("chunk encrypt");
            sink.write_all(&chunk_buf[..n]).expect("write sink");
            block_counter += (n / 128) as u64;
        }
        *sample = t_stream.elapsed().as_nanos() as u64;
    }
    rust_stream_samples_ns.sort_unstable();
    let rust_pure_stream_ms = rust_stream_samples_ns[2] as f64 / 1_000_000.0;

    let t_mac = Instant::now();
    let mut mac = StreamingHmacSha256::new(rust_tfs2_keys.mac_key.as_slice());
    mac.update(&payload);
    let _tag = mac.finalize_tag();
    let rust_mac_ms = t_mac.elapsed().as_secs_f64() * 1000.0;

    // 3. Measure Rust atomic TFS1 end-to-end on-disk encryption (PBKDF2-300k + cSHAKE256 + atomic sync_all).
    //    Median of 3 clean samples eliminates transient NTFS `sync_all` jitter while strictly
    //    preserving exact `>= 2.0x` threshold (`PCC-GAP-13`).
    let mut rust_tfs1_samples_ns = [0u64; 3];
    for sample in &mut rust_tfs1_samples_ns {
        let _ = fs::remove_file(&rust_tfs1_out);
        let t_tfs1 = Instant::now();
        encrypt_file_atomic(
            &in_file,
            &rust_tfs1_out,
            password.as_bytes(),
            FileFormat::Tfs1,
            false,
            None,
            |_, _| {},
        )
        .expect("Rust TFS1 bench");
        *sample = t_tfs1.elapsed().as_nanos() as u64;
    }
    rust_tfs1_samples_ns.sort_unstable();
    let rust_tfs1_ns = rust_tfs1_samples_ns[1];

    // 4. Measure Rust atomic TFS2 end-to-end on-disk encryption (Encrypt-then-MAC HMAC-SHA256 + atomic sync_all).
    //    Median of 3 clean samples eliminates transient NTFS `sync_all` jitter while strictly
    //    preserving exact `>= 1.5x` threshold (`PCC-GAP-13`).
    let mut rust_tfs2_samples_ns = [0u64; 3];
    for sample in &mut rust_tfs2_samples_ns {
        let _ = fs::remove_file(&rust_tfs2_out);
        let t_tfs2 = Instant::now();
        encrypt_file_atomic(
            &in_file,
            &rust_tfs2_out,
            password.as_bytes(),
            FileFormat::Tfs2,
            false,
            None,
            |_, _| {},
        )
        .expect("Rust TFS2 bench");
        *sample = t_tfs2.elapsed().as_nanos() as u64;
    }
    rust_tfs2_samples_ns.sort_unstable();
    let rust_tfs2_ns = rust_tfs2_samples_ns[1];

    verify_file_with_legacy(&rust_tfs1_out, password.as_bytes(), true, None)
        .expect("verify rust_32m.tfs1");
    let tfs2_verify =
        verify_file(&rust_tfs2_out, password.as_bytes(), None).expect("verify rust_32m.tfs2");
    assert!(tfs2_verify.mac_verified);

    let java_pure_stream_ms = java_pure_stream_ns as f64 / 1_000_000.0;
    let java_ms = java_ns as f64 / 1_000_000.0;
    let java_kdf_ms = java_kdf_ns as f64 / 1_000_000.0;
    let java_disk_stream_ms = java_disk_stream_ns as f64 / 1_000_000.0;
    let rust_tfs1_ms = rust_tfs1_ns as f64 / 1_000_000.0;
    let rust_tfs2_ms = rust_tfs2_ns as f64 / 1_000_000.0;
    let mb = PAYLOAD_BYTES as f64 / (1024.0 * 1024.0);
    let java_stream_mbs = mb / (java_pure_stream_ms / 1000.0);
    let rust_stream_mbs = mb / (rust_pure_stream_ms / 1000.0);
    let stream_speedup = java_pure_stream_ms / rust_pure_stream_ms;
    let java_mbs = mb / (java_ms / 1000.0);
    let rust_tfs1_mbs = mb / (rust_tfs1_ms / 1000.0);
    let rust_tfs2_mbs = mb / (rust_tfs2_ms / 1000.0);
    let speedup_tfs1_e2e = java_ms / rust_tfs1_ms;
    let speedup_tfs2_e2e = java_ms / rust_tfs2_ms;

    println!(
        "[BENCH STREAM 32 MiB (AUD-05)] Java StreamEncryptor: {java_pure_stream_ms:.1} ms \
         ({java_stream_mbs:.2} MiB/s) | Rust Threefish-1024 stream: {rust_pure_stream_ms:.1} ms \
         ({rust_stream_mbs:.2} MiB/s, {stream_speedup:.2}x speedup) | Rust HMAC-SHA256: \
         {rust_mac_ms:.1} ms ({:.2} MiB/s)",
        mb / (rust_mac_ms / 1000.0)
    );
    println!(
        "[BENCH E2E DISK 32 MiB (incl. PBKDF2-300k)] Java TFS1 (KDF {java_kdf_ms:.1}ms + \
         stream {java_disk_stream_ms:.1}ms, non-atomic, no MAC): {java_ms:.1} ms ({java_mbs:.2} MiB/s) | \
         Rust TFS1 (KDF {rust_kdf_ms:.1}ms + atomic sync_all): {rust_tfs1_ms:.1} ms \
         ({rust_tfs1_mbs:.2} MiB/s, {speedup_tfs1_e2e:.2}x) | Rust TFS2 (EtM + HMAC-SHA256 + \
         atomic sync_all): {rust_tfs2_ms:.1} ms ({rust_tfs2_mbs:.2} MiB/s, {speedup_tfs2_e2e:.2}x)"
    );

    assert!(
        stream_speedup >= 10.0,
        "Expected Rust streaming Threefish-1024 speedup >= 10x vs untouched Java StreamEncryptor, \
         got {stream_speedup:.2}x (Java {java_pure_stream_ms:.1} ms vs Rust {rust_pure_stream_ms:.1} ms)"
    );
    assert!(
        speedup_tfs1_e2e >= 2.0,
        "Expected Rust end-to-end atomic TFS1 (incl. PBKDF2-300k + sync_all) >= 2x vs Java, \
         got {speedup_tfs1_e2e:.2}x"
    );
    assert!(
        speedup_tfs2_e2e >= 1.5,
        "Expected Rust end-to-end atomic TFS2 (incl. PBKDF2-300k + HMAC-SHA256 + sync_all) >= 1.5x vs unauthenticated Java, \
         got {speedup_tfs2_e2e:.2}x"
    );
}

#[test]
fn preflight_rejects_empty_dir_and_nested_ancestor_colliding_with_existing_file() {
    let _shared = TEST_ISOLATION.read().unwrap_or_else(|e| e.into_inner());
    let work = tempfile::tempdir().expect("tempdir");
    let password = LockedBytes::from_str_secret("DestinationCollisionPwd");
    let opts = BatchOptions::encrypt_default();

    // Case 1 (KB-02-05a): empty directory in src colliding with an existing regular file in dst.
    let src_empty = work.path().join("src_empty");
    let dst_empty = work.path().join("dst_empty");
    fs::create_dir_all(src_empty.join("empty_sub")).expect("mkdir src empty_sub");
    fs::create_dir_all(&dst_empty).expect("mkdir dst_empty");
    fs::write(dst_empty.join("empty_sub"), b"existing-file-blocker").expect("write blocker");

    let err = process_path(&src_empty, &dst_empty, &password, &opts, None, |_| {})
        .expect_err("empty dir colliding with existing regular file must fail");
    assert!(
        matches!(err, CryptoError::InvalidDestinationType { .. }),
        "expected InvalidDestinationType, got {err:?}"
    );
    assert_eq!(
        fs::read(dst_empty.join("empty_sub")).expect("read blocker"),
        b"existing-file-blocker"
    );

    // Case 2 (KB-02-05b): nested file under existing regular file in dst MUST fail in pre-flight
    // BEFORE writing any sibling files (`a_sibling.bin`).
    let src_nested = work.path().join("src_nested");
    let dst_nested = work.path().join("dst_nested");
    fs::create_dir_all(src_nested.join("sub")).expect("mkdir src sub");
    fs::write(src_nested.join("a_sibling.bin"), b"sibling-data").expect("write sibling");
    fs::write(src_nested.join("sub").join("child.bin"), b"nested-data").expect("write child");
    fs::create_dir_all(&dst_nested).expect("mkdir dst_nested");
    fs::write(dst_nested.join("sub"), b"file-not-a-dir").expect("write file-not-a-dir");

    let err = process_path(&src_nested, &dst_nested, &password, &opts, None, |_| {})
        .expect_err("nested file under existing regular file must fail in pre-flight");
    assert!(
        matches!(err, CryptoError::InvalidDestinationType { .. }),
        "expected InvalidDestinationType, got {err:?}"
    );
    assert!(
        !dst_nested.join("a_sibling.bin").exists(),
        "pre-flight rejection must write 0 sibling files"
    );
    assert_eq!(count_tmp_files_recursive(&dst_nested), 0);
}

#[cfg(windows)]
#[test]
fn preflight_rejects_existing_destination_ntfs_junction_escape() {
    let _shared = TEST_ISOLATION.read().unwrap_or_else(|e| e.into_inner());
    let work = tempfile::tempdir().expect("tempdir");
    let src = work.path().join("src");
    let dst = work.path().join("dst");
    let victim_outside = work.path().join("victim_outside");
    fs::create_dir_all(src.join("sub")).expect("mkdir src/sub");
    fs::create_dir_all(&dst).expect("mkdir dst");
    fs::create_dir_all(&victim_outside).expect("mkdir victim_outside");
    fs::write(src.join("sub").join("secret.bin"), b"must-not-escape").expect("write secret");
    fs::write(src.join("a_sibling.bin"), b"sibling").expect("write sibling");

    let dst_sub_junction = dst.join("sub");
    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            dst_sub_junction.to_str().expect("utf8"),
            victim_outside.to_str().expect("utf8"),
        ])
        .output()
        .expect("mklink /J dst/sub");
    assert!(
        status.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );

    let password = LockedBytes::from_str_secret("JunctionDstEscapePwd");
    for policy in [SymlinkPolicy::Reject, SymlinkPolicy::Skip] {
        let opts = BatchOptions {
            symlink_policy: policy,
            ..BatchOptions::encrypt_default()
        };
        let err = process_path(&src, &dst, &password, &opts, None, |_| {})
            .expect_err("existing destination junction must ALWAYS be rejected");
        assert!(
            matches!(err, CryptoError::SymlinkRejected { .. }),
            "expected SymlinkRejected for policy={policy:?}, got {err:?}"
        );
        assert!(
            !victim_outside.join("secret.bin").exists(),
            "junction target outside dst must remain untouched"
        );
        assert!(
            !dst.join("a_sibling.bin").exists(),
            "pre-flight rejection must write 0 sibling files"
        );
    }

    let _ = fs::remove_dir(&dst_sub_junction);
}

#[test]
fn single_file_process_and_verify_honor_threads_option() {
    let _shared = TEST_ISOLATION.read().unwrap_or_else(|e| e.into_inner());
    let work = tempfile::tempdir().expect("tempdir");
    let plain = work.path().join("single.bin");
    let enc = work.path().join("single.tfs2");
    let dec = work.path().join("single_dec.bin");
    let payload = deterministic_bytes(300 * 1024, 19);
    fs::write(&plain, &payload).expect("write plain");
    let password = LockedBytes::from_str_secret("SingleFileThreadsPwd");

    let enc_opts = BatchOptions {
        threads: Some(1),
        ..BatchOptions::encrypt_default()
    };
    let enc_observed = AtomicUsize::new(0);
    process_path(&plain, &enc, &password, &enc_opts, None, |snap| {
        if snap.current_file.is_some() {
            enc_observed.store(rayon::current_num_threads(), Ordering::Relaxed);
        }
    })
    .expect("single-file encrypt threads=1");
    assert_eq!(
        enc_observed.load(Ordering::Relaxed),
        1,
        "single-file encrypt with threads=Some(1) must execute inside 1-thread rayon pool"
    );

    let verify_opts = VerifyOptions {
        symlink_policy: SymlinkPolicy::Reject,
        threads: Some(1),
        allow_legacy_tfs1: false,
    };
    let verify_observed = AtomicUsize::new(0);
    verify_path(&enc, &password, &verify_opts, None, |snap| {
        if snap.current_file.is_some() {
            verify_observed.store(rayon::current_num_threads(), Ordering::Relaxed);
        }
    })
    .expect("single-file verify threads=1");
    assert_eq!(
        verify_observed.load(Ordering::Relaxed),
        1,
        "single-file verify with threads=Some(1) must execute inside 1-thread rayon pool"
    );

    let dec_opts = BatchOptions {
        threads: Some(1),
        ..BatchOptions::decrypt_default()
    };
    let dec_observed = AtomicUsize::new(0);
    process_path(&enc, &dec, &password, &dec_opts, None, |snap| {
        if snap.current_file.is_some() {
            dec_observed.store(rayon::current_num_threads(), Ordering::Relaxed);
        }
    })
    .expect("single-file decrypt threads=1");
    assert_eq!(
        dec_observed.load(Ordering::Relaxed),
        1,
        "single-file decrypt with threads=Some(1) must execute inside 1-thread rayon pool"
    );
    assert_eq!(fs::read(&dec).expect("read dec"), payload);
}
