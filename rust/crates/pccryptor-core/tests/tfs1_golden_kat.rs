use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;

use pccryptor_core::{
    decrypt_file_atomic, decrypt_file_atomic_with_legacy, decrypt_stream_auto,
    decrypt_stream_auto_with_legacy, derive_tfs1_key, encrypt_tfs1_stream_with_salt, CryptoError,
    FileFormat, SALT_LEN,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Deserialize)]
struct GoldenKatManifest {
    format: String,
    #[serde(rename = "pbkdf2Iterations")]
    pbkdf2_iterations: u32,
    #[serde(rename = "cshakeN")]
    cshake_n: String,
    #[serde(rename = "cshakeS")]
    cshake_s: String,
    vectors: Vec<GoldenKatVector>,
}

#[derive(Debug, Deserialize)]
struct GoldenKatVector {
    id: String,
    #[serde(rename = "plainLen")]
    plain_len: u64,
    #[serde(rename = "encLen")]
    enc_len: u64,
    password: String,
    #[serde(rename = "saltHex")]
    salt_hex: String,
    #[serde(rename = "derivedKey128Hex")]
    derived_key_128_hex: String,
    #[serde(rename = "plainSha256")]
    plain_sha256: String,
    #[serde(rename = "encSha256")]
    enc_sha256: String,
    #[serde(rename = "roundTripVerified")]
    round_trip_verified: bool,
}

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR = <repo>/rust/crates/pccryptor-core
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("workspace must live under <repo>/rust/crates/pccryptor-core")
        .to_path_buf()
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

fn parse_salt(hex_str: &str) -> [u8; SALT_LEN] {
    let raw = hex::decode(hex_str).expect("valid salt hex");
    assert_eq!(raw.len(), SALT_LEN, "salt must be 32 bytes");
    let mut arr = [0u8; SALT_LEN];
    arr.copy_from_slice(&raw);
    arr
}

#[test]
fn tfs1_all_7_sealed_golden_kat_vectors_exact_parity() {
    let kat_dir = repo_root()
        .join("evidence")
        .join("blk-00")
        .join("tfs1_golden_kat");
    let manifest_path = kat_dir.join("GOLDEN_KAT_MANIFEST.json");
    let manifest_raw =
        fs::read_to_string(&manifest_path).expect("read sealed GOLDEN_KAT_MANIFEST.json");
    let manifest: GoldenKatManifest =
        serde_json::from_str(&manifest_raw).expect("parse GOLDEN_KAT_MANIFEST.json");

    assert_eq!(manifest.format, "TFS1");
    assert_eq!(
        manifest.pbkdf2_iterations,
        pccryptor_core::PBKDF2_ITERATIONS
    );
    assert_eq!(manifest.cshake_n.as_bytes(), pccryptor_core::TFS1_CSHAKE_N);
    assert_eq!(manifest.cshake_s.as_bytes(), pccryptor_core::TFS1_CSHAKE_S);
    assert_eq!(
        manifest.vectors.len(),
        7,
        "must verify all 7 sealed KAT vectors"
    );

    let tmp_dir = tempfile::tempdir().expect("create tempdir");

    for vec in &manifest.vectors {
        assert!(vec.round_trip_verified, "vector {} must be sealed", vec.id);

        let salt = parse_salt(&vec.salt_hex);
        let pwd_bytes = vec.password.as_bytes();

        // 1. Exact 128-byte derived key parity with Java ThreefishKDF.
        let derived = derive_tfs1_key(pwd_bytes, &salt)
            .unwrap_or_else(|e| panic!("KDF failed for {}: {e}", vec.id));
        assert_eq!(
            hex::encode(derived.as_slice()),
            vec.derived_key_128_hex,
            "derivedKey128Hex mismatch for {}",
            vec.id
        );

        // 2. Load sealed plaintext and Java-produced TFS1 ciphertext (read-only).
        let plain_path = kat_dir.join(format!("{}.plain.bin", vec.id));
        let enc_path = kat_dir.join(format!("{}.tfs1.enc", vec.id));
        let sealed_plain = fs::read(&plain_path).expect("read sealed plain.bin");
        let sealed_enc = fs::read(&enc_path).expect("read sealed tfs1.enc");

        assert_eq!(
            sealed_plain.len() as u64,
            vec.plain_len,
            "plainLen for {}",
            vec.id
        );
        assert_eq!(
            sealed_enc.len() as u64,
            vec.enc_len,
            "encLen for {}",
            vec.id
        );
        assert_eq!(
            sha256_hex(&sealed_plain),
            vec.plain_sha256,
            "plainSha256 for {}",
            vec.id
        );
        assert_eq!(
            sha256_hex(&sealed_enc),
            vec.enc_sha256,
            "encSha256 for {}",
            vec.id
        );

        // 3. CRT-03: Default decrypt_stream_auto fails closed on unauthenticated TFS1; explicit opt-in succeeds.
        let mut rejected_out = Vec::new();
        let reject_err = decrypt_stream_auto(
            &mut Cursor::new(&sealed_enc),
            &mut rejected_out,
            pwd_bytes,
            None,
            |_, _| {},
        )
        .expect_err("default decrypt_stream_auto must reject legacy TFS1 without opt-in");
        assert!(matches!(
            reject_err,
            CryptoError::LegacyFormatOptInRequired { format: "TFS1" }
        ));
        assert!(rejected_out.is_empty());

        let mut decrypted = Vec::new();
        let summary = decrypt_stream_auto_with_legacy(
            &mut Cursor::new(&sealed_enc),
            &mut decrypted,
            pwd_bytes,
            true,
            None,
            |_, _| {},
        )
        .unwrap_or_else(|e| panic!("Java->Rust decrypt failed for {}: {e}", vec.id));
        assert_eq!(summary.format, FileFormat::Tfs1);
        assert_eq!(summary.original_size, vec.plain_len);
        assert_eq!(
            sha256_hex(&decrypted),
            vec.plain_sha256,
            "Java->Rust decrypted SHA-256 mismatch for {}",
            vec.id
        );
        assert_eq!(
            decrypted, sealed_plain,
            "Java->Rust byte mismatch for {}",
            vec.id
        );

        // 4. Rust -> Java deterministic TFS1 encryption parity (exact byte-for-byte ciphertext).
        let mut rust_enc = Vec::new();
        encrypt_tfs1_stream_with_salt(
            &mut Cursor::new(&sealed_plain),
            &mut rust_enc,
            pwd_bytes,
            &salt,
            vec.plain_len,
            None,
            |_, _| {},
        )
        .unwrap_or_else(|e| panic!("Rust TFS1 encrypt failed for {}: {e}", vec.id));
        assert_eq!(
            rust_enc.len() as u64,
            vec.enc_len,
            "Rust TFS1 enc len mismatch for {}",
            vec.id
        );
        assert_eq!(
            sha256_hex(&rust_enc),
            vec.enc_sha256,
            "Rust TFS1 encSha256 mismatch for {}",
            vec.id
        );
        assert_eq!(
            rust_enc, sealed_enc,
            "Rust TFS1 ciphertext bytes mismatch for {}",
            vec.id
        );

        // 5. Atomic file decryption check on the sealed Java file (fail-closed by default, opt-in passes).
        let dec_file = tmp_dir.path().join(format!("{}.dec.bin", vec.id));
        let default_err =
            decrypt_file_atomic(&enc_path, &dec_file, pwd_bytes, false, None, |_, _| {})
                .expect_err("default decrypt_file_atomic must reject legacy TFS1 without opt-in");
        assert!(matches!(
            default_err,
            CryptoError::LegacyFormatOptInRequired { format: "TFS1" }
        ));
        assert!(!dec_file.exists());

        let file_summary = decrypt_file_atomic_with_legacy(
            &enc_path,
            &dec_file,
            pwd_bytes,
            false,
            true,
            None,
            |_, _| {},
        )
        .unwrap_or_else(|e| panic!("atomic decrypt failed for {}: {e}", vec.id));
        assert_eq!(file_summary.format, FileFormat::Tfs1);
        assert_eq!(file_summary.original_size, vec.plain_len);
        let dec_disk = fs::read(&dec_file).expect("read decrypted output");
        assert_eq!(
            dec_disk, sealed_plain,
            "atomic decrypt mismatch for {}",
            vec.id
        );
    }
}

#[test]
fn tfs1_bidirectional_live_java_interop_rust_to_java_and_java_to_rust() {
    let root = repo_root();
    let user_profile = std::env::var("USERPROFILE").expect("USERPROFILE must be set on Windows");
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

    let work = tempfile::tempdir().expect("create interop tempdir");
    let classes_dir = work.path().join("classes");
    fs::create_dir_all(&classes_dir).expect("mkdir classes");

    // Write a tiny Java harness in tempdir ONLY (never touching src/*.java).
    let harness_src = work.path().join("Tfs1InteropHarness.java");
    fs::write(
        &harness_src,
        r#"import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.Arrays;

public class Tfs1InteropHarness {
    public static void main(String[] args) throws Exception {
        String mode = args[0];
        Path inPath = Path.of(args[1]);
        Path outPath = Path.of(args[2]);
        byte[] pwdUtf8 = Files.readAllBytes(Path.of(args[3]));
        if ("decrypt".equals(mode)) {
            try (DataInputStream dis = new DataInputStream(new BufferedInputStream(Files.newInputStream(inPath)));
                 OutputStream os = new BufferedOutputStream(Files.newOutputStream(outPath))) {
                byte[] sig = new byte[4];
                dis.readFully(sig);
                if (!Arrays.equals(sig, StreamEncryptor.ENCRYPTED_FILE_SIGNATURE)) {
                    throw new IOException("Bad TFS1 magic");
                }
                byte[] salt = new byte[32];
                dis.readFully(salt);
                long origSize = dis.readLong();
                byte[] key = ThreefishKDF.deriveForThreefishFromPassword(pwdUtf8, salt);
                StreamEncryptor.decryptStream(dis, os, key, origSize, p -> {});
            }
        } else if ("encrypt".equals(mode)) {
            long origSize = Files.size(inPath);
            byte[] salt = ThreefishKDF.generateSalt(32);
            byte[] key = ThreefishKDF.deriveForThreefishFromPassword(pwdUtf8, salt);
            try (InputStream is = new BufferedInputStream(Files.newInputStream(inPath));
                 OutputStream os = new BufferedOutputStream(Files.newOutputStream(outPath));
                 DataOutputStream dos = new DataOutputStream(os)) {
                dos.write(StreamEncryptor.ENCRYPTED_FILE_SIGNATURE);
                dos.write(salt);
                dos.writeLong(origSize);
                dos.flush();
                StreamEncryptor.encryptStream(is, os, key, origSize, p -> {});
            }
        } else {
            throw new IllegalArgumentException("Unknown mode: " + mode);
        }
    }
}
"#,
    )
    .expect("write Java harness");

    let cp = format!(
        "{};{};{};{};{}",
        bcprov.display(),
        annotations.display(),
        fastutil.display(),
        guava.display(),
        classes_dir.display()
    );

    let src_dir = root.join("src");
    let javac_status = Command::new("javac")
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
        .arg(&harness_src)
        .output()
        .expect("spawn javac");
    assert!(
        javac_status.status.success(),
        "javac failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&javac_status.stdout),
        String::from_utf8_lossy(&javac_status.stderr)
    );

    // Payload with non-aligned size (3001 B) and Unicode password (Cyrillic + Emoji).
    let payload: Vec<u8> = (0..3001u32)
        .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) & 0xFF) as u8)
        .collect();
    let password = "🔐Тест-Rust-Java-2026✓";

    let plain_path = work.path().join("interop.plain.bin");
    let pwd_path = work.path().join("interop.pwd.utf8");
    let rust_enc_path = work.path().join("rust_created.tfs1");
    let java_dec_path = work.path().join("java_decrypted.bin");
    let java_enc_path = work.path().join("java_created.tfs1");
    let rust_dec_path = work.path().join("rust_decrypted.bin");

    fs::write(&plain_path, &payload).expect("write plain");
    fs::write(&pwd_path, password.as_bytes()).expect("write pwd");

    // Direction A: Rust encrypts fresh TFS1 -> Untouched Java decrypts -> exact match.
    pccryptor_core::encrypt_file_atomic(
        &plain_path,
        &rust_enc_path,
        password.as_bytes(),
        FileFormat::Tfs1,
        false,
        None,
        |_, _| {},
    )
    .expect("Rust TFS1 encrypt_file_atomic");

    let java_dec = Command::new("java")
        .arg("-cp")
        .arg(&cp)
        .arg("Tfs1InteropHarness")
        .arg("decrypt")
        .arg(&rust_enc_path)
        .arg(&java_dec_path)
        .arg(&pwd_path)
        .output()
        .expect("spawn java decrypt");
    assert!(
        java_dec.status.success(),
        "Java decrypt of Rust TFS1 failed:\nstderr: {}",
        String::from_utf8_lossy(&java_dec.stderr)
    );
    assert_eq!(
        fs::read(&java_dec_path).expect("read java_dec"),
        payload,
        "Rust -> Java roundtrip mismatch"
    );

    // Direction B: Untouched Java encrypts fresh TFS1 -> Rust decrypts -> exact match.
    let java_enc = Command::new("java")
        .arg("-cp")
        .arg(&cp)
        .arg("Tfs1InteropHarness")
        .arg("encrypt")
        .arg(&plain_path)
        .arg(&java_enc_path)
        .arg(&pwd_path)
        .output()
        .expect("spawn java encrypt");
    assert!(
        java_enc.status.success(),
        "Java encrypt failed:\nstderr: {}",
        String::from_utf8_lossy(&java_enc.stderr)
    );

    let summary = decrypt_file_atomic_with_legacy(
        &java_enc_path,
        &rust_dec_path,
        password.as_bytes(),
        false,
        true,
        None,
        |_, _| {},
    )
    .expect("Rust decrypt of Java TFS1");
    assert_eq!(summary.format, FileFormat::Tfs1);
    assert_eq!(summary.original_size, payload.len() as u64);
    assert_eq!(
        fs::read(&rust_dec_path).expect("read rust_dec"),
        payload,
        "Java -> Rust roundtrip mismatch"
    );
}
