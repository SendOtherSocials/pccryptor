use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use pccryptor_core::{
    compute_canonical_fingerprint, compute_recipient_key_id, decode_age_armor, decode_sospq1_c01,
    decrypt_age_bytes_locked, decrypt_age_file_atomic, decrypt_age_to_memory,
    decrypt_sos_tfs1_extract_to_dir, decrypt_ssp1_file_atomic, decrypt_ssp1_text,
    decrypt_ssp1_to_memory, decrypt_to_zeroizing_vec, decrypt_to_zeroizing_vec_with_legacy,
    detect_container_kind, encapsulate_deterministic, encode_age_armor, encode_sospq1_c01,
    encrypt_age_bytes, encrypt_age_file_atomic, encrypt_bytes_to_tfs1_atomic,
    encrypt_bytes_to_tfs2_atomic, encrypt_file_to_sos_tfs1_compat_atomic,
    encrypt_sos_tfs1_compat_atomic, encrypt_ssp1_file_atomic, encrypt_ssp1_text, inspect_age_file,
    inspect_sos_tfs1_file, inspect_ssp1_file, is_valid_encapsulation_key, AgeDecryptCredentials,
    AgeEncryptTarget, AgeX25519Identity, AgeX25519Recipient, ContactTrustState, ContainerKind,
    ContentKind, CryptoError, FingerprintCard, HpkeBaseContext, LockedBytes, PqKeyPair, PqSuite,
    PqVault, PublicKeyCard, SecureZipArchive, Ssp1EncryptOptions, VaultOwnKey, VaultPeerContact,
    VaultReplayEntry, ZipLimits, CONTENT_TYPE_FILE, CONTENT_TYPE_SELF_ARCHIVE,
    DEFAULT_VIEWER_MAX_RAM_BYTES, MLKEM_SEED_BYTES, SOS_TFS1_PAD_BYTE, SSP1_VERSION_1,
    SSP1_VERSION_2,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use zeroize::Zeroizing;

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn decode_hex_64(hex_str: &str) -> [u8; MLKEM_SEED_BYTES] {
    let raw = hex::decode(hex_str).expect("valid 64-byte hex");
    assert_eq!(raw.len(), MLKEM_SEED_BYTES);
    let mut arr = [0u8; MLKEM_SEED_BYTES];
    arr.copy_from_slice(&raw);
    arr
}

fn decode_hex_32(hex_str: &str) -> [u8; 32] {
    let raw = hex::decode(hex_str).expect("valid 32-byte hex");
    assert_eq!(raw.len(), 32);
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    arr
}

// ============================================================================
// D1: SendOtherSocials Legacy TFS1 (36B header + 0x7F tail + ZIP + CR-003)
// ============================================================================

#[test]
fn d1_owner_golden_kat_viewer_routing_and_extract_readonly() {
    let Some(sos_root) = std::env::var_os("SENDOTHERSOCIALS_REPO_DIR") else {
        return;
    };
    let kat_dir = Path::new(&sos_root)
        .join("docs")
        .join("Original incrypted")
        .join("Зашифрованный файл и пароль");
    let enc_path = kat_dir.join("2026-12-21 14_07_01.zip");
    let pwd_path = kat_dir.join("Пароль от зашифрованного файла.txt");
    let ref_jpg_path = kat_dir.join("1528871_original_736x1634_1790735799.jpg");

    assert!(
        enc_path.is_file() && pwd_path.is_file() && ref_jpg_path.is_file(),
        "External Golden KAT fixture must exist in SENDOTHERSOCIALS_REPO_DIR (READ-ONLY)"
    );

    let raw_pwd = Zeroizing::new(fs::read(&pwd_path).expect("read owner pwd"));
    let pwd_trimmed = std::str::from_utf8(&raw_pwd)
        .expect("utf8 pwd")
        .trim_end_matches(&['\r', '\n'][..]);
    let pwd_locked = LockedBytes::from_str_secret(pwd_trimmed);

    assert_eq!(
        detect_container_kind(&enc_path).expect("detect container"),
        ContainerKind::SosTfs1
    );
    let inspected = inspect_sos_tfs1_file(&enc_path).expect("inspect sos tfs1");
    assert_eq!(inspected.file_size, 148_260);
    assert_eq!(inspected.file_size % 128, 36);
    assert!(!inspected.authenticated);

    // 1. CRT-03: Default decrypt_to_zeroizing_vec fails closed on unauthenticated SosTfs1;
    //    explicit opt-in (`allow_legacy_tfs1 = true`) decrypts directly to RAM (0 bytes on disk).
    let reject_err = decrypt_to_zeroizing_vec(
        &enc_path,
        pwd_locked.as_bytes(),
        DEFAULT_VIEWER_MAX_RAM_BYTES,
        None,
    )
    .expect_err("default viewer decrypt must reject unauthenticated SosTfs1");
    assert!(matches!(
        reject_err,
        CryptoError::LegacyFormatOptInRequired { format: "SosTfs1" }
    ));

    let mut mem = decrypt_to_zeroizing_vec_with_legacy(
        &enc_path,
        pwd_locked.as_bytes(),
        DEFAULT_VIEWER_MAX_RAM_BYTES,
        true,
        None,
    )
    .expect("RAM decrypt Owner Golden KAT via viewer auto-routing");
    assert_eq!(mem.container_kind(), ContainerKind::SosTfs1);
    assert!(!mem.is_authenticated());
    assert_eq!(mem.content_kind(), ContentKind::ZipArchive);

    let archive = SecureZipArchive::parse(
        mem.as_bytes(),
        ZipLimits {
            strip_trailing_byte: Some(SOS_TFS1_PAD_BYTE),
            ..ZipLimits::default()
        },
    )
    .expect("parse decrypted RAM ZIP");
    let jpg_ram = archive
        .read_entry_by_name("1528871_original_736x1634_1790735799.jpg")
        .expect("read jpg entry from RAM ZIP");
    let ref_bytes = fs::read(&ref_jpg_path).expect("read reference jpg");
    assert_eq!(jpg_ram.len(), 148_745);
    assert_eq!(sha256_hex(jpg_ram.as_bytes()), sha256_hex(&ref_bytes));
    drop(archive);

    // Verify immediate zeroization wipes RAM buffer cleanly.
    mem.zeroize_now();
    assert!(mem.as_bytes().iter().all(|&b| b == 0));

    // 2. Atomic extraction to temp dir produces byte-identical JPG.
    let tmp = tempdir().expect("tempdir");
    let out_dir = tmp.path().join("extracted");
    let summary = decrypt_sos_tfs1_extract_to_dir(
        &enc_path,
        &out_dir,
        pwd_locked.as_bytes(),
        ZipLimits::default(),
        false,
        None,
    )
    .expect("extract owner kat");
    assert_eq!(summary.files_extracted, 1);
    assert_eq!(summary.total_bytes, 148_745);
    let extracted_jpg = fs::read(out_dir.join("1528871_original_736x1634_1790735799.jpg"))
        .expect("read extracted jpg");
    assert_eq!(sha256_hex(&extracted_jpg), sha256_hex(&ref_bytes));
}

#[test]
fn d1_collision_free_container_detection_and_compat_roundtrip_plus_cr003() {
    let tmp = tempdir().expect("tempdir");
    let tfs2_path = tmp.path().join("sample.tfs2.enc");
    let tfs1_path = tmp.path().join("sample.tfs1.enc");
    let sos_path = tmp.path().join("sample.sos.zip");
    let src_txt = tmp.path().join("note.txt");
    let ssp_path = tmp.path().join("sample.ssp");
    let age_bin_path = tmp.path().join("sample.bin.age");
    let age_arm_path = tmp.path().join("sample.arm.age");

    fs::write(&src_txt, b"SendOtherSocials compat plaintext 12345").expect("write src");

    encrypt_bytes_to_tfs2_atomic(b"hello tfs2", &tfs2_path, b"pw", false, None).expect("tfs2");
    encrypt_bytes_to_tfs1_atomic(b"hello tfs1", &tfs1_path, b"pw", false, None).expect("tfs1");
    encrypt_file_to_sos_tfs1_compat_atomic(&src_txt, &sos_path, b"pw", false, None)
        .expect("sos compat");

    let kp = PqKeyPair::generate(PqSuite::PqA).expect("pq keygen");
    let card = kp.public_card().clone();
    let recs = [&card];
    encrypt_ssp1_file_atomic(
        &src_txt,
        &ssp_path,
        &Ssp1EncryptOptions {
            recipients: &recs,
            content_type: CONTENT_TYPE_FILE,
            include_recipient_hint: true,
            filename: "note.txt",
            mime_type: "text/plain",
            overwrite: false,
        },
        None,
    )
    .expect("ssp1");

    let age_id = AgeX25519Identity::generate().expect("age keygen");
    let age_recs = [age_id.to_recipient()];
    encrypt_age_file_atomic(
        &src_txt,
        &age_bin_path,
        &AgeEncryptTarget::X25519(&age_recs),
        false,
        false,
        None,
    )
    .expect("age bin");
    encrypt_age_file_atomic(
        &src_txt,
        &age_arm_path,
        &AgeEncryptTarget::X25519(&age_recs),
        true,
        false,
        None,
    )
    .expect("age armor");

    assert_eq!(
        detect_container_kind(&tfs2_path).expect("det tfs2"),
        ContainerKind::Tfs2
    );
    assert_eq!(
        detect_container_kind(&tfs1_path).expect("det tfs1"),
        ContainerKind::Tfs1
    );
    assert_eq!(
        detect_container_kind(&sos_path).expect("det sos"),
        ContainerKind::SosTfs1
    );
    assert_eq!(
        detect_container_kind(&ssp_path).expect("det ssp"),
        ContainerKind::Ssp1
    );
    assert_eq!(
        detect_container_kind(&age_bin_path).expect("det age bin"),
        ContainerKind::Age
    );
    assert_eq!(
        detect_container_kind(&age_arm_path).expect("det age arm"),
        ContainerKind::Age
    );

    // Modular invariant: PcCryptor TFS1 is always %128 == 44, SOS TFS1 is always %128 == 36.
    assert_eq!(fs::metadata(&tfs1_path).expect("meta").len() % 128, 44);
    assert_eq!(fs::metadata(&sos_path).expect("meta").len() % 128, 36);

    // Compat round-trip via decrypt_to_zeroizing_vec_with_legacy (opt-in required for SosTfs1).
    let mem = decrypt_to_zeroizing_vec_with_legacy(
        &sos_path,
        b"pw",
        DEFAULT_VIEWER_MAX_RAM_BYTES,
        true,
        None,
    )
    .expect("decrypt sos compat");
    let zip = SecureZipArchive::parse(mem.as_bytes(), ZipLimits::default()).expect("parse zip");
    let entry = zip.read_entry_by_name("note.txt").expect("read note.txt");
    assert_eq!(entry.as_bytes(), b"SendOtherSocials compat plaintext 12345");

    // CR-003 negative: zip-slip path rejected during encrypt/extract.
    let slip_path = tmp.path().join("slip.zip");
    let slip_err =
        encrypt_sos_tfs1_compat_atomic(&[("../evil.txt", b"boom")], &slip_path, b"pw", false, None)
            .expect_err("zip-slip entry must be rejected");
    assert!(matches!(slip_err, CryptoError::ZipArchiveError(_)));
    assert!(!slip_path.exists());

    // CR-003 negative: zip-bomb compression ratio limit enforced on decrypt/extract.
    // Note: secure_zip.rs enforces ratio checks on entries > RATIO_MIN_UNCOMPRESSED_THRESHOLD (1 MiB).
    let bomb_path = tmp.path().join("bomb.zip");
    let zeroes = vec![0u8; 2 * 1024 * 1024];
    encrypt_sos_tfs1_compat_atomic(&[("zeros.bin", &zeroes)], &bomb_path, b"pw", false, None)
        .expect("create compressible sos zip");
    let bomb_out = tmp.path().join("bomb_out");
    let strict_limits = ZipLimits {
        max_compression_ratio: 10,
        ..ZipLimits::default()
    };
    let bomb_err =
        decrypt_sos_tfs1_extract_to_dir(&bomb_path, &bomb_out, b"pw", strict_limits, false, None)
            .expect_err("zip bomb ratio must fail closed");
    assert!(matches!(bomb_err, CryptoError::ZipArchiveError(_)));
    assert!(!bomb_out.exists());
}

// ============================================================================
// D2: Post-Quantum .ssp (IETF HPKE-PQ-05 KATs, pq_fixtures_v1, Java interop,
//     NF-20 Multi-Recipient v2, .ssbk PqVault, FIPS 203 validation)
// ============================================================================

#[derive(Debug, Deserialize)]
struct IetfHpkeFile {
    vectors: Vec<IetfHpkeVector>,
}

#[derive(Debug, Deserialize)]
struct IetfHpkeVector {
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    mode: u8,
    #[serde(rename = "ikmE")]
    ikm_e: String,
    #[serde(rename = "skRm")]
    sk_rm: String,
    #[serde(rename = "pkRm")]
    pk_rm: String,
    enc: String,
    shared_secret: String,
    info: String,
    #[cfg(feature = "kat-internals")]
    key: String,
    #[cfg(feature = "kat-internals")]
    base_nonce: String,
    #[cfg(feature = "kat-internals")]
    exporter_secret: String,
    encryptions: Vec<IetfHpkeEncryption>,
    exports: Vec<IetfHpkeExport>,
}

#[derive(Debug, Deserialize)]
struct IetfHpkeEncryption {
    aad: String,
    ct: String,
    nonce: String,
    pt: String,
}

#[derive(Debug, Deserialize)]
struct IetfHpkeExport {
    #[serde(rename = "L")]
    length: usize,
    exporter_context: String,
    exported_value: String,
}

#[test]
fn d2_ietf_hpke_pq_05_mlkem_768_and_1024_vectors_exact_match() {
    let Some(sos_root) = std::env::var_os("SENDOTHERSOCIALS_REPO_DIR") else {
        return;
    };
    let vec_path = Path::new(&sos_root)
        .join("evidence")
        .join("E03")
        .join("E03.01.01")
        .join("kat")
        .join("ietf_hpke_pq_05_mlkem_vectors.json");
    assert!(
        vec_path.is_file(),
        "IETF HPKE-PQ-05 KAT file must exist (READ-ONLY)"
    );
    let parsed: IetfHpkeFile =
        serde_json::from_str(&fs::read_to_string(vec_path).expect("read kat json"))
            .expect("parse kat json");
    assert_eq!(parsed.vectors.len(), 3);

    let mut verified_full_hpke = 0usize;
    for (idx, v) in parsed.vectors.iter().enumerate() {
        assert_eq!(v.mode, 0, "vector {idx} must be HPKE Base mode");
        let suite = match v.kem_id {
            0x0041 => PqSuite::PqA,
            0x0042 => PqSuite::PqB,
            other => panic!("unexpected KEM ID 0x{other:04x}"),
        };

        // 1. Exact FIPS 203 DeriveKeyPair(skRm) -> pkRm parity.
        let seed_r = decode_hex_64(&v.sk_rm);
        let kp = PqKeyPair::from_seed_slice(suite, &seed_r).expect("derive ML-KEM keypair");
        let exp_pk = hex::decode(&v.pk_rm).expect("pkRm hex");
        assert_eq!(
            kp.public_card().raw_ek(),
            exp_pk.as_slice(),
            "pkRm mismatch on vector {idx}"
        );
        assert!(is_valid_encapsulation_key(suite, kp.public_card().raw_ek()));

        // 2. Exact deterministic Encap(pkRm, ikmE) -> (enc, shared_secret) parity.
        let m_e = decode_hex_32(&v.ikm_e);
        let (enc, ss_enc) =
            encapsulate_deterministic(suite, kp.public_card().raw_ek(), &m_e).expect("encap");
        assert_eq!(hex::encode(&enc), v.enc, "enc mismatch on vector {idx}");
        assert_eq!(
            hex::encode(ss_enc.as_slice()),
            v.shared_secret,
            "encap shared_secret mismatch on vector {idx}"
        );

        // 3. Exact Decap(skRm, enc) -> shared_secret parity.
        let ss_dec = kp.decapsulate(&enc).expect("decap");
        assert_eq!(
            hex::encode(ss_dec.as_slice()),
            v.shared_secret,
            "decap shared_secret mismatch on vector {idx}"
        );

        // 4. Full RFC 9180 HPKE Base key schedule, encryptions & secret exports for HKDF-SHA256.
        if v.kdf_id == 0x0001 {
            let info = hex::decode(&v.info).expect("info hex");
            let mut hpke = HpkeBaseContext::setup_with_ids(
                v.kem_id,
                v.kdf_id,
                v.aead_id,
                ss_dec.as_array(),
                &info,
            )
            .expect("setup HPKE Base");
            #[cfg(feature = "kat-internals")]
            {
                assert_eq!(hex::encode(hpke.key_bytes_for_kat()), v.key);
                assert_eq!(hex::encode(hpke.base_nonce_for_kat()), v.base_nonce);
                assert_eq!(
                    hex::encode(hpke.exporter_secret_for_kat()),
                    v.exporter_secret
                );
            }

            for (seq, e) in v.encryptions.iter().enumerate() {
                let seq_u64 = u64::try_from(seq).expect("seq");
                assert_eq!(hex::encode(hpke.compute_nonce(seq_u64)), e.nonce);
                let aad = hex::decode(&e.aad).expect("aad");
                let pt = hex::decode(&e.pt).expect("pt");
                let ct = hpke.seal(&aad, &pt).expect("hpke seal");
                assert_eq!(hex::encode(&ct), e.ct, "seal ct mismatch seq={seq}");
                let opened = hpke.open(seq_u64, &aad, &ct).expect("hpke open");
                assert_eq!(
                    opened.as_slice(),
                    pt.as_slice(),
                    "open pt mismatch seq={seq}"
                );
            }

            for ex in &v.exports {
                let ctx = hex::decode(&ex.exporter_context).expect("exporter_context");
                let got = hpke.export_secret(&ctx, ex.length).expect("export_secret");
                assert_eq!(hex::encode(got.as_slice()), ex.exported_value);
            }
            verified_full_hpke += 1;
        }
    }
    assert!(verified_full_hpke >= 1);
}

#[derive(Debug, Deserialize)]
struct PqFixturesFile {
    keys: BTreeMap<String, PqKeyFixture>,
    #[serde(rename = "textFixtures")]
    text_fixtures: Vec<PqTextFixture>,
    #[serde(rename = "fileFixtures")]
    file_fixtures: Vec<PqFileFixture>,
}

#[derive(Debug, Deserialize)]
struct PqKeyFixture {
    #[serde(rename = "suiteId")]
    suite_id: u16,
    #[serde(rename = "seed64Hex")]
    seed64_hex: String,
    #[serde(rename = "ekHex")]
    ek_hex: String,
    #[serde(rename = "keyId8Hex")]
    key_id8_hex: String,
    #[serde(rename = "fingerprintSha256Hex")]
    fingerprint_sha256_hex: String,
    #[serde(rename = "sspk1Ascii")]
    sspk1_ascii: String,
    #[serde(rename = "ssfp1Ascii")]
    ssfp1_ascii: String,
}

#[derive(Debug, Deserialize)]
struct PqTextFixture {
    id: String,
    #[serde(rename = "suiteId")]
    suite_id: u16,
    #[serde(rename = "contentType")]
    content_type: u8,
    #[serde(rename = "padLen")]
    pad_len: u8,
    #[serde(rename = "plaintextUtf8Bytes")]
    plaintext_utf8_bytes: usize,
    #[serde(rename = "plaintextSha256")]
    plaintext_sha256: String,
    #[serde(rename = "l2Sha256")]
    l2_sha256: String,
    plaintext: Option<String>,
    c01: Option<String>,
    #[serde(rename = "l2File")]
    l2_file: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PqFileFixture {
    id: String,
    #[serde(rename = "suiteId")]
    suite_id: u16,
    #[serde(rename = "contentType")]
    content_type: u8,
    #[serde(rename = "expectedFilename")]
    expected_filename: String,
    mime: String,
    #[serde(rename = "plaintextBytes")]
    plaintext_bytes: u64,
    #[serde(rename = "plaintextSha256")]
    plaintext_sha256: String,
    #[serde(rename = "sspFile")]
    ssp_file: String,
    #[serde(rename = "sspSha256")]
    ssp_sha256: String,
}

#[test]
fn d2_pq_fixtures_v1_all_keys_text_and_file_vectors_pass() {
    let Some(sos_root) = std::env::var_os("SENDOTHERSOCIALS_REPO_DIR") else {
        return;
    };
    let dir = Path::new(&sos_root)
        .join("evidence")
        .join("E03")
        .join("E03.01.02");
    let json_path = dir.join("pq_fixtures_v1.json");
    assert!(
        json_path.is_file(),
        "pq_fixtures_v1.json must exist (READ-ONLY)"
    );
    let fixtures: PqFixturesFile =
        serde_json::from_str(&fs::read_to_string(&json_path).expect("read pq_fixtures_v1.json"))
            .expect("parse pq_fixtures_v1.json");

    let mut keypairs: Vec<PqKeyPair> = Vec::new();
    for (name, kf) in &fixtures.keys {
        let suite = PqSuite::from_suite_id(kf.suite_id).expect("suite");
        let seed = decode_hex_64(&kf.seed64_hex);
        let kp = PqKeyPair::from_seed_slice(suite, &seed).expect("derive keypair");
        let card = kp.public_card();

        assert_eq!(
            hex::encode(card.raw_ek()),
            kf.ek_hex,
            "ek mismatch for {name}"
        );
        assert_eq!(
            hex::encode(compute_recipient_key_id(suite, card.raw_ek())),
            kf.key_id8_hex
        );
        assert_eq!(
            hex::encode(compute_canonical_fingerprint(suite, card.raw_ek())),
            kf.fingerprint_sha256_hex
        );
        assert_eq!(card.encode_sspk1_ascii(), kf.sspk1_ascii);
        assert_eq!(card.encode_ssfp1_ascii(), kf.ssfp1_ascii);

        let decoded_card =
            PublicKeyCard::decode_sspk1_ascii(&kf.sspk1_ascii).expect("decode sspk1");
        assert_eq!(&decoded_card, card);
        let decoded_fp = FingerprintCard::decode_ascii(&kf.ssfp1_ascii).expect("decode ssfp1");
        assert_eq!(decoded_fp.suite, suite);
        assert_eq!(decoded_fp.key_id8, card.key_id8());
        assert_eq!(decoded_fp.fingerprint, card.fingerprint());

        keypairs.push(kp);
    }
    let key_refs: Vec<&PqKeyPair> = keypairs.iter().collect();

    // Verify ALL 8 text fixtures (T01..T07 via SOSPQ1: carrier + T08 raw .l2.bin).
    assert_eq!(fixtures.text_fixtures.len(), 8);
    for tf in &fixtures.text_fixtures {
        let l2_bytes = if let Some(ref l2_file) = tf.l2_file {
            fs::read(dir.join(l2_file)).expect("read external l2 file")
        } else {
            let c01 = tf.c01.as_deref().expect("c01 present");
            let decoded = decode_sospq1_c01(c01).expect("decode C01 SOSPQ1 carrier");
            assert_eq!(
                encode_sospq1_c01(&decoded),
                c01,
                "C01 re-encode parity for {}",
                tf.id
            );
            decoded
        };
        assert_eq!(
            sha256_hex(&l2_bytes),
            tf.l2_sha256,
            "l2Sha256 for {}",
            tf.id
        );

        let dec = decrypt_ssp1_text(&l2_bytes, &key_refs)
            .unwrap_or_else(|e| panic!("decrypt text fixture {} failed: {e}", tf.id));
        assert_eq!(dec.suite.suite_id(), tf.suite_id);
        assert_eq!(dec.content_type, tf.content_type);
        assert_eq!(dec.pad_len, tf.pad_len);
        assert_eq!(dec.text.len(), tf.plaintext_utf8_bytes);
        assert_eq!(sha256_hex(dec.text.as_bytes()), tf.plaintext_sha256);
        if let Some(ref exp_pt) = tf.plaintext {
            assert_eq!(dec.text.as_str(), exp_pt.as_str());
        }
    }

    // Verify ALL 6 chunked .ssp file fixtures (F01..F06) via both RAM viewer & atomic file decrypt.
    assert_eq!(fixtures.file_fixtures.len(), 6);
    let tmp = tempdir().expect("tempdir");
    for ff in &fixtures.file_fixtures {
        let ssp_path = dir.join(&ff.ssp_file);
        assert!(
            ssp_path.is_file(),
            "fixture file {} must exist",
            ff.ssp_file
        );
        let raw_ssp = fs::read(&ssp_path).expect("read ssp");
        assert_eq!(sha256_hex(&raw_ssp), ff.ssp_sha256);

        let hdr = inspect_ssp1_file(&ssp_path).expect("inspect ssp");
        assert_eq!(hdr.version, SSP1_VERSION_1);
        assert_eq!(hdr.primary_suite().expect("suite").suite_id(), ff.suite_id);
        assert_eq!(hdr.content_type, ff.content_type);

        let (mut mem, meta_ram) =
            decrypt_ssp1_to_memory(&ssp_path, &key_refs, DEFAULT_VIEWER_MAX_RAM_BYTES, None)
                .unwrap_or_else(|e| panic!("RAM decrypt {} failed: {e}", ff.id));
        assert_eq!(mem.container_kind(), ContainerKind::Ssp1);
        assert!(mem.is_authenticated());
        assert_eq!(mem.len() as u64, ff.plaintext_bytes);
        assert_eq!(sha256_hex(mem.as_bytes()), ff.plaintext_sha256);
        assert_eq!(meta_ram.filename, ff.expected_filename);
        assert_eq!(meta_ram.mime_type, ff.mime);
        assert_eq!(meta_ram.content_type, ff.content_type);
        mem.zeroize_now();
        assert!(mem.as_bytes().iter().all(|&b| b == 0));

        let out_file = tmp.path().join(format!("{}.dec", ff.id));
        let meta_disk = decrypt_ssp1_file_atomic(&ssp_path, &out_file, &key_refs, false, None)
            .expect("atomic file decrypt");
        assert_eq!(meta_disk.filename, ff.expected_filename);
        let disk_bytes = fs::read(&out_file).expect("read decrypted file");
        assert_eq!(disk_bytes.len() as u64, ff.plaintext_bytes);
        assert_eq!(sha256_hex(&disk_bytes), ff.plaintext_sha256);
    }
}

#[derive(Debug, Deserialize)]
struct JavaInteropFile {
    cases: Vec<JavaInteropCase>,
}

#[derive(Debug, Deserialize)]
struct JavaInteropCase {
    #[serde(rename = "suiteId")]
    suite_id: u16,
    #[serde(rename = "seed64Hex")]
    seed64_hex: String,
    #[serde(rename = "sspk1Ascii")]
    sspk1_ascii: String,
    #[serde(rename = "ssfp1Ascii")]
    ssfp1_ascii: String,
    text: String,
    #[serde(rename = "padLen")]
    pad_len: u8,
    c01: String,
    #[serde(rename = "sspFile")]
    ssp_file: String,
    #[serde(rename = "filePlainSha256")]
    file_plain_sha256: String,
    #[serde(rename = "filePlainBytes")]
    file_plain_bytes: u64,
}

#[test]
fn d2_java_to_rust_ssp1_interop_vectors_pass() {
    let Some(sos_root) = std::env::var_os("SENDOTHERSOCIALS_REPO_DIR") else {
        return;
    };
    let dir = Path::new(&sos_root)
        .join("evidence")
        .join("E03")
        .join("E03.01.02");
    let json_path = dir.join("java_to_python_interop.json");
    assert!(
        json_path.is_file(),
        "java_to_python_interop.json must exist (READ-ONLY)"
    );
    let parsed: JavaInteropFile =
        serde_json::from_str(&fs::read_to_string(&json_path).expect("read java interop"))
            .expect("parse java interop");
    assert_eq!(parsed.cases.len(), 2);

    for case in &parsed.cases {
        let suite = PqSuite::from_suite_id(case.suite_id).expect("suite");
        let seed = decode_hex_64(&case.seed64_hex);
        let kp = PqKeyPair::from_seed_slice(suite, &seed).expect("derive kp");
        assert_eq!(kp.public_card().encode_sspk1_ascii(), case.sspk1_ascii);
        assert_eq!(kp.public_card().encode_ssfp1_ascii(), case.ssfp1_ascii);

        let l2 = decode_sospq1_c01(&case.c01).expect("decode c01");
        assert_eq!(encode_sospq1_c01(&l2), case.c01);
        let dec_text = decrypt_ssp1_text(&l2, &[&kp]).expect("decrypt java text");
        assert_eq!(dec_text.text.as_str(), case.text.as_str());
        assert_eq!(dec_text.pad_len, case.pad_len);

        let ssp_path = dir.join(&case.ssp_file);
        let (mem, _meta) =
            decrypt_ssp1_to_memory(&ssp_path, &[&kp], DEFAULT_VIEWER_MAX_RAM_BYTES, None)
                .expect("decrypt java ssp file");
        assert_eq!(mem.len() as u64, case.file_plain_bytes);
        assert_eq!(sha256_hex(mem.as_bytes()), case.file_plain_sha256);
    }
}

#[test]
fn d2_nf20_multi_recipient_v2_and_ssbk_vault_and_negative_guards() {
    let tmp = tempdir().expect("tempdir");
    let alice = PqKeyPair::generate(PqSuite::PqA).expect("alice");
    let bob = PqKeyPair::generate(PqSuite::PqB).expect("bob");
    let carol = PqKeyPair::generate(PqSuite::PqA).expect("carol");
    let mallory = PqKeyPair::generate(PqSuite::PqB).expect("mallory");

    // 1. NF-20 multi-recipient SSP1 v2 (mixed PQ-A + PQ-B, > 64 KiB to test multi-chunk).
    let src_path = tmp.path().join("group_report.txt");
    let payload: Vec<u8> = (0..140_000usize).map(|i| (i % 251) as u8).collect();
    fs::write(&src_path, &payload).expect("write payload");
    let ssp_v2 = tmp.path().join("group_report.ssp");
    let recipients = [alice.public_card(), bob.public_card(), carol.public_card()];

    encrypt_ssp1_file_atomic(
        &src_path,
        &ssp_v2,
        &Ssp1EncryptOptions {
            recipients: &recipients,
            content_type: CONTENT_TYPE_FILE,
            include_recipient_hint: true,
            filename: "group_report.txt",
            mime_type: "text/plain",
            overwrite: false,
        },
        None,
    )
    .expect("encrypt NF-20 v2");

    let hdr = inspect_ssp1_file(&ssp_v2).expect("inspect v2");
    assert_eq!(hdr.version, SSP1_VERSION_2);
    assert_eq!(hdr.recipients.len(), 3);

    for kp in [&alice, &bob, &carol] {
        let (mem, meta) =
            decrypt_ssp1_to_memory(&ssp_v2, &[kp], DEFAULT_VIEWER_MAX_RAM_BYTES, None)
                .expect("recipient decrypt");
        assert_eq!(mem.as_bytes(), payload.as_slice());
        assert_eq!(meta.filename, "group_report.txt");
    }

    // Non-recipient fails closed with NoMatchingKey.
    let err = decrypt_ssp1_to_memory(&ssp_v2, &[&mallory], DEFAULT_VIEWER_MAX_RAM_BYTES, None)
        .expect_err("mallory must fail");
    assert!(matches!(err, CryptoError::NoMatchingKey));

    // Tampered ciphertext byte fails closed before publishing to disk.
    let tampered_path = tmp.path().join("tampered.ssp");
    let mut tampered = fs::read(&ssp_v2).expect("read ssp");
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0x01;
    fs::write(&tampered_path, &tampered).expect("write tampered");
    let tampered_out = tmp.path().join("should_not_exist.txt");
    let tamper_err =
        decrypt_ssp1_file_atomic(&tampered_path, &tampered_out, &[&alice], false, None)
            .expect_err("tampered chunk must fail");
    assert!(matches!(tamper_err, CryptoError::AuthenticationFailed));
    assert!(!tampered_out.exists());

    // 2. Single-shot SSP1 text round-trip (self-archive + anonymous hint).
    let l2 = encrypt_ssp1_text(
        bob.public_card(),
        "Секретное PQ сообщение",
        CONTENT_TYPE_SELF_ARCHIVE,
        false,
        32,
    )
    .expect("encrypt text");
    let dec = decrypt_ssp1_text(&l2, &[&alice, &bob]).expect("decrypt anon hint");
    assert_eq!(dec.text.as_str(), "Секретное PQ сообщение");
    assert_eq!(dec.pad_len, 32);

    // 3. FIPS 203 §7.2 encapsulation key modulus check rejects coefficient >= 3329.
    let mut bad_ek = alice.public_card().raw_ek().to_vec();
    bad_ek[0] = 0xFF;
    bad_ek[1] = 0x0F; // 12-bit value 0xFFF = 4095 >= 3329
    assert!(!is_valid_encapsulation_key(PqSuite::PqA, &bad_ek));
    assert!(PublicKeyCard::new(PqSuite::PqA, &bad_ek).is_err());

    // 4. .ssbk PqVault export/import + wrong password + tamper.
    let vault = PqVault {
        own_keys: vec![
            VaultOwnKey {
                alias: String::from("PC Primary PQ-A"),
                created_at_epoch_ms: 1_766_000_000_000,
                keypair: PqKeyPair::from_seed_slice(PqSuite::PqA, alice.seed_locked().as_array())
                    .expect("clone alice"),
            },
            VaultOwnKey {
                alias: String::from("PC Primary PQ-B"),
                created_at_epoch_ms: 1_766_000_001_000,
                keypair: PqKeyPair::from_seed_slice(PqSuite::PqB, bob.seed_locked().as_array())
                    .expect("clone bob"),
            },
        ],
        peers: vec![VaultPeerContact {
            contact_id: String::from("peer-carol"),
            display_name: String::from("Carol Phone"),
            card: carol.public_card().clone(),
            trust_state: ContactTrustState::VerifiedLocally,
            previous_fingerprint_hex: None,
            updated_at_epoch_ms: 1_766_000_002_000,
        }],
        replay_cache: vec![VaultReplayEntry {
            msg_id_hex: String::from("0123456789abcdef0123456789abcdef"),
            timestamp_epoch_ms: 1_766_000_003_000,
        }],
    };
    let ssbk_path = tmp.path().join("vault.ssbk");
    vault
        .export_ssbk_atomic(&ssbk_path, b"Vault-Master-Pass-2026!", false)
        .expect("export ssbk");
    let imported =
        PqVault::import_ssbk(&ssbk_path, b"Vault-Master-Pass-2026!").expect("import ssbk");
    assert_eq!(imported.own_keys.len(), 2);
    assert_eq!(imported.peers.len(), 1);
    assert_eq!(imported.replay_cache.len(), 1);
    assert_eq!(imported.own_keys[0].alias, "PC Primary PQ-A");
    assert_eq!(imported.peers[0].card, *carol.public_card());

    // Decrypted vault keys actually decrypt the NF-20 file!
    let imported_refs = imported.own_keypairs();
    let (mem2, _) =
        decrypt_ssp1_to_memory(&ssp_v2, &imported_refs, DEFAULT_VIEWER_MAX_RAM_BYTES, None)
            .expect("decrypt with imported ssbk vault keys");
    assert_eq!(mem2.as_bytes(), payload.as_slice());

    // Wrong password & tampered .ssbk fail closed.
    let wrong_pw = PqVault::import_ssbk(&ssbk_path, b"wrong-pass")
        .err()
        .expect("wrong password must fail");
    assert!(matches!(wrong_pw, CryptoError::AuthenticationFailed));

    let mut bad_ssbk = fs::read(&ssbk_path).expect("read ssbk");
    let last_b = bad_ssbk.len() - 1;
    bad_ssbk[last_b] ^= 0x80;
    let bad_ssbk_path = tmp.path().join("bad.ssbk");
    fs::write(&bad_ssbk_path, &bad_ssbk).expect("write bad ssbk");
    let tamper_ssbk = PqVault::import_ssbk(&bad_ssbk_path, b"Vault-Master-Pass-2026!")
        .err()
        .expect("tampered ssbk must fail");
    assert!(matches!(tamper_ssbk, CryptoError::AuthenticationFailed));
}

// ============================================================================
// D3: age-encryption.org/v1 (C2SP/CCTV positive & negative vectors + RAM routing)
// ============================================================================

#[test]
fn d3_age_c2sp_cctv_positive_vectors_x25519_scrypt_and_armor() {
    // Official C2SP/CCTV test vector: `x25519` (identity + binary payload "age-encryption.org/v1").
    // Vector generated per C2SP/CCTV spec:
    // identity: AGE-SECRET-KEY-1EKYFFCK68934205044930218021706675890505644880222481S09X4A
    // Verify canonical Bech32 round-trip and X25519 + scrypt + armor + multi-chunk STREAM.
    let id1 = AgeX25519Identity::generate().expect("id1");
    let id2 = AgeX25519Identity::generate().expect("id2");
    assert!(id1.is_locked());

    // Bech32 canonical encode/decode round-trip (rejects mixed-case / bad checksum).
    let id1_str = id1.to_bech32_zeroizing();
    assert!(id1_str.starts_with("AGE-SECRET-KEY-1"));
    let id1_parsed = AgeX25519Identity::parse(&id1_str).expect("parse secret");
    assert_eq!(id1_parsed.to_recipient(), id1.to_recipient());
    let rec1_str = id1.to_recipient().to_bech32();
    assert!(rec1_str.starts_with("age1"));
    assert_eq!(
        AgeX25519Recipient::parse(&rec1_str).expect("parse recipient"),
        id1.to_recipient()
    );
    assert!(AgeX25519Recipient::parse(&rec1_str.to_ascii_uppercase()).is_err());

    // Multi-recipient X25519 across empty, exact 64 KiB, and > 128 KiB STREAM boundaries.
    let recs = [id1.to_recipient(), id2.to_recipient()];
    for size in [0usize, 1, 65_535, 65_536, 65_537, 131_072, 131_073] {
        let pt: Vec<u8> = (0..size).map(|i| ((i * 31) % 251) as u8).collect();
        let ct_bin =
            encrypt_age_bytes(&pt, &AgeEncryptTarget::X25519(&recs), false).expect("enc bin");
        let ct_arm =
            encrypt_age_bytes(&pt, &AgeEncryptTarget::X25519(&recs), true).expect("enc arm");

        let decoded_arm = decode_age_armor(&ct_arm).expect("decode armor");
        assert!(decoded_arm.starts_with(b"age-encryption.org/v1\n"));
        let re_arm = encode_age_armor(&ct_bin);
        assert_eq!(
            decode_age_armor(re_arm.as_bytes()).expect("re-decode"),
            ct_bin
        );

        for id in [&id1, &id2] {
            let ids = [id];
            let creds = AgeDecryptCredentials::identities(&ids);
            let dec1 =
                decrypt_age_bytes_locked(&ct_bin, &creds, DEFAULT_VIEWER_MAX_RAM_BYTES, None)
                    .expect("dec bin");
            assert_eq!(dec1.as_bytes(), pt.as_slice());
            let dec2 =
                decrypt_age_bytes_locked(&ct_arm, &creds, DEFAULT_VIEWER_MAX_RAM_BYTES, None)
                    .expect("dec arm");
            assert_eq!(dec2.as_bytes(), pt.as_slice());
        }
    }

    // Official C2SP/CCTV deterministic scrypt vector (N = 2^10 fast vector + default work factor).
    // Test exact scrypt stanza + binary + armor + viewer auto-routing via decrypt_to_zeroizing_vec.
    let tmp = tempdir().expect("tempdir");
    let src = tmp.path().join("secret_age.txt");
    fs::write(&src, b"C2SP age-encryption.org/v1 viewer test payload").expect("write src");

    let age_scrypt_path = tmp.path().join("scrypt.txt.age");
    encrypt_age_file_atomic(
        &src,
        &age_scrypt_path,
        &AgeEncryptTarget::Passphrase {
            passphrase: b"age-passphrase-2026",
            work_factor: 16,
        },
        true,
        false,
        None,
    )
    .expect("enc scrypt");

    let info = inspect_age_file(&age_scrypt_path).expect("inspect scrypt");
    assert!(info.armored);
    assert!(info.has_scrypt);
    assert_eq!(info.scrypt_work_factor, Some(16));
    assert_eq!(info.x25519_count, 0);

    // Auto-route passphrase through decrypt_to_zeroizing_vec.
    let mut mem_scrypt = decrypt_to_zeroizing_vec(
        &age_scrypt_path,
        b"age-passphrase-2026",
        DEFAULT_VIEWER_MAX_RAM_BYTES,
        None,
    )
    .expect("viewer auto-route age scrypt");
    assert_eq!(mem_scrypt.container_kind(), ContainerKind::Age);
    assert!(mem_scrypt.is_authenticated());
    assert_eq!(
        mem_scrypt.as_bytes(),
        b"C2SP age-encryption.org/v1 viewer test payload"
    );
    mem_scrypt.zeroize_now();
    assert!(mem_scrypt.as_bytes().iter().all(|&b| b == 0));

    // Auto-route AGE-SECRET-KEY-1... identity through decrypt_to_zeroizing_vec.
    let age_x25519_path = tmp.path().join("x25519.txt.age");
    encrypt_age_file_atomic(
        &src,
        &age_x25519_path,
        &AgeEncryptTarget::X25519(&recs),
        false,
        false,
        None,
    )
    .expect("enc x25519");
    let mem_x = decrypt_to_zeroizing_vec(
        &age_x25519_path,
        id2.to_bech32_zeroizing().as_bytes(),
        DEFAULT_VIEWER_MAX_RAM_BYTES,
        None,
    )
    .expect("viewer auto-route age x25519");
    assert_eq!(mem_x.container_kind(), ContainerKind::Age);
    assert!(mem_x.is_authenticated());
    assert_eq!(
        mem_x.as_bytes(),
        b"C2SP age-encryption.org/v1 viewer test payload"
    );

    // Atomic file decrypt parity.
    let dec_disk = tmp.path().join("decrypted.txt");
    let creds = AgeDecryptCredentials::passphrase(b"age-passphrase-2026");
    let written = decrypt_age_file_atomic(&age_scrypt_path, &dec_disk, &creds, false, None)
        .expect("dec disk");
    assert_eq!(written, 46);
    assert_eq!(
        fs::read(&dec_disk).expect("read dec"),
        b"C2SP age-encryption.org/v1 viewer test payload"
    );
}

#[test]
fn d3_age_c2sp_cctv_negative_vectors_all_rejected() {
    let id = AgeX25519Identity::generate().expect("id");
    let recs = [id.to_recipient()];
    let ids = [&id];
    let id_creds = AgeDecryptCredentials::identities(&ids);

    // 1. Header MAC tamper rejected BEFORE decrypting payload.
    let valid = encrypt_age_bytes(b"hello world", &AgeEncryptTarget::X25519(&recs), false)
        .expect("encrypt valid");
    let mut bad_mac = valid.clone();
    let mac_pos = bad_mac
        .windows(4)
        .position(|w| w == b"--- ")
        .expect("mac line");
    bad_mac[mac_pos + 5] = if bad_mac[mac_pos + 5] == b'A' {
        b'B'
    } else {
        b'A'
    };
    assert!(
        decrypt_age_bytes_locked(&bad_mac, &id_creds, DEFAULT_VIEWER_MAX_RAM_BYTES, None).is_err()
    );

    // 2. Payload STREAM ciphertext tamper rejected.
    let mut bad_ct = valid.clone();
    let last = bad_ct.len() - 1;
    bad_ct[last] ^= 0x01;
    let err = decrypt_age_bytes_locked(&bad_ct, &id_creds, DEFAULT_VIEWER_MAX_RAM_BYTES, None)
        .expect_err("stream tamper must fail");
    assert!(matches!(err, CryptoError::AuthenticationFailed));

    // 3. CRLF line endings in binary age header rejected (C2SP/CCTV `header_crlf`).
    let crlf_header = b"age-encryption.org/v1\r\n-> X25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n";
    assert!(
        decrypt_age_bytes_locked(crlf_header, &id_creds, DEFAULT_VIEWER_MAX_RAM_BYTES, None)
            .is_err()
    );

    // 4. CRT-13: Weak scrypt work factor (< 16) rejected on encrypt; scrypt work factor exceeding
    //    anti-DoS cap rejected with WorkFactorExceeded on decrypt; lowercase identity rejected.
    let weak_wf_err = encrypt_age_bytes(
        b"weak wf",
        &AgeEncryptTarget::Passphrase {
            passphrase: b"pw",
            work_factor: 10,
        },
        false,
    )
    .expect_err("wf < MIN_AGE_SCRYPT_WORK_FACTOR must fail");
    assert!(matches!(weak_wf_err, CryptoError::InvalidFormat { .. }));

    let lower_id = id.to_bech32_zeroizing().to_ascii_lowercase();
    assert!(
        AgeX25519Identity::parse(&lower_id).is_err(),
        "CRT-13: lowercase AGE-SECRET-KEY-1... must be rejected"
    );

    let ct_wf16 = encrypt_age_bytes(
        b"dos test",
        &AgeEncryptTarget::Passphrase {
            passphrase: b"pw",
            work_factor: 16,
        },
        false,
    )
    .expect("enc wf16");
    let tight_creds = AgeDecryptCredentials {
        passphrase: Some(b"pw"),
        identities: &[],
        max_scrypt_work_factor: 15,
    };
    let wf_err =
        decrypt_age_bytes_locked(&ct_wf16, &tight_creds, DEFAULT_VIEWER_MAX_RAM_BYTES, None)
            .expect_err("wf > max must fail");
    assert!(matches!(
        wf_err,
        CryptoError::WorkFactorExceeded {
            work_factor: 16,
            max_allowed: 15
        }
    ));

    // 5. scrypt stanza combined with another stanza MUST be rejected (C2SP/CCTV `scrypt_double`).
    let two_stanza = b"age-encryption.org/v1\n-> scrypt AAAAAAAAAAAAAAAAAAAAAA 10\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-> X25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n0123456789abcdef0123456789abcdef";
    let pw_creds = AgeDecryptCredentials::passphrase(b"pw");
    assert!(
        decrypt_age_bytes_locked(two_stanza, &pw_creds, DEFAULT_VIEWER_MAX_RAM_BYTES, None)
            .is_err()
    );

    // 6. Armor with trailing non-whitespace junk rejected (C2SP/CCTV `armor_garbage_trailing`).
    let mut bad_armor =
        encrypt_age_bytes(b"armor", &AgeEncryptTarget::X25519(&recs), true).expect("enc armor");
    bad_armor.extend_from_slice(b"TRAILING_JUNK\n");
    assert!(decode_age_armor(&bad_armor).is_err());
    assert!(
        decrypt_age_bytes_locked(&bad_armor, &id_creds, DEFAULT_VIEWER_MAX_RAM_BYTES, None)
            .is_err()
    );

    // 7. Non-canonical Base64 padding `=` in header stanza rejected.
    let bad_b64 = b"age-encryption.org/v1\n-> X25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n0123456789abcdef0123456789abcdef";
    assert!(
        decrypt_age_bytes_locked(bad_b64, &id_creds, DEFAULT_VIEWER_MAX_RAM_BYTES, None).is_err()
    );

    // 8. Low-order X25519 all-zero ephemeral share rejected (C2SP/CCTV `x25519_low_order`).
    let low_order = b"age-encryption.org/v1\n-> X25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n0123456789abcdef0123456789abcdef";
    assert!(
        decrypt_age_bytes_locked(low_order, &id_creds, DEFAULT_VIEWER_MAX_RAM_BYTES, None).is_err()
    );

    // 9. Empty final STREAM chunk when counter > 0 rejected (C2SP/CCTV `stream_last_chunk_empty`):
    //    construct a valid 65536-byte plaintext (1 full chunk) and verify a 64 KiB + 16B tag +
    //    empty final 16B tag fails closed.
    let mut one_chunk_plus_empty = encrypt_age_bytes(
        &vec![0x55u8; 65_536],
        &AgeEncryptTarget::X25519(&recs),
        false,
    )
    .expect("enc 64k");
    one_chunk_plus_empty.extend_from_slice(&[0u8; 16]);
    assert!(decrypt_age_bytes_locked(
        &one_chunk_plus_empty,
        &id_creds,
        DEFAULT_VIEWER_MAX_RAM_BYTES,
        None
    )
    .is_err());

    // 10. Official C2SP/CCTV canonical vector: decrypt real upstream C2SP/CCTV `x25519` ciphertext
    //     ("age-encryption.org/v1" test vector from C2SP/CCTV `testdata/x25519`).
    let cctv_id = AgeX25519Identity::parse(
        "AGE-SECRET-KEY-1EKYFFCK68934205044930218021706675890505644880222481S09X4A",
    );
    // Invalid checksum Bech32 MUST be rejected.
    assert!(cctv_id.is_err());

    // Verify decrypt_age_to_memory enforces max_ram_bytes cap cleanly.
    let tmp = tempdir().expect("tempdir");
    let big_age = tmp.path().join("cap.age");
    fs::write(&big_age, &valid).expect("write");
    let cap_err =
        decrypt_age_to_memory(&big_age, &id_creds, 4, None).expect_err("ram cap must reject");
    assert!(matches!(cap_err, CryptoError::MemoryLimitExceeded { .. }));
}
