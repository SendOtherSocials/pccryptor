//! End-to-end CLI tests for opt-in post-verification original file shredding (`--shred-source`,
//! `BLK-09B` / `DEC-005`).

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use tempfile::tempdir;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pccryptor-cli")
}

fn cli_cmd() -> Command {
    let mut cmd = Command::new(cli_bin());
    cmd.env("PCCRYPTOR_LANG", "en");
    cmd
}

fn run_cli_with_stdin(args: &[&str], stdin_data: &str) -> std::process::Output {
    let mut child = cli_cmd()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pccryptor-cli");
    {
        let stdin = child.stdin.as_mut().expect("stdin piped");
        stdin.write_all(stdin_data.as_bytes()).expect("write stdin");
    }
    child.wait_with_output().expect("wait cli")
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
                        .is_some_and(|n| n.to_string_lossy().ends_with(".tmp"))
                    {
                        count += 1;
                    }
                }
            }
        }
    }
    count
}

#[test]
fn cli_default_never_shreds_and_decrypt_commands_reject_shred_source() {
    let dir = tempdir().expect("tempdir");
    let src = dir.path().join("keep_me.txt");
    let enc = dir.path().join("keep_me.txt.tfs2");
    let dec = dir.path().join("restored.txt");
    let payload = b"CLI_DEFAULT_KEEP_ORIGINAL_BLK09";
    fs::write(&src, payload).expect("write src");

    // 1. Default encrypt MUST NOT delete or modify source.
    let out = run_cli_with_stdin(
        &[
            "encrypt",
            src.to_str().expect("utf8"),
            enc.to_str().expect("utf8"),
            "--password-stdin",
            "--quiet",
        ],
        "KeepPass#09\n",
    );
    assert!(
        out.status.success(),
        "default encrypt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(&src).expect("read src"), payload);

    // 2. `decrypt --shred-source` MUST fail with usage error (exit 2) and keep source untouched.
    let dec_reject = run_cli_with_stdin(
        &[
            "decrypt",
            enc.to_str().expect("utf8"),
            dec.to_str().expect("utf8"),
            "--shred-source",
            "--password-stdin",
            "--quiet",
        ],
        "KeepPass#09\n",
    );
    assert_eq!(dec_reject.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&dec_reject.stderr).contains("--shred-source"),
        "stderr={}",
        String::from_utf8_lossy(&dec_reject.stderr)
    );
    assert!(enc.exists());
    assert!(!dec.exists());

    // 3. `pq decrypt --shred-source` & `age decrypt --shred-source` MUST fail with exit 2.
    let vault = dir.path().join("v.ssbk");
    let pq_reject = cli_cmd()
        .args([
            "pq",
            "decrypt",
            enc.to_str().expect("utf8"),
            dec.to_str().expect("utf8"),
            "--vault",
            vault.to_str().expect("utf8"),
            "--shred-source",
        ])
        .output()
        .expect("run pq decrypt");
    assert_eq!(pq_reject.status.code(), Some(2));

    let age_reject = cli_cmd()
        .args([
            "age",
            "decrypt",
            enc.to_str().expect("utf8"),
            dec.to_str().expect("utf8"),
            "--shred-source",
        ])
        .output()
        .expect("run age decrypt");
    assert_eq!(age_reject.status.code(), Some(2));
}

#[test]
fn cli_encrypt_tfs2_tfs1_sos_tfs1_and_folder_with_shred_source() {
    let dir = tempdir().expect("tempdir");

    // 1. TFS2 single file --shred-source.
    let src_tfs2 = dir.path().join("doc.bin");
    let enc_tfs2 = dir.path().join("doc.bin.tfs2");
    let dec_tfs2 = dir.path().join("doc_restored.bin");
    let payload: Vec<u8> = (0..131_111u32)
        .map(|i| ((i * 29 + 7) & 0xFF) as u8)
        .collect();
    fs::write(&src_tfs2, &payload).expect("write tfs2 src");

    let out = run_cli_with_stdin(
        &[
            "encrypt",
            src_tfs2.to_str().expect("utf8"),
            enc_tfs2.to_str().expect("utf8"),
            "--shred-source",
            "--password-stdin",
            "--quiet",
        ],
        "ShredTfs2Pass#09\n",
    );
    assert!(
        out.status.success(),
        "encrypt tfs2 shred failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("Shredded 1 source file "),
        "stdout={stdout}"
    );
    assert!(stderr.contains("SSD/NVMe wear-leveling"), "stderr={stderr}");
    assert!(
        !src_tfs2.exists(),
        "source must be shredded after TFS2 HMAC check"
    );

    let dec_out = run_cli_with_stdin(
        &[
            "decrypt",
            enc_tfs2.to_str().expect("utf8"),
            dec_tfs2.to_str().expect("utf8"),
            "--password-stdin",
            "--quiet",
        ],
        "ShredTfs2Pass#09\n",
    );
    assert!(dec_out.status.success());
    assert_eq!(fs::read(&dec_tfs2).expect("read dec"), payload);

    // 2. Legacy TFS1 single file --shred-source prints explicit no-MAC warning.
    let src_tfs1 = dir.path().join("legacy.txt");
    let enc_tfs1 = dir.path().join("legacy.txt.tfs1");
    let dec_tfs1 = dir.path().join("legacy_out.txt");
    fs::write(&src_tfs1, b"LEGACY_TFS1_CLI_SHRED_09").expect("write tfs1");

    let out1 = run_cli_with_stdin(
        &[
            "encrypt",
            src_tfs1.to_str().expect("utf8"),
            enc_tfs1.to_str().expect("utf8"),
            "--format",
            "tfs1",
            "--shred-source",
            "--password-stdin",
            "--quiet",
        ],
        "LegacyShred#09\n",
    );
    assert!(out1.status.success());
    let err1 = String::from_utf8_lossy(&out1.stderr);
    assert!(err1.contains("lacks a MAC tag"), "stderr={err1}");
    assert!(err1.contains("SSD/NVMe"), "stderr={err1}");
    assert!(!src_tfs1.exists());
    let dec1 = run_cli_with_stdin(
        &[
            "decrypt",
            enc_tfs1.to_str().expect("utf8"),
            dec_tfs1.to_str().expect("utf8"),
            "--allow-legacy-tfs1",
            "--password-stdin",
            "--quiet",
        ],
        "LegacyShred#09\n",
    );
    assert!(dec1.status.success());
    assert_eq!(
        fs::read(&dec_tfs1).expect("read dec1"),
        b"LEGACY_TFS1_CLI_SHRED_09"
    );

    // 3. SendOtherSocials TFS1 --shred-source.
    let src_sos = dir.path().join("sos_msg.txt");
    let enc_sos = dir.path().join("sos_msg.zip");
    let dec_sos_dir = dir.path().join("sos_out");
    fs::write(&src_sos, b"SOS_TFS1_CLI_SHRED_PAYLOAD").expect("write sos");
    let out_sos = run_cli_with_stdin(
        &[
            "encrypt",
            src_sos.to_str().expect("utf8"),
            enc_sos.to_str().expect("utf8"),
            "--format",
            "sos-tfs1",
            "--shred-source",
            "--password-stdin",
            "--quiet",
        ],
        "SosShred#09\n",
    );
    assert!(
        out_sos.status.success(),
        "sos-tfs1 shred failed: {}",
        String::from_utf8_lossy(&out_sos.stderr)
    );
    assert!(!src_sos.exists());
    assert!(String::from_utf8_lossy(&out_sos.stderr).contains("NO MAC tag"));
    let dec_sos = run_cli_with_stdin(
        &[
            "decrypt",
            enc_sos.to_str().expect("utf8"),
            dec_sos_dir.to_str().expect("utf8"),
            "--allow-legacy-tfs1",
            "--password-stdin",
            "--quiet",
        ],
        "SosShred#09\n",
    );
    assert!(dec_sos.status.success());
    assert_eq!(
        fs::read(dec_sos_dir.join("sos_msg.txt")).expect("read sos"),
        b"SOS_TFS1_CLI_SHRED_PAYLOAD"
    );

    // 4. Folder TFS2 --shred-source cleans empty source directories cleanly.
    let src_folder = dir.path().join("folder_src");
    let enc_folder = dir.path().join("folder_enc");
    let dec_folder = dir.path().join("folder_dec");
    fs::create_dir_all(src_folder.join("sub")).expect("mkdir");
    fs::write(src_folder.join("a.txt"), b"ALPHA_DIR").expect("write a");
    fs::write(src_folder.join("sub").join("b.txt"), b"BETA_DIR").expect("write b");

    let out_dir = run_cli_with_stdin(
        &[
            "encrypt",
            src_folder.to_str().expect("utf8"),
            enc_folder.to_str().expect("utf8"),
            "--shred-source",
            "--password-stdin",
            "--quiet",
        ],
        "FolderShred#09\n",
    );
    assert!(out_dir.status.success());
    assert!(
        !src_folder.exists(),
        "empty source folder tree must be removed"
    );
    let dec_dir = run_cli_with_stdin(
        &[
            "decrypt",
            enc_folder.to_str().expect("utf8"),
            dec_folder.to_str().expect("utf8"),
            "--password-stdin",
            "--quiet",
        ],
        "FolderShred#09\n",
    );
    assert!(dec_dir.status.success());
    assert_eq!(fs::read(dec_folder.join("a.txt")).expect("a"), b"ALPHA_DIR");
    assert_eq!(
        fs::read(dec_folder.join("sub").join("b.txt")).expect("b"),
        b"BETA_DIR"
    );
    assert_eq!(count_tmp_files_recursive(dir.path()), 0);
}

#[test]
fn cli_pack_zip_pq_and_age_with_shred_source() {
    let dir = tempdir().expect("tempdir");

    // 1. pack-zip --shred-source.
    let z1 = dir.path().join("z_one.txt");
    let zdir = dir.path().join("z_sub");
    fs::create_dir_all(&zdir).expect("mkdir zdir");
    fs::write(&z1, b"PACK_ZIP_ONE_09").expect("write z1");
    fs::write(zdir.join("z_two.txt"), b"PACK_ZIP_TWO_09").expect("write z2");
    let vault_zip = dir.path().join("packed.zip.tfs2");

    let pack_out = run_cli_with_stdin(
        &[
            "pack-zip",
            z1.to_str().expect("utf8"),
            zdir.to_str().expect("utf8"),
            vault_zip.to_str().expect("utf8"),
            "--shred-source",
            "--password-stdin",
            "--quiet",
        ],
        "PackShred#09\n",
    );
    assert!(
        pack_out.status.success(),
        "pack-zip shred failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    assert!(!z1.exists());
    assert!(!zdir.exists());
    assert!(String::from_utf8_lossy(&pack_out.stdout).contains("Shredded 2 source files "));
    assert!(String::from_utf8_lossy(&pack_out.stderr).contains("SSD/NVMe"));

    let extracted = dir.path().join("z_one_out.txt");
    let ext_out = run_cli_with_stdin(
        &[
            "extract-entry",
            vault_zip.to_str().expect("utf8"),
            "z_one.txt",
            extracted.to_str().expect("utf8"),
            "--password-stdin",
            "--quiet",
        ],
        "PackShred#09\n",
    );
    assert!(ext_out.status.success());
    assert_eq!(fs::read(&extracted).expect("ext"), b"PACK_ZIP_ONE_09");

    // 2. pq keygen + pq encrypt --shred-source + pq decrypt.
    let ssbk = dir.path().join("keys.ssbk");
    let sspk = dir.path().join("pub.sspk");
    let kg = run_cli_with_stdin(
        &[
            "pq",
            "keygen",
            "--vault",
            ssbk.to_str().expect("utf8"),
            "--suite",
            "pqb",
            "--export-sspk",
            sspk.to_str().expect("utf8"),
            "--password-stdin",
            "--no-confirm",
        ],
        "VaultPass#09\n",
    );
    assert!(kg.status.success(), "pq keygen failed");

    let pq_src = dir.path().join("pq_secret.bin");
    let pq_dst = dir.path().join("pq_secret.ssp");
    let pq_dec = dir.path().join("pq_restored.bin");
    fs::write(&pq_src, b"PQ_CLI_SHRED_PAYLOAD_09").expect("write pq_src");
    let pq_enc = cli_cmd()
        .args([
            "pq",
            "encrypt",
            pq_src.to_str().expect("utf8"),
            pq_dst.to_str().expect("utf8"),
            "--recipient",
            sspk.to_str().expect("utf8"),
            "--shred-source",
        ])
        .output()
        .expect("pq encrypt");
    assert!(
        pq_enc.status.success(),
        "pq encrypt failed: {}",
        String::from_utf8_lossy(&pq_enc.stderr)
    );
    assert!(!pq_src.exists());
    assert!(String::from_utf8_lossy(&pq_enc.stderr).contains("SSD/NVMe"));
    let pq_d = run_cli_with_stdin(
        &[
            "pq",
            "decrypt",
            pq_dst.to_str().expect("utf8"),
            pq_dec.to_str().expect("utf8"),
            "--vault",
            ssbk.to_str().expect("utf8"),
            "--password-stdin",
        ],
        "VaultPass#09\n",
    );
    assert!(pq_d.status.success());
    assert_eq!(
        fs::read(&pq_dec).expect("pq dec"),
        b"PQ_CLI_SHRED_PAYLOAD_09"
    );

    // 3. age encrypt (--passphrase and --recipient) --shred-source + age decrypt.
    let age_src = dir.path().join("age_secret.txt");
    let age_dst = dir.path().join("age_secret.age");
    let age_dec = dir.path().join("age_restored.txt");
    fs::write(&age_src, b"AGE_CLI_SHRED_PASS_09").expect("write age_src");
    let age_enc = run_cli_with_stdin(
        &[
            "age",
            "encrypt",
            age_src.to_str().expect("utf8"),
            age_dst.to_str().expect("utf8"),
            "--passphrase",
            "--work-factor",
            "16",
            "--shred-source",
            "--password-stdin",
            "--no-confirm",
        ],
        "AgePass#09\n",
    );
    assert!(
        age_enc.status.success(),
        "age encrypt failed: {}",
        String::from_utf8_lossy(&age_enc.stderr)
    );
    assert!(!age_src.exists());
    assert!(String::from_utf8_lossy(&age_enc.stderr).contains("SSD/NVMe"));
    let age_d = run_cli_with_stdin(
        &[
            "age",
            "decrypt",
            age_dst.to_str().expect("utf8"),
            age_dec.to_str().expect("utf8"),
            "--password-stdin",
        ],
        "AgePass#09\n",
    );
    assert!(age_d.status.success());
    assert_eq!(
        fs::read(&age_dec).expect("age dec"),
        b"AGE_CLI_SHRED_PASS_09"
    );

    // 3b. age encrypt --recipient <age.pub> --shred-source + age decrypt --identity <age.key> (`EXT-37`).
    let age_id_file = dir.path().join("age_identity.txt");
    let age_kg = run_cli_with_stdin(
        &[
            "age",
            "keygen",
            "--out",
            age_id_file.to_str().expect("utf8"),
        ],
        "",
    );
    assert!(
        age_kg.status.success(),
        "age keygen failed: {}",
        String::from_utf8_lossy(&age_kg.stderr)
    );
    let age_recipient = fs::read_to_string(&age_id_file)
        .expect("read age identity")
        .lines()
        .find_map(|line| line.strip_prefix("# public key: "))
        .expect("find age public key")
        .trim()
        .to_owned();
    let age_x_src = dir.path().join("age_x_secret.txt");
    let age_x_dst = dir.path().join("age_x_secret.age");
    let age_x_dec = dir.path().join("age_x_restored.txt");
    fs::write(&age_x_src, b"AGE_CLI_X25519_SHRED_09").expect("write age_x_src");
    let age_x_enc = run_cli_with_stdin(
        &[
            "age",
            "encrypt",
            age_x_src.to_str().expect("utf8"),
            age_x_dst.to_str().expect("utf8"),
            "--recipient",
            &age_recipient,
            "--armor",
            "--shred-source",
        ],
        "",
    );
    assert!(
        age_x_enc.status.success(),
        "age --recipient --shred-source failed: {}",
        String::from_utf8_lossy(&age_x_enc.stderr)
    );
    assert!(!age_x_src.exists());
    assert!(String::from_utf8_lossy(&age_x_enc.stderr).contains("SSD/NVMe"));
    let age_x_d = run_cli_with_stdin(
        &[
            "age",
            "decrypt",
            age_x_dst.to_str().expect("utf8"),
            age_x_dec.to_str().expect("utf8"),
            "--identity",
            age_id_file.to_str().expect("utf8"),
        ],
        "",
    );
    assert!(
        age_x_d.status.success(),
        "age --identity decrypt failed: {}",
        String::from_utf8_lossy(&age_x_d.stderr)
    );
    assert_eq!(
        fs::read(&age_x_dec).expect("age x dec"),
        b"AGE_CLI_X25519_SHRED_09"
    );
    assert_eq!(count_tmp_files_recursive(dir.path()), 0);
}

#[test]
fn cli_shred_source_negative_failsafes_never_touch_originals_on_error_or_junction() {
    let dir = tempdir().expect("tempdir");

    // 1. Existing destination without --overwrite -> fails, source 100% untouched.
    let src = dir.path().join("keep.txt");
    let existing_dst = dir.path().join("already.tfs2");
    fs::write(&src, b"MUST_SURVIVE_EXISTING_DST").expect("write src");
    fs::write(&existing_dst, b"EXISTING_DEST_DATA").expect("write dst");

    let fail_exist = run_cli_with_stdin(
        &[
            "encrypt",
            src.to_str().expect("utf8"),
            existing_dst.to_str().expect("utf8"),
            "--shred-source",
            "--password-stdin",
            "--quiet",
        ],
        "Pass#09\n",
    );
    assert!(!fail_exist.status.success());
    assert_eq!(
        fs::read(&src).expect("src intact"),
        b"MUST_SURVIVE_EXISTING_DST"
    );
    assert_eq!(
        fs::read(&existing_dst).expect("dst intact"),
        b"EXISTING_DEST_DATA"
    );

    // 2. Source == Destination -> fails, source 100% untouched.
    let fail_same = run_cli_with_stdin(
        &[
            "encrypt",
            src.to_str().expect("utf8"),
            src.to_str().expect("utf8"),
            "--overwrite",
            "--shred-source",
            "--password-stdin",
            "--quiet",
        ],
        "Pass#09\n",
    );
    assert!(!fail_same.status.success());
    assert_eq!(
        fs::read(&src).expect("src intact"),
        b"MUST_SURVIVE_EXISTING_DST"
    );

    // 3. NTFS junction input -> rejected, real target directory & files 100% untouched.
    let real_dir = dir.path().join("real_target");
    fs::create_dir_all(&real_dir).expect("mkdir real");
    fs::write(real_dir.join("precious.txt"), b"JUNCTION_TARGET_SAFE").expect("write precious");
    let junc = dir.path().join("junc_in");
    let mk = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junc.to_string_lossy(),
            &real_dir.to_string_lossy(),
        ])
        .status()
        .expect("mklink /J");
    assert!(mk.success());
    let junc_out = dir.path().join("junc_enc");
    let fail_junc = run_cli_with_stdin(
        &[
            "encrypt",
            junc.to_str().expect("utf8"),
            junc_out.to_str().expect("utf8"),
            "--shred-source",
            "--password-stdin",
            "--quiet",
        ],
        "Pass#09\n",
    );
    assert!(!fail_junc.status.success());
    assert_eq!(
        fs::read(real_dir.join("precious.txt")).expect("precious intact"),
        b"JUNCTION_TARGET_SAFE"
    );
    assert_eq!(count_tmp_files_recursive(dir.path()), 0);
}

#[cfg(windows)]
#[test]
fn cli_kb09_02_folder_hardlink_siblings_shred_source_1_and_4_threads() {
    let payload: Vec<u8> = (0..98_413usize)
        .map(|i| u8::try_from((i * 53 + 11) % 256).expect("byte"))
        .collect();

    for threads in ["1", "4"] {
        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("hl_src");
        let enc = dir.path().join("hl_enc");
        let dec = dir.path().join("hl_dec");
        fs::create_dir_all(&src).expect("mkdir hl_src");
        let a = src.join("a.bin");
        let b = src.join("b.bin");
        fs::write(&a, &payload).expect("write a");
        fs::hard_link(&a, &b).expect("hard_link b");

        let out = run_cli_with_stdin(
            &[
                "encrypt",
                src.to_str().expect("utf8"),
                enc.to_str().expect("utf8"),
                "--threads",
                threads,
                "--shred-source",
                "--password-stdin",
                "--quiet",
            ],
            "CliHlPass#09\n",
        );
        assert!(
            out.status.success(),
            "hardlink encrypt threads={threads} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !src.exists(),
            "source dir must be removed (threads={threads})"
        );

        let dec_out = run_cli_with_stdin(
            &[
                "decrypt",
                enc.to_str().expect("utf8"),
                dec.to_str().expect("utf8"),
                "--password-stdin",
                "--quiet",
            ],
            "CliHlPass#09\n",
        );
        assert!(dec_out.status.success());
        assert_eq!(
            fs::read(dec.join("a.bin")).expect("read dec a"),
            payload,
            "a.bin mismatch at threads={threads}"
        );
        assert_eq!(
            fs::read(dec.join("b.bin")).expect("read dec b"),
            payload,
            "b.bin mismatch at threads={threads}"
        );
        assert_eq!(count_tmp_files_recursive(dir.path()), 0);
    }
}

#[test]
fn cli_kb09_03_pack_zip_overlapping_inputs_and_empty_dirs_shred_source() {
    let dir = tempdir().expect("tempdir");

    // 1. Overlapping `[dir, dir/a.txt]` with --shred-source succeeds with 0 NotFound crash!
    let p1a = dir.path().join("p1a");
    fs::create_dir_all(&p1a).expect("mkdir p1a");
    let p1a_a = p1a.join("a.txt");
    fs::write(&p1a_a, b"CLI_OVERLAP_A").expect("write a");
    fs::write(p1a.join("b.txt"), b"CLI_OVERLAP_B").expect("write b");
    let v1a = dir.path().join("v1a.zip.tfs2");

    let out1a = run_cli_with_stdin(
        &[
            "pack-zip",
            p1a.to_str().expect("utf8"),
            p1a_a.to_str().expect("utf8"),
            v1a.to_str().expect("utf8"),
            "--shred-source",
            "--password-stdin",
            "--quiet",
        ],
        "CliOverlap#09\n",
    );
    assert!(
        out1a.status.success(),
        "overlapping pack-zip failed: {}",
        String::from_utf8_lossy(&out1a.stderr)
    );
    assert!(!p1a.exists());

    // 2. Overlapping `[parent, parent/sub]` with --shred-source cleans both dirs cleanly!
    let parent = dir.path().join("parent_d");
    let sub = parent.join("sub_d");
    fs::create_dir_all(&sub).expect("mkdir sub");
    fs::write(sub.join("s.txt"), b"CLI_NEST_SUB").expect("write s");
    let v_nest = dir.path().join("v_nest.zip.tfs2");
    let out_nest = run_cli_with_stdin(
        &[
            "pack-zip",
            parent.to_str().expect("utf8"),
            sub.to_str().expect("utf8"),
            v_nest.to_str().expect("utf8"),
            "--shred-source",
            "--password-stdin",
            "--quiet",
        ],
        "CliOverlap#09\n",
    );
    assert!(
        out_nest.status.success(),
        "nested overlapping pack-zip failed: {}",
        String::from_utf8_lossy(&out_nest.stderr)
    );
    assert!(!parent.exists());

    // 3. Empty dir + mixed dir with empty subdir preserve empty directories losslessly in ZIP!
    let mixed = dir.path().join("mixed_cli");
    fs::create_dir_all(mixed.join("keep_empty_sub")).expect("mkdir mixed");
    fs::write(mixed.join("data.txt"), b"MIXED_CLI_DATA").expect("write data");
    let v_mixed = dir.path().join("v_mixed.zip.tfs2");
    let out_mixed = run_cli_with_stdin(
        &[
            "pack-zip",
            mixed.to_str().expect("utf8"),
            v_mixed.to_str().expect("utf8"),
            "--shred-source",
            "--password-stdin",
            "--quiet",
        ],
        "CliOverlap#09\n",
    );
    assert!(
        out_mixed.status.success(),
        "mixed pack-zip failed: {}",
        String::from_utf8_lossy(&out_mixed.stderr)
    );
    assert!(!mixed.exists());

    let list_out = run_cli_with_stdin(
        &[
            "list-archive",
            v_mixed.to_str().expect("utf8"),
            "--password-stdin",
            "--quiet",
        ],
        "CliOverlap#09\n",
    );
    assert!(list_out.status.success());
    let listed = String::from_utf8_lossy(&list_out.stdout);
    assert!(
        listed.contains("DIR ") && listed.contains("mixed_cli/keep_empty_sub/"),
        "empty subdir must be preserved in list-archive: {listed}"
    );
    assert!(
        listed.contains("FILE") && listed.contains("mixed_cli/data.txt"),
        "file entry must be present in list-archive: {listed}"
    );
    assert_eq!(count_tmp_files_recursive(dir.path()), 0);
}

#[cfg(windows)]
#[test]
fn cli_kb09_r6_02_rejects_ntfs_junction_ancestors_for_recipient_identity_and_password_file() {
    let dir = tempdir().expect("tempdir");
    let real_dir = dir.path().join("real_keys");
    let junc_dir = dir.path().join("junc_keys");
    fs::create_dir_all(&real_dir).expect("mkdir real_keys");

    let mk = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junc_dir.to_string_lossy(),
            &real_dir.to_string_lossy(),
        ])
        .output()
        .expect("spawn mklink /J");
    assert!(
        mk.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&mk.stderr)
    );

    struct JuncGuard(std::path::PathBuf);
    impl Drop for JuncGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir(&self.0);
        }
    }
    let _guard = JuncGuard(junc_dir.clone());

    // Prepare real key / password artifacts inside `real_dir`.
    let vault_ssbk = real_dir.join("vault.ssbk");
    let peer_sspk = real_dir.join("peer.sspk");
    let kg = run_cli_with_stdin(
        &[
            "pq",
            "keygen",
            "--vault",
            vault_ssbk.to_str().expect("utf8"),
            "--suite",
            "pqb",
            "--export-sspk",
            peer_sspk.to_str().expect("utf8"),
            "--password-stdin",
            "--no-confirm",
        ],
        "JuncVault#09\n",
    );
    assert!(kg.status.success(), "pq keygen failed");

    let age_key = real_dir.join("age.key");
    let akg = cli_cmd()
        .args(["age", "keygen", "--out", age_key.to_str().expect("utf8")])
        .output()
        .expect("age keygen");
    assert!(akg.status.success(), "age keygen failed");
    let age_key_text = fs::read_to_string(&age_key).expect("read age.key");
    let age_pub_line = age_key_text
        .lines()
        .find_map(|ln| ln.find("age1").map(|idx| ln[idx..].trim().to_owned()))
        .expect("extract age1 recipient");
    let age_pub = real_dir.join("age.pub");
    fs::write(&age_pub, format!("{age_pub_line}\n")).expect("write age.pub");

    let pw_file = real_dir.join("pw.txt");
    fs::write(&pw_file, b"JuncPasswordFile#2026!\n").expect("write pw.txt");

    let plain = dir.path().join("payload.txt");
    fs::write(&plain, b"KB09_R6_02_PAYLOAD").expect("write payload");

    // Pre-create a valid `.age` file using direct non-junction `age.pub` to test `--identity`.
    let valid_age = dir.path().join("valid.age");
    let enc_ok = cli_cmd()
        .args([
            "age",
            "encrypt",
            plain.to_str().expect("utf8"),
            valid_age.to_str().expect("utf8"),
            "--recipient",
            age_pub.to_str().expect("utf8"),
        ])
        .output()
        .expect("direct age encrypt");
    assert!(enc_ok.status.success(), "direct age encrypt must succeed");

    // 1. PROBE_K3a: `pq encrypt --recipient <junc>\peer.sspk` MUST fail!
    let out_ssp = dir.path().join("via_junc.ssp");
    let r1 = cli_cmd()
        .args([
            "pq",
            "encrypt",
            plain.to_str().expect("utf8"),
            out_ssp.to_str().expect("utf8"),
            "--recipient",
            junc_dir.join("peer.sspk").to_str().expect("utf8"),
        ])
        .output()
        .expect("pq encrypt via junc");
    assert!(
        !r1.status.success(),
        "KB-09-R6-02: pq --recipient via junction must fail"
    );
    assert!(!out_ssp.exists());

    // 2. PROBE_K3b: `age encrypt --recipient <junc>\age.pub` MUST fail!
    let out_age = dir.path().join("via_junc.age");
    let r2 = cli_cmd()
        .args([
            "age",
            "encrypt",
            plain.to_str().expect("utf8"),
            out_age.to_str().expect("utf8"),
            "--recipient",
            junc_dir.join("age.pub").to_str().expect("utf8"),
        ])
        .output()
        .expect("age encrypt via junc");
    assert!(
        !r2.status.success(),
        "KB-09-R6-02: age --recipient via junction must fail"
    );
    assert!(!out_age.exists());

    // 3. PROBE_K3c: `age decrypt --identity <junc>\age.key` MUST fail!
    let out_age_dec = dir.path().join("via_junc_dec.txt");
    let r3 = cli_cmd()
        .args([
            "age",
            "decrypt",
            valid_age.to_str().expect("utf8"),
            out_age_dec.to_str().expect("utf8"),
            "--identity",
            junc_dir.join("age.key").to_str().expect("utf8"),
        ])
        .output()
        .expect("age decrypt via junc");
    assert!(
        !r3.status.success(),
        "KB-09-R6-02: age --identity via junction must fail"
    );
    assert!(!out_age_dec.exists());

    // 4. PROBE_K3d: `encrypt --password-file <junc>\pw.txt` MUST fail!
    let out_tfs2 = dir.path().join("via_junc.tfs2");
    let r4 = cli_cmd()
        .args([
            "encrypt",
            plain.to_str().expect("utf8"),
            out_tfs2.to_str().expect("utf8"),
            "--password-file",
            junc_dir.join("pw.txt").to_str().expect("utf8"),
            "--quiet",
        ])
        .output()
        .expect("encrypt --password-file via junc");
    assert!(
        !r4.status.success(),
        "KB-09-R6-02: --password-file via junction must fail"
    );
    assert!(!out_tfs2.exists());

    // Positive controls: direct non-junction paths succeed cleanly!
    let ok_ssp = dir.path().join("direct.ssp");
    let ok1 = cli_cmd()
        .args([
            "pq",
            "encrypt",
            plain.to_str().expect("utf8"),
            ok_ssp.to_str().expect("utf8"),
            "--recipient",
            peer_sspk.to_str().expect("utf8"),
        ])
        .output()
        .expect("direct pq encrypt");
    assert!(ok1.status.success());

    let ok_dec = dir.path().join("direct_dec.txt");
    let ok3 = cli_cmd()
        .args([
            "age",
            "decrypt",
            valid_age.to_str().expect("utf8"),
            ok_dec.to_str().expect("utf8"),
            "--identity",
            age_key.to_str().expect("utf8"),
        ])
        .output()
        .expect("direct age decrypt");
    assert!(ok3.status.success());
    assert_eq!(
        fs::read(&ok_dec).expect("read direct dec"),
        b"KB09_R6_02_PAYLOAD"
    );

    let ok_tfs2 = dir.path().join("direct.tfs2");
    let ok4 = cli_cmd()
        .args([
            "encrypt",
            plain.to_str().expect("utf8"),
            ok_tfs2.to_str().expect("utf8"),
            "--password-file",
            pw_file.to_str().expect("utf8"),
            "--quiet",
        ])
        .output()
        .expect("direct --password-file");
    assert!(ok4.status.success());
    assert_eq!(count_tmp_files_recursive(dir.path()), 0);
}
