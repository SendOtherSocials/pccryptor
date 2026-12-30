use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pccryptor-cli")
}

fn cli_cmd() -> Command {
    let mut cmd = Command::new(cli_bin());
    cmd.env("PCCRYPTOR_LANG", "en");
    cmd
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
        stdin
            .write_all(stdin_data.as_bytes())
            .expect("write password stdin");
    }
    child.wait_with_output().expect("wait cli")
}

#[test]
fn cli_single_file_tfs2_default_and_tfs1_autodetect_info_verify() {
    let work = tempfile::tempdir().expect("tempdir");
    let plain = work.path().join("secret.bin");
    let enc_tfs2 = work.path().join("secret.tfs2");
    let dec_tfs2 = work.path().join("restored_tfs2.bin");
    let enc_tfs1 = work.path().join("secret.tfs1");
    let dec_tfs1 = work.path().join("restored_tfs1.bin");
    let pwd_file = work.path().join("pwd.txt");

    let payload: Vec<u8> = (0..4099u32).map(|i| ((i * 53 + 11) & 0xFF) as u8).collect();
    fs::write(&plain, &payload).expect("write plain");
    fs::write(&pwd_file, "CLI-Пароль-🔐-2026\r\n").expect("write pwd file");

    // 1. Encrypt with default format (TFS2) via --password-stdin.
    let out = run_cli_with_stdin(
        &[
            "encrypt",
            plain.to_str().expect("utf8"),
            enc_tfs2.to_str().expect("utf8"),
            "--password-stdin",
            "--quiet",
        ],
        "CLI-Пароль-🔐-2026\n",
    );
    assert!(
        out.status.success(),
        "encrypt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("TFS2: 1"), "stdout={stdout}");

    // 2. `info` reports TFS2 + VALID.
    let info = cli_cmd()
        .args(["info", enc_tfs2.to_str().expect("utf8")])
        .output()
        .expect("run info");
    assert!(info.status.success());
    let info_out = String::from_utf8_lossy(&info.stdout);
    assert!(info_out.contains("TFS2 (v1)"), "info={info_out}");
    assert!(info_out.contains("VALID"), "info={info_out}");

    // 3. `verify` with wrong password fails with exit code 1.
    let bad_verify = run_cli_with_stdin(
        &[
            "verify",
            enc_tfs2.to_str().expect("utf8"),
            "--password-stdin",
            "--quiet",
        ],
        "WrongPassword\n",
    );
    assert_eq!(bad_verify.status.code(), Some(1));

    // 4. `verify` with correct password passes.
    let ok_verify = cli_cmd()
        .args([
            "verify",
            enc_tfs2.to_str().expect("utf8"),
            "--password-file",
            pwd_file.to_str().expect("utf8"),
            "--require-mac",
            "--quiet",
        ])
        .output()
        .expect("run verify");
    assert!(
        ok_verify.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&ok_verify.stderr)
    );

    // 5. `decrypt` with wrong password fails and writes 0 files & 0 .tmp.
    let bad_dec = run_cli_with_stdin(
        &[
            "decrypt",
            enc_tfs2.to_str().expect("utf8"),
            dec_tfs2.to_str().expect("utf8"),
            "--password-stdin",
            "--quiet",
        ],
        "WrongPassword\n",
    );
    assert_eq!(bad_dec.status.code(), Some(1));
    assert!(!dec_tfs2.exists());
    assert_eq!(count_tmp_files_recursive(work.path()), 0);

    // 6. `decrypt` with right password restores exact bytes.
    let ok_dec = cli_cmd()
        .args([
            "decrypt",
            enc_tfs2.to_str().expect("utf8"),
            dec_tfs2.to_str().expect("utf8"),
            "--password-file",
            pwd_file.to_str().expect("utf8"),
            "--quiet",
        ])
        .output()
        .expect("run decrypt");
    assert!(ok_dec.status.success());
    assert_eq!(fs::read(&dec_tfs2).expect("read dec_tfs2"), payload);

    // 7. Opt-in legacy `--format tfs1`, auto-detect decrypt warning, and `--require-mac` rejection.
    let enc1 = cli_cmd()
        .args([
            "encrypt",
            plain.to_str().expect("utf8"),
            enc_tfs1.to_str().expect("utf8"),
            "--format",
            "tfs1",
            "--password-file",
            pwd_file.to_str().expect("utf8"),
            "--quiet",
        ])
        .output()
        .expect("encrypt tfs1");
    assert!(enc1.status.success());

    let verify_strict = cli_cmd()
        .args([
            "verify",
            enc_tfs1.to_str().expect("utf8"),
            "--password-file",
            pwd_file.to_str().expect("utf8"),
            "--require-mac",
            "--quiet",
        ])
        .output()
        .expect("verify tfs1 require-mac");
    assert_eq!(verify_strict.status.code(), Some(1));

    // CRT-03: legacy TFS1 decryption MUST fail closed without explicit `--allow-legacy-tfs1`.
    let dec1_blocked = cli_cmd()
        .args([
            "decrypt",
            enc_tfs1.to_str().expect("utf8"),
            dec_tfs1.to_str().expect("utf8"),
            "--password-file",
            pwd_file.to_str().expect("utf8"),
            "--quiet",
        ])
        .output()
        .expect("decrypt tfs1 without opt-in");
    assert_eq!(dec1_blocked.status.code(), Some(1));
    assert!(!dec_tfs1.exists());

    let dec1 = cli_cmd()
        .args([
            "decrypt",
            enc_tfs1.to_str().expect("utf8"),
            dec_tfs1.to_str().expect("utf8"),
            "--password-file",
            pwd_file.to_str().expect("utf8"),
            "--allow-legacy-tfs1",
            "--quiet",
        ])
        .output()
        .expect("decrypt tfs1");
    assert!(dec1.status.success());
    let dec1_err = String::from_utf8_lossy(&dec1.stderr);
    assert!(
        dec1_err.contains("legacy TFS1"),
        "expected honest TFS1 warning on stderr, got: {dec1_err}"
    );
    assert_eq!(fs::read(&dec_tfs1).expect("read dec_tfs1"), payload);
}

#[test]
fn cli_recursive_folder_env_password_and_security_guards() {
    let work = tempfile::tempdir().expect("tempdir");
    let src = work.path().join("src_tree");
    let enc = work.path().join("enc_tree");
    let dec = work.path().join("dec_tree");
    fs::create_dir_all(src.join("a").join("b")).expect("mkdir");
    fs::write(src.join("root.txt"), b"root-file").expect("write root");
    fs::write(src.join("a/b/leaf.bin"), b"leaf-file-contents").expect("write leaf");

    // 1. Passing password on argv MUST be rejected with exit code 2.
    let bad_arg = cli_cmd()
        .args([
            "encrypt",
            src.to_str().expect("utf8"),
            enc.to_str().expect("utf8"),
            "--password",
            "leaked-in-ps",
        ])
        .output()
        .expect("run forbidden --password");
    assert_eq!(bad_arg.status.code(), Some(2));
    assert!(!enc.exists());

    // 2. Output inside input MUST fail with exit code 1.
    let inside = src.join("inside_out");
    let overlap = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "EnvPass-2026")
        .args([
            "encrypt",
            src.to_str().expect("utf8"),
            inside.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--quiet",
        ])
        .output()
        .expect("run overlap");
    assert_eq!(overlap.status.code(), Some(1));
    assert!(!inside.exists());

    // 3. Recursive folder encrypt & decrypt via --password-env + --threads 2.
    let enc_run = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "EnvPass-2026")
        .args([
            "encrypt",
            src.to_str().expect("utf8"),
            enc.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--threads",
            "2",
            "--quiet",
        ])
        .output()
        .expect("run folder encrypt");
    assert!(
        enc_run.status.success(),
        "folder encrypt failed: {}",
        String::from_utf8_lossy(&enc_run.stderr)
    );

    // 4. Re-running without --overwrite fails cleanly; with --overwrite succeeds.
    let no_overwrite = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "EnvPass-2026")
        .args([
            "encrypt",
            src.to_str().expect("utf8"),
            enc.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--quiet",
        ])
        .output()
        .expect("run no overwrite");
    assert_eq!(no_overwrite.status.code(), Some(1));

    let with_overwrite = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "EnvPass-2026")
        .args([
            "encrypt",
            src.to_str().expect("utf8"),
            enc.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--overwrite",
            "--quiet",
        ])
        .output()
        .expect("run overwrite");
    assert!(with_overwrite.status.success());

    let dec_run = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "EnvPass-2026")
        .args([
            "decrypt",
            enc.to_str().expect("utf8"),
            dec.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--threads",
            "2",
            "--quiet",
        ])
        .output()
        .expect("run folder decrypt");
    assert!(dec_run.status.success());
    assert_eq!(
        fs::read(dec.join("root.txt")).expect("read root"),
        b"root-file"
    );
    assert_eq!(
        fs::read(dec.join("a/b/leaf.bin")).expect("read leaf"),
        b"leaf-file-contents"
    );
    assert_eq!(count_tmp_files_recursive(work.path()), 0);
}

#[cfg(windows)]
#[test]
fn cli_symlink_junction_reject_default_and_skip_flag() {
    let work = tempfile::tempdir().expect("tempdir");
    let src = work.path().join("src_j");
    let out_reject = work.path().join("out_reject");
    let out_skip = work.path().join("out_skip");
    fs::create_dir_all(&src).expect("mkdir src");
    fs::write(src.join("ok.bin"), b"payload-ok").expect("write ok");

    let junc = src.join("self_loop");
    let mk = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            junc.to_str().expect("utf8"),
            src.to_str().expect("utf8"),
        ])
        .output()
        .expect("mklink /J");
    assert!(mk.status.success());

    // Default rejects junction with exit code 1 and writes nothing.
    let rejected = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "JunctionCliPwd")
        .args([
            "encrypt",
            src.to_str().expect("utf8"),
            out_reject.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--quiet",
        ])
        .output()
        .expect("run reject");
    assert_eq!(rejected.status.code(), Some(1));
    assert!(!out_reject.exists());

    // `--skip-symlinks` skips junction safely and encrypts regular files.
    let skipped = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "JunctionCliPwd")
        .args([
            "encrypt",
            src.to_str().expect("utf8"),
            out_skip.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--skip-symlinks",
            "--quiet",
        ])
        .output()
        .expect("run skip");
    assert!(
        skipped.status.success(),
        "skip failed: {}",
        String::from_utf8_lossy(&skipped.stderr)
    );
    assert!(out_skip.join("ok.bin").is_file());
    assert!(!out_skip.join("self_loop").exists());
    assert_eq!(count_tmp_files_recursive(&out_skip), 0);

    let _ = fs::remove_dir(&junc);
}

#[test]
fn cli_forbids_all_argv_password_forms_without_echoing_secret_and_exits_0_on_subcommand_help() {
    let work = tempfile::tempdir().expect("tempdir");
    let dummy_in = work.path().join("in.bin");
    let dummy_out = work.path().join("out.bin");
    fs::write(&dummy_in, b"data").expect("write dummy");
    let in_s = dummy_in.to_str().expect("utf8");
    let out_s = dummy_out.to_str().expect("utf8");

    let secret_cases: &[(&[&str], &str)] = &[
        (
            &["encrypt", in_s, out_s, "-pMySuperSecret123"],
            "MySuperSecret123",
        ),
        (
            &["decrypt", in_s, out_s, "-p=AttachedEqSecret456"],
            "AttachedEqSecret456",
        ),
        (&["verify", in_s, "-pVerifySecret789"], "VerifySecret789"),
        (
            &["info", in_s, "--password=LeakInInfoSecret"],
            "LeakInInfoSecret",
        ),
        (&["info", in_s, "-pInfoShortSecret"], "InfoShortSecret"),
        (&["-pTopLevelSecret"], "TopLevelSecret"),
    ];

    for (argv, secret) in secret_cases {
        let out = cli_cmd()
            .args(*argv)
            .output()
            .expect("run forbidden password argv");
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for argv={argv:?}, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains(secret) && !stderr.contains(secret),
            "SECRET LEAKED for argv={argv:?}! stdout={stdout:?}, stderr={stderr:?}"
        );
        assert!(
            stderr.contains("forbidden"),
            "expected explicit security message on stderr, got: {stderr}"
        );
    }

    // All subcommand `--help` / `-h` invocations MUST exit 0, print usage to stdout, and empty stderr.
    for help_argv in [
        &["--help"][..],
        &["encrypt", "--help"][..],
        &["encrypt", "-h"][..],
        &["decrypt", "--help"][..],
        &["verify", "--help"][..],
        &["info", "--help"][..],
    ] {
        let out = cli_cmd().args(help_argv).output().expect("run help");
        assert_eq!(
            out.status.code(),
            Some(0),
            "expected exit 0 for {help_argv:?}, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stdout.contains("USAGE:"),
            "expected usage text on stdout for {help_argv:?}, got: {stdout}"
        );
        assert!(
            stderr.is_empty(),
            "expected empty stderr for {help_argv:?}, got: {stderr}"
        );
    }
}

#[test]
fn cli_sos_tfs1_compat_roundtrip_info_and_auto_decrypt() {
    let work = tempfile::tempdir().expect("tempdir");
    let plain = work.path().join("photo_note.txt");
    let enc_sos = work.path().join("sos_container.zip");
    let dec_dir = work.path().join("extracted");
    let dec_zip = work.path().join("raw_archive.zip");
    let payload = b"SendOtherSocials legacy TFS1 CLI E2E payload 2026";
    fs::write(&plain, payload).expect("write plain");

    // 1. Opt-in compat encrypt (`--format sos-tfs1`).
    let enc = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "SosCliPwd-2026")
        .args([
            "encrypt",
            plain.to_str().expect("utf8"),
            enc_sos.to_str().expect("utf8"),
            "--format",
            "sos-tfs1",
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--quiet",
        ])
        .output()
        .expect("encrypt sos-tfs1");
    assert!(
        enc.status.success(),
        "sos-tfs1 encrypt failed: {}",
        String::from_utf8_lossy(&enc.stderr)
    );
    assert!(
        String::from_utf8_lossy(&enc.stderr).contains("NO MAC"),
        "expected no-MAC warning"
    );

    // 2. `info` detects SendOtherSocials TFS1.
    let info = cli_cmd()
        .args(["info", enc_sos.to_str().expect("utf8")])
        .output()
        .expect("info sos-tfs1");
    assert!(info.status.success());
    let info_out = String::from_utf8_lossy(&info.stdout);
    assert!(
        info_out.contains("SendOtherSocials TFS1"),
        "info={info_out}"
    );
    assert!(info_out.contains("VALID"), "info={info_out}");

    // 3. CRT-03: SosTfs1 decryption fails closed without `--allow-legacy-tfs1`, succeeds with it.
    let dec_blocked = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "SosCliPwd-2026")
        .args([
            "decrypt",
            enc_sos.to_str().expect("utf8"),
            dec_dir.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--quiet",
        ])
        .output()
        .expect("decrypt sos-tfs1 dir without opt-in");
    assert_eq!(dec_blocked.status.code(), Some(1));
    assert!(!dec_dir.exists());

    let dec = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "SosCliPwd-2026")
        .args([
            "decrypt",
            enc_sos.to_str().expect("utf8"),
            dec_dir.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--allow-legacy-tfs1",
            "--quiet",
        ])
        .output()
        .expect("decrypt sos-tfs1 dir");
    assert!(
        dec.status.success(),
        "sos-tfs1 decrypt dir failed: {}",
        String::from_utf8_lossy(&dec.stderr)
    );
    assert_eq!(
        fs::read(dec_dir.join("photo_note.txt")).expect("read extracted"),
        payload
    );

    // 4. Auto-decrypt to `.zip` writes raw ZIP archive (requires explicit `--allow-legacy-tfs1`).
    let dec_z = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "SosCliPwd-2026")
        .args([
            "decrypt",
            enc_sos.to_str().expect("utf8"),
            dec_zip.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--allow-legacy-tfs1",
            "--quiet",
        ])
        .output()
        .expect("decrypt sos-tfs1 zip");
    assert!(dec_z.status.success());
    let zip_bytes = fs::read(&dec_zip).expect("read zip");
    assert!(zip_bytes.starts_with(b"PK\x03\x04"));
    assert_eq!(count_tmp_files_recursive(work.path()), 0);
}

#[test]
fn cli_pq_keygen_encrypt_decrypt_info_and_backup_roundtrip() {
    let work = tempfile::tempdir().expect("tempdir");
    let alice_vault = work.path().join("alice.ssbk");
    let alice_sspk = work.path().join("alice.sspk");
    let bob_vault = work.path().join("bob.ssbk");
    let bob_sspk = work.path().join("bob.sspk");
    let alice_rekeyed = work.path().join("alice_rekeyed.ssbk");
    let plain = work.path().join("doc.bin");
    let enc_ssp = work.path().join("multi.ssp");
    let out_alice = work.path().join("out_alice.bin");
    let out_bob = work.path().join("out_bob.bin");
    let out_rekeyed = work.path().join("out_rekeyed.bin");
    let payload: Vec<u8> = (0..5000u32).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
    fs::write(&plain, &payload).expect("write plain");

    // 1. Keygen PQ-A (Alice) and PQ-B (Bob).
    let kg_a = cli_cmd()
        .env("PCCRYPTOR_VAULT_PW", "AliceVault-2026!")
        .args([
            "pq",
            "keygen",
            "--suite",
            "pqa",
            "--alias",
            "Alice",
            "--vault",
            alice_vault.to_str().expect("utf8"),
            "--export-sspk",
            alice_sspk.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_VAULT_PW",
        ])
        .output()
        .expect("pq keygen alice");
    assert!(
        kg_a.status.success(),
        "kg_a failed: {}",
        String::from_utf8_lossy(&kg_a.stderr)
    );
    let kg_a_out = String::from_utf8_lossy(&kg_a.stdout);
    assert!(kg_a_out.contains("SOSPK1:"), "kg_a={kg_a_out}");
    assert!(kg_a_out.contains("SOSFP1:"), "kg_a={kg_a_out}");

    let kg_b = cli_cmd()
        .env("PCCRYPTOR_VAULT_PW", "BobVault-2026!")
        .args([
            "pq",
            "keygen",
            "--suite",
            "pqb",
            "--alias",
            "Bob",
            "--vault",
            bob_vault.to_str().expect("utf8"),
            "--export-sspk",
            bob_sspk.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_VAULT_PW",
        ])
        .output()
        .expect("pq keygen bob");
    assert!(kg_b.status.success());

    // 2. Multi-recipient NF-20 encrypt to Alice + Bob.
    let enc = cli_cmd()
        .args([
            "pq",
            "encrypt",
            plain.to_str().expect("utf8"),
            enc_ssp.to_str().expect("utf8"),
            "--recipient",
            alice_sspk.to_str().expect("utf8"),
            "--recipient",
            bob_sspk.to_str().expect("utf8"),
        ])
        .output()
        .expect("pq encrypt");
    assert!(
        enc.status.success(),
        "pq encrypt failed: {}",
        String::from_utf8_lossy(&enc.stderr)
    );

    // 3. `info` and `pq inspect` report SSP1 v2 (NF-20).
    let info = cli_cmd()
        .args(["info", enc_ssp.to_str().expect("utf8")])
        .output()
        .expect("info ssp");
    assert!(info.status.success());
    let info_out = String::from_utf8_lossy(&info.stdout);
    assert!(info_out.contains("SSP1 v2"), "info={info_out}");
    assert!(info_out.contains("VALID"), "info={info_out}");

    // 4. Both Alice and Bob decrypt exact payload.
    let dec_a = cli_cmd()
        .env("PCCRYPTOR_VAULT_PW", "AliceVault-2026!")
        .args([
            "pq",
            "decrypt",
            enc_ssp.to_str().expect("utf8"),
            out_alice.to_str().expect("utf8"),
            "--vault",
            alice_vault.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_VAULT_PW",
        ])
        .output()
        .expect("pq decrypt alice");
    assert!(dec_a.status.success());
    assert_eq!(fs::read(&out_alice).expect("read alice"), payload);

    let dec_b = cli_cmd()
        .env("PCCRYPTOR_VAULT_PW", "BobVault-2026!")
        .args([
            "pq",
            "decrypt",
            enc_ssp.to_str().expect("utf8"),
            out_bob.to_str().expect("utf8"),
            "--vault",
            bob_vault.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_VAULT_PW",
        ])
        .output()
        .expect("pq decrypt bob");
    assert!(dec_b.status.success());
    assert_eq!(fs::read(&out_bob).expect("read bob"), payload);

    // 5. backup-import and backup-export (re-keyed).
    let imp = cli_cmd()
        .env("PCCRYPTOR_VAULT_PW", "AliceVault-2026!")
        .args([
            "pq",
            "backup-import",
            alice_vault.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_VAULT_PW",
        ])
        .output()
        .expect("pq backup-import");
    assert!(imp.status.success());
    assert!(String::from_utf8_lossy(&imp.stdout).contains("Alice"));

    let exp = cli_cmd()
        .env("PCCRYPTOR_OLD_PW", "AliceVault-2026!")
        .env("PCCRYPTOR_NEW_PW", "AliceNewPass-2026!")
        .args([
            "pq",
            "backup-export",
            alice_vault.to_str().expect("utf8"),
            alice_rekeyed.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_OLD_PW",
            "--new-password-env",
            "PCCRYPTOR_NEW_PW",
        ])
        .output()
        .expect("pq backup-export");
    assert!(exp.status.success());

    let dec_rekeyed = cli_cmd()
        .env("PCCRYPTOR_NEW_PW", "AliceNewPass-2026!")
        .args([
            "pq",
            "decrypt",
            enc_ssp.to_str().expect("utf8"),
            out_rekeyed.to_str().expect("utf8"),
            "--vault",
            alice_rekeyed.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_NEW_PW",
        ])
        .output()
        .expect("pq decrypt rekeyed");
    assert!(dec_rekeyed.status.success());
    assert_eq!(fs::read(&out_rekeyed).expect("read rekeyed"), payload);
    assert_eq!(count_tmp_files_recursive(work.path()), 0);
}

#[test]
fn cli_age_keygen_encrypt_decrypt_info_and_forbidden_argv_guards() {
    let work = tempfile::tempdir().expect("tempdir");
    let id_file = work.path().join("age_id.txt");
    let plain = work.path().join("msg.txt");
    let enc_x25519 = work.path().join("msg.age");
    let dec_x25519 = work.path().join("msg_dec.txt");
    let enc_scrypt = work.path().join("pass.age");
    let dec_scrypt = work.path().join("pass_dec.txt");
    let payload = b"age-encryption.org/v1 CLI E2E test payload 2026";
    fs::write(&plain, payload).expect("write plain");

    // 1. age keygen -> extract age1... recipient.
    let kg = cli_cmd()
        .args(["age", "keygen", "--out", id_file.to_str().expect("utf8")])
        .output()
        .expect("age keygen");
    assert!(kg.status.success());
    let kg_out = String::from_utf8_lossy(&kg.stdout);
    let pub_key = kg_out
        .lines()
        .find_map(|l| l.strip_prefix("Public key: "))
        .expect("public key line")
        .trim()
        .to_owned();
    assert!(pub_key.starts_with("age1"));

    // 2. X25519 armored encrypt + info + decrypt.
    let enc = cli_cmd()
        .args([
            "age",
            "encrypt",
            plain.to_str().expect("utf8"),
            enc_x25519.to_str().expect("utf8"),
            "--recipient",
            &pub_key,
            "--armor",
        ])
        .output()
        .expect("age encrypt x25519");
    assert!(enc.status.success());

    let info = cli_cmd()
        .args(["info", enc_x25519.to_str().expect("utf8")])
        .output()
        .expect("info age");
    assert!(info.status.success());
    let info_out = String::from_utf8_lossy(&info.stdout);
    assert!(info_out.contains("ASCII armored"), "info={info_out}");

    let dec = cli_cmd()
        .args([
            "age",
            "decrypt",
            enc_x25519.to_str().expect("utf8"),
            dec_x25519.to_str().expect("utf8"),
            "--identity",
            id_file.to_str().expect("utf8"),
        ])
        .output()
        .expect("age decrypt x25519");
    assert!(dec.status.success());
    assert_eq!(fs::read(&dec_x25519).expect("read dec"), payload);

    // 3. CRT-13: work factor < 16 MUST be rejected; work factor 16 succeeds + max-work-factor rejection.
    let enc_weak = cli_cmd()
        .env("PCCRYPTOR_AGE_PW", "AgePass-2026!")
        .args([
            "age",
            "encrypt",
            plain.to_str().expect("utf8"),
            enc_scrypt.to_str().expect("utf8"),
            "--passphrase",
            "--work-factor",
            "15",
            "--password-env",
            "PCCRYPTOR_AGE_PW",
        ])
        .output()
        .expect("age encrypt weak scrypt rejected");
    assert_ne!(enc_weak.status.code(), Some(0));
    assert!(!enc_scrypt.exists());

    let enc_p = cli_cmd()
        .env("PCCRYPTOR_AGE_PW", "AgePass-2026!")
        .args([
            "age",
            "encrypt",
            plain.to_str().expect("utf8"),
            enc_scrypt.to_str().expect("utf8"),
            "--passphrase",
            "--work-factor",
            "16",
            "--password-env",
            "PCCRYPTOR_AGE_PW",
        ])
        .output()
        .expect("age encrypt scrypt");
    assert!(enc_p.status.success());

    let dec_auto = cli_cmd()
        .env("PCCRYPTOR_AGE_PW", "AgePass-2026!")
        .args([
            "decrypt",
            enc_scrypt.to_str().expect("utf8"),
            dec_scrypt.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_AGE_PW",
            "--quiet",
        ])
        .output()
        .expect("generic decrypt age");
    assert!(dec_auto.status.success());
    assert_eq!(fs::read(&dec_scrypt).expect("read dec_scrypt"), payload);

    let wf_reject = cli_cmd()
        .env("PCCRYPTOR_AGE_PW", "AgePass-2026!")
        .args([
            "age",
            "decrypt",
            enc_scrypt.to_str().expect("utf8"),
            work.path().join("blocked.txt").to_str().expect("utf8"),
            "--max-work-factor",
            "15",
            "--password-env",
            "PCCRYPTOR_AGE_PW",
        ])
        .output()
        .expect("age decrypt work factor reject");
    assert_eq!(wf_reject.status.code(), Some(1));

    // 4. Forbidden argv password guard in `pq` and `age` subcommands.
    for (argv, secret) in [
        (
            &["pq", "backup-import", "v.ssbk", "-pPqLeakSecret"][..],
            "PqLeakSecret",
        ),
        (
            &[
                "age",
                "decrypt",
                "a.age",
                "b.out",
                "--password=AgeLeakSecret",
            ][..],
            "AgeLeakSecret",
        ),
    ] {
        let out = cli_cmd()
            .args(argv)
            .output()
            .expect("run forbidden pq/age argv");
        assert_eq!(out.status.code(), Some(2));
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!combined.contains(secret));
        assert!(combined.contains("forbidden"));
    }
    assert_eq!(count_tmp_files_recursive(work.path()), 0);
}

#[test]
fn kb06_06_and_07_cli_redacts_all_secret_flags_and_rejects_oversized_key_files() {
    let work = tempfile::tempdir().expect("tempdir");
    let dummy_in = work.path().join("in.bin");
    let dummy_out = work.path().join("out.age");
    fs::write(&dummy_in, b"payload").expect("write dummy");
    let in_s = dummy_in.to_str().expect("utf8");
    let out_s = dummy_out.to_str().expect("utf8");

    // KB-06-07: --passphrase=..., --secret=..., --key=... and unknown --foo=SECRET must NEVER echo secret.
    let cases: &[(&[&str], &str, bool)] = &[
        (
            &[
                "age",
                "encrypt",
                in_s,
                out_s,
                "--passphrase=Kb06PassSecret11",
            ],
            "Kb06PassSecret11",
            true,
        ),
        (
            &["encrypt", in_s, out_s, "--secret=Kb06SecretVal22"],
            "Kb06SecretVal22",
            true,
        ),
        (
            &["pq", "keygen", "--key=Kb06KeyVal33"],
            "Kb06KeyVal33",
            true,
        ),
        (
            &["encrypt", in_s, out_s, "--bogus-opt=Kb06UnknownSecret44"],
            "Kb06UnknownSecret44",
            false,
        ),
    ];

    for &(argv, secret, expect_forbidden) in cases {
        let out = cli_cmd()
            .args(argv)
            .output()
            .expect("run cli secret redaction case");
        assert_eq!(out.status.code(), Some(2), "argv={argv:?}");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.contains(secret),
            "KB-06-07 SECRET LEAKED for argv={argv:?}: {combined}"
        );
        if expect_forbidden {
            assert!(combined.contains("forbidden"), "stderr={combined}");
        } else {
            assert!(combined.contains("<REDACTED>"), "stderr={combined}");
        }
    }

    // KB-06-06: Oversized (> 1 MiB) .sspk recipient and age identity files must be rejected without OOM.
    let huge_sspk = work.path().join("huge.sspk");
    fs::write(&huge_sspk, vec![b'X'; 1_200_000]).expect("write huge sspk");
    let ssp_out = work.path().join("huge.ssp");
    let pq_res = cli_cmd()
        .args([
            "pq",
            "encrypt",
            in_s,
            ssp_out.to_str().expect("utf8"),
            "--recipient",
            huge_sspk.to_str().expect("utf8"),
        ])
        .output()
        .expect("pq encrypt huge sspk");
    assert_eq!(pq_res.status.code(), Some(1));
    assert!(!ssp_out.exists());

    let huge_age_id = work.path().join("huge_id.txt");
    fs::write(&huge_age_id, vec![b'Y'; 1_200_000]).expect("write huge age id");
    let age_dec = work.path().join("huge.dec");
    let age_res = cli_cmd()
        .args([
            "age",
            "decrypt",
            in_s,
            age_dec.to_str().expect("utf8"),
            "--identity",
            huge_age_id.to_str().expect("utf8"),
        ])
        .output()
        .expect("age decrypt huge id");
    assert_eq!(age_res.status.code(), Some(1));
    assert!(!age_dec.exists());
}

#[test]
fn cli_blk07c_pack_zip_list_archive_extract_entry_and_deep_verify() {
    let work = tempfile::tempdir().expect("tempdir");
    let src_dir = work.path().join("docs");
    fs::create_dir_all(&src_dir).expect("mkdir docs");
    let note_path = src_dir.join("secret_note.txt");
    let photo_path = src_dir.join("pic.png");
    fs::write(&note_path, b"BLK07C_CLI_NOTE_CONTENT_2026").expect("write note");
    fs::write(&photo_path, b"\x89PNG\r\n\x1a\nFAKEPNG").expect("write png");

    let vault_path = work.path().join("backup.zip.tfs2");
    let extracted_path = work.path().join("out_note.txt");
    let rar_path = work.path().join("legacy.rar");
    fs::write(&rar_path, b"Rar!\x1A\x07\x01\x00dummy").expect("write rar");

    // 1. pack-zip -> creates authenticated .zip.tfs2 with 0 temp files.
    let pack = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "VaultCliPass-07C")
        .args([
            "pack-zip",
            src_dir.to_str().expect("utf8"),
            vault_path.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("pack-zip");
    assert!(
        pack.status.success(),
        "pack-zip failed: {}",
        String::from_utf8_lossy(&pack.stderr)
    );
    assert!(vault_path.is_file());
    assert_eq!(count_tmp_files_recursive(work.path()), 0);

    // 2. list-archive (full + --search + --filter).
    let list_all = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "VaultCliPass-07C")
        .args([
            "list-archive",
            vault_path.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("list-archive");
    assert!(
        list_all.status.success(),
        "list-archive failed: {}",
        String::from_utf8_lossy(&list_all.stderr)
    );
    let list_out = String::from_utf8_lossy(&list_all.stdout);
    assert!(list_out.contains("docs/secret_note.txt"), "out={list_out}");
    assert!(list_out.contains("docs/pic.png"), "out={list_out}");

    let list_filtered = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "VaultCliPass-07C")
        .args([
            "list-archive",
            vault_path.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--filter",
            "text",
            "--search",
            "secret_note",
            "--quiet",
        ])
        .output()
        .expect("list-archive filtered");
    assert!(list_filtered.status.success());
    let filt_out = String::from_utf8_lossy(&list_filtered.stdout);
    assert!(filt_out.contains("docs/secret_note.txt"));
    assert!(!filt_out.contains("pic.png"));

    // 3. extract-entry atomically extracts single file & enforces overwrite guard.
    let ext_ok = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "VaultCliPass-07C")
        .args([
            "extract-entry",
            vault_path.to_str().expect("utf8"),
            "docs/secret_note.txt",
            extracted_path.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("extract-entry");
    assert!(
        ext_ok.status.success(),
        "extract-entry failed: {}",
        String::from_utf8_lossy(&ext_ok.stderr)
    );
    assert_eq!(
        fs::read(&extracted_path).expect("read extracted"),
        b"BLK07C_CLI_NOTE_CONTENT_2026"
    );

    let ext_no_ow = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "VaultCliPass-07C")
        .args([
            "extract-entry",
            vault_path.to_str().expect("utf8"),
            "docs/secret_note.txt",
            extracted_path.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("extract-entry no overwrite");
    assert_eq!(ext_no_ow.status.code(), Some(1));

    // 4. verify --archives verifies both TFS2 MAC and inner ZIP CRC.
    let ver_ok = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "VaultCliPass-07C")
        .args([
            "verify",
            vault_path.to_str().expect("utf8"),
            "--archives",
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("verify --archives");
    assert!(
        ver_ok.status.success(),
        "verify --archives failed: {}",
        String::from_utf8_lossy(&ver_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ver_ok.stdout).contains("OK=1"));

    // Corrupt vault -> verify --archives fails with exit code 1.
    let corrupt_vault = work.path().join("corrupt.zip.tfs2");
    let mut raw = fs::read(&vault_path).expect("read vault");
    if let Some(last) = raw.last_mut() {
        *last ^= 0x55;
    }
    fs::write(&corrupt_vault, &raw).expect("write corrupt");
    let ver_bad = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "VaultCliPass-07C")
        .args([
            "verify",
            corrupt_vault.to_str().expect("utf8"),
            "--archives",
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("verify corrupt");
    assert_eq!(ver_bad.status.code(), Some(1));

    // 5. Honest .rar rejection + forbidden --archive-password=SECRET redaction.
    let rar_res = cli_cmd()
        .args(["list-archive", rar_path.to_str().expect("utf8")])
        .output()
        .expect("list rar");
    assert_eq!(rar_res.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&rar_res.stderr)
        .to_ascii_lowercase()
        .contains(".rar"));

    let bad_arg = cli_cmd()
        .args([
            "list-archive",
            vault_path.to_str().expect("utf8"),
            "--archive-password=DoNotEchoArchiveSecret",
        ])
        .output()
        .expect("forbidden archive password");
    assert_eq!(bad_arg.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&bad_arg.stderr).contains("DoNotEchoArchiveSecret"));
    assert_eq!(count_tmp_files_recursive(work.path()), 0);
}

#[test]
fn cli_blk07_hardening_guards_pack_zip_verify_and_extract_entry() {
    // Deterministic WinZip AES-256 .zip (`pw = "WinZipCliPass#26"`, entry `secret.txt` = `WINZIP_CLI_PAYLOAD_OK`).
    const WINZIP_AES_ZIP: [u8; 189] = [
        0x50, 0x4B, 0x03, 0x04, 0x33, 0x00, 0x01, 0x08, 0x63, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x31, 0x00, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x0B, 0x00,
        0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x2E, 0x74, 0x78, 0x74, 0x01, 0x99, 0x07, 0x00, 0x02,
        0x00, 0x41, 0x45, 0x03, 0x00, 0x00, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8,
        0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0x74, 0x12, 0xFF, 0xA4, 0x54, 0x01, 0xA2, 0xA6,
        0x35, 0xC0, 0x81, 0x9F, 0xA6, 0x0D, 0xCE, 0x66, 0x5D, 0xB4, 0x0D, 0x49, 0x61, 0x32, 0x22,
        0xEC, 0xD1, 0xC1, 0x1B, 0x66, 0x98, 0xB6, 0x9A, 0x57, 0x2E, 0x50, 0x4B, 0x01, 0x02, 0x33,
        0x00, 0x33, 0x00, 0x01, 0x08, 0x63, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x31, 0x00, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x73, 0x65, 0x63, 0x72,
        0x65, 0x74, 0x2E, 0x74, 0x78, 0x74, 0x01, 0x99, 0x07, 0x00, 0x02, 0x00, 0x41, 0x45, 0x03,
        0x00, 0x00, 0x50, 0x4B, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x43,
        0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let work = tempfile::tempdir().expect("tempdir");

    // 1. KB-07-01: pack-zip MUST reject non-existent destination inside input dir!
    let src_dir = work.path().join("probe1_src");
    fs::create_dir(&src_dir).expect("mkdir src");
    fs::write(src_dir.join("a.txt"), b"HELLO").expect("write a");
    let bad_nested_out = src_dir.join("nested_out.zip.tfs2");
    let pack_inside = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "PackGuardPass#26")
        .args([
            "pack-zip",
            src_dir.to_str().expect("utf8"),
            bad_nested_out.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--no-confirm",
        ])
        .output()
        .expect("pack-zip inside input");
    assert_eq!(pack_inside.status.code(), Some(1));
    assert!(!bad_nested_out.exists());

    // 2. KB-07-02: verify --archives MUST fail on corrupted WinZip-AES .zip (with & without pw),
    //    wrapped corrupted WinZip-AES .zip.tfs2, AND magic-corrupted .tfs2 in a folder!
    let mut bad_wz = WINZIP_AES_ZIP;
    bad_wz[75] ^= 0xFF;
    let bad_wz_path = work.path().join("bad_winzip.zip");
    fs::write(&bad_wz_path, bad_wz).expect("write bad wz");

    let ver_wz_nopw = cli_cmd()
        .args(["verify", bad_wz_path.to_str().expect("utf8"), "--archives"])
        .output()
        .expect("verify bad wz nopw");
    assert_eq!(ver_wz_nopw.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&ver_wz_nopw.stdout).contains("needs_key=1"));

    let ver_wz_pw = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "WinZipCliPass#26")
        .args([
            "verify",
            bad_wz_path.to_str().expect("utf8"),
            "--archives",
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("verify bad wz pw");
    assert_eq!(ver_wz_pw.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&ver_wz_pw.stdout).contains("corrupted=1"));

    let wrapped_bad_wz = work.path().join("wrapped_bad_wz.zip.tfs2");
    pccryptor_core::encrypt_bytes_to_tfs2_atomic(
        &bad_wz,
        &wrapped_bad_wz,
        b"WinZipCliPass#26",
        true,
        None,
    )
    .expect("wrap bad wz");
    let ver_wrapped = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "WinZipCliPass#26")
        .args([
            "verify",
            wrapped_bad_wz.to_str().expect("utf8"),
            "--archives",
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("verify wrapped bad wz");
    assert_eq!(ver_wrapped.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&ver_wrapped.stdout).contains("corrupted=1"));

    let magic_dir = work.path().join("magic_dir");
    fs::create_dir(&magic_dir).expect("mkdir magic");
    let good_tfs2 = magic_dir.join("good.txt.tfs2");
    pccryptor_core::encrypt_bytes_to_tfs2_atomic(
        b"OK_DATA",
        &good_tfs2,
        b"WinZipCliPass#26",
        true,
        None,
    )
    .expect("enc good");
    let mut bad_magic = fs::read(&good_tfs2).expect("read good");
    bad_magic[0] ^= 0x01;
    fs::write(magic_dir.join("corrupted_magic.txt.tfs2"), &bad_magic).expect("write bad magic");
    let ver_magic = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "WinZipCliPass#26")
        .args([
            "verify",
            magic_dir.to_str().expect("utf8"),
            "--archives",
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("verify magic dir");
    assert_eq!(ver_magic.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&ver_magic.stdout).contains("corrupted=1"));

    // 3. KB-07-04: extract-entry with wrong password MUST NOT create nonexistent parent dirs!
    let good_wz_path = work.path().join("good_winzip.zip");
    fs::write(&good_wz_path, WINZIP_AES_ZIP).expect("write good wz");
    let missing_parent = work.path().join("nonexistent_parent");
    let deep_out = missing_parent.join("deep_sub").join("secret.txt");
    let ext_wrong_pw = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "WRONG_WINZIP_PW")
        .args([
            "extract-entry",
            good_wz_path.to_str().expect("utf8"),
            "secret.txt",
            deep_out.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("extract wrong pw");
    assert_eq!(ext_wrong_pw.status.code(), Some(1));
    assert!(
        !missing_parent.exists(),
        "extract-entry must NOT create parent dirs when password fails"
    );

    // 4. KB-07-04: extract-entry MUST reject in == out upfront even with --overwrite!
    let self_zip = work.path().join("probe4b_self.zip");
    let raw_zip = pccryptor_core::build_zip_in_memory(&[("a.txt", b"SELF_GUARD")], true)
        .expect("build self zip");
    fs::write(&self_zip, &raw_zip).expect("write self zip");
    let ext_self = cli_cmd()
        .args([
            "extract-entry",
            self_zip.to_str().expect("utf8"),
            "a.txt",
            self_zip.to_str().expect("utf8"),
            "--overwrite",
        ])
        .output()
        .expect("extract self");
    assert_eq!(ext_self.status.code(), Some(1));
    assert_eq!(
        fs::read(&self_zip).expect("read intact self zip"),
        raw_zip.as_slice(),
        "self-extract must not modify archive"
    );
    assert_eq!(count_tmp_files_recursive(work.path()), 0);
}

#[test]
fn cli_blk08c_nested_encrypted_containers_list_extract_verify_parity() {
    let work = tempfile::tempdir().expect("tempdir");
    let pw = b"CliNestedPass#2026";

    // Build inner encrypted archive (`inner.zip.tfs2`) and single encrypted file (`secret.txt.tfs2`).
    let inner_zip_raw = pccryptor_core::build_zip_in_memory(
        &[("deep/note.txt", b"CLI_NESTED_CONTAINER_DEEP_OK")],
        true,
    )
    .expect("build inner zip");
    let inner_tfs2_path = work.path().join("src_inner.zip.tfs2");
    pccryptor_core::encrypt_bytes_to_tfs2_atomic(&inner_zip_raw, &inner_tfs2_path, pw, true, None)
        .expect("enc inner zip");
    let inner_tfs2_bytes = fs::read(&inner_tfs2_path).expect("read inner tfs2");

    let secret_tfs2_path = work.path().join("src_secret.txt.tfs2");
    pccryptor_core::encrypt_bytes_to_tfs2_atomic(
        b"CLI_SINGLE_SECRET_OK",
        &secret_tfs2_path,
        pw,
        true,
        None,
    )
    .expect("enc secret txt");
    let secret_tfs2_bytes = fs::read(&secret_tfs2_path).expect("read secret tfs2");

    let outer_zip_raw = pccryptor_core::build_zip_in_memory(
        &[
            ("nested/inner.zip.tfs2", inner_tfs2_bytes.as_slice()),
            ("nested/secret.txt.tfs2", secret_tfs2_bytes.as_slice()),
        ],
        false,
    )
    .expect("build outer zip");
    let outer_path = work.path().join("outer_nested_containers.zip.tfs2");
    pccryptor_core::encrypt_bytes_to_tfs2_atomic(&outer_zip_raw, &outer_path, pw, true, None)
        .expect("enc outer zip");

    // 1. `list-archive` lists both nested encrypted entries cleanly.
    let list_out = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "CliNestedPass#2026")
        .args([
            "list-archive",
            outer_path.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--quiet",
        ])
        .output()
        .expect("list outer");
    assert!(
        list_out.status.success(),
        "list-archive failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let listing = String::from_utf8_lossy(&list_out.stdout);
    assert!(listing.contains("nested/inner.zip.tfs2"));
    assert!(listing.contains("nested/secret.txt.tfs2"));

    // 2. `verify --archives` passes on outer vault with nested encrypted entries.
    let ver_outer = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "CliNestedPass#2026")
        .args([
            "verify",
            outer_path.to_str().expect("utf8"),
            "--archives",
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("verify outer");
    assert!(ver_outer.status.success());

    // 3. `extract-entry` atomically extracts `nested/inner.zip.tfs2` intact, and the extracted
    //    inner vault itself passes `verify --archives` & `list-archive`!
    let extracted_inner = work.path().join("extracted_inner.zip.tfs2");
    let ext_inner = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "CliNestedPass#2026")
        .args([
            "extract-entry",
            outer_path.to_str().expect("utf8"),
            "nested/inner.zip.tfs2",
            extracted_inner.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("extract inner");
    assert!(ext_inner.status.success());

    let list_inner = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "CliNestedPass#2026")
        .args([
            "list-archive",
            extracted_inner.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--quiet",
        ])
        .output()
        .expect("list extracted inner");
    assert!(list_inner.status.success());
    assert!(String::from_utf8_lossy(&list_inner.stdout).contains("deep/note.txt"));

    let ver_inner = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "CliNestedPass#2026")
        .args([
            "verify",
            extracted_inner.to_str().expect("utf8"),
            "--archives",
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("verify extracted inner");
    assert!(ver_inner.status.success());
    assert_eq!(count_tmp_files_recursive(work.path()), 0);
}

#[test]
fn ext04_pq_keygen_rejects_same_vault_and_sspk_and_validates_sspk_upfront() {
    let work = tempfile::tempdir().expect("tempdir");
    let vault = work.path().join("keys.ssbk");
    let pub_out = work.path().join("pub.sspk");

    // 1. Seed a valid private-key vault.
    let init = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "Ext04VaultPass#26")
        .args([
            "pq",
            "keygen",
            "--vault",
            vault.to_str().expect("utf8"),
            "--export-sspk",
            pub_out.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--no-confirm",
        ])
        .output()
        .expect("init keygen");
    assert!(
        init.status.success(),
        "initial pq keygen failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let orig_vault_bytes = fs::read(&vault).expect("read initial ssbk");
    assert!(orig_vault_bytes.starts_with(b"SSBK"));

    // 2. `--vault X --export-sspk X --overwrite` MUST fail closed BEFORE overwriting `.ssbk`!
    let clobber = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "Ext04VaultPass#26")
        .args([
            "pq",
            "keygen",
            "--vault",
            vault.to_str().expect("utf8"),
            "--export-sspk",
            vault.to_str().expect("utf8"),
            "--overwrite",
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--no-confirm",
        ])
        .output()
        .expect("clobber attempt");
    assert_eq!(clobber.status.code(), Some(1));
    assert_eq!(
        fs::read(&vault).expect("read intact ssbk"),
        orig_vault_bytes,
        "vault must remain completely intact when --export-sspk aliases --vault"
    );

    // 3. Existing `--export-sspk` without `--overwrite` MUST fail BEFORE creating/mutating vault!
    let new_vault = work.path().join("never_created.ssbk");
    let pre_fail = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", "Ext04VaultPass#26")
        .args([
            "pq",
            "keygen",
            "--vault",
            new_vault.to_str().expect("utf8"),
            "--export-sspk",
            pub_out.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--no-confirm",
        ])
        .output()
        .expect("pre_fail keygen");
    assert_eq!(pre_fail.status.code(), Some(1));
    assert!(
        !new_vault.exists(),
        "vault must NOT be created when --export-sspk already exists without --overwrite"
    );

    // 4. Hardlink alias (`vault_hardlink.ssbk` -> `keys.ssbk`) with `--overwrite` MUST fail closed!
    let hardlink_alias = work.path().join("vault_hardlink.ssbk");
    if fs::hard_link(&vault, &hardlink_alias).is_ok() {
        let hl_clobber = cli_cmd()
            .env("PCCRYPTOR_TEST_PWD", "Ext04VaultPass#26")
            .args([
                "pq",
                "keygen",
                "--vault",
                vault.to_str().expect("utf8"),
                "--export-sspk",
                hardlink_alias.to_str().expect("utf8"),
                "--overwrite",
                "--password-env",
                "PCCRYPTOR_TEST_PWD",
                "--no-confirm",
            ])
            .output()
            .expect("hardlink clobber attempt");
        assert_eq!(hl_clobber.status.code(), Some(1));
        assert_eq!(
            fs::read(&vault).expect("read intact ssbk after hardlink"),
            orig_vault_bytes
        );
    }
    assert_eq!(count_tmp_files_recursive(work.path()), 0);
}

#[test]
fn crt2_m2_cli_verify_and_extract_entry_enforce_allow_weak_zipcrypto_and_warn_stderr() {
    fn crc32_byte(crc: u32, b: u8) -> u32 {
        let mut c = crc ^ u32::from(b);
        for _ in 0..8 {
            c = if (c & 1) != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
        c
    }

    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc = crc32_byte(crc, b);
        }
        !crc
    }

    fn build_stored_zipcrypto(name: &str, plaintext: &[u8], password: &[u8]) -> Vec<u8> {
        let mut k = [0x1234_5678u32, 0x2345_6789u32, 0x3456_7890u32];
        let update = |k: &mut [u32; 3], b: u8| {
            k[0] = crc32_byte(k[0], b);
            k[1] = k[1].wrapping_add(k[0] & 0xFF);
            k[1] = k[1].wrapping_mul(134_775_813).wrapping_add(1);
            k[2] = crc32_byte(k[2], (k[1] >> 24) as u8);
        };
        let keystream = |k: &[u32; 3]| -> u8 {
            let t = (k[2] & 0xFFFF) | 2;
            ((t.wrapping_mul(t ^ 1)) >> 8) as u8
        };
        for &b in password {
            update(&mut k, b);
        }
        let crc = crc32_ieee(plaintext);
        let mut hdr = [
            0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0,
        ];
        hdr[11] = (crc >> 24) as u8;
        let mut enc = Vec::with_capacity(12 + plaintext.len());
        for &p in hdr.iter().chain(plaintext.iter()) {
            let c = p ^ keystream(&k);
            update(&mut k, p);
            enc.push(c);
        }
        let name_b = name.as_bytes();
        let mut out = Vec::new();
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0801u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // Stored
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(enc.len() as u32).to_le_bytes());
        out.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_b);
        out.extend_from_slice(&enc);

        let cd_offset = out.len() as u32;
        out.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0801u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // Stored
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(enc.len() as u32).to_le_bytes());
        out.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(name_b);
        let cd_size = (out.len() as u32) - cd_offset;

        out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    let work = tempfile::tempdir().expect("tempdir");
    let pw = "Crt2M2ZipCryptoPass#2026";
    let payload = b"WEAK_ZIPCRYPTO_ENTRY_PAYLOAD_CRT2_M2";
    let zip_bytes = build_stored_zipcrypto("legacy/secret.txt", payload, pw.as_bytes());
    let plain_zip = work.path().join("weak_zipcrypto.zip");
    fs::write(&plain_zip, &zip_bytes).expect("write weak zip");

    let wrapped_tfs2 = work.path().join("wrapped_weak.zip.tfs2");
    pccryptor_core::encrypt_bytes_to_tfs2_atomic(
        &zip_bytes,
        &wrapped_tfs2,
        pw.as_bytes(),
        true,
        None,
    )
    .expect("wrap weak zip in tfs2");

    // 1. `verify --archives` WITHOUT `--allow-weak-zipcrypto` MUST fail closed on BOTH plain and wrapped ZipCrypto!
    for target in [&plain_zip, &wrapped_tfs2] {
        let ver_fail = cli_cmd()
            .env("PCCRYPTOR_TEST_PWD", pw)
            .args([
                "verify",
                target.to_str().expect("utf8"),
                "--archives",
                "--password-env",
                "PCCRYPTOR_TEST_PWD",
            ])
            .output()
            .expect("verify default fail");
        assert_eq!(
            ver_fail.status.code(),
            Some(1),
            "verify --archives without --allow-weak-zipcrypto must fail closed on {}",
            target.display()
        );
        let stderr_fail = String::from_utf8_lossy(&ver_fail.stderr);
        assert!(
            stderr_fail.contains("--allow-weak-zipcrypto"),
            "expected explicit --allow-weak-zipcrypto hint in stderr, got: {stderr_fail}"
        );

        // 2. `verify --archives --allow-weak-zipcrypto` MUST succeed AND emit explicit stderr warning!
        let ver_ok = cli_cmd()
            .env("PCCRYPTOR_TEST_PWD", pw)
            .args([
                "verify",
                target.to_str().expect("utf8"),
                "--archives",
                "--allow-weak-zipcrypto",
                "--password-env",
                "PCCRYPTOR_TEST_PWD",
            ])
            .output()
            .expect("verify opt-in");
        assert!(
            ver_ok.status.success(),
            "verify --archives --allow-weak-zipcrypto failed on {}: {}",
            target.display(),
            String::from_utf8_lossy(&ver_ok.stderr)
        );
        let stderr_ok = String::from_utf8_lossy(&ver_ok.stderr);
        assert!(
            stderr_ok.contains("Warning:") && stderr_ok.contains("ZipCrypto"),
            "expected explicit weak ZipCrypto warning on stderr for verify, got: {stderr_ok}"
        );
    }

    // 3. `extract-entry` WITHOUT `--allow-weak-zipcrypto` fails closed (0 output file created).
    let out_blocked = work.path().join("blocked.txt");
    let ext_fail = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", pw)
        .args([
            "extract-entry",
            plain_zip.to_str().expect("utf8"),
            "legacy/secret.txt",
            out_blocked.to_str().expect("utf8"),
            "--archive-password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("extract-entry blocked");
    assert_eq!(ext_fail.status.code(), Some(1));
    assert!(!out_blocked.exists());

    // 4. `extract-entry --allow-weak-zipcrypto` extracts exact plaintext AND emits explicit stderr warning!
    let out_ok = work.path().join("extracted.txt");
    let ext_ok = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", pw)
        .args([
            "extract-entry",
            plain_zip.to_str().expect("utf8"),
            "legacy/secret.txt",
            out_ok.to_str().expect("utf8"),
            "--archive-password-env",
            "PCCRYPTOR_TEST_PWD",
            "--allow-weak-zipcrypto",
        ])
        .output()
        .expect("extract-entry opt-in");
    assert!(
        ext_ok.status.success(),
        "extract-entry --allow-weak-zipcrypto failed: {}",
        String::from_utf8_lossy(&ext_ok.stderr)
    );
    assert_eq!(fs::read(&out_ok).expect("read extracted"), payload);
    let ext_stderr = String::from_utf8_lossy(&ext_ok.stderr);
    assert!(
        ext_stderr.contains("Warning:") && ext_stderr.contains("ZipCrypto"),
        "expected explicit weak ZipCrypto warning on stderr for extract-entry, got: {ext_stderr}"
    );
    assert!(
        !ext_stderr
            .chars()
            .any(|c| ('\u{0400}'..='\u{04FF}').contains(&c)),
        "CRT11-L02: extract-entry --allow-weak-zipcrypto stderr must contain 0 Cyrillic characters, got: {ext_stderr}"
    );
    assert_eq!(count_tmp_files_recursive(work.path()), 0);
}

#[cfg(windows)]
#[test]
fn kb_14g_01_pq_keygen_rejects_greek_final_sigma_vault_sspk_overlap() {
    let work = tempfile::tempdir().expect("tempdir");
    let pw = "Kb14g01SigmaVaultPass#2026";
    let vault_sigma_upper = work.path().join("A\u{03A3}");
    let sspk_sigma_lower = work.path().join("A\u{03C3}");

    // Case 1: Fresh `--vault AΣ --export-sspk Aσ --overwrite` MUST fail pre-flight with 0 files created.
    let fresh = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", pw)
        .args([
            "pq",
            "keygen",
            "--vault",
            vault_sigma_upper.to_str().expect("utf8"),
            "--export-sspk",
            sspk_sigma_lower.to_str().expect("utf8"),
            "--overwrite",
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--no-confirm",
        ])
        .output()
        .expect("spawn pq keygen overlap fresh");
    assert!(
        !fresh.status.success(),
        "pq keygen with NTFS Greek Final Sigma vault/sspk collision must fail closed"
    );
    assert!(
        !vault_sigma_upper.exists() && !sspk_sigma_lower.exists(),
        "pre-flight rejection must create 0 files on disk"
    );
    assert_eq!(count_tmp_files_recursive(work.path()), 0);

    // Case 2: Existing private-key vault `AΣ` MUST NOT be overwritten with SSPK1 when colliding via `Aσ`.
    let init_ok = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", pw)
        .args([
            "pq",
            "keygen",
            "--vault",
            vault_sigma_upper.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--no-confirm",
        ])
        .output()
        .expect("spawn pq keygen initial vault");
    assert!(
        init_ok.status.success(),
        "initial pq keygen failed: {}",
        String::from_utf8_lossy(&init_ok.stderr)
    );
    let original_vault_bytes = fs::read(&vault_sigma_upper).expect("read initial vault");
    assert!(
        original_vault_bytes.starts_with(b"SSBK\x01"),
        "expected encrypted SSBK v1 vault header"
    );

    let attack = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", pw)
        .args([
            "pq",
            "keygen",
            "--vault",
            vault_sigma_upper.to_str().expect("utf8"),
            "--export-sspk",
            sspk_sigma_lower.to_str().expect("utf8"),
            "--overwrite",
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--no-confirm",
        ])
        .output()
        .expect("spawn pq keygen overlap existing");
    assert!(
        !attack.status.success(),
        "pq keygen must reject existing vault overwrite via Greek Final Sigma alias"
    );
    assert_eq!(
        fs::read(&vault_sigma_upper).expect("re-read vault"),
        original_vault_bytes,
        "existing SSBK private-key vault must remain byte-for-byte untouched"
    );
    assert_eq!(count_tmp_files_recursive(work.path()), 0);
}

#[cfg(windows)]
#[test]
fn crt8_m2_cli_rejects_windows_trailing_dot_and_space_outputs_across_all_writers() {
    let work = tempfile::tempdir().expect("tempdir");
    let pw = "Crt8M2TrailingDotPass#2026";
    let src = work.path().join("secret.txt");
    fs::write(&src, b"CRT8_M2_PLAINTEXT_SECRET").expect("write secret");
    let existing = work.path().join("real.tfs2");
    fs::write(&existing, b"EXISTING_REAL_TFS2_BYTES").expect("write existing");

    // 1. `encrypt` with trailing '.' and ' ' (including `--overwrite` and `--shred-source`) MUST fail
    //    with 0 undeletable files created, existing `real.tfs2` untouched, and source unshredded.
    for (out_name, extra_args) in [
        ("vault.tfs2.", vec![]),
        ("vault2.tfs2 ", vec![]),
        ("real.tfs2.", vec!["--overwrite"]),
        ("shred_bad.tfs2.", vec!["--shred-source"]),
    ] {
        let out_path = work.path().join(out_name);
        let mut args = vec![
            "encrypt",
            src.to_str().expect("utf8"),
            out_path.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--no-confirm",
        ];
        args.extend(extra_args);
        let res = cli_cmd()
            .env("PCCRYPTOR_TEST_PWD", pw)
            .args(&args)
            .output()
            .expect("spawn encrypt trailing dot/space");
        assert!(
            !res.status.success(),
            "CRT8-M2: encrypt -> `{out_name}` MUST fail closed"
        );
    }
    assert_eq!(
        fs::read(&existing).expect("read existing"),
        b"EXISTING_REAL_TFS2_BYTES"
    );
    assert_eq!(
        fs::read(&src).expect("read unshredded source"),
        b"CRT8_M2_PLAINTEXT_SECRET"
    );

    // 2. `pack-zip` with trailing '.' MUST fail closed.
    let pack_bad = work.path().join("pack.zip.tfs2.");
    let pack_res = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", pw)
        .args([
            "pack-zip",
            src.to_str().expect("utf8"),
            pack_bad.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--no-confirm",
        ])
        .output()
        .expect("spawn pack-zip trailing dot");
    assert!(!pack_res.status.success());

    // 3. `age encrypt` with trailing '.' MUST fail closed.
    let age_bad = work.path().join("out.age.");
    let age_res = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", pw)
        .args([
            "age",
            "encrypt",
            src.to_str().expect("utf8"),
            age_bad.to_str().expect("utf8"),
            "--passphrase",
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--no-confirm",
        ])
        .output()
        .expect("spawn age encrypt trailing dot");
    assert!(!age_res.status.success());

    // 4. `pq keygen --export-sspk VaultDot.` MUST fail closed (0 vault & 0 sspk created).
    let pq_vault = work.path().join("pq_dot.ssbk");
    let pq_sspk = work.path().join("VaultDot.");
    let pq_res = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", pw)
        .args([
            "pq",
            "keygen",
            "--vault",
            pq_vault.to_str().expect("utf8"),
            "--export-sspk",
            pq_sspk.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--no-confirm",
        ])
        .output()
        .expect("spawn pq keygen trailing dot");
    assert!(!pq_res.status.success());
    assert!(!pq_vault.exists());

    // Verify workdir contains ONLY our 2 original files (0 undeletable trailing-dot/space siblings).
    let mut names: Vec<String> = fs::read_dir(work.path())
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, vec!["real.tfs2", "secret.txt"]);
}

#[cfg(windows)]
#[test]
fn crt8_m3_and_l07_cli_extract_entry_ntfs_upcase_and_pack_zip_prefix_collision() {
    let work = tempfile::tempdir().expect("tempdir");
    let pw = "Crt8M3L07CliPass#2026";

    // 1. CRT8-M3: `extract-entry` resolves Cyrillic (`Заметка.txt` via `заметка.txt`) and Greek
    //    Final Sigma (`AΣ.txt` via `Aσ.txt`) via NTFS `$UpCase`.
    let vault = work.path().join("notes.zip.tfs2");
    pccryptor_core::pack_items_to_zip_tfs2_atomic(
        &[
            pccryptor_core::ZipPackItem::Memory {
                archive_path: zeroize::Zeroizing::new(String::from("Заметка.txt")),
                data: zeroize::Zeroizing::new(b"CYRILLIC_BODY".to_vec()),
                modified_unix_secs: Some(1_700_000_000),
                compress: true,
            },
            pccryptor_core::ZipPackItem::Memory {
                archive_path: zeroize::Zeroizing::new(String::from("AΣ.txt")),
                data: zeroize::Zeroizing::new(b"GREEK_SIGMA_BODY".to_vec()),
                modified_unix_secs: Some(1_700_000_000),
                compress: true,
            },
        ],
        &vault,
        pw.as_bytes(),
        false,
        None,
    )
    .expect("pack notes vault");

    let out_cyr = work.path().join("extracted_cyr.txt");
    let ext_cyr = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", pw)
        .args([
            "extract-entry",
            vault.to_str().expect("utf8"),
            "заметка.txt",
            out_cyr.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("extract Cyrillic entry");
    assert!(
        ext_cyr.status.success(),
        "CRT8-M3 extract-entry заметка.txt failed: {}",
        String::from_utf8_lossy(&ext_cyr.stderr)
    );
    assert_eq!(fs::read(&out_cyr).expect("read cyr"), b"CYRILLIC_BODY");

    let out_grk = work.path().join("extracted_grk.txt");
    let ext_grk = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", pw)
        .args([
            "extract-entry",
            vault.to_str().expect("utf8"),
            "Aσ.txt",
            out_grk.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("extract Greek entry");
    assert!(
        ext_grk.status.success(),
        "CRT8-M3 extract-entry Aσ.txt failed: {}",
        String::from_utf8_lossy(&ext_grk.stderr)
    );
    assert_eq!(fs::read(&out_grk).expect("read grk"), b"GREEK_SIGMA_BODY");

    // 2. CRT8-L07: `pack-zip` rejects `d1\AΣ` + `d2\Aσ\child.txt` in BOTH input orders.
    let d1 = work.path().join("d1");
    let d2_dir = work.path().join("d2").join("A\u{03C3}");
    fs::create_dir_all(&d1).expect("mkdir d1");
    fs::create_dir_all(&d2_dir).expect("mkdir d2/Aσ");
    let d1_file = d1.join("A\u{03A3}");
    fs::write(&d1_file, b"file-a").expect("write d1/AΣ");
    fs::write(d2_dir.join("child.txt"), b"child-b").expect("write child");

    for (idx, (first, second)) in [(&d1_file, &d2_dir), (&d2_dir, &d1_file)]
        .iter()
        .enumerate()
    {
        let out_v = work.path().join(format!("prefix_collide_{idx}.zip.tfs2"));
        let pack_c = cli_cmd()
            .env("PCCRYPTOR_TEST_PWD", pw)
            .args([
                "pack-zip",
                first.to_str().expect("utf8"),
                second.to_str().expect("utf8"),
                out_v.to_str().expect("utf8"),
                "--password-env",
                "PCCRYPTOR_TEST_PWD",
                "--no-confirm",
            ])
            .output()
            .expect("pack-zip prefix collision");
        assert!(
            !pack_c.status.success(),
            "CRT8-L07 pack-zip order {idx} MUST fail closed on FILE AΣ + DIR Aσ/child.txt"
        );
        assert!(!out_v.exists());
    }
    assert_eq!(count_tmp_files_recursive(work.path()), 0);
}

#[test]
fn crt9_cli_e2e_sos_self_overwrite_dir_intent_secret_echo_hardlink_extract_and_pack_order() {
    let work = tempfile::tempdir().expect("tempdir");
    let pw = "Crt9CliE2ePass#2026!";

    // 1. CRT9-M1: SOS TFS1 `decrypt --allow-legacy-tfs1 --overwrite` rejects self-overwrite
    //    (exact name, Greek Final Sigma alias, and NTFS hardlink) with 0 bytes clobbered.
    let sos_cases: [(&str, &str, bool); 3] = [
        ("archive.bin", "archive.bin", false),
        ("A\u{03A3}.bin", "A\u{03C3}.bin", false),
        ("input_src.bin", "hl_target.bin", true),
    ];
    for (idx, (arch_name, entry_name, use_hardlink)) in sos_cases.iter().enumerate() {
        let case_dir = work.path().join(format!("crt9_m1_{idx}"));
        let extract_dir = if *use_hardlink {
            case_dir.join("out_dir")
        } else {
            case_dir.clone()
        };
        fs::create_dir_all(&extract_dir).expect("mkdir case");
        let arch_path = case_dir.join(arch_name);
        pccryptor_core::encrypt_sos_tfs1_compat_atomic(
            &[
                ("no_orphan_dir/early.txt", b"must-not-write"),
                (entry_name, b"clobber-data"),
            ],
            &arch_path,
            pw.as_bytes(),
            false,
            None,
        )
        .expect("build sos tfs1");
        if *use_hardlink {
            fs::hard_link(&arch_path, extract_dir.join(entry_name)).expect("create hardlink");
        }
        let before = fs::read(&arch_path).expect("read arch before");
        let out = cli_cmd()
            .env("PCCRYPTOR_TEST_PWD", pw)
            .args([
                "decrypt",
                arch_path.to_str().expect("utf8"),
                extract_dir.to_str().expect("utf8"),
                "--allow-legacy-tfs1",
                "--overwrite",
                "--password-env",
                "PCCRYPTOR_TEST_PWD",
            ])
            .output()
            .expect("run sos decrypt");
        assert!(
            !out.status.success(),
            "CRT9-M1 case {idx} ({arch_name} -> {entry_name}) MUST fail closed"
        );
        assert_eq!(
            fs::read(&arch_path).expect("read arch after"),
            before,
            "CRT9-M1 case {idx} must NOT clobber source container"
        );
        assert!(
            !extract_dir.join("no_orphan_dir").exists(),
            "CRT9-M1 case {idx} must create 0 dirs/files"
        );
    }

    // 2. CRT9-L01: File-output CLI commands reject `\..`, `\`, `\.` with 0 orphan directories.
    let plain = work.path().join("sample.txt");
    fs::write(&plain, b"crt9-l01-payload").expect("write plain");
    let orphan_enc = work.path().join("orphan_enc_dir");
    let bad_dotdot = orphan_enc.join("..");
    let bad_slash = format!("{}\\", work.path().join("dir_slash_out").display());
    let bad_dot = format!("{}\\.", work.path().join("dir_dot_out").display());
    for bad_arg in [
        bad_dotdot.to_str().expect("utf8").to_owned(),
        bad_slash,
        bad_dot,
    ] {
        let enc_out = cli_cmd()
            .env("PCCRYPTOR_TEST_PWD", pw)
            .args([
                "encrypt",
                plain.to_str().expect("utf8"),
                &bad_arg,
                "--password-env",
                "PCCRYPTOR_TEST_PWD",
                "--no-confirm",
            ])
            .output()
            .expect("run encrypt bad dest");
        assert!(
            !enc_out.status.success(),
            "CRT9-L01 encrypt must reject directory-intent path {bad_arg}"
        );
    }
    assert!(
        !orphan_enc.exists(),
        "CRT9-L01 encrypt must create 0 orphan directories on \\.."
    );

    let orphan_pack = work.path().join("orphan_pack_dir");
    let pack_bad = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", pw)
        .args([
            "pack-zip",
            plain.to_str().expect("utf8"),
            orphan_pack.join("..").to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--no-confirm",
        ])
        .output()
        .expect("run pack-zip bad dest");
    assert!(!pack_bad.status.success());
    assert!(!orphan_pack.exists());

    // 3. CRT9-L02: CLI never echoes `--pw=`, `--pwd=`, or unknown `--foo=` secret tokens (`rc=2`).
    let secret = "CRT9_L02_TOPSECRET_987654321";
    let secret_invocations: Vec<Vec<String>> = vec![
        vec![format!("--pw={secret}")],
        vec![format!("--pwd={secret}")],
        vec![String::from("age"), format!("--pw={secret}")],
        vec![String::from("pq"), format!("--pw={secret}")],
        vec![String::from("pq"), format!("--pwd={secret}")],
        vec![format!("--foo={secret}")],
        vec![String::from("age"), format!("--foo={secret}")],
        vec![String::from("pq"), format!("--foo={secret}")],
    ];
    for argv in &secret_invocations {
        let out = cli_cmd().args(argv).output().expect("run cli secret probe");
        assert_eq!(
            out.status.code(),
            Some(2),
            "CRT9-L02 expected exit code 2 for {argv:?}"
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.contains(secret),
            "CRT9-L02 leaked secret in CLI output for {argv:?}: {combined}"
        );
    }

    // 4. CRT9-L03: `extract-entry --overwrite` rejects replacing an NTFS hardlink to the vault.
    let hl_vault = work.path().join("crt9_l03_vault.zip.tfs2");
    let pack_ok = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", pw)
        .args([
            "pack-zip",
            plain.to_str().expect("utf8"),
            hl_vault.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
            "--no-confirm",
        ])
        .output()
        .expect("pack vault for crt9_l03");
    assert!(pack_ok.status.success());
    let hl_dest = work.path().join("crt9_l03_hardlink_out.txt");
    fs::hard_link(&hl_vault, &hl_dest).expect("create hardlink to vault");
    let vault_before = fs::read(&hl_vault).expect("read vault before");
    let ext_hl = cli_cmd()
        .env("PCCRYPTOR_TEST_PWD", pw)
        .args([
            "extract-entry",
            hl_vault.to_str().expect("utf8"),
            "sample.txt",
            hl_dest.to_str().expect("utf8"),
            "--overwrite",
            "--password-env",
            "PCCRYPTOR_TEST_PWD",
        ])
        .output()
        .expect("run extract-entry hardlink");
    assert!(
        !ext_hl.status.success(),
        "CRT9-L03 extract-entry MUST reject replacing a hardlink pointing to input vault"
    );
    assert_eq!(
        fs::read(&hl_vault).expect("read vault after"),
        vault_before,
        "CRT9-L03 input vault must remain byte-identical"
    );

    // 5. CRT9-L04: `pack-zip d1\foo d2\FOO` and `pack-zip d2\FOO d1\foo` (empty + non-empty)
    //    BOTH fail closed symmetrically!
    let e_d1 = work.path().join("crt9_l04_d1").join("foo");
    let e_d2 = work.path().join("crt9_l04_d2").join("FOO");
    fs::create_dir_all(&e_d1).expect("mkdir empty foo");
    fs::create_dir_all(&e_d2).expect("mkdir nonempty FOO");
    fs::write(e_d2.join("item.txt"), b"data").expect("write item");
    for (idx, (a, b)) in [(&e_d1, &e_d2), (&e_d2, &e_d1)].iter().enumerate() {
        let out_z = work.path().join(format!("crt9_l04_ord_{idx}.zip.tfs2"));
        let res = cli_cmd()
            .env("PCCRYPTOR_TEST_PWD", pw)
            .args([
                "pack-zip",
                a.to_str().expect("utf8"),
                b.to_str().expect("utf8"),
                out_z.to_str().expect("utf8"),
                "--password-env",
                "PCCRYPTOR_TEST_PWD",
                "--no-confirm",
            ])
            .output()
            .expect("pack-zip root dir collision");
        assert!(
            !res.status.success(),
            "CRT9-L04 pack-zip order {idx} MUST fail on empty + non-empty colliding root dirs"
        );
        assert!(!out_z.exists());
    }
    assert_eq!(count_tmp_files_recursive(work.path()), 0);
}

#[test]
fn crt10_cli_e2e_aux_input_overwrite_guard_secret_non_echo_and_english_archive_stderr() {
    let work = tempfile::tempdir().expect("tempdir");
    let pw = "Crt10CliE2ePass#2026!";

    // Prepare fixtures: plaintext, password file (`VΣ.pw`), PQ vault (`VΣ.ssbk`) + `.sspk`,
    // age identity (`VΣ.agekey`) + recipient file (`VΣ.agepub`), encrypted `.ssp` / `.age` / `.zip.tfs2`.
    let plain = work.path().join("plain.txt");
    fs::write(&plain, b"crt10-m01-payload-bytes").expect("write plain");

    let pw_file = work.path().join("V\u{03A3}.pw");
    let pw_sigma_alias = work.path().join("V\u{03C3}.pw");
    let pw_hardlink = work.path().join("hl_pw.pw");
    fs::write(&pw_file, format!("{pw}\n")).expect("write pw_file");
    fs::hard_link(&pw_file, &pw_hardlink).expect("hardlink pw_file");
    let pw_bytes = fs::read(&pw_file).expect("read pw_file");

    let vault_file = work.path().join("V\u{03A3}.ssbk");
    let vault_sigma_alias = work.path().join("V\u{03C3}.ssbk");
    let vault_hardlink = work.path().join("hl_vault.ssbk");
    let sspk_file = work.path().join("V\u{03A3}.sspk");
    let sspk_sigma_alias = work.path().join("V\u{03C3}.sspk");
    let sspk_hardlink = work.path().join("hl_rec.sspk");

    let kg_pq = cli_cmd()
        .args([
            "pq",
            "keygen",
            "--suite",
            "pqa",
            "--alias",
            "Crt10",
            "--vault",
            vault_file.to_str().expect("utf8"),
            "--export-sspk",
            sspk_file.to_str().expect("utf8"),
            "--password-file",
            pw_file.to_str().expect("utf8"),
            "--no-confirm",
        ])
        .output()
        .expect("pq keygen");
    assert!(
        kg_pq.status.success(),
        "pq keygen failed: {}",
        String::from_utf8_lossy(&kg_pq.stderr)
    );
    fs::hard_link(&vault_file, &vault_hardlink).expect("hardlink vault");
    fs::hard_link(&sspk_file, &sspk_hardlink).expect("hardlink sspk");
    let vault_bytes = fs::read(&vault_file).expect("read vault");
    let sspk_bytes = fs::read(&sspk_file).expect("read sspk");

    let enc_ssp = work.path().join("payload.ssp");
    let pq_enc_ok = cli_cmd()
        .args([
            "pq",
            "encrypt",
            plain.to_str().expect("utf8"),
            enc_ssp.to_str().expect("utf8"),
            "--recipient",
            sspk_file.to_str().expect("utf8"),
        ])
        .output()
        .expect("pq encrypt setup");
    assert!(pq_enc_ok.status.success());

    let id_file = work.path().join("V\u{03A3}.agekey");
    let id_sigma_alias = work.path().join("V\u{03C3}.agekey");
    let id_hardlink = work.path().join("hl_id.agekey");
    let kg_age = cli_cmd()
        .args(["age", "keygen", "--out", id_file.to_str().expect("utf8")])
        .output()
        .expect("age keygen");
    assert!(kg_age.status.success());
    let age_pub_line = String::from_utf8_lossy(&kg_age.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("Public key: "))
        .expect("age public key")
        .trim()
        .to_owned();
    let age_rec_file = work.path().join("V\u{03A3}.agepub");
    let age_rec_sigma_alias = work.path().join("V\u{03C3}.agepub");
    let age_rec_hardlink = work.path().join("hl_agepub.agepub");
    fs::write(&age_rec_file, format!("{age_pub_line}\n")).expect("write age rec");
    fs::hard_link(&id_file, &id_hardlink).expect("hardlink age id");
    fs::hard_link(&age_rec_file, &age_rec_hardlink).expect("hardlink age rec");
    let id_bytes = fs::read(&id_file).expect("read age id");
    let age_rec_bytes = fs::read(&age_rec_file).expect("read age rec");

    let enc_age = work.path().join("payload.age");
    let age_enc_ok = cli_cmd()
        .args([
            "age",
            "encrypt",
            plain.to_str().expect("utf8"),
            enc_age.to_str().expect("utf8"),
            "--recipient",
            age_rec_file.to_str().expect("utf8"),
        ])
        .output()
        .expect("age encrypt setup");
    assert!(age_enc_ok.status.success());

    let zip_tfs2 = work.path().join("vault.zip.tfs2");
    let pack_ok = cli_cmd()
        .args([
            "pack-zip",
            plain.to_str().expect("utf8"),
            zip_tfs2.to_str().expect("utf8"),
            "--password-file",
            pw_file.to_str().expect("utf8"),
            "--no-confirm",
        ])
        .output()
        .expect("pack-zip setup");
    assert!(pack_ok.status.success());

    let plain_zip_path = work.path().join("inner.zip");
    let plain_zip_bytes =
        pccryptor_core::build_zip_in_memory(&[("plain.txt", b"zip-entry")], false).expect("zip");
    fs::write(&plain_zip_path, &plain_zip_bytes).expect("write inner.zip");
    let zip_ssp = work.path().join("vault.zip.ssp");
    let pq_zip_ok = cli_cmd()
        .args([
            "pq",
            "encrypt",
            plain_zip_path.to_str().expect("utf8"),
            zip_ssp.to_str().expect("utf8"),
            "--recipient",
            sspk_file.to_str().expect("utf8"),
        ])
        .output()
        .expect("pq encrypt zip setup");
    assert!(pq_zip_ok.status.success());

    let zip_age = work.path().join("vault.zip.age");
    let age_zip_ok = cli_cmd()
        .args([
            "age",
            "encrypt",
            plain_zip_path.to_str().expect("utf8"),
            zip_age.to_str().expect("utf8"),
            "--recipient",
            age_rec_file.to_str().expect("utf8"),
        ])
        .output()
        .expect("age encrypt zip setup");
    assert!(age_zip_ok.status.success());

    // 1. CRT10-M01: Prove ALL 8 CLI entrypoints reject `--overwrite` clobbering auxiliary inputs
    //    across exact path, Greek Final Sigma (`VΣ`/`Vσ`), AND NTFS hardlink with 0 bytes clobbered!
    let assert_clobber_rejected = |label: &str, argv: &[&str], guarded: &Path, expected: &[u8]| {
        let out = cli_cmd()
            .args(argv)
            .output()
            .unwrap_or_else(|e| panic!("{label}: spawn failed: {e}"));
        assert!(
            !out.status.success(),
            "CRT10-M01 ({label}) MUST reject --overwrite clobbering auxiliary input {}",
            guarded.display()
        );
        assert_eq!(
            fs::read(guarded).expect("read guarded after"),
            expected,
            "CRT10-M01 ({label}) clobbered auxiliary file {}",
            guarded.display()
        );
    };

    // 1a. `pq decrypt`: `--vault` and `--password-file` (exact, Greek Sigma, hardlink)
    for (tag, target) in [
        ("exact", &vault_file),
        ("sigma", &vault_sigma_alias),
        ("hardlink", &vault_hardlink),
    ] {
        assert_clobber_rejected(
            &format!("pq decrypt vault {tag}"),
            &[
                "pq",
                "decrypt",
                enc_ssp.to_str().expect("utf8"),
                target.to_str().expect("utf8"),
                "--vault",
                vault_file.to_str().expect("utf8"),
                "--password-file",
                pw_file.to_str().expect("utf8"),
                "--overwrite",
            ],
            &vault_file,
            &vault_bytes,
        );
    }
    for (tag, target) in [
        ("exact", &pw_file),
        ("sigma", &pw_sigma_alias),
        ("hardlink", &pw_hardlink),
    ] {
        assert_clobber_rejected(
            &format!("pq decrypt pw {tag}"),
            &[
                "pq",
                "decrypt",
                enc_ssp.to_str().expect("utf8"),
                target.to_str().expect("utf8"),
                "--vault",
                vault_file.to_str().expect("utf8"),
                "--password-file",
                pw_file.to_str().expect("utf8"),
                "--overwrite",
            ],
            &pw_file,
            &pw_bytes,
        );
    }

    // 1b. `age decrypt`: `--identity` (exact, Greek Sigma, hardlink)
    for (tag, target) in [
        ("exact", &id_file),
        ("sigma", &id_sigma_alias),
        ("hardlink", &id_hardlink),
    ] {
        assert_clobber_rejected(
            &format!("age decrypt identity {tag}"),
            &[
                "age",
                "decrypt",
                enc_age.to_str().expect("utf8"),
                target.to_str().expect("utf8"),
                "--identity",
                id_file.to_str().expect("utf8"),
                "--overwrite",
            ],
            &id_file,
            &id_bytes,
        );
    }

    // 1c. `extract-entry`: `--vault`, `--identity`, `--password-file` (exact, Greek Sigma, hardlink)
    for (tag, target) in [
        ("exact", &vault_file),
        ("sigma", &vault_sigma_alias),
        ("hardlink", &vault_hardlink),
    ] {
        assert_clobber_rejected(
            &format!("extract-entry vault {tag}"),
            &[
                "extract-entry",
                zip_ssp.to_str().expect("utf8"),
                "plain.txt",
                target.to_str().expect("utf8"),
                "--vault",
                vault_file.to_str().expect("utf8"),
                "--password-file",
                pw_file.to_str().expect("utf8"),
                "--overwrite",
            ],
            &vault_file,
            &vault_bytes,
        );
    }
    for (tag, target) in [
        ("exact", &id_file),
        ("sigma", &id_sigma_alias),
        ("hardlink", &id_hardlink),
    ] {
        assert_clobber_rejected(
            &format!("extract-entry identity {tag}"),
            &[
                "extract-entry",
                zip_age.to_str().expect("utf8"),
                "plain.txt",
                target.to_str().expect("utf8"),
                "--identity",
                id_file.to_str().expect("utf8"),
                "--overwrite",
            ],
            &id_file,
            &id_bytes,
        );
    }
    for (tag, target) in [
        ("exact", &pw_file),
        ("sigma", &pw_sigma_alias),
        ("hardlink", &pw_hardlink),
    ] {
        assert_clobber_rejected(
            &format!("extract-entry pw {tag}"),
            &[
                "extract-entry",
                zip_tfs2.to_str().expect("utf8"),
                "plain.txt",
                target.to_str().expect("utf8"),
                "--password-file",
                pw_file.to_str().expect("utf8"),
                "--overwrite",
            ],
            &pw_file,
            &pw_bytes,
        );
    }

    // 1d. `pq encrypt`: `--recipient` `.sspk` file (exact, Greek Sigma, hardlink)
    for (tag, target) in [
        ("exact", &sspk_file),
        ("sigma", &sspk_sigma_alias),
        ("hardlink", &sspk_hardlink),
    ] {
        assert_clobber_rejected(
            &format!("pq encrypt recipient {tag}"),
            &[
                "pq",
                "encrypt",
                plain.to_str().expect("utf8"),
                target.to_str().expect("utf8"),
                "--recipient",
                sspk_file.to_str().expect("utf8"),
                "--overwrite",
            ],
            &sspk_file,
            &sspk_bytes,
        );
    }

    // 1e. `age encrypt`: `--recipient` file & `--password-file` (exact, Greek Sigma, hardlink)
    for (tag, target) in [
        ("exact", &age_rec_file),
        ("sigma", &age_rec_sigma_alias),
        ("hardlink", &age_rec_hardlink),
    ] {
        assert_clobber_rejected(
            &format!("age encrypt recipient {tag}"),
            &[
                "age",
                "encrypt",
                plain.to_str().expect("utf8"),
                target.to_str().expect("utf8"),
                "--recipient",
                age_rec_file.to_str().expect("utf8"),
                "--overwrite",
            ],
            &age_rec_file,
            &age_rec_bytes,
        );
    }
    assert_clobber_rejected(
        "age encrypt passphrase pw hardlink",
        &[
            "age",
            "encrypt",
            plain.to_str().expect("utf8"),
            pw_hardlink.to_str().expect("utf8"),
            "--passphrase",
            "--work-factor",
            "16",
            "--password-file",
            pw_file.to_str().expect("utf8"),
            "--no-confirm",
            "--overwrite",
        ],
        &pw_file,
        &pw_bytes,
    );

    // 1f. `pq backup-export`: `src_vault` & `--password-file` (exact, Greek Sigma, hardlink)
    for (tag, target) in [
        ("vault-sigma", &vault_sigma_alias),
        ("vault-hardlink", &vault_hardlink),
    ] {
        assert_clobber_rejected(
            &format!("pq backup-export {tag}"),
            &[
                "pq",
                "backup-export",
                vault_file.to_str().expect("utf8"),
                target.to_str().expect("utf8"),
                "--password-file",
                pw_file.to_str().expect("utf8"),
                "--overwrite",
            ],
            &vault_file,
            &vault_bytes,
        );
    }
    assert_clobber_rejected(
        "pq backup-export pw hardlink",
        &[
            "pq",
            "backup-export",
            vault_file.to_str().expect("utf8"),
            pw_hardlink.to_str().expect("utf8"),
            "--password-file",
            pw_file.to_str().expect("utf8"),
            "--overwrite",
        ],
        &pw_file,
        &pw_bytes,
    );

    // 1g. `encrypt` (`run_transfer`) & `pack-zip`: `--password-file` (exact, Greek Sigma, hardlink)
    for (tag, target) in [
        ("exact", &pw_file),
        ("sigma", &pw_sigma_alias),
        ("hardlink", &pw_hardlink),
    ] {
        assert_clobber_rejected(
            &format!("encrypt pw {tag}"),
            &[
                "encrypt",
                plain.to_str().expect("utf8"),
                target.to_str().expect("utf8"),
                "--password-file",
                pw_file.to_str().expect("utf8"),
                "--no-confirm",
                "--overwrite",
            ],
            &pw_file,
            &pw_bytes,
        );
        assert_clobber_rejected(
            &format!("pack-zip pw {tag}"),
            &[
                "pack-zip",
                plain.to_str().expect("utf8"),
                target.to_str().expect("utf8"),
                "--password-file",
                pw_file.to_str().expect("utf8"),
                "--no-confirm",
                "--overwrite",
            ],
            &pw_file,
            &pw_bytes,
        );
    }

    // 2. CRT10-L01: Case-insensitive non-echo across `:`, Windows `/p*`, unseparated `--password*`,
    //    `next_value()`, and all value parsers (`rc == 2`).
    let secret = "CRT10_L01_TOPSECRET_774411";
    let secret_lc = secret.to_ascii_lowercase();
    let secret_invocations: Vec<Vec<String>> = vec![
        vec![format!("--pw:{secret}")],
        vec![format!("--PASSWORD:{secret}")],
        vec![format!("/p:{secret}")],
        vec![format!("/P={secret}")],
        vec![format!("/pw:{secret}")],
        vec![format!("/password:{secret}")],
        vec![format!("/pass={secret}")],
        vec![format!("/secret:{secret}")],
        vec![format!("/key:{secret}")],
        vec![format!("/p{secret}")],
        vec![format!("--password{secret}")],
        vec![format!("--passphrase{secret}")],
        vec![
            String::from("encrypt"),
            String::from("--format"),
            format!("--pw={secret}"),
            String::from("a"),
            String::from("b"),
        ],
        vec![
            String::from("encrypt"),
            String::from("--format"),
            format!("/p:{secret}"),
            String::from("a"),
            String::from("b"),
        ],
        vec![
            String::from("encrypt"),
            String::from("--threads"),
            format!("--foo:{secret}"),
            String::from("a"),
            String::from("b"),
        ],
        vec![
            String::from("list-archive"),
            String::from("--filter"),
            format!("--pw={secret}"),
            String::from("a.zip.tfs2"),
        ],
        vec![
            String::from("pq"),
            String::from("keygen"),
            String::from("--suite"),
            format!("/p:{secret}"),
            String::from("--vault"),
            String::from("v.ssbk"),
        ],
        vec![
            String::from("age"),
            String::from("encrypt"),
            String::from("--passphrase"),
            String::from("--work-factor"),
            format!("--pw={secret}"),
            String::from("a"),
            String::from("b"),
        ],
    ];
    for argv in &secret_invocations {
        let out = cli_cmd()
            .args(argv)
            .output()
            .expect("run crt10_l01 secret probe");
        assert_eq!(
            out.status.code(),
            Some(2),
            "CRT10-L01 expected exit code 2 for {argv:?}"
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.to_ascii_lowercase().contains(&secret_lc),
            "CRT10-L01 leaked secret in CLI output for {argv:?}: {combined}"
        );
    }

    // 3. CRT10-L14: `list-archive` on non-archive bytes exits non-zero with 0 Cyrillic in stderr.
    let bogus = work.path().join("not_an_archive.bin");
    fs::write(&bogus, b"NOT_AN_ARCHIVE_PAYLOAD_CRT10_L14").expect("write bogus");
    let la_out = cli_cmd()
        .args(["list-archive", bogus.to_str().expect("utf8")])
        .output()
        .expect("run list-archive bogus");
    assert!(!la_out.status.success());
    let la_stderr = String::from_utf8_lossy(&la_out.stderr);
    assert!(
        !la_stderr
            .chars()
            .any(|c| ('\u{0400}'..='\u{04FF}').contains(&c)),
        "CRT10-L14 CLI stderr must contain 0 Cyrillic characters, got: {la_stderr}"
    );
    assert!(
        la_stderr.contains("unknown or unsupported archive format"),
        "CRT10-L14 CLI stderr expected English archive reason, got: {la_stderr}"
    );
    assert_eq!(count_tmp_files_recursive(work.path()), 0);
}

#[cfg(windows)]
#[test]
fn crt11_m01_cli_e2e_shred_source_rejects_auxiliary_credential_and_key_self_shredding() {
    let work = tempfile::tempdir().expect("tempdir");
    let pw = "Crt11M01ShredAuxGuardPass#2026!";

    let to_forward_verbatim = |p: &Path| -> String {
        let s = p.to_string_lossy().replace('\\', "/");
        if let Some(rest) = s.strip_prefix("//?/") {
            format!("//?/{rest}")
        } else {
            format!("//?/{s}")
        }
    };

    // Nested work directory containing password & key files + sibling Greek Sigma, hardlink, and junction.
    let work_dir = work.path().join("work_dir");
    let deep_dir = work_dir.join("deep");
    fs::create_dir_all(&deep_dir).expect("mkdir deep");
    let nested_pw = deep_dir.join("pw.txt");
    fs::write(&nested_pw, format!("{pw}\n")).expect("write nested_pw");
    let nested_pw_bytes = fs::read(&nested_pw).expect("read nested_pw");

    let sigma_pw = work.path().join("K\u{03A3}.pw");
    let sigma_pw_alias = work.path().join("K\u{03C3}.pw");
    let hl_pw = work.path().join("hl_pw.pw");
    fs::write(&sigma_pw, format!("{pw}\n")).expect("write sigma_pw");
    fs::hard_link(&sigma_pw, &hl_pw).expect("hardlink sigma_pw");
    let sigma_pw_bytes = fs::read(&sigma_pw).expect("read sigma_pw");

    let junc_dir = work.path().join("junc_work");
    let mk_junc = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junc_dir.to_string_lossy(),
            &work_dir.to_string_lossy(),
        ])
        .output()
        .expect("mklink /J");
    assert!(
        mk_junc.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&mk_junc.stderr)
    );
    struct JuncGuard(std::path::PathBuf);
    impl Drop for JuncGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir(&self.0);
        }
    }
    let _junc_guard = JuncGuard(junc_dir.clone());

    // PQ `.sspk` recipient file (exact, Greek Sigma, hardlink, `//?/C:/`).
    let vault_ssbk = work.path().join("vault.ssbk");
    let sspk_file = work.path().join("R\u{03A3}.sspk");
    let sspk_sigma_alias = work.path().join("R\u{03C3}.sspk");
    let sspk_hl = work.path().join("hl_rec.sspk");
    let kg_pq = cli_cmd()
        .args([
            "pq",
            "keygen",
            "--suite",
            "pqa",
            "--alias",
            "Crt11M01",
            "--vault",
            vault_ssbk.to_str().expect("utf8"),
            "--export-sspk",
            sspk_file.to_str().expect("utf8"),
            "--password-file",
            sigma_pw.to_str().expect("utf8"),
            "--no-confirm",
        ])
        .output()
        .expect("pq keygen");
    assert!(kg_pq.status.success());
    fs::hard_link(&sspk_file, &sspk_hl).expect("hardlink sspk");
    let sspk_bytes = fs::read(&sspk_file).expect("read sspk");

    // `age` recipient file (exact, Greek Sigma, hardlink, `//?/C:/`).
    let age_id = work.path().join("id.agekey");
    let kg_age = cli_cmd()
        .args(["age", "keygen", "--out", age_id.to_str().expect("utf8")])
        .output()
        .expect("age keygen");
    assert!(kg_age.status.success());
    let age_pub = String::from_utf8_lossy(&kg_age.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("Public key: "))
        .expect("age public key")
        .trim()
        .to_owned();
    let age_rec = work.path().join("A\u{03A3}.agepub");
    let age_rec_sigma = work.path().join("A\u{03C3}.agepub");
    let age_rec_hl = work.path().join("hl_age.agepub");
    fs::write(&age_rec, format!("{age_pub}\n")).expect("write age_rec");
    fs::hard_link(&age_rec, &age_rec_hl).expect("hardlink age_rec");
    let age_rec_bytes = fs::read(&age_rec).expect("read age_rec");

    let assert_shred_rejected =
        |label: &str, argv: &[&str], guarded: &Path, expected: &[u8], out_path: &Path| {
            let out = cli_cmd()
                .args(argv)
                .output()
                .unwrap_or_else(|e| panic!("{label}: spawn failed: {e}"));
            assert!(
                !out.status.success(),
                "CRT11-M01 ({label}) MUST fail closed instead of shredding auxiliary file {}",
                guarded.display()
            );
            assert_eq!(
                fs::read(guarded).expect("read guarded after"),
                expected,
                "CRT11-M01 ({label}) modified/shredded auxiliary file {}",
                guarded.display()
            );
            assert!(
                !out_path.exists(),
                "CRT11-M01 ({label}) must fail strictly BEFORE creating output {}",
                out_path.display()
            );
        };

    // 1. `encrypt` (TFS2 & sos-tfs1): exact, nested dir, `..`, junction, Greek Sigma, `//?/C:/`, hardlink
    let enc_dir_out = work.path().join("enc_dir_out");
    assert_shred_rejected(
        "encrypt nested dir pw",
        &[
            "encrypt",
            work_dir.to_str().expect("utf8"),
            enc_dir_out.to_str().expect("utf8"),
            "--password-file",
            nested_pw.to_str().expect("utf8"),
            "--no-confirm",
            "--shred-source",
        ],
        &nested_pw,
        &nested_pw_bytes,
        &enc_dir_out,
    );
    let dotdot_work = work_dir.join("deep").join("..");
    assert_shred_rejected(
        "encrypt dotdot dir pw",
        &[
            "encrypt",
            dotdot_work.to_str().expect("utf8"),
            enc_dir_out.to_str().expect("utf8"),
            "--password-file",
            nested_pw.to_str().expect("utf8"),
            "--no-confirm",
            "--shred-source",
        ],
        &nested_pw,
        &nested_pw_bytes,
        &enc_dir_out,
    );
    assert_shred_rejected(
        "encrypt junction dir pw",
        &[
            "encrypt",
            junc_dir.to_str().expect("utf8"),
            enc_dir_out.to_str().expect("utf8"),
            "--password-file",
            nested_pw.to_str().expect("utf8"),
            "--no-confirm",
            "--shred-source",
        ],
        &nested_pw,
        &nested_pw_bytes,
        &enc_dir_out,
    );
    let sigma_pw_fwd = to_forward_verbatim(&sigma_pw);
    for (tag, in_arg, fmt) in [
        (
            "exact-tfs2",
            sigma_pw.to_string_lossy().into_owned(),
            "tfs2",
        ),
        (
            "exact-sos",
            sigma_pw.to_string_lossy().into_owned(),
            "sos-tfs1",
        ),
        (
            "sigma-tfs2",
            sigma_pw_alias.to_string_lossy().into_owned(),
            "tfs2",
        ),
        ("fwd-verbatim-tfs2", sigma_pw_fwd.clone(), "tfs2"),
        (
            "hardlink-tfs2",
            hl_pw.to_string_lossy().into_owned(),
            "tfs2",
        ),
    ] {
        let out_f = work.path().join(format!("enc_{tag}.out"));
        assert_shred_rejected(
            &format!("encrypt {tag}"),
            &[
                "encrypt",
                &in_arg,
                out_f.to_str().expect("utf8"),
                "--format",
                fmt,
                "--password-file",
                sigma_pw.to_str().expect("utf8"),
                "--no-confirm",
                "--shred-source",
            ],
            &sigma_pw,
            &sigma_pw_bytes,
            &out_f,
        );
    }

    // 2. `pack-zip`: nested dir, multi-input with second input overlapping, Greek Sigma, `//?/C:/`, hardlink
    let extra_file = work.path().join("innocent.txt");
    fs::write(&extra_file, b"innocent-data").expect("write extra");
    for (tag, in_arg, guarded, exp) in [
        (
            "nested-dir",
            work_dir.to_string_lossy().into_owned(),
            &nested_pw,
            nested_pw_bytes.as_slice(),
        ),
        (
            "exact",
            sigma_pw.to_string_lossy().into_owned(),
            &sigma_pw,
            sigma_pw_bytes.as_slice(),
        ),
        (
            "sigma",
            sigma_pw_alias.to_string_lossy().into_owned(),
            &sigma_pw,
            sigma_pw_bytes.as_slice(),
        ),
        (
            "fwd-verbatim",
            sigma_pw_fwd.clone(),
            &sigma_pw,
            sigma_pw_bytes.as_slice(),
        ),
        (
            "hardlink",
            hl_pw.to_string_lossy().into_owned(),
            &sigma_pw,
            sigma_pw_bytes.as_slice(),
        ),
    ] {
        let out_z = work.path().join(format!("pack_{tag}.zip.tfs2"));
        assert_shred_rejected(
            &format!("pack-zip {tag}"),
            &[
                "pack-zip",
                extra_file.to_str().expect("utf8"),
                &in_arg,
                out_z.to_str().expect("utf8"),
                "--password-file",
                guarded.to_str().expect("utf8"),
                "--no-confirm",
                "--shred-source",
            ],
            guarded,
            exp,
            &out_z,
        );
        assert!(
            extra_file.exists(),
            "CRT11-M01 pack-zip {tag} must NOT touch innocent sibling"
        );
    }

    // 3. `pq encrypt`: exact, Greek Sigma, `//?/C:/`, hardlink against `--recipient <file>`
    let sspk_fwd = to_forward_verbatim(&sspk_file);
    for (tag, in_arg) in [
        ("exact", sspk_file.to_string_lossy().into_owned()),
        ("sigma", sspk_sigma_alias.to_string_lossy().into_owned()),
        ("fwd-verbatim", sspk_fwd),
        ("hardlink", sspk_hl.to_string_lossy().into_owned()),
    ] {
        let out_s = work.path().join(format!("pq_{tag}.ssp"));
        assert_shred_rejected(
            &format!("pq encrypt {tag}"),
            &[
                "pq",
                "encrypt",
                &in_arg,
                out_s.to_str().expect("utf8"),
                "--recipient",
                sspk_file.to_str().expect("utf8"),
                "--shred-source",
            ],
            &sspk_file,
            &sspk_bytes,
            &out_s,
        );
    }

    // 4. `age encrypt`: passphrase (`--password-file`) AND X25519 (`--recipient <file>`) across exact, Sigma, `//?/C:/`, hardlink
    for (tag, in_arg) in [
        ("exact", sigma_pw.to_string_lossy().into_owned()),
        ("sigma", sigma_pw_alias.to_string_lossy().into_owned()),
        ("fwd-verbatim", sigma_pw_fwd),
        ("hardlink", hl_pw.to_string_lossy().into_owned()),
    ] {
        let out_a = work.path().join(format!("age_pw_{tag}.age"));
        assert_shred_rejected(
            &format!("age encrypt passphrase {tag}"),
            &[
                "age",
                "encrypt",
                &in_arg,
                out_a.to_str().expect("utf8"),
                "--passphrase",
                "--work-factor",
                "16",
                "--password-file",
                sigma_pw.to_str().expect("utf8"),
                "--no-confirm",
                "--shred-source",
            ],
            &sigma_pw,
            &sigma_pw_bytes,
            &out_a,
        );
    }
    let age_rec_fwd = to_forward_verbatim(&age_rec);
    for (tag, in_arg) in [
        ("exact", age_rec.to_string_lossy().into_owned()),
        ("sigma", age_rec_sigma.to_string_lossy().into_owned()),
        ("fwd-verbatim", age_rec_fwd),
        ("hardlink", age_rec_hl.to_string_lossy().into_owned()),
    ] {
        let out_a = work.path().join(format!("age_rec_{tag}.age"));
        assert_shred_rejected(
            &format!("age encrypt recipient {tag}"),
            &[
                "age",
                "encrypt",
                &in_arg,
                out_a.to_str().expect("utf8"),
                "--recipient",
                age_rec.to_str().expect("utf8"),
                "--shred-source",
            ],
            &age_rec,
            &age_rec_bytes,
            &out_a,
        );
    }

    assert_eq!(count_tmp_files_recursive(work.path()), 0);
}

#[test]
fn blk15a_cli_top8_locales_help_errors_roundtrip_and_env_override() {
    let work = tempfile::tempdir().expect("tempdir");
    let plain = work.path().join("hello_i18n.txt");
    let enc = work.path().join("hello_i18n.tfs2");
    let dec = work.path().join("hello_i18n_dec.txt");
    fs::write(&plain, b"PcCryptor v2.3.0 Top-8 offline i18n payload").expect("write plain");

    let has_cyrillic = |s: &str| s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c));

    // 1. All 8 locales via `--lang <CODE>` and `--lang=<CODE>` on `--help` & unknown subcommand.
    let expected_help: &[(&str, &str, &str)] = &[
        ("en", "USAGE:", "Error:"),
        ("ru", "ИСПОЛЬЗОВАНИЕ:", "Ошибка:"),
        ("de", "VERWENDUNG:", "Fehler:"),
        ("fr", "UTILISATION :", "Erreur :"),
        ("es", "USO:", "Error:"),
        ("pt-BR", "USO:", "Erro:"),
        ("zh-CN", "用法：", "错误："),
        ("ja", "使い方：", "エラー："),
    ];

    for &(code, help_marker, err_marker) in expected_help {
        let help_out = Command::new(cli_bin())
            .env_remove("PCCRYPTOR_LANG")
            .args(["--lang", code, "--help"])
            .output()
            .expect("run --lang --help");
        assert_eq!(help_out.status.code(), Some(0), "help failed for {code}");
        let stdout = String::from_utf8_lossy(&help_out.stdout);
        assert!(
            stdout.contains(help_marker),
            "locale {code} help missing {help_marker:?}: {stdout}"
        );
        if code != "ru" {
            assert!(
                !has_cyrillic(&stdout),
                "Cyrillic leaked into CLI --help for {code}: {stdout}"
            );
        }

        // Also test `--lang=<CODE>` on an unknown subcommand error.
        let err_out = Command::new(cli_bin())
            .env_remove("PCCRYPTOR_LANG")
            .args([format!("--lang={code}"), String::from("no_such_cmd")])
            .output()
            .expect("run --lang= error");
        assert_eq!(err_out.status.code(), Some(2), "err code for {code}");
        let stderr = String::from_utf8_lossy(&err_out.stderr);
        assert!(
            stderr.contains(err_marker),
            "locale {code} stderr missing {err_marker:?}: {stderr}"
        );
        if code != "ru" {
            assert!(
                !has_cyrillic(&stderr),
                "Cyrillic leaked into CLI error for {code}: {stderr}"
            );
        }
    }

    // 2. `--lang` after subcommand overrides `PCCRYPTOR_LANG` during full encrypt + wrong-password decrypt.
    let enc_out = Command::new(cli_bin())
        .env("PCCRYPTOR_LANG", "ru")
        .env("PCCRYPTOR_I18N_PW", "Top8Pass-2026!")
        .args([
            "encrypt",
            plain.to_str().expect("utf8"),
            enc.to_str().expect("utf8"),
            "--lang",
            "de",
            "--password-env",
            "PCCRYPTOR_I18N_PW",
            "--quiet",
        ])
        .output()
        .expect("encrypt --lang de");
    assert!(
        enc_out.status.success(),
        "encrypt de failed: {}",
        String::from_utf8_lossy(&enc_out.stderr)
    );
    let enc_stdout = String::from_utf8_lossy(&enc_out.stdout);
    assert!(
        enc_stdout.contains("Verschlüsselt"),
        "expected German summary, got: {enc_stdout}"
    );
    assert!(!has_cyrillic(&enc_stdout));

    let bad_dec_ja = Command::new(cli_bin())
        .env("PCCRYPTOR_LANG", "ja")
        .env("PCCRYPTOR_I18N_PW", "WrongPass!")
        .args([
            "decrypt",
            enc.to_str().expect("utf8"),
            dec.to_str().expect("utf8"),
            "--password-env",
            "PCCRYPTOR_I18N_PW",
            "--quiet",
        ])
        .output()
        .expect("decrypt wrong pw ja");
    assert_eq!(bad_dec_ja.status.code(), Some(1));
    let bad_stderr = String::from_utf8_lossy(&bad_dec_ja.stderr);
    assert!(
        bad_stderr.contains("エラー："),
        "expected Japanese error via PCCRYPTOR_LANG=ja, got: {bad_stderr}"
    );
    assert!(!has_cyrillic(&bad_stderr));

    // 3. Invalid explicit `--lang` fails fast (exit 2) without echoing secret input.
    let secret = "SecretLangToken9988";
    let bad_lang = Command::new(cli_bin())
        .env("PCCRYPTOR_LANG", "en")
        .args(["--lang", secret, "--help"])
        .output()
        .expect("invalid --lang");
    assert_eq!(bad_lang.status.code(), Some(2));
    let bad_lang_err = String::from_utf8_lossy(&bad_lang.stderr);
    assert!(
        !bad_lang_err.contains(secret),
        "invalid --lang echoed secret: {bad_lang_err}"
    );

    // 4. Invalid `PCCRYPTOR_LANG` env var falls back gracefully to OS UI / English (never fails).
    let fallback_env = Command::new(cli_bin())
        .env("PCCRYPTOR_LANG", "xx-INVALID")
        .args(["--help"])
        .output()
        .expect("invalid PCCRYPTOR_LANG fallback");
    assert_eq!(fallback_env.status.code(), Some(0));
    assert!(!fallback_env.stdout.is_empty());
}

#[test]
fn kb_15a2_01_and_02_cli_en_zero_os_locale_io_leak_and_top8_arg_errors() {
    use std::collections::HashSet;

    let work = tempfile::tempdir().expect("tempdir");
    let missing_file = work
        .path()
        .join("no_such_dir_15a2")
        .join("missing_12345.tfs2");
    let missing_pw = work.path().join("no_such_dir_15a2").join("missing_pw.txt");
    let out_file = work.path().join("never_written.bin");
    let missing_s = missing_file.to_str().expect("utf8");
    let missing_pw_s = missing_pw.to_str().expect("utf8");
    let out_s = out_file.to_str().expect("utf8");

    let has_cyrillic = |s: &str| s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c));

    // KB-15A2-01: Missing file & missing --password-file across all commands MUST emit 0 Cyrillic
    // in `--lang en` (even on Russian Windows hosts) and 8 distinct localized errors across Top-8.
    let io_probes: &[(&str, Vec<&str>)] = &[
        ("info missing", vec!["info", missing_s]),
        (
            "decrypt missing",
            vec![
                "decrypt",
                missing_s,
                out_s,
                "--password-env",
                "PCCRYPTOR_TEST_PW",
            ],
        ),
        (
            "list-archive missing",
            vec![
                "list-archive",
                missing_s,
                "--password-env",
                "PCCRYPTOR_TEST_PW",
            ],
        ),
        (
            "verify missing",
            vec!["verify", missing_s, "--password-env", "PCCRYPTOR_TEST_PW"],
        ),
        (
            "decrypt missing password-file",
            vec!["decrypt", missing_s, out_s, "--password-file", missing_pw_s],
        ),
        ("pq inspect missing", vec!["pq", "inspect", missing_s]),
        ("age inspect missing", vec!["age", "inspect", missing_s]),
    ];

    for (label, base_args) in io_probes {
        let mut distinct: HashSet<String> = HashSet::new();
        for code in ["en", "ru", "de", "fr", "es", "pt-BR", "zh-CN", "ja"] {
            let mut argv = vec!["--lang", code];
            argv.extend(base_args.iter().copied());
            let out = Command::new(cli_bin())
                .env_remove("PCCRYPTOR_LANG")
                .env("PCCRYPTOR_TEST_PW", "Top8IoCheck#2026")
                .args(&argv)
                .output()
                .expect("run missing-path probe");
            assert_eq!(out.status.code(), Some(1), "{label} ({code}) expected rc=1");
            let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
            assert!(!stderr.trim().is_empty(), "{label} ({code}) empty stderr");
            if code != "ru" {
                assert!(
                    !has_cyrillic(&stderr),
                    "KB-15A2-01 Cyrillic leaked into {label} (--lang {code}): {stderr:?}"
                );
            }
            if matches!(code, "zh-CN" | "ja") {
                assert!(
                    !stderr.contains("： "),
                    "CJK double space in {label} (--lang {code}): {stderr:?}"
                );
            }
            distinct.insert(stderr.trim().to_owned());
        }
        assert_eq!(
            distinct.len(),
            8,
            "KB-15A2-01 expected 8 distinct localized I/O errors for {label}, got {distinct:?}"
        );
    }

    // KB-15A2-02: Live arg-validation errors across all 8 locales produce 8 distinct localized
    // stderr messages with 0 English leaks in non-EN and 0 Cyrillic in non-RU.
    let arg_probes: &[(&str, &[&str], &[&str])] = &[
        ("encrypt missing args", &["encrypt"], &["missing required"]),
        (
            "decrypt --format",
            &["decrypt", "a", "b", "--format", "tfs2"],
            &["is only valid for"],
        ),
        (
            "verify --threads 0",
            &["verify", "x", "--threads", "0"],
            &["must be at least 1"],
        ),
        ("pq bogus", &["pq", "bogus"], &["unknown pq action"]),
        (
            "decrypt --shred-source",
            &["decrypt", "a", "b", "--shred-source"],
            &["is only valid for", "never allowed"],
        ),
    ];

    for &(label, base_args, forbidden_en) in arg_probes {
        let mut distinct: HashSet<String> = HashSet::new();
        for code in ["en", "ru", "de", "fr", "es", "pt-BR", "zh-CN", "ja"] {
            let mut argv = vec!["--lang", code];
            argv.extend(base_args.iter().copied());
            let out = Command::new(cli_bin())
                .env_remove("PCCRYPTOR_LANG")
                .args(&argv)
                .output()
                .expect("run arg-validation probe");
            assert_eq!(out.status.code(), Some(2), "{label} ({code}) expected rc=2");
            let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
            if code != "ru" {
                assert!(
                    !has_cyrillic(&stderr),
                    "KB-15A2-02 Cyrillic leaked into {label} (--lang {code}): {stderr:?}"
                );
            }
            if code != "en" {
                for tok in forbidden_en {
                    assert!(
                        !stderr.contains(tok),
                        "KB-15A2-02 English {tok:?} leaked into {label} (--lang {code}): {stderr:?}"
                    );
                }
            }
            if matches!(code, "zh-CN" | "ja") {
                assert!(
                    !stderr.contains("： "),
                    "CJK double space in {label} (--lang {code}): {stderr:?}"
                );
            }
            distinct.insert(stderr.trim().to_owned());
        }
        assert_eq!(
            distinct.len(),
            8,
            "KB-15A2-02 expected 8 distinct localized arg errors for {label}, got {distinct:?}"
        );
    }
}

#[cfg(windows)]
#[test]
fn crt15_s3_04_live_locked_tar_invalid_path_and_weak_work_factor_top8() {
    use std::collections::HashSet;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    #[link(name = "kernel32")]
    extern "system" {
        fn LockFile(
            hfile: *mut core::ffi::c_void,
            offset_low: u32,
            offset_high: u32,
            count_low: u32,
            count_high: u32,
        ) -> i32;
        fn UnlockFile(
            hfile: *mut core::ffi::c_void,
            offset_low: u32,
            offset_high: u32,
            count_low: u32,
            count_high: u32,
        ) -> i32;
    }

    fn has_cyrillic(s: &str) -> bool {
        s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
    }

    let dir = tempfile::tempdir().expect("tempdir");
    // 1. Build a minimal valid 1024-byte zero-padded TAR file and apply a Win32 byte-range lock
    // (`ERROR_LOCK_VIOLATION`, os error 33) while allowing shared open (`FILE_SHARE_READ | WRITE`).
    let tar_path = dir.path().join("locked_probe.tar");
    std::fs::write(&tar_path, vec![0u8; 1024]).expect("write tar");
    let locked_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0x0000_0001 | 0x0000_0002)
        .open(&tar_path)
        .expect("open tar for LockFile");
    // SAFETY: `locked_file.as_raw_handle()` is a valid open Win32 file handle owned by this test
    // and unlocked before `locked_file` is dropped.
    let lock_ok = unsafe { LockFile(locked_file.as_raw_handle(), 0, 0, 1024, 0) };
    assert_ne!(lock_ok, 0, "Win32 LockFile must succeed");

    for code in ["en", "ru", "de", "fr", "es", "pt-BR", "zh-CN", "ja"] {
        let out = Command::new(cli_bin())
            .env_remove("PCCRYPTOR_LANG")
            .args([
                "--lang",
                code,
                "list-archive",
                tar_path.to_str().expect("utf8"),
            ])
            .output()
            .expect("run list-archive on byte-range-locked tar");
        assert_ne!(out.status.code(), Some(0), "locked tar must fail ({code})");
        let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
        if code != "ru" {
            assert!(
                !has_cyrillic(&stderr),
                "CRT15-S3-02 Cyrillic leaked on locked .tar (--lang {code}): {stderr:?}"
            );
        }
        if code == "en" {
            assert!(
                stderr.contains("file is in use by another program"),
                "CRT15-S3-01 os error 33 must classify as in-use in --lang en: {stderr:?}"
            );
            assert!(
                !stderr.contains("not found"),
                "CRT15-S3-01 os error 33 must NOT misclassify as not found: {stderr:?}"
            );
        }
    }
    // SAFETY: Matching unlock for the same handle and byte range before drop.
    let _ = unsafe { UnlockFile(locked_file.as_raw_handle(), 0, 0, 1024, 0) };
    drop(locked_file);

    // 2. Invalid Windows filename syntax (`os error 123`) must classify cleanly with 0 Cyrillic leaks.
    let bad_path = dir.path().join("bad|name?.tfs2");
    for code in ["en", "ru", "de", "fr", "es", "pt-BR", "zh-CN", "ja"] {
        let out = Command::new(cli_bin())
            .env_remove("PCCRYPTOR_LANG")
            .args(["--lang", code, "info", bad_path.to_str().expect("utf8")])
            .output()
            .expect("run info on invalid path");
        assert_ne!(out.status.code(), Some(0));
        let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
        if code != "ru" {
            assert!(
                !has_cyrillic(&stderr),
                "CRT15-S3-01 Cyrillic leaked on invalid path (--lang {code}): {stderr:?}"
            );
        }
        if code == "en" {
            assert!(
                stderr.contains("invalid or forbidden path"),
                "CRT15-S3-01 os error 123 must classify as invalid path in --lang en: {stderr:?}"
            );
        }
    }

    // 3. `age encrypt --passphrase --work-factor 10` must emit clean localized range error (NOT "corrupted").
    let plain = dir.path().join("plain.txt");
    let out_age = dir.path().join("out.age");
    std::fs::write(&plain, b"probe").expect("write plain");
    let mut distinct_wf: HashSet<String> = HashSet::new();
    for code in ["en", "ru", "de", "fr", "es", "pt-BR", "zh-CN", "ja"] {
        let out = Command::new(cli_bin())
            .env_remove("PCCRYPTOR_LANG")
            .env("PCCRYPTOR_WF_PW", "StrongPass-2026!")
            .args([
                "--lang",
                code,
                "age",
                "encrypt",
                plain.to_str().expect("utf8"),
                out_age.to_str().expect("utf8"),
                "--passphrase",
                "--work-factor",
                "10",
                "--password-env",
                "PCCRYPTOR_WF_PW",
            ])
            .output()
            .expect("run age encrypt --work-factor 10");
        assert_ne!(out.status.code(), Some(0));
        assert!(!out_age.exists());
        let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
        assert!(
            stderr.contains("16"),
            "CRT15-S3-03 work-factor < 16 error must state min floor 16 ({code}): {stderr:?}"
        );
        assert!(
            !stderr.to_ascii_lowercase().contains("corrupted") && !stderr.contains("повреждён"),
            "CRT15-S3-03 must NOT claim container is corrupted ({code}): {stderr:?}"
        );
        if code != "ru" {
            assert!(
                !has_cyrillic(&stderr),
                "CRT15-S3-03 Cyrillic leaked (--lang {code}): {stderr:?}"
            );
        }
        distinct_wf.insert(stderr.trim().to_owned());
    }
    assert_eq!(
        distinct_wf.len(),
        8,
        "expected 8 distinct localized work-factor floor errors"
    );
}

#[test]
fn crt17_s1_01_live_age_encrypt_work_factor_21_rejected_across_top8() {
    use std::collections::HashSet;

    let has_cyrillic = |s: &str| s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c));

    let dir = tempfile::tempdir().expect("tempdir");
    let plain = dir.path().join("plain_wf21.txt");
    let out_age = dir.path().join("out_wf21.age");
    std::fs::write(&plain, b"crt17-s1-01 probe").expect("write plain");

    let mut distinct_wf21: HashSet<String> = HashSet::new();
    for code in ["en", "ru", "de", "fr", "es", "pt-BR", "zh-CN", "ja"] {
        let out = Command::new(cli_bin())
            .env_remove("PCCRYPTOR_LANG")
            .env("PCCRYPTOR_WF21_PW", "StrongPass-2026!")
            .args([
                "--lang",
                code,
                "age",
                "encrypt",
                plain.to_str().expect("utf8"),
                out_age.to_str().expect("utf8"),
                "--passphrase",
                "--work-factor",
                "21",
                "--password-env",
                "PCCRYPTOR_WF21_PW",
            ])
            .output()
            .expect("run age encrypt --work-factor 21");
        assert_eq!(
            out.status.code(),
            Some(2),
            "CRT17-S1-01 age encrypt --work-factor 21 must fail upfront with exit 2 ({code})"
        );
        assert!(
            !out_age.exists(),
            "output .age file must not be created on --work-factor 21"
        );
        let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
        assert!(
            stderr.contains("16") && stderr.contains("20") && !stderr.contains("22"),
            "CRT17-S1-01 work-factor 21 stderr must report 16..20 (not 22) for {code}: {stderr:?}"
        );
        if code != "ru" {
            assert!(
                !has_cyrillic(&stderr),
                "CRT17-S1-01 Cyrillic leaked on --work-factor 21 (--lang {code}): {stderr:?}"
            );
        }
        if matches!(code, "zh-CN" | "ja") {
            assert!(
                !stderr.contains("： "),
                "CJK double space on --work-factor 21 (--lang {code}): {stderr:?}"
            );
        }
        distinct_wf21.insert(stderr.trim().to_owned());
    }
    assert_eq!(
        distinct_wf21.len(),
        8,
        "CRT17-S1-01 expected 8 distinct localized work-factor 21 errors, got {distinct_wf21:?}"
    );
}

#[test]
fn kb_15a4_01_live_non_integer_work_factor_top8_encrypt_16_20_and_decrypt_1_22() {
    use std::collections::HashSet;

    let has_cyrillic = |s: &str| s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c));

    let dir = tempfile::tempdir().expect("tempdir");
    let plain = dir.path().join("plain_wf_bad.txt");
    let out_age = dir.path().join("out_wf_bad.age");
    let in_age = dir.path().join("in_wf_bad.age");
    let out_txt = dir.path().join("out_wf_bad.txt");
    std::fs::write(&plain, b"kb-15a4-01 probe").expect("write plain");
    std::fs::write(&in_age, b"not-used-before-arg-parse").expect("write dummy age");

    let mut distinct_enc: HashSet<String> = HashSet::new();
    let mut distinct_dec: HashSet<String> = HashSet::new();
    for code in ["en", "ru", "de", "fr", "es", "pt-BR", "zh-CN", "ja"] {
        let out_enc = Command::new(cli_bin())
            .env_remove("PCCRYPTOR_LANG")
            .env("PCCRYPTOR_WF_BAD_PW", "StrongPass-2026!")
            .args([
                "--lang",
                code,
                "age",
                "encrypt",
                plain.to_str().expect("utf8"),
                out_age.to_str().expect("utf8"),
                "--passphrase",
                "--work-factor",
                "abc",
                "--password-env",
                "PCCRYPTOR_WF_BAD_PW",
            ])
            .output()
            .expect("run age encrypt --work-factor abc");
        assert_eq!(
            out_enc.status.code(),
            Some(2),
            "KB-15A4-01 age encrypt --work-factor abc must fail upfront with exit 2 ({code})"
        );
        assert!(
            !out_age.exists(),
            "output .age file must not be created on --work-factor abc"
        );
        let stderr_enc = String::from_utf8(out_enc.stderr).expect("utf8 stderr");
        assert!(
            stderr_enc.contains("16") && stderr_enc.contains("20") && !stderr_enc.contains("22"),
            "KB-15A4-01 encrypt --work-factor abc must report 16..=20 (not 22) for {code}: {stderr_enc:?}"
        );
        if code == "en" {
            assert!(
                stderr_enc.contains("invalid scrypt work factor"),
                "KB-15A4-01 EN prefix mismatch: {stderr_enc:?}"
            );
        }
        if code != "ru" {
            assert!(
                !has_cyrillic(&stderr_enc),
                "KB-15A4-01 Cyrillic leaked on encrypt --work-factor abc (--lang {code}): {stderr_enc:?}"
            );
        }
        if matches!(code, "zh-CN" | "ja") {
            assert!(
                !stderr_enc.contains("： "),
                "CJK double space on encrypt --work-factor abc (--lang {code}): {stderr_enc:?}"
            );
        }
        distinct_enc.insert(stderr_enc.trim().to_owned());

        let out_dec = Command::new(cli_bin())
            .env_remove("PCCRYPTOR_LANG")
            .args([
                "--lang",
                code,
                "age",
                "decrypt",
                in_age.to_str().expect("utf8"),
                out_txt.to_str().expect("utf8"),
                "--max-work-factor",
                "abc",
            ])
            .output()
            .expect("run age decrypt --max-work-factor abc");
        assert_eq!(
            out_dec.status.code(),
            Some(2),
            "KB-15A4-01 age decrypt --max-work-factor abc must fail upfront with exit 2 ({code})"
        );
        assert!(
            !out_txt.exists(),
            "output file must not be created on --max-work-factor abc"
        );
        let stderr_dec = String::from_utf8(out_dec.stderr).expect("utf8 stderr");
        assert!(
            stderr_dec.contains('1') && stderr_dec.contains("22"),
            "KB-15A4-01 decrypt --max-work-factor abc must report 1..=22 for {code}: {stderr_dec:?}"
        );
        if code == "en" {
            assert!(
                stderr_dec.contains("invalid scrypt work factor"),
                "KB-15A4-01 EN decrypt prefix mismatch: {stderr_dec:?}"
            );
        }
        if code != "ru" {
            assert!(
                !has_cyrillic(&stderr_dec),
                "KB-15A4-01 Cyrillic leaked on decrypt --max-work-factor abc (--lang {code}): {stderr_dec:?}"
            );
        }
        if matches!(code, "zh-CN" | "ja") {
            assert!(
                !stderr_dec.contains("： "),
                "CJK double space on decrypt --max-work-factor abc (--lang {code}): {stderr_dec:?}"
            );
        }
        distinct_dec.insert(stderr_dec.trim().to_owned());
    }
    assert_eq!(
        distinct_enc.len(),
        8,
        "KB-15A4-01 expected 8 distinct localized encrypt --work-factor abc errors, got {distinct_enc:?}"
    );
    assert_eq!(
        distinct_dec.len(),
        8,
        "KB-15A4-01 expected 8 distinct localized decrypt --max-work-factor abc errors, got {distinct_dec:?}"
    );
}
