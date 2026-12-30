# SBOM & VEX Supply-Chain Tracking Report — `PcCryptor v2.3.0` (`REV-028`, `DEC-030`, `BLK-15B.2`)

- **Document ID:** `SBOM-VEX-PCCRYPTOR-V2.3.0`
- **Date:** `2026-12-30`
- **Target Release:** `PcCryptor v2.3.0` (`REV-028`, Final Open-Source `GPL-3.0-only` Release, Top-8 Built-In Offline Locales, Live Win32 Memory Dump Forensics `PCC-MEM-DUMP`, & Public Repository `SendOtherSocials/pccryptor`)
- **Workspace Lockfile:** `rust/Cargo.lock` (SHA-256 `9eb7b1860dc97afd873281f404b871d9d0e7ad6a4b1a8a8ce71786b88b04d9c8`)
- **Offline Reproducibility Gate:** `cargo metadata --manifest-path rust/Cargo.toml --locked --offline --format-version 1`

---

## 1. Locked Dependency Inventory Summary

| Metric | Verified Value | Policy Requirement | Status |
| :--- | :---: | :--- | :---: |
| Total locked workspace packages | **`147`** (`3` workspace crates + `144` external crates; **`0` new external crates** added for `BLK-15A` Top-8 compile-time offline localization) | Pinned in `rust/Cargo.lock`, built strictly `--locked --offline` | **PASS** |
| External crate split (prod vs dev-only) | **`128` production/build external crates** (`131` prod packages incl. `3` workspace) + **`16` dev-only (`[dev-dependencies]`) external crates** | Transparently separates shipped binary graph from test-only crates (`tempfile`, `serde`, `serde_json`, `hex`, etc.) | **PASS** |
| Workspace crates | `pccryptor-core`, `pccryptor-cli`, `pccryptor-gui` (`2.3.0`, `license = "GPL-3.0-only"` matching root [LICENSE](../../LICENSE)) | Pure Rust, zero GC, zero external runtime, zero i18n runtime crates | **PASS** |
| Crypto & array sub-crate `zeroize` coverage (`CRT-09`, `CRT6-L11`) | **`23/23` locked packages exposing `"zeroize"` enabled (`MISSING: []`)**: `aes 0.8.4`, `aes 0.9.4`, `aes-gcm 0.10.3`, `block-buffer 0.12.3`, `cbc 0.2.1`, `chacha20 0.9.1`, `cipher 0.4.4`, `cipher 0.5.3`, `crypto-common 0.2.2`, `ctr 0.9.2`, `curve25519-dalek 4.1.3`, `digest 0.11.3`, `generic-array 0.14.7`, `ghash 0.5.1`, `hybrid-array 0.2.3`, `hybrid-array 0.4.16`, `ml-kem 0.2.3`, `poly1305 0.8.0`, `polyval 0.6.2`, `salsa20 0.10.2`, `sha2 0.11.3`, `sha3 0.10.9`, `x25519-dalek 2.0.1` | Feature-unified `"zeroize"` enabled on **100% (`23/23`)** of locked workspace packages exposing `"zeroize"` (`sha2 0.10.9` exposes no upstream `zeroize` feature and is mitigated by `ZeroizingSystemAllocator` + explicit caller zeroization) | **PASS** |
| Network / HTTP / DNS / Telemetry crates | **`0`** | Strictly `0` network/telemetry crates | **PASS** |
| External GPL / LGPL / AGPL / Proprietary (`unrar`) crates | **`0`** (`r-efi 7.2.0` carries disjunctive `MIT OR Apache-2.0 OR LGPL-2.1-or-later`; **`PcCryptor` explicitly elects `MIT` / `Apache-2.0`**, and `r-efi` is an unused UEFI target stub on `x86_64-pc-windows-gnu`) | External crate dependencies strictly permissive OSI licenses (`MIT` / `Apache-2.0` / `BSD-2/3-Clause` / `Zlib` / `ISC` / `Unicode-3.0`) | **PASS** |
| WebView2 / Electron / External viewers | **`0`** | Pure-Rust software DIB + Win32 GDI + local OS COM (`Windows.Data.Pdf` / Media Foundation) only | **PASS** |
| Build-script & PE resource dependencies | **`0` crates** | Zero-crate `std`-only COFF `.rsrc` emitters in `pccryptor-gui/build.rs` & `pccryptor-cli/build.rs` | **PASS** |

---

## 2. Vulnerability Exploitability eXchange (VEX) Dispositions (`CRT-33`)

| Crate & Version | Advisory / Finding | VEX Status | Technical Analysis & Concrete Mitigation |
| :--- | :--- | :---: | :--- |
| **`curve25519-dalek 4.1.3`** | `RUSTSEC-2026-0620` (AVX-512 IFMA backend timing/correctness issue) | **`not_affected`** *(vulnerable backend not compiled or invoked)* | Two independent non-reachability guarantees: **(1)** `PcCryptor` compiles strictly with **stable `rustc`** (`1.100.1`), which unconditionally omits the `cfg(nightly)` AVX-512 IFMA backend in `curve25519-dalek 4.1.3`; **(2)** `pccryptor-core` uses `x25519-dalek` strictly for `.age` Montgomery `X25519` ECDH (variable-base Montgomery ladder + fixed-basepoint `mul_base_clamped`), never invoking variable-base Edwards/Ristretto operations. Verified against official `C2SP/CCTV` `.age` vectors. |

---

## 3. Tracked Upstream Supply-Chain Watchlist (`EXT-FINAL-39`, `CRT-09`, `CRT-33`)

Because `PcCryptor` builds strictly `--locked --offline` against a sealed local Cargo cache (`0` network access during build/audit), the following crates are formally tracked with active runtime mitigations for the next scheduled online dependency refresh:

| Crate & Version | Origin in Dependency Tree | Observation | Active Runtime Mitigation in `PcCryptor v2.3.0` | Planned Refresh Action |
| :--- | :--- | :--- | :--- | :--- |
| **`bzip2-rs 0.1.2`** | Direct optional reader in `pccryptor-core` (`.tar.bz2` / `.tbz2`) | Unmaintained pure-Rust `bzip2` decoder (upstream full-block corner case). | Strictly read-only inside `CR-003`-bounded `UniversalArchive` streaming decompression (`<= 512 MiB` cumulative cap, single-entry cap, amplification ratio check, cancellation token, and 1,000-input seeded fuzzing in `CF-M5`). Never used for encryption or signing. | Migrate to maintained pure-Rust `bzip2` (`libbz2-rs-sys`) during next online crate refresh. |
| **`sha2 0.10.9`** | Transitive dependency (`pbkdf2`, `hmac`, `sevenz-rust2` ecosystem alongside `sha2 0.11.3`) | `sha2 0.10.9` does not expose an upstream `zeroize` feature (all **`23/23`** locked packages exposing `"zeroize"` — including `aes 0.8.4`/`0.9.4`, `generic-array 0.14.7`, `hybrid-array 0.2.3`/`0.4.16`, `sha2 0.11.3`, `sha3 0.10.9` — DO have `"zeroize"` enabled under `CRT-09` + `CRT6-L11`). | Mitigated process-wide by **`ZeroizingSystemAllocator`** (global Rust allocator in both `PcCryptor.exe` and `pccryptor-cli.exe` that unconditionally zero-overwrites every freed and reallocated Rust heap block before returning memory to the OS), explicit `Zeroize` on caller contexts/keys, stack scrubbing, and external RAM-dump verification (`0` hits). | Consolidate onto `sha2 0.11.x` (`features = ["zeroize"]`) once downstream `pbkdf2`/`hmac`/`sevenz-rust2` migrate to `digest 0.11`. |
| **`kem 0.3.0-pre.0`** | Transitive dependency of `ml-kem 0.2.3` (`SSP1` `ML-KEM-768` / `ML-KEM-1024`) | Pre-release trait crate pinned by `ml-kem 0.2.3`. | Strictly pinned by exact SHA-256 in `rust/Cargo.lock` (`--locked --offline`); full `ML-KEM-768` (`PQ-A`) and `ML-KEM-1024` (`PQ-B`) encapsulation/decapsulation verified against FIPS 203 & `SendOtherSocials` `pq_fixtures_v1.json` Golden KATs with `0` RAM key residue. | Upgrade to stable `ml-kem` + `kem 0.3.x` release once published and cross-verified with `SendOtherSocials`. |

---

## 4. Reproducibility, Public Open-Source Distribution & Cross-References (`CRT-34`, `DEC-025`..`DEC-030`)

- **Binary determinism & `0` path leaks:** Both `PcCryptor.exe` and `pccryptor-cli.exe` are built with `-Wl,--no-insert-timestamp` (COFF `TimeDateStamp == 0`, mirrored in [`.cargo/config.toml`](../../.cargo/config.toml) and [`scripts/build_hardened_release.py`](../../scripts/build_hardened_release.py)) and `--remap-path-prefix` (`0` host/user/workspace/registry strings in ASCII & UTF-16LE).
- **Public Open-Source Repository & Portable Bundle Verification:** The public `GPL-3.0-only` repository (`https://github.com/SendOtherSocials/pccryptor`) and the distributable 8-file portable bundle (`PcCryptor-v2.3.0-win64-portable.zip`, containing `PcCryptor.exe`, `pccryptor-cli.exe`, verbatim [LICENSE](../../LICENSE), [README_USER_EN.md](../../README_USER_EN.md), [README_USER_RU.md](../../README_USER_RU.md), `SECURITY_MODEL_AND_LIMITATIONS.md`, `RELEASE_MANIFEST.json`, and `SHA256SUMS.txt`) carry **0** host or user paths. Verify shipped file hashes against `SHA256SUMS.txt` and inspect the machine-readable `"supply_chain_vex"` summary in `RELEASE_MANIFEST.json`.
- **Reproducible Local Verification Commands:** From a fresh checkout, populate the locked Cargo cache once (`cargo fetch --manifest-path rust/Cargo.toml --locked`), then run `cargo test --manifest-path rust/Cargo.toml --workspace --locked -- --test-threads=1`, `python -B -X utf8 scripts/build_hardened_release.py`, `python -B -X utf8 scripts/build_hardened_release.py --verify-only`, and `python -B -X utf8 scripts/verify_blk15b_memory_dump_forensics.py --self-test`.
- Authoritative threat model, hardening controls, live Win32 memory dump forensics (`PCC-MEM-DUMP`), and all 12 explicit limitations are documented in [docs/SECURITY_MODEL_AND_LIMITATIONS.md](../SECURITY_MODEL_AND_LIMITATIONS.md) (also shipped inside `PcCryptor-v2.3.0-win64-portable.zip`) and licensed under [LICENSE](../../LICENSE) (`GPL-3.0-only`).
- Zero network DLL imports (`DataDirectory[1]`), zero static `dwmapi.dll`/`wtsapi32.dll`/`wer.dll`/`bcrypt.dll` IAT entries (`CRT-05`), zero Delay Imports (`DataDirectory[13]`), required runtime hardening IAT imports (`SetProcessMitigationPolicy`, `SetDefaultDllDirectories`, `SetDllDirectoryW`, `SetProcessWorkingSetSizeEx`, `SetErrorMode`, `SetUnhandledExceptionFilter`, `ntdll!NtSetSecurityObject`), strict PE W^X across every section (`no W && X`, `CRT10-L05`), structurally verified PE `.CRT$XLB` TLS thread-DACL callback (`len(set(tls_cbs)) >= 3`, `90/90` [`45/45` per EXE] + `2/2` negative bypass self-tests), and zero runtime sockets are verified on every build by [`scripts/build_hardened_release.py`](../../scripts/build_hardened_release.py) (`--verify-only`) and `cargo test --manifest-path rust/Cargo.toml --workspace --locked -- --test-threads=1`.
