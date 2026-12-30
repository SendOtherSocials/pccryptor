# PcCryptor v2.3.0

**PcCryptor** is an open-source, self-contained, portable Windows 10/11 (x64) encryption tool, zero-trace Secure RAM Explorer & Viewer, universal streaming archive browser, and **`SendOtherSocials`** PC Companion — written in pure Rust with a native Win32 Fluent UI, zero garbage collector, zero WebView2/Electron, zero external runtime files, zero network DLLs, and zero telemetry.

- **Website:** <https://sendothersocials.com/pccryptor/>
- **Community:** <https://www.reddit.com/r/SendOtherSocials>
- **License:** [GNU General Public License v3.0 only (`GPL-3.0-only`)](LICENSE)
- **User Guides:** [English User Guide](README_USER_EN.md) · [Руководство пользователя (Русский)](README_USER_RU.md)
- **Security Documentation:** [Security Model & Honest Limitations](docs/SECURITY_MODEL_AND_LIMITATIONS.md) · [SBOM & VEX Supply-Chain Report](docs/quality/SBOM_VEX_v2.3.0.md)

---

## Key Features

1. **Authenticated Cloud-Backup Encryption (`TFS2` Default + Legacy `TFS1` Compatibility)**
   - **`TFS2` (default):** `PBKDF2-HMAC-SHA256(300,000)` → `cSHAKE256` → `Threefish-1024` + whole-file `HMAC-SHA256` Encrypt-then-MAC. Wrong passwords and corrupted cloud bytes are rejected fail-closed before display or disk commit.
   - **Legacy `TFS1` (backward compatibility):** 100% byte-for-byte compatible decryption of historical Java PcCryptor files (fail-closed by default, opt-in via `--allow-legacy-tfs1` or explicit GUI confirmation).
   - **Atomic file writes:** Same-directory exclusive temporary file (`FILE_DISPOSITION_INFO`) → `flush` + `sync_all` → atomic replace, with automatic cleanup on any error or cancel.
   - **Opt-in verified source shredding:** Strictly OFF by default, triggered only after atomic `sync_all` and on-disk cryptographic verification (`CSPRNG` + `0x00` + `set_len(0)` + NTFS ADS scrub + random MFT rename, bypassing Recycle Bin, with an honest SSD/NVMe wear-leveling & VSS notice).

2. **Zero-Trace Secure RAM Explorer & Universal Streaming Archive Browser**
   - Unified native Win32 two-pane Fluent UI (Light & Dark WCAG 2.1 AA, `100%–200%` HiDPI, Windows Snap / `640×540` Split-Screen).
   - Streaming seekable `.zip` / `ZIP64` (Store, Deflate, WinZip AES-128/192/256, read-only opt-in legacy ZipCrypto), pure-Rust `.7z` (LZMA/LZMA2/BCJ/Delta/AES-256-SHA256 including encrypted headers), and `.tar` / `.tar.gz` / `.tar.bz2` / `.tar.xz` / `.tar.zst`.
   - Transparent in-RAM unwrapping of **nested encrypted containers** (`TFS2`, `TFS1`, `SendOtherSocials TFS1`, `.ssp`, `.age`) up to depth 3 with deterministic child RAM zeroization.
   - Create encrypted `.txt` notes directly in RAM (`Ctrl+N`), generate unbiased OS CSPRNG passwords (`Ctrl+G`), edit `.txt` entries atomically inside `.zip.tfs2` vaults, and run constant-time background vault integrity audits.

3. **Zero-Trace Secure Viewer & Safe TXT Editor (0 Bytes on Disk)**
   - Built-in viewers strictly in `Zeroizing` + `VirtualLock` RAM: text/code & Safe TXT Editor (custom DIB canvas — zero Win32 `EDIT`/`RichEdit`), images & gallery (`.png`, `.jpg`, `.webp`, `.bmp`, animated `.gif`, `.tif`, `.ico`), `.pdf` (in-RAM `Windows.Data.Pdf`), `.docx`/`.xlsx`/`.pptx` (pure-Rust in-RAM parser), and streaming audio/video (`IMFByteStream`).
   - Hardened anti-capture & memory protection: `WDA_EXCLUDEFROMCAPTURE`, zero-trace `WM_PRINT`/`WM_PRINTCLIENT`, DWM Anti-Peek iconic placeholders, strictly static redacted OS window titles (zero inner filename leaks), `12/12` `WM_IME_*` + `WM_GETOBJECT` isolation, Protected Clipboard (`CanIncludeInClipboardHistory = 0`, auto-clear timer), global `ZeroizingSystemAllocator`, Process + 100% All-Thread Protected Win32 DACL (`S-1-3-4` via PE `.CRT$XLB` TLS callback + `LdrRegisterDllNotification`), and WER crash-dump suppression.

4. **Full `SendOtherSocials` PC Companion**
   - Post-Quantum `.ssp` (`SSP1 v1`/`v2`, `ML-KEM-768` / `ML-KEM-1024` + `64 KiB` `AES-256-GCM` streaming, single & multi-recipient, `.ssbk` encrypted vaults & `SOSPK1:`/`.sspk` key cards).
   - Standard `.age` (`age-encryption.org/v1`: `X25519` and bounded `scrypt`, binary & ASCII Armor, `ChaCha20-Poly1305 STREAM`).
   - Legacy `SendOtherSocials TFS1` (`36`-byte header + ZIP `0x7F` tail compatibility).

5. **Built-In Offline Top-8 Localization**
   - Compile-time offline localization with zero external language files, zero extra crates, and zero disk/registry writes: **English (`en`)**, **Русский (`ru`)**, **Deutsch (`de`)**, **Français (`fr`)**, **Español (`es`)**, **Português (Brasil) (`pt-BR`)**, **简体中文 (`zh-CN`)**, and **日本語 (`ja`)**.
   - Automatic OS UI language detection (`GetUserDefaultUILanguage`), `--lang <code>` / `PCCRYPTOR_LANG` overrides, and instant live switching across all open windows.

---

## Building & Verifying from Source (Windows x64)

### Prerequisites
- Windows 10 or Windows 11 (x64)
- Rust stable toolchain (`rustup`, `rustfmt`, `clippy`; hardened portable release script uses `stable-x86_64-pc-windows-gnu` for zero-external-CRT portability)
- Python 3.11+ (for hardened release build & verification scripts)

### Standard Cargo Verification
```powershell
cargo fmt --manifest-path rust/Cargo.toml --all -- --check
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets --locked -- -D warnings
cargo test --manifest-path rust/Cargo.toml --workspace --locked -- --test-threads=1
```

### Hardened Portable Release Build (`PcCryptor.exe` & `pccryptor-cli.exe`)

`scripts/build_hardened_release.py` enforces `--locked --offline` during compilation. On a fresh clone with an empty local Cargo cache, populate the cache once with `cargo fetch --locked` first:

```powershell
cargo fetch --manifest-path rust/Cargo.toml --locked
python -B -X utf8 scripts/build_hardened_release.py
python -B -X utf8 scripts/build_hardened_release.py --verify-only
```

The hardened build outputs standalone portable binaries to `rust/target/hardened/release/` and verifies:
- `DllCharacteristics & 0x8160 == 0x8160` (`DYNAMIC_BASE | HIGH_ENTROPY_VA | NX_COMPAT | TERMINAL_SERVER_AWARE`)
- `0` network DLLs in IAT, `0` Delay Imports, `0` Debug/PDB directories, `0` COFF symbols, `TimeDateStamp == 0`, `0` host path leaks
- Embedded `RT_MANIFEST`, `RT_VERSION` (`2.3.0.0`), multi-size `RT_GROUP_ICON` (`16–256 px`), and PE `.CRT$XLB` TLS thread-DACL callbacks

### Verifying Portable Release Checksums
```powershell
Get-FileHash .\PcCryptor.exe, .\pccryptor-cli.exe, .\LICENSE, .\README_USER_EN.md, .\README_USER_RU.md, .\SECURITY_MODEL_AND_LIMITATIONS.md, .\RELEASE_MANIFEST.json -Algorithm SHA256 | Format-Table Hash, Path -AutoSize
Get-Content .\SHA256SUMS.txt
```

---

## Honest Security Model & Limitations

PcCryptor is a Windows **user-mode** application. It provides strong defense-in-depth against disk/temp plaintext traces, casual screenshots, same-user non-elevated memory snooping, clipboard history leaks, network exfiltration, and cloud file tampering. However, **no user-mode application can defeat**:
- Elevated `Administrator` / `SYSTEM` attackers (`SeDebugPrivilege`), ring-0 kernel drivers/rootkits, or hardware DMA / external cameras while a vault is actively open;
- SSD/NVMe FTL wear-leveling, inline resident NTFS `$MFT` files, Volume Shadow Copies (VSS), or third-party cloud sync caches when shredding previously written plaintext files;
- Standard Windows OS execution metadata (`Prefetch`, `ShimCache`, `BAM`/`DAM`, `Amcache`, `$MFT`/`$UsnJrnl`, `ComDlg32` MRU) or Microsoft's closed-source COM heap internals (`Windows.Data.Pdf.dll`, Media Foundation).

For the full threat model and all 12 documented security boundaries, read [docs/SECURITY_MODEL_AND_LIMITATIONS.md](docs/SECURITY_MODEL_AND_LIMITATIONS.md).

---

## License

`PcCryptor` (`pccryptor-core`, `pccryptor-cli`, `pccryptor-gui`) is licensed under the **GNU General Public License v3.0 only (`GPL-3.0-only`)**. See [LICENSE](LICENSE) for the full license text.

All external Rust crate dependencies are strictly permissive OSI-approved licenses (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `Zlib`, `ISC`, `Unicode-3.0`) with zero external copyleft or proprietary binary dependencies; see [docs/quality/SBOM_VEX_v2.3.0.md](docs/quality/SBOM_VEX_v2.3.0.md).

---

## Support / Donations (Crypto-Only)

If you find PcCryptor useful and wish to support ongoing independent open-source development, voluntary cryptocurrency donations are accepted at the following public receive addresses:

- **TON / USDT (TON):** `UQC_VYB9ScdQpZBZnJt2ysYlAuiP3QJ7bLONA-WaEDRxCWrQ`
- **TRON / USDT (TRC-20):** `TFaTT78w21Gz8XQpyx4262kMc6PhMSEsiB`
- **BTC:** `bc1qcwry0my4dcpgcw46kt4xgtpfn5mdh240847ymd`
- **XMR:** `47rKVESMUbZ7meBSsxn9U7SB4om2W1RfZT5zVRZNKc3AfAF12q1XiNV65bPUv2Ne2DN3Tvh7EYChY5FvAXxQuQEh72UCZHt`
- **ETH / USDT (ERC-20):** `0xb9b16D82e68f565992776bB010892fE753EA9A73`
