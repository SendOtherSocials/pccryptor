# PcCryptor v2.3.0 — User Guide

**PcCryptor** is a self-contained, portable Windows 10/11 (x64) encryption tool, zero-trace Secure RAM Explorer & Viewer, universal archive browser, and **`SendOtherSocials`** PC Companion featuring a calm **Windows 11 / Fluent** interface (Light & Dark WCAG 2.1 AA themes, `100%–200%` HiDPI, Windows Snap / Split-Screen 50/50 & 25%), **built-in offline Top-8 localization** (**English** [default worldwide], **Русский**, **Deutsch**, **Français**, **Español**, **Português (Brasil)**, **简体中文**, **日本語**), and an embedded multi-resolution vector icon **`PcCryptor.ico`** (`16–256 px`).

The entire application ships as two standalone native Rust executables — **`PcCryptor.exe`** (Desktop GUI) and **`pccryptor-cli.exe`** (CLI) — licensed under **GNU GPL v3.0 only (`GPL-3.0-only`)**, with zero garbage collector, zero WebView2/Electron, zero external runtime files, zero network DLLs, and zero telemetry.

PcCryptor solves four daily workflows:
1. **Authenticated file & folder encryption** for personal cloud backups (`TFS2` by default + 100% backward-compatible `TFS1` decryption).
2. **Zero-Trace Secure RAM Explorer & Universal Archive Browser** — unified two-pane file manager for encrypted folders and streaming archives (`.zip`/`ZIP64`, `.7z`, `.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`, nested encrypted containers & archives up to depth 3) with RAM note creation (`Ctrl+N`), offline OS CSPRNG password generator (`Ctrl+G`), in-place `.txt` editing inside `TFS2` `.zip` vaults, and cryptographic integrity auditing — **0 bytes written to disk** during browsing and search.
3. **Zero-Trace Secure Viewer & Safe TXT Editor strictly in protected RAM (`VirtualLock`)** — **0 bytes written to `%TEMP%` or disk**, never launching Notepad, MS Office, `7zFM`, Windows Explorer, a web browser, or an external media player.
4. **Full PC Companion for the `SendOtherSocials` Android app** — supports legacy `TFS1`, post-quantum `.ssp` (`ML-KEM-768` / `ML-KEM-1024`, `.ssbk` key vaults), and standard `.age` (`age-encryption.org/v1`).

---

## 1. Quick Start, Language Selection & Checksum Verification (`SHA256SUMS.txt`)

- **True portability:** No installer is required. Extract `PcCryptor-v2.3.0-win64-portable` into a dedicated trusted folder (for example, `C:\Tools\PcCryptor` or a dedicated folder on a USB drive; do **not** run directly from a shared `Downloads\` folder containing untrusted files — see `LIM-02` in `SECURITY_MODEL_AND_LIMITATIONS.md`) and launch `PcCryptor.exe`. PcCryptor creates **0** registry keys, **0** config files in the portable folder, and **0** files in `%TEMP%`, and requires no administrator privileges (standard Windows Open/Save dialogs may record the selected outer container path in Windows `ComDlg32\OpenSavePidlMRU` — see Section 8).
- **Built-in Offline Top-8 Locales (`v2.3.0`):**
  - Supported languages (compiled directly into both EXEs, zero external `.json`/`.mo` files, zero disk/registry persistence): **`en`** (English, worldwide default fallback), **`ru`** (Русский), **`de`** (Deutsch), **`fr`** (Français), **`es`** (Español), **`pt-BR`** (Português [Brasil]), **`zh-CN`** (简体中文), and **`ja`** (日本語).
  - **Resolution order:** explicit `--lang <code>` CLI/GUI flag -> `PCCRYPTOR_LANG` environment variable -> Windows OS UI language (`GetUserDefaultUILanguage`) -> **`en`**.
  - **Instant live switcher:** Click the language pill (`EN` / `RU` / `DE` / `FR` / `ES` / `PT` / `中文` / `日本語`) in the top header of `PcCryptor.exe` to switch all open windows (Main, Companion, Explorer, Viewer) immediately in RAM without restarting or touching disk/registry.
- **Verify SHA-256 checksums in PowerShell** (inside the extracted portable folder — all 7 checksummed bundle files + `SHA256SUMS.txt`, 8-file portable bundle):
  ```powershell
  Get-FileHash .\PcCryptor.exe, .\pccryptor-cli.exe, .\LICENSE, .\README_USER_EN.md, .\README_USER_RU.md, .\SECURITY_MODEL_AND_LIMITATIONS.md, .\RELEASE_MANIFEST.json -Algorithm SHA256 | Format-Table Hash, Path -AutoSize
  Get-Content .\SHA256SUMS.txt
  ```
  Every SHA-256 digest must match `SHA256SUMS.txt` character for character (case-insensitive).

---

## 2. Supported Container & Archive Formats

| Format | Purpose | Cryptographic Authentication (MAC / AEAD) | Recommendation |
|---|---|---|---|
| **PcCryptor `TFS2`** | Modern format for cloud backups (`Threefish-1024` + whole-file `HMAC-SHA256` Encrypt-then-MAC) | **Yes** — wrong password or tampered bytes are rejected *before* display or disk commit | **Use by default** |
| **PcCryptor `TFS1`** | Legacy format (100% compatible with original Java PcCryptor) | No | Legacy decryption or explicit opt-in compatibility only |
| **`SendOtherSocials` Legacy `TFS1`** | Older encrypted ZIP containers from `SendOtherSocials` (`36`-byte header + `0x7F` tail) | No | Auto-detected on decrypt & RAM view (fail-closed opt-in prompt); compatible encrypt available manually in Companion |
| **`SendOtherSocials` `.ssp` (`SSP1`)** | Post-quantum `PQ-A` (`ML-KEM-768`) and `PQ-B` (`ML-KEM-1024`) + `AES-256-GCM`, single or multi-recipient (`NF-20`) | **Yes** (AEAD) | Recommended for `SendOtherSocials` exchange and post-quantum confidentiality |
| **Standard `.age`** | `age-encryption.org/v1` (binary & ASCII Armor, `X25519` and bounded `scrypt` passphrase, `ChaCha20-Poly1305 STREAM`) | **Yes** (AEAD + Header MAC) | Recommended for interoperability with the standard `age` ecosystem and `SendOtherSocials` |
| **`.zip` / `ZIP64` archives** | Streaming browse over `TFS2`/`TFS1` (no 256 MiB ceiling), `Store` & `Deflate`, WinZip **AES-128/192/256** and read-only legacy `ZipCrypto` (opt-in warning), streaming `Store` video/audio, in-RAM `.zip.tfs2` creation & editing | Outer `TFS2` MAC + CRC32 / WinZip AE-1/AE-2 | **Recommended format for encrypted archive vaults** |
| **`.7z` archives** | Pure-Rust (`LZMA`, `LZMA2`, `BCJ`, `Delta`, `AES-256-SHA256` incl. encrypted headers) — zero-trace RAM browsing | Outer MAC / `AES-256` + CRC32 | Full read-only RAM inspection |
| **`.tar.*` archives** | `.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`/`.tbz2`, `.tar.xz`/`.txz`, `.tar.zst`/`.tzst` — pure Rust, rejects symlinks/devices/zip-slip | Outer MAC + stream checksums | Full read-only RAM inspection |
| **Plain (unencrypted) archives** | Safe RAM inspection of unencrypted `.zip`/`.7z`/`.tar.*` without extracting to disk | No outer encryption | Shows a persistent warning banner indicating no outer PcCryptor encryption (0 bytes on disk) |
| **`.rar` archives** | Proprietary closed format | — | **Honestly unsupported** (detected by `Rar!` magic, `0` proprietary `unrar` libs, `0` external tools; repack as `.zip` or `.7z`) |

---

## 3. Encrypting & Decrypting Files and Folders (`PcCryptor.exe`)

1. Launch `PcCryptor.exe`. The top header displays the brand icon, Screen Shield indicator (**WDA**), **SOS Companion** button, live **Language Switcher** (`EN`..`日本語`), and **Light / Dark theme** toggle (unified **Windows 11 / Fluent** styling across all 4 windows and 4 modal cards, tested at `96–192 DPI` and `640×540` Split-Screen with zero text clipping).
2. Choose **Encrypt** or **Decrypt** in the segmented control:
   - Encryption defaults to **`TFS2 (recommended, MAC)`**. Switching to **`TFS1 (legacy, no MAC)`** requires explicit manual selection.
   - Decryption auto-detects `TFS2`, `TFS1`, `SendOtherSocials TFS1`, `.ssp`, and `.age`. Legacy formats without MAC (`TFS1` / `SendOtherSocials TFS1`) fail closed by default and require explicit confirmation; files with an authenticated extension (`.tfs2`/`.ssp`/`.age`) carrying `TFS1` magic are unconditionally rejected.
3. Choose the **Source** using **File...** / **Folder...** (or drag and drop directly onto the window) and select the **Destination** path.
4. Enter the password in the custom protected field (**Show** / **Hide** temporarily reveals characters; if Windows rejects `WDA_EXCLUDEFROMCAPTURE`, password reveal is blocked fail-closed). Input stays strictly in `VirtualLock`-backed RAM (`0` standard Win32 `EDIT` controls) and is wiped immediately on minimize, Windows session lock (`Win+L`), sleep/hibernation, screensaver, or 5-minute inactivity.
5. Click **Encrypt** (or **Decrypt**). You can cancel cleanly at any time via **Cancel**.
   - Every disk write is **atomic**: output is written to a same-directory temporary file (`FILE_DISPOSITION_INFO`), flushed via `sync_all`, and atomically replaced only after verification succeeds. On error, wrong password, or cancel, temp files are removed and existing files remain untouched.
   - **Opt-In Post-Verification Original File Shredding (`v2.1.2+`):** In Encrypt mode, an opt-in toggle **Shred source file after crypto verification** is strictly **OFF by default** and resets automatically on switching to Decrypt or clicking **Clear**. Before starting, PcCryptor requests explicit confirmation. The source is shredded **only after** atomic `sync_all`, `source != destination` (and NTFS hardlink) verification, and full on-disk cryptographic verification (`TFS2` `HMAC-SHA256`, or header + exact size + ciphertext `SHA-256` with an explicit no-MAC notice for legacy `TFS1`). `shred_file_best_effort` rejects symlinks/junctions, overwrites via 64 KiB OS CSPRNG + `sync_all`, overwrites with `0x00` + `sync_all`, truncates to `0` bytes, scrubs NTFS Alternate Data Streams (e.g. `:Zone.Identifier`), renames the MFT entry to a random 16–200-character name, and unlinks **bypassing the Windows Recycle Bin**. On any error or cancel, source files remain 100% untouched.
6. **Clean-Slate Clear (`Ctrl+Shift+Delete`):**
   - In the main window (disabled while a background operation is running), clicking **Clear** immediately closes all open child windows (Explorer, Viewer, Companion), clears paths, wipes passwords and unlocked PQ vaults in `VirtualLock` RAM, resets progress/banners, and clears the protected clipboard only if PcCryptor still owns it (never touching unrelated user clipboard data).
   - **SOS Companion** also has a local **Clear** (`Ctrl+Shift+Delete`) action wiping its password, unlocked PQ keys, and owned clipboard without closing the main window.

---

## 4. Zero-Trace Secure RAM Explorer & Universal Archive Browser

Select an encrypted **folder** or **archive** (`.zip.tfs2`, `.7z.tfs2`, `.tar.zst.tfs2`, `SendOtherSocials` `.zip`, or plain archive) in **Source**, enter the password if needed, and click **RAM Explorer...**.

### Navigation, Search & Smart Session Keyring
- **Two-pane Fluent RAM canvas (`0` disk writes, WCAG 2.1 AA, `96–192 DPI`):**
  - *Row 1:* **Back** (`Alt+←`), **Up** (`Backspace`), folder tree toggle, interactive breadcrumbs (`Folder › Subfolder › vault.zip.tfs2 › inner`), and live **Search (`Ctrl+F`)** with file-type filters (**All / Text / Photos / Docs / Media / Archives**) and **Subfolders** toggle.
  - *Row 2:* **`+ Create ▾`** (**New .txt in RAM** `Ctrl+N`, **New folder**, **New .zip.tfs2 vault**), **Add files**, **Extract**, contextual **Rename** (`F2`) and **Delete** (`Del`), **`Security ▾`** menu (Privacy Curtain, Auto-Lock `2/5/15 min/Off`, opt-in Source Shredder, Password Generator `Ctrl+G`, **Lock session & wipe keys**), **`More`** (**Verify integrity (Audit)**, Type filters, Folder tree, Theme), and **Close** (`Esc`).
  - **In-canvas context menu (right-click):** Open, Extract, Rename (`F2`), Delete (`Del`) — drawn strictly inside the `WDA_EXCLUDEFROMCAPTURE` canvas (`0` native Windows menus over decrypted names).
- **Nested Encrypted Containers & Archives (depth `<= 3`):**
  - Inside any open archive (`.zip`, `.7z`, `.tar.*`), transparently open **nested encrypted archives** (`inner.zip.tfs2`, `inner.7z.tfs2`, `inner.tar.zst.tfs2`, `inner.zip.tfs1`, `SendOtherSocials` `.zip`, `.ssp`, `.age`, detected by suffix or binary magic) and **nested single encrypted files** (`secret.txt.tfs2`, `photo.png.tfs2`, `note.ssp`, `memo.txt.age`) strictly in `VirtualLock` RAM (**0 bytes on disk**, bounded by `CR-003`).
  - Uncompressed (`Store`) nested `TFS2`/`TFS1` archives and media stream directly without full RAM copying; `TFS2` `HMAC-SHA256` verification runs **strictly before** parsing or display.
  - All nested containers (`depth > 0`) open strictly **read-only** and deterministically wipe child RAM buffers when navigating up, locking, or closing.
- **Zero-leak OS window titles:** Decrypted inner filenames, container paths, and counts are **never** passed to `SetWindowTextW`, OS window titles, or Win32 `EDIT`/`RichEdit` controls across any of the 8 locales.

### Vault Operations Inside Explorer
- **New `.txt` in RAM (`Ctrl+N`):** Create an encrypted note directly in RAM inside the current folder or open `TFS2` `.zip` vault — plaintext `.txt` never touches the SSD.
- **Offline Password Generator (`Ctrl+G`):** Generates unbiased CSPRNG passwords (`12–64` chars, upper/lower/digits/symbols, no-ambiguous `0O1lI`, pronounceable mode) directly in `VirtualLock` RAM; inserts straight into the Safe TXT Editor or copies via Protected Clipboard.
- **Edit `.txt` inside `TFS2` `.zip`:** Open a `.txt` entry inside `.zip.tfs2`, click **Edit**, make changes, and press **Save** (`Ctrl+S`) to atomically rebuild and re-encrypt the archive with a fresh random salt (`0` temp `.zip` files on disk).
- **Add files / Drag-and-Drop / New `.zip.tfs2` / Extract / Rename / Delete / Integrity Audit:** Full vault lifecycle with `CR-003` safety guards, optional verified source shredding, and constant-time background cryptographic integrity auditing (`0` disk writes).

---

## 5. Zero-Trace Secure Viewer & Safe TXT Editor (0 Bytes on Disk)

Open any file from Secure Explorer (`Enter` / double-click) or choose a single encrypted file in the main window and click **RAM Viewer...**:
- **Text & code:** `.txt`, `.md`, `.log`, `.json`, `.xml`, `.csv`, `.ini`, `.yaml`, `.yml`, `.conf`, `.cfg`, `.rtf`, source files — UTF-8 / UTF-8 BOM / UTF-16 LE/BE / Windows-1251 auto-detection, in-RAM search (`Ctrl+F`), word wrap, zoom (`Ctrl+`/`Ctrl-`).
- **Images & gallery:** `.png`, `.jpg`/`.jpeg`, `.webp`, `.bmp`, `.gif` (animated), `.tif`/`.tiff`, `.ico` — Fit / 100%, 90° rotation, pan, sibling gallery navigation (`←`/`→`) with immediate pixel zeroization on switch.
- **Documents:** `.pdf` (in-RAM WinRT page rendering with zoom & paging), `.docx`, `.xlsx` (sheet switcher & selected cell copy), `.pptx` (slides, speaker notes & embedded images).
- **Audio & video (streaming from RAM and `Store` `ZIP`/`ZIP64`):** `.mp4`, `.m4v`, `.mov`, `.webm`, `.mkv`, `.avi`, `.wmv`, `.mp3`, `.wav`, `.flac`, `.m4a`, `.aac`, `.ogg`, `.wma` via custom `IMFByteStream` over a sliding `Threefish-1024` window (Play/Pause `Space`, seek `←`/`→`, speed `0.5x–2x`, volume/Mute, fullscreen `F11`). Missing OS codecs are reported honestly without ever extracting to disk or launching an external player.
- **Built-in Viewer protections:** `WDA_EXCLUDEFROMCAPTURE`, DWM Anti-Peek iconic placeholder (`0` Alt+Tab/Taskbar previews), `WM_PRINT`/`WM_PRINTCLIENT` zero-trace placeholder, Always on Top, Privacy Curtain on focus loss, configurable Auto-Close (`60 s` / `120 s` / `300 s` / `Off`), instant wipe & close on `Win+L` / sleep / screensaver / `Esc`, Safe TXT editing with `VirtualLock` undo history (`Ctrl+Z`/`Ctrl+Y`), and Protected Clipboard (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0`, auto-clear countdown).

---

## 6. `SendOtherSocials` PC Companion (PQ `.ssp`, `.ssbk`, Legacy `TFS1`, `.age`)

Click **SOS Companion** in the main window header to open the hardened Companion window (`WDA_EXCLUDEFROMCAPTURE`):
- **Post-Quantum Key Vault (`.ssbk`):** Generate **PQ-A** (`ML-KEM-768`) or **PQ-B** (`ML-KEM-1024`) keypairs, or unlock an existing `.ssbk` backup from the `SendOtherSocials` Android app strictly in protected RAM (`0` plaintext key bytes on disk). Copy `SOSPK1:` / `SOSFP1:` via Protected Clipboard, import peer `.sspk` public keys, export `.ssbk`, or wipe keys immediately via **Clear keys** (closing the Companion window also wipes the unlocked PQ vault in RAM).
- **Encrypt for `SendOtherSocials`:** Create post-quantum `.ssp` (`SSP1`, single or multi-recipient `NF-20`), standard binary passphrase `.age` (`age-encryption.org/v1`), or opt-in compatibility Legacy `SendOtherSocials TFS1` (with explicit no-MAC confirmation), each supporting the opt-in verified source shredder.
- **Decrypt & RAM view:** Select `.ssp`, `.age` (binary or ASCII armor), or legacy `SendOtherSocials` `.zip` in the main window — format is detected automatically. For `X25519`-encrypted `.age` files, paste `AGE-SECRET-KEY-1...` directly into the protected password field.

---

## 7. CLI Quick Reference (`pccryptor-cli.exe`)

> For security, passing secrets via command-line arguments (`--password`, `-p`, `--passphrase=...`, `--secret=...`, `--archive-password=...`) is **strictly forbidden** (preventing exposure in process lists and shell history). Use interactive TTY input, `--password-stdin`, `--password-file`, `--password-env`, `--archive-password-file`, or `--archive-password-env`.

```powershell
# Version, help & global Top-8 language selection (--lang en|ru|de|fr|es|pt-BR|zh-CN|ja or PCCRYPTOR_LANG)
pccryptor-cli.exe --version
pccryptor-cli.exe --lang de --help

# Encrypt, decrypt & integrity audit (TFS2 default; decrypt auto-detects TFS2 / TFS1 / SOS-TFS1 / .age)
pccryptor-cli.exe encrypt input.txt backup.tfs2
pccryptor-cli.exe encrypt input.txt backup.tfs2 --shred-source              # opt-in: shred source after HMAC verify
pccryptor-cli.exe decrypt backup.tfs2 output.txt                            # --shred-source rejected for decrypt (exit 2)
pccryptor-cli.exe decrypt legacy.tfs1 output.txt --allow-legacy-tfs1        # legacy TFS1 requires explicit opt-in
pccryptor-cli.exe verify  backup_dir --require-mac --archives
pccryptor-cli.exe info    backup.tfs2

# Streaming encrypted & plain archives (ZIP/ZIP64, 7z, TAR.*) without temp disk extraction
pccryptor-cli.exe pack-zip     docs/ photos/ vault.zip.tfs2                 # 0 temp .zip on disk (supports --shred-source)
pccryptor-cli.exe pack-zip     video.mp4     media.zip.tfs2 --store         # Store mode for streaming media
pccryptor-cli.exe list-archive vault.zip.tfs2 --search "report" --filter docs
pccryptor-cli.exe extract-entry vault.zip.tfs2 "docs/plan.txt" out_plan.txt # atomic, CR-003 guarded (--allow-weak-zipcrypto opt-in)

# SendOtherSocials Post-Quantum (.ssp / .ssbk)
pccryptor-cli.exe pq keygen --suite pqb --alias "MyPC" --vault my.ssbk --export-sspk my.sspk
pccryptor-cli.exe pq encrypt secret.pdf secret.ssp --recipient my.sspk      # supports --shred-source after AEAD verify
pccryptor-cli.exe pq decrypt secret.ssp secret.pdf --vault my.ssbk
pccryptor-cli.exe pq inspect secret.ssp

# Standard age (age-encryption.org/v1)
pccryptor-cli.exe age keygen --out identity.agekey
pccryptor-cli.exe age encrypt secret.txt secret.age --recipient age1... --armor # supports --shred-source after MAC+STREAM verify
pccryptor-cli.exe age decrypt secret.age secret.txt --identity identity.agekey
pccryptor-cli.exe age encrypt secret.txt secret_pw.age --passphrase
```

---

## 8. Honest Security Boundaries in Windows (Threat Model)

PcCryptor enforces maximum defense-in-depth achievable in Windows user-mode:
- **Protected against:** plaintext leakage to SSD/HDD/`%TEMP%`/Recent/JumpList/`thumbcache`; casual screenshots & screen recording (`WDA_EXCLUDEFROMCAPTURE` + zero-trace `WM_PRINT`/`WM_PRINTCLIENT`); Alt+Tab/Taskbar previews (DWM Anti-Peek); decrypted inner filename leaks in OS window titles & `EDIT`/`RichEdit` controls; IME/UIA text capture (`12/12 WM_IME_*` + `WM_GETOBJECT` isolation across all custom classes, buttons, and language switcher); non-elevated same-user `OpenProcess`/`OpenThread` memory & context snooping (Protected Process & 100% All-Thread `S-1-3-4` DACL + `.CRT$XLB` TLS callback + `LdrRegisterDllNotification`); residual secrets in RAM after lock or close (`Zeroizing` + `VirtualLock` + global `ZeroizingSystemAllocator`); clipboard history/cloud sync leaks; cloud file tampering (`TFS2` HMAC / `SSP1` AES-GCM / `.age` ChaCha20-Poly1305); network leaks (`0` network DLLs, `0` sockets).
- **What NO user-mode application can defeat:**
  - **Elevated Administrator / SYSTEM attackers (`SeDebugPrivilege`) and ring-0 kernel drivers/rootkits**, hardware cameras/HDMI capture/DMA/physical side-channels while a vault is actively open.
  - **Sudden kernel crash dumps (BSOD) / power loss:** PcCryptor disables WER minidumps (`SetErrorMode` + 5-flag `WerSetFlags`) and wipes secrets on `Win+L` and sleep/hibernation (`PBT_APMSUSPEND`), yet full-disk encryption (BitLocker) remains essential.
  - **Windows OS execution telemetry & Common Dialog MRU:** Windows itself records `Prefetch`, `ShimCache`, `BAM`/`DAM`, `Amcache`, NTFS `$MFT`/`$UsnJrnl`, `ETW`, and `ComDlg32\OpenSavePidlMRU` for outer filenames/executables outside application control (never decrypted inner archive names or RAM plaintexts).
  - **SSD/NVMe wear-leveling, resident NTFS `$MFT` files, VSS shadow copies, and cloud sync caches:** `shred_file_best_effort` is best-effort at the filesystem layer; for zero SSD plaintext footprint, create and edit sensitive notes directly in RAM (`Ctrl+N`) on a BitLocker volume.
  - **Closed-source Windows COM media/PDF heaps (`Windows.Data.Pdf.dll`, Media Foundation):** PcCryptor writes `0` temp files and wipes 100% of all Rust-owned buffers/streams, but cannot force `SecureZeroMemory` inside Microsoft's closed-source COM heap internals until `PcCryptor.exe` exits.
  - **Detailed Threat Model & All 12 Documented Limitations:** See `SECURITY_MODEL_AND_LIMITATIONS.md` included directly inside `PcCryptor-v2.3.0-win64-portable.zip` (and `docs/SECURITY_MODEL_AND_LIMITATIONS.md` in the source repository).

---

## 9. Live Acceptance Checklist

1. **Checksums:** Verify `SHA-256` of all 7 bundle files (`PcCryptor.exe`, `pccryptor-cli.exe`, `LICENSE`, `README_USER_EN.md`, `README_USER_RU.md`, `SECURITY_MODEL_AND_LIMITATIONS.md`, `RELEASE_MANIFEST.json`) against `SHA256SUMS.txt`.
2. **Built-In Offline Top-8 Locales (`v2.3.0`):** Click the top-header language switcher (`EN`) to verify instant live switching across all 8 locales (`en`, `ru`, `de`, `fr`, `es`, `pt-BR`, `zh-CN`, `ja`) across Main, Companion, Explorer, and Viewer with clean CJK rendering, zero clipping at `640×540` Split-Screen and `100%–200%` DPI, strictly static redacted OS titles, and zero files written to the portable directory; verify `pccryptor-cli.exe --lang <code|en|ru|de|fr|es|pt-BR|zh-CN|ja> --help`.
3. **Cloud Backup `TFS2` & Legacy `TFS1`:** Encrypt a test folder to `TFS2`, confirm wrong-password rejection leaves 0 files, confirm byte-exact decryption, and decrypt an existing legacy Java `TFS1` file with explicit opt-in confirmation.
4. **Secure RAM Explorer, Nested Encrypted Containers & Clear:** Open an archive vault containing nested encrypted containers in RAM, test `Ctrl+F` search, `Ctrl+N` RAM notes, `Ctrl+G` password generator, in-place `.txt` save inside `.zip.tfs2`, Integrity Audit, and Clean-Slate **Clear** (`Ctrl+Shift+Delete`).
5. **`SendOtherSocials` Companion & Opt-In Shredder:** Test `.ssp`/`.ssbk`, `.age`, and legacy `SendOtherSocials TFS1`, and verify the opt-in source shredder stays OFF by default, requires confirmation, and deletes only after cryptographic verification.
