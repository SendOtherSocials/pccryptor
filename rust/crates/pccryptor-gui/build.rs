use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

const IDI_APP_ICON: u32 = 1;
const VS_VERSION_INFO_ID: u32 = 1;
const CREATEPROCESS_MANIFEST_RESOURCE_ID: u32 = 1;

const RT_ICON: u32 = 3;
const RT_GROUP_ICON: u32 = 14;
const RT_VERSION: u32 = 16;
const RT_MANIFEST: u32 = 24;

const LANG_EN_US: u32 = 0x0409;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
const IMAGE_SCN_ALIGN_4BYTES: u32 = 0x0030_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_REL_AMD64_ADDR32NB: u16 = 0x0003;
const IMAGE_SYM_CLASS_STATIC: u8 = 3;

const VS_FFI_SIGNATURE: u32 = 0xFEEF_04BD;
const VS_FFI_STRUCVERSION: u32 = 0x0001_0000;
const VS_FFI_FILEFLAGSMASK: u32 = 0x0000_003F;
const VOS_NT_WINDOWS32: u32 = 0x0004_0004;
const VFT_APP: u32 = 0x0000_0001;

type RsrcGroup<'a> = (u32, Vec<(u32, &'a [u8])>);

struct IcoFrame<'a> {
    dir_header_12: [u8; 12],
    payload: &'a [u8],
}

fn main() {
    println!("cargo:rerun-if-changed=assets/pccryptor.ico");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if target_os != "windows" || target_arch != "x86_64" {
        return;
    }

    if let Err(err) = emit_and_link_win32_resources() {
        eprintln!("pccryptor-gui build.rs error: {err}");
        process::exit(1);
    }
}

fn emit_and_link_win32_resources() -> Result<(), String> {
    let manifest_dir =
        env::var("CARGO_MANIFEST_DIR").map_err(|e| format!("missing CARGO_MANIFEST_DIR: {e}"))?;
    let out_dir = env::var("OUT_DIR").map_err(|e| format!("missing OUT_DIR: {e}"))?;
    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| String::from("2.3.0"));
    let (ver_maj, ver_min, ver_pat, ver_bld) = parse_semver4(&pkg_version)?;
    let ver_quad = format!("{ver_maj}.{ver_min}.{ver_pat}.{ver_bld}");

    let ico_path = PathBuf::from(&manifest_dir)
        .join("assets")
        .join("pccryptor.ico");
    let ico_bytes =
        fs::read(&ico_path).map_err(|e| format!("failed to read {}: {e}", ico_path.display()))?;

    let frames = parse_ico(&ico_bytes)?;
    let group_payload = build_group_icon_payload(&frames)?;
    let version_payload = build_vs_version_info(
        (ver_maj, ver_min, ver_pat, ver_bld),
        &[
            ("CompanyName", "PcCryptor"),
            (
                "FileDescription",
                "PcCryptor — Offline Cloud-Backup Encryption & Zero-Trace Viewer",
            ),
            ("FileVersion", &ver_quad),
            ("InternalName", "PcCryptor"),
            ("LegalCopyright", "Copyright (c) 2026 PcCryptor"),
            ("OriginalFilename", "PcCryptor.exe"),
            ("ProductName", "PcCryptor"),
            ("ProductVersion", &ver_quad),
        ],
    )?;
    let manifest_xml = build_gui_manifest_xml(&ver_quad);

    let mut icon_items: Vec<(u32, &[u8])> = Vec::with_capacity(frames.len());
    for (idx, frame) in frames.iter().enumerate() {
        icon_items.push((to_u32(idx + 1)?, frame.payload));
    }

    // Level 1 resource types MUST be sorted strictly ascending: 3, 14, 16, 24.
    let groups: Vec<RsrcGroup<'_>> = vec![
        (RT_ICON, icon_items),
        (
            RT_GROUP_ICON,
            vec![(IDI_APP_ICON, group_payload.as_slice())],
        ),
        (
            RT_VERSION,
            vec![(VS_VERSION_INFO_ID, version_payload.as_slice())],
        ),
        (
            RT_MANIFEST,
            vec![(CREATEPROCESS_MANIFEST_RESOURCE_ID, manifest_xml.as_bytes())],
        ),
    ];

    let (rsrc, reloc_vaddrs) = build_rsrc_section(&groups)?;
    let rsrc_obj = wrap_rsrc_in_coff_x86_64(&rsrc, &reloc_vaddrs)?;

    let obj_path = Path::new(&out_dir).join("pccryptor_win32_resources.o");
    fs::write(&obj_path, &rsrc_obj)
        .map_err(|e| format!("failed to write {}: {e}", obj_path.display()))?;

    // Link embedded `.rsrc` (icons + RT_VERSION + RT_MANIFEST) into `PcCryptor.exe` and
    // `pccryptor-gui` test binaries so live Win32 DPI/icon/manifest tests match release 1:1.
    println!("cargo:rustc-link-arg-bin=PcCryptor={}", obj_path.display());
    println!("cargo:rustc-link-arg-tests={}", obj_path.display());
    Ok(())
}

fn parse_semver4(ver: &str) -> Result<(u16, u16, u16, u16), String> {
    let core = ver.split('-').next().unwrap_or(ver);
    let mut parts = core.split('.');
    let maj = parts
        .next()
        .ok_or("missing major version")?
        .parse::<u16>()
        .map_err(|_| "invalid major version")?;
    let min = parts
        .next()
        .ok_or("missing minor version")?
        .parse::<u16>()
        .map_err(|_| "invalid minor version")?;
    let pat = parts
        .next()
        .ok_or("missing patch version")?
        .parse::<u16>()
        .map_err(|_| "invalid patch version")?;
    let bld = match parts.next() {
        Some(s) => s.parse::<u16>().map_err(|_| "invalid build version")?,
        None => 0,
    };
    Ok((maj, min, pat, bld))
}

fn build_gui_manifest_xml(ver_quad: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="{ver_quad}" processorArchitecture="amd64" name="PcCryptor" type="win32"/>
  <description>PcCryptor — Offline Cloud-Backup Encryption &amp; Zero-Trace Viewer</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <!-- Windows 10 and Windows 11 -->
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
    </application>
  </compatibility>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="amd64" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>
"#
    )
}

fn build_vs_version_info(
    ver: (u16, u16, u16, u16),
    strings: &[(&str, &str)],
) -> Result<Vec<u8>, String> {
    let (maj, min, pat, bld) = ver;
    let version_high = (u32::from(maj) << 16) | u32::from(min);
    let version_low = (u32::from(pat) << 16) | u32::from(bld);

    let sfi = build_string_file_info(strings)?;
    let vfi = build_var_file_info()?;

    let mut buf = Vec::with_capacity(512);
    push_u16_le(&mut buf, 0); // wLength (patched below)
    push_u16_le(&mut buf, 52); // wValueLength (sizeof VS_FIXEDFILEINFO)
    push_u16_le(&mut buf, 0); // wType = binary
    push_utf16_nul(&mut buf, "VS_VERSION_INFO");
    pad_to_4(&mut buf);

    // VS_FIXEDFILEINFO (52 bytes)
    push_u32_le(&mut buf, VS_FFI_SIGNATURE);
    push_u32_le(&mut buf, VS_FFI_STRUCVERSION);
    push_u32_le(&mut buf, version_high);
    push_u32_le(&mut buf, version_low);
    push_u32_le(&mut buf, version_high);
    push_u32_le(&mut buf, version_low);
    push_u32_le(&mut buf, VS_FFI_FILEFLAGSMASK);
    push_u32_le(&mut buf, 0); // dwFileFlags
    push_u32_le(&mut buf, VOS_NT_WINDOWS32);
    push_u32_le(&mut buf, VFT_APP);
    push_u32_le(&mut buf, 0); // dwFileSubtype
    push_u32_le(&mut buf, 0); // dwFileDateMS
    push_u32_le(&mut buf, 0); // dwFileDateLS

    pad_to_4(&mut buf);
    buf.extend_from_slice(&sfi);
    pad_to_4(&mut buf);
    buf.extend_from_slice(&vfi);

    patch_u16_len(&mut buf)?;
    Ok(buf)
}

fn build_string_file_info(strings: &[(&str, &str)]) -> Result<Vec<u8>, String> {
    let mut table = Vec::with_capacity(384);
    push_u16_le(&mut table, 0); // wLength
    push_u16_le(&mut table, 0); // wValueLength
    push_u16_le(&mut table, 1); // wType = text
    push_utf16_nul(&mut table, "040904B0");
    for &(k, v) in strings {
        pad_to_4(&mut table);
        let entry = build_version_string_entry(k, v)?;
        table.extend_from_slice(&entry);
    }
    patch_u16_len(&mut table)?;

    let mut sfi = Vec::with_capacity(table.len() + 48);
    push_u16_le(&mut sfi, 0);
    push_u16_le(&mut sfi, 0);
    push_u16_le(&mut sfi, 1);
    push_utf16_nul(&mut sfi, "StringFileInfo");
    pad_to_4(&mut sfi);
    sfi.extend_from_slice(&table);
    patch_u16_len(&mut sfi)?;
    Ok(sfi)
}

fn build_version_string_entry(key: &str, value: &str) -> Result<Vec<u8>, String> {
    let val_units = value.encode_utf16().count() + 1;
    let val_units_u16 = u16::try_from(val_units).map_err(|_| "version string exceeds u16")?;
    let mut buf = Vec::with_capacity(64);
    push_u16_le(&mut buf, 0); // wLength
    push_u16_le(&mut buf, val_units_u16); // wValueLength in UTF-16 code units incl. NUL
    push_u16_le(&mut buf, 1); // wType = text
    push_utf16_nul(&mut buf, key);
    pad_to_4(&mut buf);
    push_utf16_nul(&mut buf, value);
    patch_u16_len(&mut buf)?;
    Ok(buf)
}

fn build_var_file_info() -> Result<Vec<u8>, String> {
    let mut var_node = Vec::with_capacity(40);
    push_u16_le(&mut var_node, 0);
    push_u16_le(&mut var_node, 4); // 4 bytes: LANG_EN_US (0x0409) + UTF-16 CP (0x04B0)
    push_u16_le(&mut var_node, 0); // wType = binary
    push_utf16_nul(&mut var_node, "Translation");
    pad_to_4(&mut var_node);
    push_u16_le(&mut var_node, 0x0409);
    push_u16_le(&mut var_node, 0x04B0);
    patch_u16_len(&mut var_node)?;

    let mut vfi = Vec::with_capacity(var_node.len() + 40);
    push_u16_le(&mut vfi, 0);
    push_u16_le(&mut vfi, 0);
    push_u16_le(&mut vfi, 1);
    push_utf16_nul(&mut vfi, "VarFileInfo");
    pad_to_4(&mut vfi);
    vfi.extend_from_slice(&var_node);
    patch_u16_len(&mut vfi)?;
    Ok(vfi)
}

fn push_utf16_nul(buf: &mut Vec<u8>, s: &str) {
    for unit in s.encode_utf16() {
        push_u16_le(buf, unit);
    }
    push_u16_le(buf, 0);
}

fn patch_u16_len(buf: &mut [u8]) -> Result<(), String> {
    let len_u16 = u16::try_from(buf.len()).map_err(|_| "VS_VERSIONINFO block exceeds u16")?;
    let bytes = len_u16.to_le_bytes();
    let head = buf
        .get_mut(0..2)
        .ok_or_else(|| "VS_VERSIONINFO buffer shorter than 2 bytes".to_owned())?;
    head.copy_from_slice(&bytes);
    Ok(())
}

const EXPECTED_ICO_FRAME_COUNT: usize = 7;
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

fn parse_ico(data: &[u8]) -> Result<Vec<IcoFrame<'_>>, String> {
    if data.len() < 6 {
        return Err("ICO file shorter than 6-byte header".to_owned());
    }
    let reserved = read_u16_le(data, 0)?;
    let ico_type = read_u16_le(data, 2)?;
    let count = usize::from(read_u16_le(data, 4)?);
    if reserved != 0 || ico_type != 1 || count != EXPECTED_ICO_FRAME_COUNT {
        return Err(format!(
            "invalid ICO header: reserved={reserved}, type={ico_type}, count={count} (expected {EXPECTED_ICO_FRAME_COUNT})"
        ));
    }
    let dir_end = 6usize
        .checked_add(count.checked_mul(16).ok_or("ICO entry count overflow")?)
        .ok_or("ICO directory end overflow")?;
    if data.len() < dir_end {
        return Err("ICO file truncated inside ICONDIRENTRY table".to_owned());
    }

    let mut frames = Vec::with_capacity(count);
    for idx in 0..count {
        let entry_off = 6 + idx * 16;
        let header_slice = data
            .get(entry_off..entry_off + 12)
            .ok_or("ICO entry header out of bounds")?;
        let mut dir_header_12 = [0u8; 12];
        dir_header_12.copy_from_slice(header_slice);

        let bytes_in_res = usize::try_from(read_u32_le(data, entry_off + 8)?)
            .map_err(|_| "ICO frame size exceeds usize")?;
        let image_offset = usize::try_from(read_u32_le(data, entry_off + 12)?)
            .map_err(|_| "ICO frame offset exceeds usize")?;
        if bytes_in_res == 0 {
            return Err(format!("ICO frame {idx} has zero length"));
        }
        if image_offset < dir_end {
            return Err(format!(
                "ICO frame {idx} image_offset ({image_offset}) overlaps ICONDIRENTRY table (dir_end={dir_end})"
            ));
        }
        let end = image_offset
            .checked_add(bytes_in_res)
            .ok_or("ICO frame end overflow")?;
        let payload = data
            .get(image_offset..end)
            .ok_or_else(|| format!("ICO frame {idx} payload out of bounds"))?;
        validate_ico_frame_payload(idx, payload)?;

        frames.push(IcoFrame {
            dir_header_12,
            payload,
        });
    }
    Ok(frames)
}

fn build_group_icon_payload(frames: &[IcoFrame<'_>]) -> Result<Vec<u8>, String> {
    let n = frames.len();
    if n != EXPECTED_ICO_FRAME_COUNT {
        return Err(format!(
            "unsupported ICO frame count: {n} (expected {EXPECTED_ICO_FRAME_COUNT})"
        ));
    }
    let n_u16 = u16::try_from(n).map_err(|_| "frame count exceeds u16")?;
    let mut group_payload = Vec::with_capacity(6 + n * 14);
    push_u16_le(&mut group_payload, 0);
    push_u16_le(&mut group_payload, 1);
    push_u16_le(&mut group_payload, n_u16);
    for (idx, frame) in frames.iter().enumerate() {
        group_payload.extend_from_slice(&frame.dir_header_12);
        let res_id = u16::try_from(idx + 1).map_err(|_| "icon resource id exceeds u16")?;
        push_u16_le(&mut group_payload, res_id);
    }
    Ok(group_payload)
}

fn validate_ico_frame_payload(idx: usize, payload: &[u8]) -> Result<(), String> {
    if payload.starts_with(PNG_MAGIC) {
        if payload.len() < 33 {
            return Err(format!("ICO frame {idx} PNG payload truncated"));
        }
        return Ok(());
    }
    if payload.len() < 40 {
        return Err(format!(
            "ICO frame {idx} payload is neither PNG nor >= 40-byte DIB header ({} B)",
            payload.len()
        ));
    }
    let hdr_size = usize::try_from(read_u32_le(payload, 0)?).unwrap_or(0);
    let planes = read_u16_le(payload, 12)?;
    let bit_count = read_u16_le(payload, 14)?;
    let compression = read_u32_le(payload, 16)?;
    if hdr_size < 40
        || hdr_size > payload.len()
        || planes != 1
        || bit_count != 32
        || compression != 0
    {
        return Err(format!(
            "ICO frame {idx} invalid DIB32 header: hdr_size={hdr_size}, planes={planes}, bpp={bit_count}, compression={compression}"
        ));
    }
    Ok(())
}

fn build_rsrc_section(groups: &[RsrcGroup<'_>]) -> Result<(Vec<u8>, Vec<u32>), String> {
    for pair in groups.windows(2) {
        if let [first, second] = pair {
            if first.0 >= second.0 {
                return Err("resource type IDs must be strictly ascending".to_owned());
            }
        }
    }
    let mut total_resources = 0usize;
    for (_, items) in groups {
        if items.is_empty() {
            return Err("empty resource type group".to_owned());
        }
        for pair in items.windows(2) {
            if let [first, second] = pair {
                if first.0 >= second.0 {
                    return Err("resource item IDs must be strictly ascending".to_owned());
                }
            }
        }
        total_resources += items.len();
    }

    let l1_size = 16 + groups.len() * 8;
    let mut l2_offsets = Vec::with_capacity(groups.len());
    let mut cursor = l1_size;
    for (_, items) in groups {
        l2_offsets.push(cursor);
        cursor += 16 + items.len() * 8;
    }
    let off_l3_base = cursor;
    let l3_table_size = 16 + 8;
    let off_data_entries = off_l3_base + total_resources * l3_table_size;
    let off_payloads_start = align4(off_data_entries + total_resources * 16);

    let mut payload_offsets: Vec<(usize, usize)> = Vec::with_capacity(total_resources);
    let mut pay_cursor = off_payloads_start;
    for (_, items) in groups {
        for &(_, payload) in items {
            payload_offsets.push((pay_cursor, payload.len()));
            pay_cursor = align4(pay_cursor + payload.len());
        }
    }
    let rsrc_total_len = pay_cursor;

    let mut rsrc = Vec::with_capacity(rsrc_total_len);

    // Level 1: Root directory (sorted strictly ascending by resource type ID).
    let l1_count = u16::try_from(groups.len()).map_err(|_| "type count exceeds u16")?;
    push_res_dir(&mut rsrc, l1_count);
    for (idx, &(type_id, _)) in groups.iter().enumerate() {
        let l2_off = *l2_offsets.get(idx).ok_or("missing L2 offset")?;
        push_res_entry(&mut rsrc, type_id, 0x8000_0000 | to_u32(l2_off)?);
    }

    // Level 2: Per-type resource ID directories.
    let mut flat_idx = 0usize;
    for (_, items) in groups {
        let l2_count = u16::try_from(items.len()).map_err(|_| "item count exceeds u16")?;
        push_res_dir(&mut rsrc, l2_count);
        for &(res_id, _) in items {
            let l3_off = off_l3_base + flat_idx * l3_table_size;
            push_res_entry(&mut rsrc, res_id, 0x8000_0000 | to_u32(l3_off)?);
            flat_idx += 1;
        }
    }

    // Level 3: Language directories (0x0409 EN-US) -> IMAGE_RESOURCE_DATA_ENTRY offsets.
    for idx in 0..total_resources {
        push_res_dir(&mut rsrc, 1);
        let data_entry_off = off_data_entries + idx * 16;
        push_res_entry(&mut rsrc, LANG_EN_US, to_u32(data_entry_off)?);
    }

    // IMAGE_RESOURCE_DATA_ENTRY table + matching IMAGE_REL_AMD64_ADDR32NB relocations.
    let mut reloc_vaddrs = Vec::with_capacity(total_resources);
    for &(pay_off, pay_len) in &payload_offsets {
        reloc_vaddrs.push(to_u32(rsrc.len())?);
        push_u32_le(&mut rsrc, to_u32(pay_off)?);
        push_u32_le(&mut rsrc, to_u32(pay_len)?);
        push_u32_le(&mut rsrc, 0); // CodePage
        push_u32_le(&mut rsrc, 0); // Reserved
    }

    pad_to_4(&mut rsrc);
    for (_, items) in groups {
        for &(_, payload) in items {
            rsrc.extend_from_slice(payload);
            pad_to_4(&mut rsrc);
        }
    }

    if rsrc.len() != rsrc_total_len {
        return Err(format!(
            "internal .rsrc length mismatch: {} != {rsrc_total_len}",
            rsrc.len()
        ));
    }
    Ok((rsrc, reloc_vaddrs))
}

fn wrap_rsrc_in_coff_x86_64(rsrc: &[u8], reloc_vaddrs: &[u32]) -> Result<Vec<u8>, String> {
    let raw_data_ptr: usize = 20 + 40;
    let reloc_ptr = raw_data_ptr + rsrc.len();
    let reloc_bytes_len = reloc_vaddrs.len() * 10;
    let symtab_ptr = reloc_ptr + reloc_bytes_len;

    let mut obj = Vec::with_capacity(symtab_ptr + 18 + 4);

    // 1. COFF File Header (20 bytes)
    push_u16_le(&mut obj, IMAGE_FILE_MACHINE_AMD64);
    push_u16_le(&mut obj, 1); // NumberOfSections
    push_u32_le(&mut obj, 0); // TimeDateStamp (deterministic)
    push_u32_le(&mut obj, to_u32(symtab_ptr)?);
    push_u32_le(&mut obj, 1); // NumberOfSymbols
    push_u16_le(&mut obj, 0); // SizeOfOptionalHeader
    push_u16_le(&mut obj, 0); // Characteristics

    // 2. Section Header `.rsrc` (40 bytes)
    obj.extend_from_slice(b".rsrc\0\0\0");
    push_u32_le(&mut obj, 0); // VirtualSize
    push_u32_le(&mut obj, 0); // VirtualAddress
    push_u32_le(&mut obj, to_u32(rsrc.len())?);
    push_u32_le(&mut obj, to_u32(raw_data_ptr)?);
    push_u32_le(&mut obj, to_u32(reloc_ptr)?);
    push_u32_le(&mut obj, 0); // PointerToLinenumbers
    let reloc_count =
        u16::try_from(reloc_vaddrs.len()).map_err(|_| "relocation count exceeds u16")?;
    push_u16_le(&mut obj, reloc_count);
    push_u16_le(&mut obj, 0); // NumberOfLinenumbers
    push_u32_le(
        &mut obj,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_ALIGN_4BYTES | IMAGE_SCN_MEM_READ,
    );

    // 3. Section Raw Data (`.rsrc`)
    obj.extend_from_slice(rsrc);

    // 4. COFF Relocations (10 bytes each -> symbol 0 `.rsrc`, ADDR32NB)
    for &vaddr in reloc_vaddrs {
        push_u32_le(&mut obj, vaddr);
        push_u32_le(&mut obj, 0); // SymbolTableIndex = 0 (`.rsrc`)
        push_u16_le(&mut obj, IMAGE_REL_AMD64_ADDR32NB);
    }

    // 5. COFF Symbol Table (1 static section symbol `.rsrc`, 18 bytes)
    obj.extend_from_slice(b".rsrc\0\0\0");
    push_u32_le(&mut obj, 0); // Value
    push_u16_le(&mut obj, 1); // SectionNumber (1-based)
    push_u16_le(&mut obj, 0); // Type
    obj.push(IMAGE_SYM_CLASS_STATIC);
    obj.push(0); // NumberOfAuxSymbols

    // 6. COFF String Table (4-byte minimum length header)
    push_u32_le(&mut obj, 4);

    Ok(obj)
}

const fn align4(v: usize) -> usize {
    (v + 3) & !3
}

fn pad_to_4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn push_res_dir(buf: &mut Vec<u8>, id_entries: u16) {
    push_u32_le(buf, 0); // Characteristics
    push_u32_le(buf, 0); // TimeDateStamp
    push_u16_le(buf, 0); // MajorVersion
    push_u16_le(buf, 0); // MinorVersion
    push_u16_le(buf, 0); // NumberOfNamedEntries
    push_u16_le(buf, id_entries);
}

fn push_res_entry(buf: &mut Vec<u8>, id: u32, offset_to_data: u32) {
    push_u32_le(buf, id);
    push_u32_le(buf, offset_to_data);
}

fn push_u16_le(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u32_le(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn read_u16_le(data: &[u8], off: usize) -> Result<u16, String> {
    let slice = data.get(off..off + 2).ok_or("u16 read out of bounds")?;
    let mut arr = [0u8; 2];
    arr.copy_from_slice(slice);
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32, String> {
    let slice = data.get(off..off + 4).ok_or("u32 read out of bounds")?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(slice);
    Ok(u32::from_le_bytes(arr))
}

fn to_u32(v: usize) -> Result<u32, String> {
    u32::try_from(v).map_err(|_| format!("value {v} exceeds u32"))
}
