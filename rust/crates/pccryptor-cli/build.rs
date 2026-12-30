use std::env;
use std::fs;
use std::path::Path;
use std::process;

const VS_VERSION_INFO_ID: u32 = 1;
const CREATEPROCESS_MANIFEST_RESOURCE_ID: u32 = 1;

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

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if target_os != "windows" || target_arch != "x86_64" {
        return;
    }

    if let Err(err) = emit_and_link_cli_resources() {
        eprintln!("pccryptor-cli build.rs error: {err}");
        process::exit(1);
    }
}

fn emit_and_link_cli_resources() -> Result<(), String> {
    let out_dir = env::var("OUT_DIR").map_err(|e| format!("missing OUT_DIR: {e}"))?;
    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| String::from("2.3.0"));
    let (ver_maj, ver_min, ver_pat, ver_bld) = parse_semver4(&pkg_version)?;
    let ver_quad = format!("{ver_maj}.{ver_min}.{ver_pat}.{ver_bld}");

    let version_payload = build_vs_version_info(
        (ver_maj, ver_min, ver_pat, ver_bld),
        &[
            ("CompanyName", "PcCryptor"),
            (
                "FileDescription",
                "PcCryptor CLI — Offline Cloud-Backup Encryption & Archive Utility",
            ),
            ("FileVersion", &ver_quad),
            ("InternalName", "pccryptor-cli"),
            ("LegalCopyright", "Copyright (c) 2026 PcCryptor"),
            ("OriginalFilename", "pccryptor-cli.exe"),
            ("ProductName", "PcCryptor"),
            ("ProductVersion", &ver_quad),
        ],
    )?;
    let manifest_xml = build_cli_manifest_xml(&ver_quad);

    // Level 1 resource types sorted strictly ascending: 16 (RT_VERSION), 24 (RT_MANIFEST).
    let groups: Vec<RsrcGroup<'_>> = vec![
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

    let obj_path = Path::new(&out_dir).join("pccryptor_cli_resources.o");
    fs::write(&obj_path, &rsrc_obj)
        .map_err(|e| format!("failed to write {}: {e}", obj_path.display()))?;

    println!(
        "cargo:rustc-link-arg-bin=pccryptor-cli={}",
        obj_path.display()
    );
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

fn build_cli_manifest_xml(ver_quad: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="{ver_quad}" processorArchitecture="amd64" name="PcCryptor.CLI" type="win32"/>
  <description>PcCryptor CLI — Offline Cloud-Backup Encryption &amp; Archive Utility</description>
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
    push_u16_le(&mut buf, 0);
    push_u16_le(&mut buf, 52);
    push_u16_le(&mut buf, 0);
    push_utf16_nul(&mut buf, "VS_VERSION_INFO");
    pad_to_4(&mut buf);

    push_u32_le(&mut buf, VS_FFI_SIGNATURE);
    push_u32_le(&mut buf, VS_FFI_STRUCVERSION);
    push_u32_le(&mut buf, version_high);
    push_u32_le(&mut buf, version_low);
    push_u32_le(&mut buf, version_high);
    push_u32_le(&mut buf, version_low);
    push_u32_le(&mut buf, VS_FFI_FILEFLAGSMASK);
    push_u32_le(&mut buf, 0);
    push_u32_le(&mut buf, VOS_NT_WINDOWS32);
    push_u32_le(&mut buf, VFT_APP);
    push_u32_le(&mut buf, 0);
    push_u32_le(&mut buf, 0);
    push_u32_le(&mut buf, 0);

    pad_to_4(&mut buf);
    buf.extend_from_slice(&sfi);
    pad_to_4(&mut buf);
    buf.extend_from_slice(&vfi);

    patch_u16_len(&mut buf)?;
    Ok(buf)
}

fn build_string_file_info(strings: &[(&str, &str)]) -> Result<Vec<u8>, String> {
    let mut table = Vec::with_capacity(384);
    push_u16_le(&mut table, 0);
    push_u16_le(&mut table, 0);
    push_u16_le(&mut table, 1);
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
    push_u16_le(&mut buf, 0);
    push_u16_le(&mut buf, val_units_u16);
    push_u16_le(&mut buf, 1);
    push_utf16_nul(&mut buf, key);
    pad_to_4(&mut buf);
    push_utf16_nul(&mut buf, value);
    patch_u16_len(&mut buf)?;
    Ok(buf)
}

fn build_var_file_info() -> Result<Vec<u8>, String> {
    let mut var_node = Vec::with_capacity(40);
    push_u16_le(&mut var_node, 0);
    push_u16_le(&mut var_node, 4);
    push_u16_le(&mut var_node, 0);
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

    let l1_count = u16::try_from(groups.len()).map_err(|_| "type count exceeds u16")?;
    push_res_dir(&mut rsrc, l1_count);
    for (idx, &(type_id, _)) in groups.iter().enumerate() {
        let l2_off = *l2_offsets.get(idx).ok_or("missing L2 offset")?;
        push_res_entry(&mut rsrc, type_id, 0x8000_0000 | to_u32(l2_off)?);
    }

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

    for idx in 0..total_resources {
        push_res_dir(&mut rsrc, 1);
        let data_entry_off = off_data_entries + idx * 16;
        push_res_entry(&mut rsrc, LANG_EN_US, to_u32(data_entry_off)?);
    }

    let mut reloc_vaddrs = Vec::with_capacity(total_resources);
    for &(pay_off, pay_len) in &payload_offsets {
        reloc_vaddrs.push(to_u32(rsrc.len())?);
        push_u32_le(&mut rsrc, to_u32(pay_off)?);
        push_u32_le(&mut rsrc, to_u32(pay_len)?);
        push_u32_le(&mut rsrc, 0);
        push_u32_le(&mut rsrc, 0);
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

    push_u16_le(&mut obj, IMAGE_FILE_MACHINE_AMD64);
    push_u16_le(&mut obj, 1);
    push_u32_le(&mut obj, 0);
    push_u32_le(&mut obj, to_u32(symtab_ptr)?);
    push_u32_le(&mut obj, 1);
    push_u16_le(&mut obj, 0);
    push_u16_le(&mut obj, 0);

    obj.extend_from_slice(b".rsrc\0\0\0");
    push_u32_le(&mut obj, 0);
    push_u32_le(&mut obj, 0);
    push_u32_le(&mut obj, to_u32(rsrc.len())?);
    push_u32_le(&mut obj, to_u32(raw_data_ptr)?);
    push_u32_le(&mut obj, to_u32(reloc_ptr)?);
    push_u32_le(&mut obj, 0);
    let reloc_count =
        u16::try_from(reloc_vaddrs.len()).map_err(|_| "relocation count exceeds u16")?;
    push_u16_le(&mut obj, reloc_count);
    push_u16_le(&mut obj, 0);
    push_u32_le(
        &mut obj,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_ALIGN_4BYTES | IMAGE_SCN_MEM_READ,
    );

    obj.extend_from_slice(rsrc);

    for &vaddr in reloc_vaddrs {
        push_u32_le(&mut obj, vaddr);
        push_u32_le(&mut obj, 0);
        push_u16_le(&mut obj, IMAGE_REL_AMD64_ADDR32NB);
    }

    obj.extend_from_slice(b".rsrc\0\0\0");
    push_u32_le(&mut obj, 0);
    push_u16_le(&mut obj, 1);
    push_u16_le(&mut obj, 0);
    obj.push(IMAGE_SYM_CLASS_STATIC);
    obj.push(0);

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
    push_u32_le(buf, 0);
    push_u32_le(buf, 0);
    push_u16_le(buf, 0);
    push_u16_le(buf, 0);
    push_u16_le(buf, 0);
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

fn to_u32(v: usize) -> Result<u32, String> {
    u32::try_from(v).map_err(|_| format!("value {v} exceeds u32"))
}
