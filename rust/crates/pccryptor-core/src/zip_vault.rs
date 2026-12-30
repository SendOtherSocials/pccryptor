use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::UNIX_EPOCH;

use zeroize::{Zeroize, Zeroizing};

use crate::archive_formats::ArchiveError;
use crate::engine::{
    canonicalize_best_effort, check_path_overlap, path_comparison_key,
    validate_path_ancestors_no_symlinks,
};
use crate::error::CryptoError;
use crate::format::{
    encrypt_tfs2_stream_with_salt, expected_tfs2_total_len, is_reparse_or_symlink, verify_file,
    FileFormat, FormatStackScrubGuard,
};
use crate::io_util::{
    read_dir_zeroizing, read_full_or_eof, AtomicTempFile, ZeroizedPathKey, ZeroizingBufWriter,
};
use crate::kdf::generate_salt;
use crate::secure_zip::{encode_entry_payload, sanitize_zip_entry_path, ZipError};
use crate::streaming_zip::{
    unix_to_dos_datetime, SecureSeekSource, StreamingZipArchive, StreamingZipLimits,
    ZipEncryptionKind, ZIP_METHOD_DEFLATE, ZIP_METHOD_STORED, ZIP_METHOD_WINZIP_AES,
};
use crate::vault_ops::{
    ensure_distinct_source_and_dest, remove_empty_source_tree_safe, shred_source_paths_dedup_safe,
    validate_dir_safe_to_shred_remove,
};
use crate::viewer::SecureRandomAccessReader;

const SIG_LOCAL_FILE_HEADER: u32 = 0x0403_4b50;
const SIG_DATA_DESCRIPTOR: u32 = 0x0807_4b50;
const SIG_CENTRAL_DIR_HEADER: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_ZIP64_EOCD_LOCATOR: u32 = 0x0706_4b50;
const SIG_ZIP64_EOCD_RECORD: u32 = 0x0606_4b50;
const EXTRA_ID_ZIP64: u16 = 0x0001;
const EXTRA_ID_WINZIP_AES: u16 = 0x9901;

const LFH_FIXED_LEN: u64 = 30;
const DD_LEN_32: u64 = 16;
const DD_LEN_64: u64 = 24;
const CD_FIXED_LEN: u64 = 46;
const EOCD_LEN: u64 = 22;
const ZIP64_EOCD_LEN: u64 = 56;
const ZIP64_LOCATOR_LEN: u64 = 20;

/// Maximum per-file size (`16 MiB`) Deflate-compressed in RAM when packing a `.zip.tfs2` vault.
///
/// Larger files and already-compressed media/archives are streamed as `Store (0)` with O(64 KiB)
/// RAM so multi-GB vaults build with `0` temp `.zip` on SSD and enable direct Store media streaming.
pub const STREAM_ZIP_VAULT_COMPRESS_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;
/// Cumulative in-RAM payload budget across all planned entries in a single pack/edit job
/// (`64 MiB`, `EXT-FINAL-06`); once exhausted, remaining disk files stream directly via `DiskFile`.
pub const MAX_PACK_IN_MEMORY_BYTES: u64 = 64 * 1024 * 1024;

/// Default honest safe size bound (`256 MiB`) for atomic `TFS2` `.zip` in-place updates.
pub const DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES: u64 = 256 * 1024 * 1024;

/// English `ArchiveError::UnsupportedMethod` reason emitted when atomic ZIP update is attempted on
/// a non-`TFS2` container (`CRT10-L14`).
pub(crate) const ATOMIC_ZIP_UPDATE_TFS2_ONLY_REASON: &str =
    "atomic ZIP update is only supported for authenticated TFS2 containers";

/// Summary returned after building or atomically updating a `.zip.tfs2` vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipVaultSummary {
    pub entry_count: usize,
    pub zip_plaintext_bytes: u64,
    pub encrypted_tfs2_bytes: u64,
    pub is_zip64: bool,
    pub shredded_sources: u64,
    pub removed_source_dirs: u64,
}

/// Atomic mutation operation applied to an existing authenticated `TFS2` `.zip` vault.
pub enum ZipVaultMutation {
    /// Creates or replaces a file entry from `Zeroizing` RAM bytes (e.g., `Ctrl+N` / `Ctrl+S` `.txt`).
    PutBytes {
        path: Zeroizing<String>,
        data: Zeroizing<Vec<u8>>,
        compress: bool,
    },
    /// Adds or replaces an entry streamed directly from a regular disk file (no temp `.zip`).
    AddDiskFile {
        archive_path: Zeroizing<String>,
        disk_path: PathBuf,
        compress: bool,
    },
    /// Deletes a single file entry (or all entries under a folder prefix ending with `/`).
    DeleteEntry { path: Zeroizing<String> },
}

impl Drop for ZipVaultMutation {
    fn drop(&mut self) {
        match self {
            Self::PutBytes { path, data, .. } => {
                path.zeroize();
                data.zeroize();
            }
            Self::AddDiskFile { archive_path, .. } => {
                archive_path.zeroize();
            }
            Self::DeleteEntry { path } => {
                path.zeroize();
            }
        }
    }
}

/// Explicit in-memory, disk-backed, or empty-directory input item for [`pack_items_to_zip_tfs2_atomic`].
pub enum ZipPackItem {
    Memory {
        archive_path: Zeroizing<String>,
        data: Zeroizing<Vec<u8>>,
        modified_unix_secs: Option<i64>,
        compress: bool,
    },
    DiskFile {
        archive_path: Zeroizing<String>,
        disk_path: PathBuf,
        compress: bool,
    },
    /// Standard PKZIP 0-byte `Store` directory entry (trailing `'/'`) preserving empty directories
    /// losslessly inside encrypted `.zip.tfs2` vaults (`KB-09-03`).
    EmptyDir {
        archive_path: Zeroizing<String>,
        modified_unix_secs: Option<i64>,
    },
}

impl Drop for ZipPackItem {
    fn drop(&mut self) {
        match self {
            Self::Memory {
                archive_path, data, ..
            } => {
                archive_path.zeroize();
                data.zeroize();
            }
            Self::DiskFile { archive_path, .. } | Self::EmptyDir { archive_path, .. } => {
                archive_path.zeroize();
            }
        }
    }
}

enum EmitPayload {
    Memory(Zeroizing<Vec<u8>>),
    DiskFile(PathBuf),
    CopyFromSource { source_entry_index: usize },
}

struct PlannedZipEntry {
    name: Zeroizing<Vec<u8>>,
    flags: u16,
    raw_method: u16,
    dos_time: u16,
    dos_date: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    extra_non_z64: Vec<u8>,
    local_header_offset: u64,
    needs_lfh_z64: bool,
    needs_cd_z64: bool,
    has_data_descriptor: bool,
    payload: EmitPayload,
}

impl Drop for PlannedZipEntry {
    fn drop(&mut self) {
        self.name.zeroize();
        if let EmitPayload::Memory(ref mut buf) = self.payload {
            buf.zeroize();
        }
    }
}

impl PlannedZipEntry {
    const fn lfh_z64_extra_len(&self) -> u64 {
        if self.needs_lfh_z64 && !self.has_data_descriptor {
            20
        } else {
            0
        }
    }

    const fn data_descriptor_len(&self) -> u64 {
        if !self.has_data_descriptor {
            0
        } else if self.needs_lfh_z64 {
            DD_LEN_64
        } else {
            DD_LEN_32
        }
    }

    fn build_data_descriptor_bytes(&self) -> Zeroizing<Vec<u8>> {
        let cap = usize::try_from(self.data_descriptor_len()).unwrap_or(0);
        let mut out = Zeroizing::new(Vec::with_capacity(cap));
        out.extend_from_slice(&SIG_DATA_DESCRIPTOR.to_le_bytes());
        out.extend_from_slice(&self.crc32.to_le_bytes());
        if self.needs_lfh_z64 {
            out.extend_from_slice(&self.compressed_size.to_le_bytes());
            out.extend_from_slice(&self.uncompressed_size.to_le_bytes());
        } else {
            let comp_32 = u32::try_from(self.compressed_size).unwrap_or(u32::MAX);
            let uncomp_32 = u32::try_from(self.uncompressed_size).unwrap_or(u32::MAX);
            out.extend_from_slice(&comp_32.to_le_bytes());
            out.extend_from_slice(&uncomp_32.to_le_bytes());
        }
        out
    }

    fn cd_z64_extra_len(&self) -> u64 {
        if !self.needs_cd_z64 {
            return 0;
        }
        let mut fields = 0u64;
        if self.uncompressed_size >= u64::from(u32::MAX) {
            fields += 8;
        }
        if self.compressed_size >= u64::from(u32::MAX) {
            fields += 8;
        }
        if self.local_header_offset >= u64::from(u32::MAX) {
            fields += 8;
        }
        if fields == 0 {
            0
        } else {
            4 + fields
        }
    }

    fn build_lfh_bytes(&self) -> Zeroizing<Vec<u8>> {
        let z64_len = self.lfh_z64_extra_len();
        let total_extra = self.extra_non_z64.len() as u64 + z64_len;
        let total_len =
            usize::try_from(LFH_FIXED_LEN + self.name.len() as u64 + total_extra).unwrap_or(0);
        let mut out = Zeroizing::new(Vec::with_capacity(total_len));
        let version_needed: u16 = if self.needs_lfh_z64 {
            45
        } else if self.raw_method == ZIP_METHOD_WINZIP_AES {
            51
        } else {
            20
        };
        let (crc_lfh, comp_32, uncomp_32) = if self.has_data_descriptor {
            (0u32, 0u32, 0u32)
        } else if self.needs_lfh_z64 {
            (self.crc32, u32::MAX, u32::MAX)
        } else {
            (
                self.crc32,
                u32::try_from(self.compressed_size).unwrap_or(u32::MAX),
                u32::try_from(self.uncompressed_size).unwrap_or(u32::MAX),
            )
        };
        let name_len = u16::try_from(self.name.len()).unwrap_or(0);
        let extra_len = u16::try_from(total_extra).unwrap_or(0);

        out.extend_from_slice(&SIG_LOCAL_FILE_HEADER.to_le_bytes());
        out.extend_from_slice(&version_needed.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.raw_method.to_le_bytes());
        out.extend_from_slice(&self.dos_time.to_le_bytes());
        out.extend_from_slice(&self.dos_date.to_le_bytes());
        out.extend_from_slice(&crc_lfh.to_le_bytes());
        out.extend_from_slice(&comp_32.to_le_bytes());
        out.extend_from_slice(&uncomp_32.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&extra_len.to_le_bytes());
        out.extend_from_slice(&self.name);
        if self.needs_lfh_z64 && !self.has_data_descriptor {
            out.extend_from_slice(&EXTRA_ID_ZIP64.to_le_bytes());
            out.extend_from_slice(&16u16.to_le_bytes());
            out.extend_from_slice(&self.uncompressed_size.to_le_bytes());
            out.extend_from_slice(&self.compressed_size.to_le_bytes());
        }
        out.extend_from_slice(&self.extra_non_z64);
        out
    }

    fn build_cd_bytes(&self) -> Zeroizing<Vec<u8>> {
        let z64_len = self.cd_z64_extra_len();
        let total_extra = self.extra_non_z64.len() as u64 + z64_len;
        let total_len =
            usize::try_from(CD_FIXED_LEN + self.name.len() as u64 + total_extra).unwrap_or(0);
        let mut out = Zeroizing::new(Vec::with_capacity(total_len));
        let version: u16 = if self.needs_cd_z64 || self.needs_lfh_z64 {
            45
        } else if self.raw_method == ZIP_METHOD_WINZIP_AES {
            51
        } else {
            20
        };
        let need_uncomp = self.uncompressed_size >= u64::from(u32::MAX);
        let need_comp = self.compressed_size >= u64::from(u32::MAX);
        let need_off = self.local_header_offset >= u64::from(u32::MAX);
        let comp_32 = if need_comp {
            u32::MAX
        } else {
            u32::try_from(self.compressed_size).unwrap_or(u32::MAX)
        };
        let uncomp_32 = if need_uncomp {
            u32::MAX
        } else {
            u32::try_from(self.uncompressed_size).unwrap_or(u32::MAX)
        };
        let off_32 = if need_off {
            u32::MAX
        } else {
            u32::try_from(self.local_header_offset).unwrap_or(u32::MAX)
        };
        let name_len = u16::try_from(self.name.len()).unwrap_or(0);
        let extra_len = u16::try_from(total_extra).unwrap_or(0);

        out.extend_from_slice(&SIG_CENTRAL_DIR_HEADER.to_le_bytes());
        out.extend_from_slice(&version.to_le_bytes());
        out.extend_from_slice(&version.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.raw_method.to_le_bytes());
        out.extend_from_slice(&self.dos_time.to_le_bytes());
        out.extend_from_slice(&self.dos_date.to_le_bytes());
        out.extend_from_slice(&self.crc32.to_le_bytes());
        out.extend_from_slice(&comp_32.to_le_bytes());
        out.extend_from_slice(&uncomp_32.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&extra_len.to_le_bytes());
        let ext_attrs: u32 = if self.name.ends_with(b"/") {
            0x0000_0010
        } else {
            0
        };
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&ext_attrs.to_le_bytes());
        out.extend_from_slice(&off_32.to_le_bytes());
        out.extend_from_slice(&self.name);
        if z64_len > 0 {
            let field_bytes = u16::try_from(z64_len - 4).unwrap_or(0);
            out.extend_from_slice(&EXTRA_ID_ZIP64.to_le_bytes());
            out.extend_from_slice(&field_bytes.to_le_bytes());
            if need_uncomp {
                out.extend_from_slice(&self.uncompressed_size.to_le_bytes());
            }
            if need_comp {
                out.extend_from_slice(&self.compressed_size.to_le_bytes());
            }
            if need_off {
                out.extend_from_slice(&self.local_header_offset.to_le_bytes());
            }
        }
        out.extend_from_slice(&self.extra_non_z64);
        out
    }
}

/// Exact-size streaming ZIP/ZIP64 generator implementing [`Read`] so bytes flow directly into
/// `encrypt_tfs2_stream_with_salt` without ever creating a temporary plaintext `.zip` on SSD.
struct ZipStreamReader<'a> {
    entries: Vec<PlannedZipEntry>,
    source_zip: Option<&'a mut StreamingZipArchive<SecureSeekSource>>,
    source_copy_reader: Option<SecureSeekSource>,
    trailer: Zeroizing<Vec<u8>>,
    stage: EmitStage,
    modified_expected_bytes: Option<u64>,
}

enum EmitStage {
    EntryLfh {
        idx: usize,
        buf: Zeroizing<Vec<u8>>,
        pos: usize,
    },
    EntryMem {
        idx: usize,
        pos: usize,
    },
    EntryDisk {
        idx: usize,
        file: File,
        remaining: u64,
        hasher: crc32fast::Hasher,
        expected_crc32: u32,
        expected_size: u64,
    },
    EntrySourceCopy {
        idx: usize,
        next_abs_offset: u64,
        remaining: u64,
    },
    EntryDataDescriptor {
        idx: usize,
        buf: Zeroizing<Vec<u8>>,
        pos: usize,
    },
    Trailer {
        pos: usize,
    },
    Done,
}

fn build_zip_trailer(
    entries: &[PlannedZipEntry],
    cd_offset: u64,
    cd_size: u64,
    any_zip64: bool,
) -> Result<(Zeroizing<Vec<u8>>, u64), ArchiveError> {
    let trailer_len = cd_size
        .checked_add(if any_zip64 {
            ZIP64_EOCD_LEN + ZIP64_LOCATOR_LEN
        } else {
            0
        })
        .and_then(|v| v.checked_add(EOCD_LEN))
        .ok_or(ArchiveError::Crypto(CryptoError::SizeOverflow))?;
    let total_zip_bytes = cd_offset
        .checked_add(trailer_len)
        .ok_or(ArchiveError::Crypto(CryptoError::SizeOverflow))?;

    let trailer_cap = usize::try_from(trailer_len)
        .map_err(|_| ArchiveError::Crypto(CryptoError::SizeOverflow))?;
    let mut trailer = Zeroizing::new(Vec::with_capacity(trailer_cap));
    for entry in entries {
        let cd = entry.build_cd_bytes();
        trailer.extend_from_slice(&cd);
    }
    let count_u64 = entries.len() as u64;
    if any_zip64 {
        let z64_eocd_offset = cd_offset + cd_size;
        trailer.extend_from_slice(&SIG_ZIP64_EOCD_RECORD.to_le_bytes());
        trailer.extend_from_slice(&44u64.to_le_bytes());
        trailer.extend_from_slice(&45u16.to_le_bytes());
        trailer.extend_from_slice(&45u16.to_le_bytes());
        trailer.extend_from_slice(&0u32.to_le_bytes());
        trailer.extend_from_slice(&0u32.to_le_bytes());
        trailer.extend_from_slice(&count_u64.to_le_bytes());
        trailer.extend_from_slice(&count_u64.to_le_bytes());
        trailer.extend_from_slice(&cd_size.to_le_bytes());
        trailer.extend_from_slice(&cd_offset.to_le_bytes());

        trailer.extend_from_slice(&SIG_ZIP64_EOCD_LOCATOR.to_le_bytes());
        trailer.extend_from_slice(&0u32.to_le_bytes());
        trailer.extend_from_slice(&z64_eocd_offset.to_le_bytes());
        trailer.extend_from_slice(&1u32.to_le_bytes());
    }

    let count_16 = u16::try_from(entries.len()).unwrap_or(u16::MAX);
    let cd_size_32 = u32::try_from(cd_size).unwrap_or(u32::MAX);
    let cd_off_32 = u32::try_from(cd_offset).unwrap_or(u32::MAX);
    trailer.extend_from_slice(&SIG_EOCD.to_le_bytes());
    trailer.extend_from_slice(&0u16.to_le_bytes());
    trailer.extend_from_slice(&0u16.to_le_bytes());
    trailer.extend_from_slice(&count_16.to_le_bytes());
    trailer.extend_from_slice(&count_16.to_le_bytes());
    trailer.extend_from_slice(&cd_size_32.to_le_bytes());
    trailer.extend_from_slice(&cd_off_32.to_le_bytes());
    trailer.extend_from_slice(&0u16.to_le_bytes());
    Ok((trailer, total_zip_bytes))
}

impl<'a> ZipStreamReader<'a> {
    fn new(
        mut entries: Vec<PlannedZipEntry>,
        source_zip: Option<&'a mut StreamingZipArchive<SecureSeekSource>>,
    ) -> Result<(Self, u64, bool), ArchiveError> {
        let mut cursor = 0u64;
        let mut any_zip64 = entries.len() >= usize::from(u16::MAX);

        for entry in &mut entries {
            if entry.name.len() > usize::from(u16::MAX) {
                return Err(ArchiveError::UnsafePath {
                    raw_path: String::from("ZIP entry name exceeds 65535-byte ZIP header limit"),
                });
            }
            entry.local_header_offset = cursor;
            entry.needs_lfh_z64 = entry.compressed_size >= u64::from(u32::MAX)
                || entry.uncompressed_size >= u64::from(u32::MAX);
            entry.needs_cd_z64 =
                entry.needs_lfh_z64 || entry.local_header_offset >= u64::from(u32::MAX);
            if entry.needs_lfh_z64 || entry.needs_cd_z64 {
                any_zip64 = true;
            }
            let lfh_extra = entry
                .extra_non_z64
                .len()
                .checked_add(usize::try_from(entry.lfh_z64_extra_len()).unwrap_or(usize::MAX))
                .ok_or(ArchiveError::Crypto(CryptoError::SizeOverflow))?;
            let cd_extra = entry
                .extra_non_z64
                .len()
                .checked_add(usize::try_from(entry.cd_z64_extra_len()).unwrap_or(usize::MAX))
                .ok_or(ArchiveError::Crypto(CryptoError::SizeOverflow))?;
            if lfh_extra > usize::from(u16::MAX) || cd_extra > usize::from(u16::MAX) {
                return Err(ArchiveError::CorruptedArchive {
                    reason: String::from("ZIP extra field exceeds 65535-byte header limit"),
                });
            }
            let lfh_len = LFH_FIXED_LEN
                .checked_add(entry.name.len() as u64)
                .and_then(|v| v.checked_add(entry.lfh_z64_extra_len()))
                .and_then(|v| v.checked_add(entry.extra_non_z64.len() as u64))
                .and_then(|v| v.checked_add(entry.compressed_size))
                .and_then(|v| v.checked_add(entry.data_descriptor_len()))
                .ok_or(ArchiveError::Crypto(CryptoError::SizeOverflow))?;
            cursor = cursor
                .checked_add(lfh_len)
                .ok_or(ArchiveError::Crypto(CryptoError::SizeOverflow))?;
        }

        let cd_offset = cursor;
        let mut cd_size = 0u64;
        for entry in &entries {
            let rec_len = CD_FIXED_LEN
                .checked_add(entry.name.len() as u64)
                .and_then(|v| v.checked_add(entry.cd_z64_extra_len()))
                .and_then(|v| v.checked_add(entry.extra_non_z64.len() as u64))
                .ok_or(ArchiveError::Crypto(CryptoError::SizeOverflow))?;
            cd_size = cd_size
                .checked_add(rec_len)
                .ok_or(ArchiveError::Crypto(CryptoError::SizeOverflow))?;
        }
        if cd_offset >= u64::from(u32::MAX) || cd_size >= u64::from(u32::MAX) {
            any_zip64 = true;
        }

        let (trailer, total_zip_bytes) =
            build_zip_trailer(&entries, cd_offset, cd_size, any_zip64)?;
        let stage = entries.first().map_or_else(
            || EmitStage::Trailer { pos: 0 },
            |first| EmitStage::EntryLfh {
                idx: 0,
                buf: first.build_lfh_bytes(),
                pos: 0,
            },
        );

        Ok((
            Self {
                entries,
                source_zip,
                source_copy_reader: None,
                trailer,
                stage,
                modified_expected_bytes: None,
            },
            total_zip_bytes,
            any_zip64,
        ))
    }

    const fn modified_expected_bytes(&self) -> Option<u64> {
        self.modified_expected_bytes
    }

    fn advance_to_entry_payload(&mut self, idx: usize) -> io::Result<()> {
        let Some(entry) = self.entries.get(idx) else {
            self.stage = EmitStage::Trailer { pos: 0 };
            return Ok(());
        };
        match &entry.payload {
            EmitPayload::Memory(_) => {
                self.stage = EmitStage::EntryMem { idx, pos: 0 };
            }
            EmitPayload::DiskFile(path) => {
                let file = open_disk_entry_read_deny_write(path)?;
                self.stage = EmitStage::EntryDisk {
                    idx,
                    file,
                    remaining: entry.compressed_size,
                    hasher: crc32fast::Hasher::new(),
                    expected_crc32: entry.crc32,
                    expected_size: entry.uncompressed_size,
                };
            }
            EmitPayload::CopyFromSource { source_entry_index } => {
                let src_idx = *source_entry_index;
                let Some(src_zip) = self.source_zip.as_deref_mut() else {
                    return Err(io::Error::other("missing source archive for copy"));
                };
                let (data_start, comp_size) = src_zip
                    .locate_entry_data_range(src_idx)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                if self.source_copy_reader.is_none() {
                    let cloned = src_zip
                        .reader_ref()
                        .try_clone()
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    self.source_copy_reader = Some(cloned);
                }
                self.stage = EmitStage::EntrySourceCopy {
                    idx,
                    next_abs_offset: data_start,
                    remaining: comp_size,
                };
            }
        }
        Ok(())
    }

    fn advance_to_next_entry(&mut self, finished_idx: usize) {
        let next_idx = finished_idx + 1;
        if let Some(next_entry) = self.entries.get(next_idx) {
            self.stage = EmitStage::EntryLfh {
                idx: next_idx,
                buf: next_entry.build_lfh_bytes(),
                pos: 0,
            };
        } else {
            self.stage = EmitStage::Trailer { pos: 0 };
        }
    }
}

fn copy_slice_chunk(src_buf: &[u8], pos: &mut usize, out: &mut [u8]) -> Option<usize> {
    if *pos >= src_buf.len() {
        return None;
    }
    let take = (src_buf.len() - *pos).min(out.len());
    let (src, dst) = (src_buf.get(*pos..*pos + take)?, out.get_mut(..take)?);
    dst.copy_from_slice(src);
    *pos += take;
    Some(take)
}

fn open_disk_entry_read_deny_write(path: &Path) -> io::Result<File> {
    crate::io_util::open_regular_file_no_follow_with_share(path, true)
        .map(|(file, _)| file)
        .map_err(|err| match err {
            CryptoError::Io(io_err) => io_err,
            other => io::Error::new(io::ErrorKind::InvalidInput, other.to_string()),
        })
}

fn read_disk_entry_chunk(
    file: &mut File,
    remaining: &mut u64,
    hasher: &mut crc32fast::Hasher,
    expected_crc32: u32,
    expected_size: u64,
    out: &mut [u8],
) -> io::Result<Option<usize>> {
    if *remaining == 0 {
        let mut extra = [0u8; 1];
        if file.read(&mut extra)? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "source file grew past expected {expected_size} bytes during ZIP vault encryption"
                ),
            ));
        }
        let actual_crc = hasher.clone().finalize();
        if actual_crc != expected_crc32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "source file modified during ZIP vault encryption (CRC-32 mismatch: expected {expected_crc32:#010x}, actual {actual_crc:#010x})"
                ),
            ));
        }
        return Ok(None);
    }
    let cap = usize::try_from((*remaining).min(out.len() as u64)).unwrap_or(0);
    let Some(dst) = out.get_mut(..cap) else {
        return Ok(Some(0));
    };
    let n = file.read(dst)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "source file shrank during ZIP vault encryption",
        ));
    }
    if let Some(read_slice) = dst.get(..n) {
        hasher.update(read_slice);
    }
    *remaining -= n as u64;
    Ok(Some(n))
}

fn read_source_copy_chunk(
    source_reader: Option<&mut SecureSeekSource>,
    next_abs_offset: &mut u64,
    remaining: &mut u64,
    out: &mut [u8],
) -> io::Result<Option<usize>> {
    use std::io::Seek;

    if *remaining == 0 {
        return Ok(None);
    }
    let cap = usize::try_from((*remaining).min(out.len() as u64)).unwrap_or(0);
    let Some(dst) = out.get_mut(..cap) else {
        return Ok(Some(0));
    };
    let Some(reader) = source_reader else {
        return Err(io::Error::other("missing source archive reader"));
    };
    reader.seek(io::SeekFrom::Start(*next_abs_offset))?;
    let got = reader.read(dst)?;
    if got == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated source archive during atomic update",
        ));
    }
    *next_abs_offset = next_abs_offset.saturating_add(got as u64);
    *remaining -= got as u64;
    Ok(Some(got))
}

impl Read for ZipStreamReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            match &mut self.stage {
                EmitStage::EntryLfh { idx, buf, pos } => {
                    let cur_idx = *idx;
                    if let Some(take) = copy_slice_chunk(buf, pos, out) {
                        return Ok(take);
                    }
                    self.advance_to_entry_payload(cur_idx)?;
                }
                EmitStage::EntryMem { idx, pos } => {
                    let cur_idx = *idx;
                    if let Some(EmitPayload::Memory(b)) =
                        self.entries.get(cur_idx).map(|e| &e.payload)
                    {
                        if let Some(take) = copy_slice_chunk(b, pos, out) {
                            return Ok(take);
                        }
                    }
                    self.advance_to_next_entry(cur_idx);
                }
                EmitStage::EntryDisk {
                    idx,
                    file,
                    remaining,
                    hasher,
                    expected_crc32,
                    expected_size,
                } => {
                    let cur_idx = *idx;
                    let exp_size = *expected_size;
                    match read_disk_entry_chunk(
                        file,
                        remaining,
                        hasher,
                        *expected_crc32,
                        exp_size,
                        out,
                    ) {
                        Ok(Some(n)) => return Ok(n),
                        Ok(None) => self.advance_to_next_entry(cur_idx),
                        Err(err)
                            if matches!(
                                err.kind(),
                                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                            ) =>
                        {
                            self.modified_expected_bytes = Some(exp_size);
                            return Err(err);
                        }
                        Err(err) => return Err(err),
                    }
                }
                EmitStage::EntrySourceCopy {
                    idx,
                    next_abs_offset,
                    remaining,
                } => {
                    let cur_idx = *idx;
                    if let Some(got) = read_source_copy_chunk(
                        self.source_copy_reader.as_mut(),
                        next_abs_offset,
                        remaining,
                        out,
                    )? {
                        return Ok(got);
                    }
                    if let Some(entry) = self.entries.get(cur_idx) {
                        if entry.has_data_descriptor {
                            self.stage = EmitStage::EntryDataDescriptor {
                                idx: cur_idx,
                                buf: entry.build_data_descriptor_bytes(),
                                pos: 0,
                            };
                            continue;
                        }
                    }
                    self.advance_to_next_entry(cur_idx);
                }
                EmitStage::EntryDataDescriptor { idx, buf, pos } => {
                    let cur_idx = *idx;
                    if let Some(take) = copy_slice_chunk(buf, pos, out) {
                        return Ok(take);
                    }
                    self.advance_to_next_entry(cur_idx);
                }
                EmitStage::Trailer { pos } => {
                    if let Some(take) = copy_slice_chunk(&self.trailer, pos, out) {
                        return Ok(take);
                    }
                    self.stage = EmitStage::Done;
                }
                EmitStage::Done => return Ok(0),
            }
        }
    }
}

/// Packs selected files and/or directories directly into an authenticated `.zip.tfs2` vault via
/// [`AtomicTempFile`] with **`0` plaintext `.zip` temporary files ever written to SSD**.
///
/// Media/already-compressed files and files `> 16 MiB` are stored uncompressed (`Store (0)`)
/// using O(64 KiB) streaming RAM so they play directly via `SecureSubRangeReader` without full-RAM
/// decompression. Symlinks/reparse points and path collisions are strictly rejected.
///
/// # Errors
/// Returns [`ArchiveError`] on symlink rejection, destination collision, cancellation, or I/O failure.
pub fn pack_paths_to_zip_tfs2_atomic(
    sources: &[PathBuf],
    dest_tfs2_path: &Path,
    password_utf8: &[u8],
    compress: bool,
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<ZipVaultSummary, ArchiveError> {
    pack_paths_to_zip_tfs2_atomic_with_shred(
        sources,
        dest_tfs2_path,
        password_utf8,
        compress,
        overwrite,
        false,
        cancel,
    )
}

/// Packs selected files and/or directories into an authenticated `.zip.tfs2` vault with opt-in
/// post-verification original shredding (`DEC-005`).
///
/// When `delete_source_after_verify == true`, verifies the committed `.zip.tfs2` vault on disk
/// (full constant-time `TFS2` `HMAC-SHA256` + every packed entry exists with exact uncompressed
/// size) BEFORE shredding source files & safely removing empty source dirs.
///
/// # Errors
/// Returns [`ArchiveError`] on symlink rejection, destination collision, verification failure,
/// cancellation, or I/O failure (leaving all source files untouched on any failure).
pub fn pack_paths_to_zip_tfs2_atomic_with_shred(
    sources: &[PathBuf],
    dest_tfs2_path: &Path,
    password_utf8: &[u8],
    compress: bool,
    overwrite: bool,
    delete_source_after_verify: bool,
    cancel: Option<&AtomicBool>,
) -> Result<ZipVaultSummary, ArchiveError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    validate_dest_vault(dest_tfs2_path, overwrite)?;
    if sources.is_empty() {
        return Err(ArchiveError::CorruptedArchive {
            reason: String::from("no input files or folders selected"),
        });
    }

    let canon_dest =
        canonicalize_best_effort(dest_tfs2_path).map_err(|e| ArchiveError::Io(e.to_string()))?;
    let mut items: Vec<ZipPackItem> = Vec::new();
    let mut source_dirs: Vec<PathBuf> = Vec::new();
    let mut seen_files: BTreeSet<ZeroizedPathKey> = BTreeSet::new();
    let mut seen_dirs: BTreeSet<ZeroizedPathKey> = BTreeSet::new();
    let mut seen_root_dirs: BTreeSet<ZeroizedPathKey> = BTreeSet::new();

    for src in sources {
        check_cancel(cancel)?;
        validate_path_ancestors_no_symlinks(src)?;
        let meta = fs::symlink_metadata(src).map_err(|e| ArchiveError::Io(e.to_string()))?;
        if is_reparse_or_symlink(&meta) {
            return Err(ArchiveError::Crypto(CryptoError::SymlinkRejected {
                path: src.display().to_string(),
            }));
        }
        if meta.is_dir() && delete_source_after_verify {
            validate_dir_safe_to_shred_remove(src)?;
        }
        let canon_src = fs::canonicalize(src).map_err(|e| ArchiveError::Io(e.to_string()))?;
        check_path_overlap(&canon_src, &canon_dest)?;
        if meta.is_file() {
            let base = src.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
                ArchiveError::UnsafePath {
                    raw_path: src.display().to_string(),
                }
            })?;
            let (safe, is_dir) = sanitize_zip_entry_path(base)?;
            if is_dir {
                continue;
            }
            register_pack_file_key(&safe, &mut seen_files, &mut seen_dirs)?;
            items.push(ZipPackItem::DiskFile {
                archive_path: Zeroizing::new(safe),
                disk_path: src.clone(),
                compress,
            });
        } else if meta.is_dir() {
            source_dirs.push(src.clone());
            let root_name = src.file_name().and_then(|n| n.to_str()).unwrap_or("folder");
            let (safe_root, _) = sanitize_zip_entry_path(root_name)?;
            let root_key = ZeroizedPathKey::from_ntfs_path(safe_root.trim_end_matches('/'));
            // CRT9-L04: Enforce symmetric rejection of NTFS-colliding root directories
            // (including empty + non-empty pairs like `d1\foo` + `d2\FOO`) in BOTH input orders.
            if seen_files.contains(&root_key) || !seen_root_dirs.insert(root_key) {
                return Err(ArchiveError::Crypto(CryptoError::PathCollision {
                    path: safe_root,
                }));
            }
            collect_dir_items(
                src,
                root_name,
                compress,
                cancel,
                &mut seen_files,
                &mut seen_dirs,
                &mut items,
            )?;
        } else {
            return Err(ArchiveError::Crypto(CryptoError::NotARegularFile));
        }
    }

    if items.is_empty() {
        return Err(ArchiveError::CorruptedArchive {
            reason: String::from("no archiveable files or directories found"),
        });
    }

    let (mut summary, packed_disk_entries, packed_empty_dirs) =
        pack_items_to_zip_tfs2_atomic_inner(
            &items,
            dest_tfs2_path,
            password_utf8,
            overwrite,
            cancel,
        )?;

    if delete_source_after_verify {
        let (shredded, removed_dirs) = verify_zip_vault_and_shred_sources(
            dest_tfs2_path,
            password_utf8,
            summary.zip_plaintext_bytes,
            &packed_disk_entries,
            &packed_empty_dirs,
            &source_dirs,
            cancel,
        )?;
        summary.shredded_sources = shredded;
        summary.removed_source_dirs = removed_dirs;
    }

    Ok(summary)
}

fn register_pack_dir_ancestors(
    dir_folded: &str,
    seen_files: &BTreeSet<ZeroizedPathKey>,
    seen_dirs: &mut BTreeSet<ZeroizedPathKey>,
    orig_path: &str,
) -> Result<(), ArchiveError> {
    let mut cur = Zeroizing::new(String::with_capacity(dir_folded.len()));
    for seg in dir_folded.split('/') {
        if seg.is_empty() {
            continue;
        }
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(seg);
        let probe = ZeroizedPathKey::from_pre_folded(Zeroizing::new(cur.as_str().to_owned()));
        if seen_files.contains(&probe) {
            return Err(ArchiveError::Crypto(CryptoError::PathCollision {
                path: orig_path.to_owned(),
            }));
        }
        seen_dirs.insert(probe);
    }
    Ok(())
}

fn register_pack_file_key(
    safe_path: &str,
    seen_files: &mut BTreeSet<ZeroizedPathKey>,
    seen_dirs: &mut BTreeSet<ZeroizedPathKey>,
) -> Result<(), ArchiveError> {
    let folded_key = ZeroizedPathKey::from_ntfs_path(safe_path);
    if seen_files.contains(&folded_key) || seen_dirs.contains(&folded_key) {
        return Err(ArchiveError::Crypto(CryptoError::PathCollision {
            path: safe_path.to_owned(),
        }));
    }
    if let Some((parent, _)) = folded_key.as_str().rsplit_once('/') {
        register_pack_dir_ancestors(parent, seen_files, seen_dirs, safe_path)?;
    }
    seen_files.insert(folded_key);
    Ok(())
}

fn validate_planned_entries_no_ntfs_collisions(
    planned: &[PlannedZipEntry],
) -> Result<(), ArchiveError> {
    let mut seen_files: BTreeSet<ZeroizedPathKey> = BTreeSet::new();
    let mut seen_dirs: BTreeSet<ZeroizedPathKey> = BTreeSet::new();
    let mut seen_explicit_dirs: BTreeSet<ZeroizedPathKey> = BTreeSet::new();
    for entry in planned {
        let name_lossy =
            Zeroizing::new(String::from_utf8_lossy(entry.name.as_slice()).into_owned());
        let is_dir = name_lossy.ends_with('/');
        let trimmed = name_lossy.trim_end_matches('/');
        if is_dir {
            let dir_key = ZeroizedPathKey::from_ntfs_path(trimmed);
            // CRT9-L04: Reject duplicate explicit `EmptyDir` collisions (e.g. `AΣ/` + `Aσ/`)
            // while preserving valid parent `EmptyDir` + child `File` updates.
            if seen_files.contains(&dir_key) || seen_explicit_dirs.contains(&dir_key) {
                return Err(ArchiveError::Crypto(CryptoError::PathCollision {
                    path: name_lossy.as_str().to_owned(),
                }));
            }
            register_pack_dir_ancestors(
                dir_key.as_str(),
                &seen_files,
                &mut seen_dirs,
                name_lossy.as_str(),
            )?;
            seen_explicit_dirs.insert(dir_key);
        } else {
            register_pack_file_key(trimmed, &mut seen_files, &mut seen_dirs)?;
        }
    }
    Ok(())
}

fn collect_dir_items(
    dir: &Path,
    rel_prefix: &str,
    compress: bool,
    cancel: Option<&AtomicBool>,
    seen_files: &mut BTreeSet<ZeroizedPathKey>,
    seen_dirs: &mut BTreeSet<ZeroizedPathKey>,
    out: &mut Vec<ZipPackItem>,
) -> Result<(), ArchiveError> {
    check_cancel(cancel)?;
    // CRT-23: Enumerate directory via `read_dir_zeroizing` (zero unzeroized `FindFirstFile`
    // buffers; symlink/junction detection read directly from kernel `FileFullDirectoryInfo`).
    let mut entries: Vec<(PathBuf, Zeroizing<String>, bool, bool, bool)> = Vec::new();
    read_dir_zeroizing(dir, |entry| {
        entries.push((
            entry.join_path(dir),
            entry.file_name_zeroizing(),
            entry.is_reparse_point,
            entry.is_dir,
            entry.is_file,
        ));
        true
    })
    .map_err(|e| ArchiveError::Io(e.to_string()))?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    if entries.is_empty() {
        // Losslessly archive empty directories as standard 0-byte PKZIP directory entries (`KB-09-03`).
        let raw_dir = format!("{}/", rel_prefix.trim_end_matches('/'));
        let (safe_dir, is_dir) = sanitize_zip_entry_path(&raw_dir)?;
        if !is_dir {
            return Err(ArchiveError::UnsafePath { raw_path: raw_dir });
        }
        let folded_key = ZeroizedPathKey::from_ntfs_path(safe_dir.trim_end_matches('/'));
        if seen_files.contains(&folded_key) || seen_dirs.contains(&folded_key) {
            return Err(ArchiveError::Crypto(CryptoError::PathCollision {
                path: safe_dir,
            }));
        }
        register_pack_dir_ancestors(folded_key.as_str(), seen_files, seen_dirs, &safe_dir)?;
        let modified_unix_secs = fs::symlink_metadata(dir)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .and_then(|d| i64::try_from(d.as_secs()).ok());
        out.push(ZipPackItem::EmptyDir {
            archive_path: Zeroizing::new(safe_dir),
            modified_unix_secs,
        });
        return Ok(());
    }

    for (path, name_z, is_reparse, is_dir_entry, is_file_entry) in entries {
        check_cancel(cancel)?;
        let meta = fs::symlink_metadata(&path).map_err(|e| ArchiveError::Io(e.to_string()))?;
        if is_reparse || is_reparse_or_symlink(&meta) {
            return Err(ArchiveError::Crypto(CryptoError::SymlinkRejected {
                path: path.display().to_string(),
            }));
        }
        let joined = Zeroizing::new(if rel_prefix.is_empty() {
            name_z.as_str().to_owned()
        } else {
            format!("{rel_prefix}/{}", name_z.as_str())
        });
        if is_dir_entry && meta.is_dir() {
            collect_dir_items(&path, &joined, compress, cancel, seen_files, seen_dirs, out)?;
        } else if is_file_entry && meta.is_file() {
            let (safe, is_dir) = sanitize_zip_entry_path(&joined)?;
            if is_dir {
                continue;
            }
            register_pack_file_key(&safe, seen_files, seen_dirs)?;
            out.push(ZipPackItem::DiskFile {
                archive_path: Zeroizing::new(safe),
                disk_path: path,
                compress,
            });
        } else {
            return Err(ArchiveError::Crypto(CryptoError::NotARegularFile));
        }
    }
    Ok(())
}

/// Streams packed ZIP entries directly through `TFS2` encryption into any `Write` sink
/// (enabling deterministic `ENOSPC` / rollback verification on `.zip.tfs2` vaults).
///
/// # Errors
/// Returns [`ArchiveError`] on empty input, invalid paths, cancellation, or encryption/I/O error.
pub fn pack_items_to_zip_tfs2_writer<W: Write>(
    items: &[ZipPackItem],
    sink: W,
    password_utf8: &[u8],
    cancel: Option<&AtomicBool>,
) -> Result<ZipVaultSummary, ArchiveError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    if items.is_empty() {
        return Err(ArchiveError::CorruptedArchive {
            reason: String::from("no archiveable files or directories found"),
        });
    }
    let mut planned: Vec<PlannedZipEntry> = Vec::with_capacity(items.len());
    let mut ram_budget_remaining = MAX_PACK_IN_MEMORY_BYTES;
    for item in items {
        check_cancel(cancel)?;
        planned.push(plan_pack_item(item, &mut ram_budget_remaining, cancel)?);
    }
    validate_planned_entries_no_ntfs_collisions(&planned)?;
    let entry_count = planned.len();
    let (mut stream_reader, total_zip_bytes, is_zip64) = ZipStreamReader::new(planned, None)?;
    let encrypted_tfs2_bytes = expected_tfs2_total_len(total_zip_bytes)?;
    let salt = generate_salt()?;
    let mut writer = ZeroizingBufWriter::with_capacity(256 * 1024, sink);
    encrypt_tfs2_stream_with_salt(
        &mut stream_reader,
        &mut writer,
        password_utf8,
        &salt,
        total_zip_bytes,
        cancel,
        |_, _| {},
    )?;
    writer
        .flush()
        .map_err(|e| ArchiveError::Io(e.to_string()))?;
    let _ = writer
        .into_inner()
        .map_err(|e| ArchiveError::Io(e.to_string()))?;
    Ok(ZipVaultSummary {
        entry_count,
        zip_plaintext_bytes: total_zip_bytes,
        encrypted_tfs2_bytes,
        is_zip64,
        shredded_sources: 0,
        removed_source_dirs: 0,
    })
}

/// Packs explicit RAM and/or disk items directly into an authenticated `.zip.tfs2` file via
/// [`AtomicTempFile`] (`0` temp `.zip` on SSD).
///
/// # Errors
/// Returns [`ArchiveError`] on empty input, invalid paths, I/O errors, cancellation, or encryption errors.
pub fn pack_items_to_zip_tfs2_atomic(
    items: &[ZipPackItem],
    dest_tfs2_path: &Path,
    password_utf8: &[u8],
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<ZipVaultSummary, ArchiveError> {
    let (summary, _entries, _dirs) = pack_items_to_zip_tfs2_atomic_inner(
        items,
        dest_tfs2_path,
        password_utf8,
        overwrite,
        cancel,
    )?;
    Ok(summary)
}

struct PackedDiskSource {
    archive_path_key: ZeroizedPathKey,
    disk_path: PathBuf,
    expected_uncompressed_size: u64,
    expected_crc32: u32,
}

fn record_packed_item_for_verify(
    item: &ZipPackItem,
    planned_entry: &PlannedZipEntry,
    packed_disk: &mut Vec<PackedDiskSource>,
    packed_empty_dirs: &mut Vec<ZeroizedPathKey>,
) {
    match item {
        ZipPackItem::DiskFile { disk_path, .. } => {
            let name_lossy =
                Zeroizing::new(String::from_utf8_lossy(planned_entry.name.as_slice()).into_owned());
            let entry_key =
                ZeroizedPathKey::from_ntfs_path(name_lossy.as_str().trim_end_matches('/'));
            packed_disk.push(PackedDiskSource {
                archive_path_key: entry_key,
                disk_path: disk_path.clone(),
                expected_uncompressed_size: planned_entry.uncompressed_size,
                expected_crc32: planned_entry.crc32,
            });
        }
        ZipPackItem::EmptyDir { .. } => {
            let name_lossy =
                Zeroizing::new(String::from_utf8_lossy(planned_entry.name.as_slice()).into_owned());
            let dir_key =
                ZeroizedPathKey::from_ntfs_path(name_lossy.as_str().trim_end_matches('/'));
            packed_empty_dirs.push(dir_key);
        }
        ZipPackItem::Memory { .. } => {}
    }
}

fn pack_items_to_zip_tfs2_atomic_inner(
    items: &[ZipPackItem],
    dest_tfs2_path: &Path,
    password_utf8: &[u8],
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<(ZipVaultSummary, Vec<PackedDiskSource>, Vec<ZeroizedPathKey>), ArchiveError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    validate_dest_vault(dest_tfs2_path, overwrite)?;
    if items.is_empty() {
        return Err(ArchiveError::CorruptedArchive {
            reason: String::from("no archiveable files or directories found"),
        });
    }
    let canon_dest =
        canonicalize_best_effort(dest_tfs2_path).map_err(|e| ArchiveError::Io(e.to_string()))?;

    let mut planned: Vec<PlannedZipEntry> = Vec::with_capacity(items.len());
    let mut packed_disk: Vec<PackedDiskSource> = Vec::new();
    let mut packed_empty_dirs: Vec<ZeroizedPathKey> = Vec::new();
    let mut ram_budget_remaining = MAX_PACK_IN_MEMORY_BYTES;
    for item in items {
        check_cancel(cancel)?;
        if let ZipPackItem::DiskFile { disk_path, .. } = item {
            validate_path_ancestors_no_symlinks(disk_path)?;
            let canon_src =
                fs::canonicalize(disk_path).map_err(|e| ArchiveError::Io(e.to_string()))?;
            check_path_overlap(&canon_src, &canon_dest)?;
            crate::vault_ops::reject_same_existing_file_identity(disk_path, dest_tfs2_path)?;
        }
        let planned_entry = plan_pack_item(item, &mut ram_budget_remaining, cancel)?;
        record_packed_item_for_verify(
            item,
            &planned_entry,
            &mut packed_disk,
            &mut packed_empty_dirs,
        );
        planned.push(planned_entry);
    }

    validate_planned_entries_no_ntfs_collisions(&planned)?;
    let entry_count = planned.len();
    let (mut stream_reader, total_zip_bytes, is_zip64) = ZipStreamReader::new(planned, None)?;
    let encrypted_tfs2_bytes = expected_tfs2_total_len(total_zip_bytes)?;
    let salt = generate_salt()?;

    let mut temp = AtomicTempFile::create_for_destination(dest_tfs2_path)
        .map_err(|e| ArchiveError::Io(e.to_string()))?;
    {
        let file = temp
            .file_mut()
            .map_err(|e| ArchiveError::Io(e.to_string()))?;
        let mut writer = ZeroizingBufWriter::with_capacity(256 * 1024, file);
        if let Err(err) = encrypt_tfs2_stream_with_salt(
            &mut stream_reader,
            &mut writer,
            password_utf8,
            &salt,
            total_zip_bytes,
            cancel,
            |_, _| {},
        ) {
            if let Some(expected_bytes) = stream_reader.modified_expected_bytes() {
                return Err(ArchiveError::Crypto(CryptoError::InputFileModified {
                    expected_bytes,
                }));
            }
            return Err(ArchiveError::Crypto(err));
        }
        writer
            .flush()
            .map_err(|e| ArchiveError::Io(e.to_string()))?;
        let _ = writer
            .into_inner()
            .map_err(|e| ArchiveError::Io(e.to_string()))?;
    }
    drop(stream_reader);
    check_cancel(cancel)?;
    temp.commit(dest_tfs2_path, overwrite)
        .map_err(|e| ArchiveError::Io(e.to_string()))?;

    Ok((
        ZipVaultSummary {
            entry_count,
            zip_plaintext_bytes: total_zip_bytes,
            encrypted_tfs2_bytes,
            is_zip64,
            shredded_sources: 0,
            removed_source_dirs: 0,
        },
        packed_disk,
        packed_empty_dirs,
    ))
}

/// Atomically updates an existing authenticated `TFS2` `.zip` vault via [`AtomicTempFile`].
///
/// Verifies `TFS2` `HMAC-SHA256` first, enforces `max_rewrite_bytes` (honest size-bound guard),
/// preserves untouched entries verbatim, closes the source Windows handle BEFORE atomic replace,
/// and writes `0` plaintext bytes to SSD.
///
/// # Errors
/// Returns [`ArchiveError::ArchiveTooLargeForRewrite`], [`ArchiveError::WrongPassword`],
/// [`ArchiveError::Crypto`], or I/O errors.
pub fn update_tfs2_zip_atomic(
    vault_tfs2_path: &Path,
    password_utf8: &[u8],
    mutations: &[ZipVaultMutation],
    max_rewrite_bytes: u64,
    cancel: Option<&AtomicBool>,
) -> Result<ZipVaultSummary, ArchiveError> {
    update_tfs2_zip_atomic_with_shred(
        vault_tfs2_path,
        password_utf8,
        mutations,
        max_rewrite_bytes,
        false,
        cancel,
    )
}

/// Atomically updates an existing authenticated `TFS2` `.zip` vault with opt-in post-verification
/// original shredding (`DEC-005`).
///
/// When `delete_source_after_verify == true`, verifies the committed `.zip.tfs2` vault on disk
/// (full constant-time `TFS2` `HMAC-SHA256` + every newly added disk entry exists with exact
/// uncompressed size) BEFORE shredding the added source disk files.
///
/// # Errors
/// Returns [`ArchiveError::ArchiveTooLargeForRewrite`], [`ArchiveError::WrongPassword`],
/// [`ArchiveError::Crypto`], or I/O errors (leaving all source files untouched on any failure).
pub fn update_tfs2_zip_atomic_with_shred(
    vault_tfs2_path: &Path,
    password_utf8: &[u8],
    mutations: &[ZipVaultMutation],
    max_rewrite_bytes: u64,
    delete_source_after_verify: bool,
    cancel: Option<&AtomicBool>,
) -> Result<ZipVaultSummary, ArchiveError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    validate_path_ancestors_no_symlinks(vault_tfs2_path)?;
    let canon_vault =
        canonicalize_best_effort(vault_tfs2_path).map_err(|e| ArchiveError::Io(e.to_string()))?;
    for m in mutations {
        if let ZipVaultMutation::AddDiskFile { disk_path, .. } = m {
            validate_path_ancestors_no_symlinks(disk_path)?;
            let canon_src =
                fs::canonicalize(disk_path).map_err(|e| ArchiveError::Io(e.to_string()))?;
            check_path_overlap(&canon_src, &canon_vault)?;
            crate::vault_ops::reject_same_existing_file_identity(disk_path, vault_tfs2_path)?;
        }
    }

    let ra = SecureRandomAccessReader::open(vault_tfs2_path, password_utf8, cancel)?;
    if ra.format() != FileFormat::Tfs2 || !ra.is_authenticated() {
        return Err(ArchiveError::UnsupportedMethod {
            reason: String::from(ATOMIC_ZIP_UPDATE_TFS2_ONLY_REASON),
        });
    }
    if ra.original_size() > max_rewrite_bytes {
        return Err(ArchiveError::ArchiveTooLargeForRewrite {
            size: ra.original_size(),
            limit: max_rewrite_bytes,
        });
    }

    let mut source_zip = StreamingZipArchive::open(
        SecureSeekSource::from_random_access(ra),
        StreamingZipLimits::default(),
    )?;

    let plan = collect_vault_mutations(mutations, cancel)?;
    let added_disk_sources = plan.added_disk_sources;
    let mut planned = plan_preserved_entries(
        &source_zip,
        &plan.deleted_exact,
        &plan.deleted_prefixes,
        &plan.replaced_keys,
    );
    planned.extend(plan.appended);
    validate_planned_entries_no_ntfs_collisions(&planned)?;

    let entry_count = planned.len();
    let mut temp = AtomicTempFile::create_for_destination(vault_tfs2_path)
        .map_err(|e| ArchiveError::Io(e.to_string()))?;

    let (total_zip_bytes, is_zip64, encrypted_tfs2_bytes) = write_updated_vault_tfs2(
        planned,
        &mut source_zip,
        &mut temp,
        password_utf8,
        max_rewrite_bytes,
        cancel,
    )?;

    // CRITICAL on Windows: drop `source_zip` (closing the OS File handle to `vault_tfs2_path`)
    // strictly BEFORE `MoveFileExW` atomic replacement!
    drop(source_zip);
    check_cancel(cancel)?;
    temp.commit(vault_tfs2_path, true)
        .map_err(|e| ArchiveError::Io(e.to_string()))?;

    let shredded_sources = if delete_source_after_verify && !added_disk_sources.is_empty() {
        let (shredded, _dirs) = verify_zip_vault_and_shred_sources(
            vault_tfs2_path,
            password_utf8,
            total_zip_bytes,
            &added_disk_sources,
            &[],
            &[],
            cancel,
        )?;
        shredded
    } else {
        0u64
    };

    Ok(ZipVaultSummary {
        entry_count,
        zip_plaintext_bytes: total_zip_bytes,
        encrypted_tfs2_bytes,
        is_zip64,
        shredded_sources,
        removed_source_dirs: 0,
    })
}

fn verify_zip_vault_and_shred_sources(
    vault_tfs2_path: &Path,
    password_utf8: &[u8],
    expected_zip_plaintext_bytes: u64,
    packed_disk_sources: &[PackedDiskSource],
    packed_empty_dirs: &[ZeroizedPathKey],
    source_dirs: &[PathBuf],
    cancel: Option<&AtomicBool>,
) -> Result<(u64, u64), ArchiveError> {
    check_cancel(cancel)?;
    for src in packed_disk_sources {
        ensure_distinct_source_and_dest(&src.disk_path, vault_tfs2_path)?;
    }

    // 1. Full constant-time streaming TFS2 HMAC-SHA256 verification on committed disk file.
    let verified = verify_file(vault_tfs2_path, password_utf8, cancel)?;
    if verified.format != FileFormat::Tfs2
        || !verified.mac_verified
        || verified.original_size != expected_zip_plaintext_bytes
    {
        return Err(ArchiveError::Crypto(CryptoError::AuthenticationFailed));
    }

    // 2. Re-open committed ZIP central directory and verify every newly packed file entry AND
    //    every packed empty-directory entry exists with exact expected metadata AND actual
    //    streamed payload CRC-32 (`KB-09-03`, `EXT-03`, bounded 64 KiB `Zeroizing` RAM).
    let ra = SecureRandomAccessReader::open(vault_tfs2_path, password_utf8, cancel)?;
    let mut zip = StreamingZipArchive::open(
        SecureSeekSource::from_random_access(ra),
        StreamingZipLimits::default(),
    )?;
    for expected in packed_disk_sources {
        check_cancel(cancel)?;
        let entry_idx = zip.entries().iter().position(|entry| {
            !entry.is_dir
                && ZeroizedPathKey::from_ntfs_path(entry.name.as_str().trim_end_matches('/'))
                    == expected.archive_path_key
                && entry.uncompressed_size == expected.expected_uncompressed_size
                && entry.crc32 == expected.expected_crc32
        });
        let Some(entry_idx) = entry_idx else {
            drop(zip);
            return Err(ArchiveError::CorruptedArchive {
                reason: String::from(
                    "committed ZIP vault verification failed: missing or metadata-mismatched entry",
                ),
            });
        };
        let mut sink = CancellableVerifySink {
            cancel,
            cancelled: false,
        };
        if let Err(err) = zip.stream_entry_to_writer_cancellable(entry_idx, None, &mut sink, cancel)
        {
            drop(zip);
            if sink.cancelled || matches!(err, ZipError::Cancelled) || check_cancel(cancel).is_err()
            {
                return Err(ArchiveError::Crypto(CryptoError::Cancelled));
            }
            return Err(ArchiveError::Zip(err));
        }
    }
    for expected_dir in packed_empty_dirs {
        check_cancel(cancel)?;
        let found_dir = zip.entries().iter().any(|entry| {
            entry.is_dir
                && ZeroizedPathKey::from_ntfs_path(entry.name.as_str().trim_end_matches('/'))
                    == *expected_dir
                && entry.uncompressed_size == 0
        });
        if !found_dir {
            drop(zip);
            return Err(ArchiveError::CorruptedArchive {
                reason: String::from(
                    "committed ZIP vault verification failed: missing empty directory entry",
                ),
            });
        }
    }
    drop(zip);

    // 3. Re-check cancellation, then deduplicate & shred verified source files (safely handling
    //    overlapping inputs, duplicate `AddDiskFile` paths, and NTFS hardlink siblings) and clean
    //    deduplicated empty source directories deepest-first (`KB-09-03`).
    check_cancel(cancel)?;
    let disk_paths: Vec<PathBuf> = packed_disk_sources
        .iter()
        .map(|s| s.disk_path.clone())
        .collect();
    let shredded = if disk_paths.is_empty() {
        0u64
    } else {
        shred_source_paths_dedup_safe(&disk_paths, cancel)?
    };

    let removed_dirs = remove_dedup_empty_source_dirs_deepest_first(source_dirs, cancel)?;
    Ok((shredded, removed_dirs))
}

fn remove_dedup_empty_source_dirs_deepest_first(
    source_dirs: &[PathBuf],
    cancel: Option<&AtomicBool>,
) -> Result<u64, ArchiveError> {
    let mut seen_keys: HashSet<String> = HashSet::with_capacity(source_dirs.len());
    let mut dedup_dirs: Vec<(usize, PathBuf)> = Vec::with_capacity(source_dirs.len());
    for dir in source_dirs {
        check_cancel(cancel)?;
        let meta = fs::symlink_metadata(dir).map_err(|e| ArchiveError::Io(e.to_string()))?;
        if is_reparse_or_symlink(&meta) {
            return Err(ArchiveError::Crypto(CryptoError::SymlinkRejected {
                path: dir.display().to_string(),
            }));
        }
        if !meta.is_dir() {
            continue;
        }
        let canon = fs::canonicalize(dir).map_err(|e| ArchiveError::Io(e.to_string()))?;
        let key = path_comparison_key(&canon);
        if seen_keys.insert(key) {
            let depth = canon.components().count();
            dedup_dirs.push((depth, dir.clone()));
        }
    }

    // Remove deepest nested directories BEFORE their ancestors so overlapping inputs like
    // `[parent, parent/sub]` never collide with `NotFound` mid-cleanup (`KB-09-03`).
    dedup_dirs.sort_by(|(da, pa), (db, pb)| db.cmp(da).then_with(|| pa.cmp(pb)));

    let mut removed_dirs = 0u64;
    for (_, dir) in dedup_dirs {
        check_cancel(cancel)?;
        match remove_empty_source_tree_safe(&dir) {
            Ok(n) => removed_dirs = removed_dirs.saturating_add(n),
            Err(CryptoError::Io(ref io_err)) if io_err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(ArchiveError::Crypto(err)),
        }
    }
    Ok(removed_dirs)
}

struct VaultMutationPlan {
    deleted_exact: BTreeSet<ZeroizedPathKey>,
    deleted_prefixes: Vec<ZeroizedPathKey>,
    replaced_keys: BTreeSet<ZeroizedPathKey>,
    appended: Vec<PlannedZipEntry>,
    added_disk_sources: Vec<PackedDiskSource>,
}

fn collect_vault_mutations(
    mutations: &[ZipVaultMutation],
    cancel: Option<&AtomicBool>,
) -> Result<VaultMutationPlan, ArchiveError> {
    let mut deleted_exact: BTreeSet<ZeroizedPathKey> = BTreeSet::new();
    let mut deleted_prefixes: Vec<ZeroizedPathKey> = Vec::new();
    let mut replaced_keys: BTreeSet<ZeroizedPathKey> = BTreeSet::new();
    let mut appended: Vec<(ZeroizedPathKey, PlannedZipEntry, Option<PackedDiskSource>)> =
        Vec::new();
    let mut ram_budget_remaining = MAX_PACK_IN_MEMORY_BYTES;

    for m in mutations {
        check_cancel(cancel)?;
        match m {
            ZipVaultMutation::DeleteEntry { path } => {
                let norm = Zeroizing::new(normalize_rel_path(path));
                let norm_key = ZeroizedPathKey::from_ntfs_path(norm.as_str());
                let prefix_key = norm_key.with_trailing_slash();
                if !path.ends_with('/') {
                    deleted_exact.insert(norm_key.clone());
                }
                deleted_prefixes.push(prefix_key.clone());
                appended.retain(|(k, _, _)| {
                    !((!path.ends_with('/') && *k == norm_key) || k.starts_with_key(&prefix_key))
                });
            }
            ZipVaultMutation::PutBytes {
                path,
                data,
                compress,
            } => {
                let (safe, is_dir) = sanitize_zip_entry_path(path)?;
                if is_dir {
                    return Err(ArchiveError::UnsafePath {
                        raw_path: path.as_str().to_owned(),
                    });
                }
                let key = ZeroizedPathKey::from_ntfs_path(&safe);
                replaced_keys.insert(key.clone());
                let now_secs = current_unix_secs();
                let item = ZipPackItem::Memory {
                    archive_path: Zeroizing::new(safe),
                    data: Zeroizing::new(data.to_vec()),
                    modified_unix_secs: Some(now_secs),
                    compress: *compress,
                };
                let planned_entry = plan_pack_item(&item, &mut ram_budget_remaining, cancel)?;
                appended.retain(|(k, _, _)| *k != key);
                appended.push((key, planned_entry, None));
            }
            ZipVaultMutation::AddDiskFile {
                archive_path,
                disk_path,
                compress,
            } => {
                let (safe, is_dir) = sanitize_zip_entry_path(archive_path)?;
                if is_dir {
                    return Err(ArchiveError::UnsafePath {
                        raw_path: archive_path.as_str().to_owned(),
                    });
                }
                let key = ZeroizedPathKey::from_ntfs_path(&safe);
                replaced_keys.insert(key.clone());
                let item = ZipPackItem::DiskFile {
                    archive_path: Zeroizing::new(safe),
                    disk_path: disk_path.clone(),
                    compress: *compress,
                };
                let planned_entry = plan_pack_item(&item, &mut ram_budget_remaining, cancel)?;
                let disk_src = PackedDiskSource {
                    archive_path_key: key.clone(),
                    disk_path: disk_path.clone(),
                    expected_uncompressed_size: planned_entry.uncompressed_size,
                    expected_crc32: planned_entry.crc32,
                };
                appended.retain(|(k, _, _)| *k != key);
                appended.push((key, planned_entry, Some(disk_src)));
            }
        }
    }

    let mut entries = Vec::with_capacity(appended.len());
    let mut added_disk_sources = Vec::new();
    for (_, entry, disk_src) in appended {
        entries.push(entry);
        if let Some(src) = disk_src {
            added_disk_sources.push(src);
        }
    }

    Ok(VaultMutationPlan {
        deleted_exact,
        deleted_prefixes,
        replaced_keys,
        appended: entries,
        added_disk_sources,
    })
}

fn plan_preserved_entries(
    source_zip: &StreamingZipArchive<SecureSeekSource>,
    deleted_exact: &BTreeSet<ZeroizedPathKey>,
    deleted_prefixes: &[ZeroizedPathKey],
    replaced_keys: &BTreeSet<ZeroizedPathKey>,
) -> Vec<PlannedZipEntry> {
    let mut planned: Vec<PlannedZipEntry> = Vec::new();
    for (idx, entry) in source_zip.entries().iter().enumerate() {
        let norm = entry.name.as_str().trim_end_matches('/');
        let key = ZeroizedPathKey::from_ntfs_path(norm);
        if entry.is_dir {
            let dir_slash = key.with_trailing_slash();
            let is_deleted = deleted_exact.contains(&key)
                || deleted_prefixes
                    .iter()
                    .any(|pfx| dir_slash == *pfx || dir_slash.starts_with_key(pfx));
            if is_deleted {
                continue;
            }
            let mut dir_name = Zeroizing::new(String::with_capacity(norm.len().saturating_add(1)));
            dir_name.push_str(norm);
            dir_name.push('/');
            planned.push(PlannedZipEntry {
                name: Zeroizing::new(dir_name.as_bytes().to_vec()),
                flags: 0x0800,
                raw_method: ZIP_METHOD_STORED,
                dos_time: entry.dos_time,
                dos_date: entry.dos_date,
                crc32: 0,
                compressed_size: 0,
                uncompressed_size: 0,
                extra_non_z64: Vec::new(),
                local_header_offset: 0,
                needs_lfh_z64: false,
                needs_cd_z64: false,
                has_data_descriptor: false,
                payload: EmitPayload::Memory(Zeroizing::new(Vec::new())),
            });
            continue;
        }
        let is_deleted = deleted_exact.contains(&key)
            || deleted_prefixes.iter().any(|pfx| key.starts_with_key(pfx));
        if is_deleted || replaced_keys.contains(&key) {
            continue;
        }
        let extra_non_z64 = reconstruct_non_z64_extra(entry.encryption, entry.compression_method);
        // For preserved legacy `ZipCrypto` entries with bit 3 (0x0008) set, the 12-byte encrypted
        // header's check byte encodes `hi(dos_time)` rather than `hi(crc32)`; stripping bit 3
        // while copying ciphertext verbatim would permanently corrupt the entry (`EXT-03`).
        // Preserve bit 3 and emit a standard trailing `PK\x07\x08` Data Descriptor instead.
        let preserve_zipcrypto_dd =
            entry.encryption == ZipEncryptionKind::LegacyZipCrypto && (entry.flags & 0x0008) != 0;
        let normalized_flags = if preserve_zipcrypto_dd {
            entry.flags | 0x0800
        } else {
            (entry.flags & !0x0008) | 0x0800
        };
        planned.push(PlannedZipEntry {
            name: Zeroizing::new(entry.name.as_bytes().to_vec()),
            flags: normalized_flags,
            raw_method: entry.raw_compression_method,
            dos_time: entry.dos_time,
            dos_date: entry.dos_date,
            crc32: entry.crc32,
            compressed_size: entry.compressed_size,
            uncompressed_size: entry.uncompressed_size,
            extra_non_z64,
            local_header_offset: 0,
            needs_lfh_z64: false,
            needs_cd_z64: false,
            has_data_descriptor: preserve_zipcrypto_dd,
            payload: EmitPayload::CopyFromSource {
                source_entry_index: idx,
            },
        });
    }
    planned
}

fn write_updated_vault_tfs2(
    planned: Vec<PlannedZipEntry>,
    source_zip: &mut StreamingZipArchive<SecureSeekSource>,
    temp: &mut AtomicTempFile,
    password_utf8: &[u8],
    max_rewrite_bytes: u64,
    cancel: Option<&AtomicBool>,
) -> Result<(u64, bool, u64), ArchiveError> {
    let (mut stream_reader, total_zip_bytes, is_zip64) =
        ZipStreamReader::new(planned, Some(source_zip))?;
    if total_zip_bytes > max_rewrite_bytes.saturating_mul(2) {
        return Err(ArchiveError::ArchiveTooLargeForRewrite {
            size: total_zip_bytes,
            limit: max_rewrite_bytes,
        });
    }
    let encrypted_tfs2_bytes = expected_tfs2_total_len(total_zip_bytes)?;
    let salt = generate_salt()?;
    let file = temp
        .file_mut()
        .map_err(|e| ArchiveError::Io(e.to_string()))?;
    let mut writer = ZeroizingBufWriter::with_capacity(256 * 1024, file);
    if let Err(err) = encrypt_tfs2_stream_with_salt(
        &mut stream_reader,
        &mut writer,
        password_utf8,
        &salt,
        total_zip_bytes,
        cancel,
        |_, _| {},
    ) {
        if let Some(expected_bytes) = stream_reader.modified_expected_bytes() {
            return Err(ArchiveError::Crypto(CryptoError::InputFileModified {
                expected_bytes,
            }));
        }
        return Err(ArchiveError::Crypto(err));
    }
    writer
        .flush()
        .map_err(|e| ArchiveError::Io(e.to_string()))?;
    let _ = writer
        .into_inner()
        .map_err(|e| ArchiveError::Io(e.to_string()))?;
    Ok((total_zip_bytes, is_zip64, encrypted_tfs2_bytes))
}

fn plan_pack_item(
    item: &ZipPackItem,
    ram_budget_remaining: &mut u64,
    cancel: Option<&AtomicBool>,
) -> Result<PlannedZipEntry, ArchiveError> {
    match item {
        ZipPackItem::Memory {
            archive_path,
            data,
            modified_unix_secs,
            compress,
        } => {
            let entry = plan_memory_pack_item(archive_path, data, *modified_unix_secs, *compress)?;
            *ram_budget_remaining = ram_budget_remaining.saturating_sub(entry.compressed_size);
            Ok(entry)
        }
        ZipPackItem::DiskFile {
            archive_path,
            disk_path,
            compress,
        } => plan_disk_pack_item(
            archive_path,
            disk_path,
            *compress,
            ram_budget_remaining,
            cancel,
        ),
        ZipPackItem::EmptyDir {
            archive_path,
            modified_unix_secs,
        } => plan_empty_dir_pack_item(archive_path, *modified_unix_secs),
    }
}

fn plan_empty_dir_pack_item(
    archive_path: &str,
    modified_unix_secs: Option<i64>,
) -> Result<PlannedZipEntry, ArchiveError> {
    let raw = if archive_path.ends_with('/') {
        archive_path.to_owned()
    } else {
        format!("{archive_path}/")
    };
    let (safe, is_dir) = sanitize_zip_entry_path(&raw)?;
    if !is_dir {
        return Err(ArchiveError::UnsafePath { raw_path: raw });
    }
    let (dos_date, dos_time) =
        unix_to_dos_datetime(modified_unix_secs.unwrap_or_else(current_unix_secs));
    Ok(PlannedZipEntry {
        name: Zeroizing::new(safe.into_bytes()),
        flags: 0x0800,
        raw_method: ZIP_METHOD_STORED,
        dos_time,
        dos_date,
        crc32: 0,
        compressed_size: 0,
        uncompressed_size: 0,
        extra_non_z64: Vec::new(),
        local_header_offset: 0,
        needs_lfh_z64: false,
        needs_cd_z64: false,
        has_data_descriptor: false,
        payload: EmitPayload::Memory(Zeroizing::new(Vec::new())),
    })
}

fn plan_memory_pack_item(
    archive_path: &str,
    data: &[u8],
    modified_unix_secs: Option<i64>,
    compress: bool,
) -> Result<PlannedZipEntry, ArchiveError> {
    let (safe, is_dir) = sanitize_zip_entry_path(archive_path)?;
    if is_dir {
        return Err(ArchiveError::UnsafePath {
            raw_path: archive_path.to_owned(),
        });
    }
    let crc32 = crc32fast::hash(data);
    let should_compress = compress && !is_precompressed_extension(&safe);
    let (method, payload) = encode_entry_payload(data, should_compress)?;
    let (dos_date, dos_time) =
        unix_to_dos_datetime(modified_unix_secs.unwrap_or_else(current_unix_secs));
    Ok(PlannedZipEntry {
        name: Zeroizing::new(safe.into_bytes()),
        flags: 0x0800,
        raw_method: method,
        dos_time,
        dos_date,
        crc32,
        compressed_size: payload.len() as u64,
        uncompressed_size: data.len() as u64,
        extra_non_z64: Vec::new(),
        local_header_offset: 0,
        needs_lfh_z64: false,
        needs_cd_z64: false,
        has_data_descriptor: false,
        payload: EmitPayload::Memory(payload),
    })
}

fn plan_disk_pack_item(
    archive_path: &str,
    disk_path: &Path,
    compress: bool,
    ram_budget_remaining: &mut u64,
    cancel: Option<&AtomicBool>,
) -> Result<PlannedZipEntry, ArchiveError> {
    let (safe, is_dir) = sanitize_zip_entry_path(archive_path)?;
    if is_dir {
        return Err(ArchiveError::UnsafePath {
            raw_path: archive_path.to_owned(),
        });
    }
    validate_path_ancestors_no_symlinks(disk_path)?;
    let meta = fs::symlink_metadata(disk_path).map_err(|e| ArchiveError::Io(e.to_string()))?;
    if is_reparse_or_symlink(&meta) {
        return Err(ArchiveError::Crypto(CryptoError::SymlinkRejected {
            path: disk_path.display().to_string(),
        }));
    }
    if !meta.is_file() {
        return Err(ArchiveError::Crypto(CryptoError::NotARegularFile));
    }
    let file_len = meta.len();
    let unix_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or_else(current_unix_secs);
    let (dos_date, dos_time) = unix_to_dos_datetime(unix_secs);

    let want_deflate = compress
        && file_len <= STREAM_ZIP_VAULT_COMPRESS_THRESHOLD_BYTES
        && file_len <= *ram_budget_remaining
        && file_len > 32
        && !is_precompressed_extension(&safe);

    if want_deflate {
        let len_usize = usize::try_from(file_len)
            .map_err(|_| ArchiveError::Crypto(CryptoError::SizeOverflow))?;
        let mut raw = Zeroizing::new(vec![0u8; len_usize]);
        let mut f = open_disk_entry_read_deny_write(disk_path)
            .map_err(|e| ArchiveError::Io(e.to_string()))?;
        let got = read_full_or_eof(&mut f, raw.as_mut_slice())
            .map_err(|e| ArchiveError::Io(e.to_string()))?;
        if got != len_usize {
            return Err(ArchiveError::Crypto(CryptoError::TruncatedFile {
                expected_bytes: file_len,
                actual_bytes: got as u64,
            }));
        }
        let mut extra = [0u8; 1];
        if f.read(&mut extra)
            .map_err(|e| ArchiveError::Io(e.to_string()))?
            != 0
        {
            return Err(ArchiveError::Crypto(CryptoError::InputFileModified {
                expected_bytes: file_len,
            }));
        }
        drop(f);
        let crc32 = crc32fast::hash(&raw);
        let (method, payload) = encode_entry_payload(&raw, true)?;
        let (final_method, final_payload, comp_len) = if method == ZIP_METHOD_DEFLATE {
            raw.zeroize();
            let n = payload.len() as u64;
            (ZIP_METHOD_DEFLATE, EmitPayload::Memory(payload), n)
        } else {
            // Keep the already-authenticated in-RAM bytes to eliminate a second disk pass for
            // incompressible files within the cumulative RAM budget (`EXT-03`, `EXT-FINAL-06`).
            (ZIP_METHOD_STORED, EmitPayload::Memory(raw), file_len)
        };
        *ram_budget_remaining = ram_budget_remaining.saturating_sub(comp_len);
        return Ok(PlannedZipEntry {
            name: Zeroizing::new(safe.into_bytes()),
            flags: 0x0800,
            raw_method: final_method,
            dos_time,
            dos_date,
            crc32,
            compressed_size: comp_len,
            uncompressed_size: file_len,
            extra_non_z64: Vec::new(),
            local_header_offset: 0,
            needs_lfh_z64: false,
            needs_cd_z64: false,
            has_data_descriptor: false,
            payload: final_payload,
        });
    }

    let crc32 = compute_file_crc32(disk_path, file_len, cancel)?;
    Ok(PlannedZipEntry {
        name: Zeroizing::new(safe.into_bytes()),
        flags: 0x0800,
        raw_method: ZIP_METHOD_STORED,
        dos_time,
        dos_date,
        crc32,
        compressed_size: file_len,
        uncompressed_size: file_len,
        extra_non_z64: Vec::new(),
        local_header_offset: 0,
        needs_lfh_z64: false,
        needs_cd_z64: false,
        has_data_descriptor: false,
        payload: EmitPayload::DiskFile(disk_path.to_path_buf()),
    })
}

fn compute_file_crc32(
    path: &Path,
    expected_len: u64,
    cancel: Option<&AtomicBool>,
) -> Result<u32, ArchiveError> {
    let mut f =
        open_disk_entry_read_deny_write(path).map_err(|e| ArchiveError::Io(e.to_string()))?;
    let mut hasher = crc32fast::Hasher::new();
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
    let mut total = 0u64;
    loop {
        check_cancel(cancel)?;
        let n = f
            .read(buf.as_mut_slice())
            .map_err(|e| ArchiveError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        if let Some(slice) = buf.get(..n) {
            hasher.update(slice);
        }
        total = total.saturating_add(n as u64);
    }
    if total != expected_len {
        return Err(ArchiveError::Crypto(CryptoError::InputFileModified {
            expected_bytes: expected_len,
        }));
    }
    Ok(hasher.finalize())
}

struct CancellableVerifySink<'a> {
    cancel: Option<&'a AtomicBool>,
    cancelled: bool,
}

impl Write for CancellableVerifySink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            self.cancelled = true;
            return Err(io::Error::other("cancelled"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            self.cancelled = true;
            return Err(io::Error::other("cancelled"));
        }
        Ok(())
    }
}

fn reconstruct_non_z64_extra(enc: ZipEncryptionKind, actual_method: u16) -> Vec<u8> {
    match enc {
        ZipEncryptionKind::WinZipAes {
            key_bits,
            ae_version,
        } => {
            let strength: u8 = match key_bits {
                128 => 1,
                192 => 2,
                _ => 3,
            };
            let mut extra = Vec::with_capacity(11);
            extra.extend_from_slice(&EXTRA_ID_WINZIP_AES.to_le_bytes());
            extra.extend_from_slice(&7u16.to_le_bytes());
            extra.extend_from_slice(&ae_version.to_le_bytes());
            extra.extend_from_slice(b"AE");
            extra.push(strength);
            extra.extend_from_slice(&actual_method.to_le_bytes());
            extra
        }
        ZipEncryptionKind::None | ZipEncryptionKind::LegacyZipCrypto => Vec::new(),
    }
}

fn is_precompressed_extension(name: &str) -> bool {
    let Some(ext) = Path::new(name).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "mp4"
            | "m4v"
            | "mov"
            | "mkv"
            | "webm"
            | "avi"
            | "wmv"
            | "mp3"
            | "m4a"
            | "aac"
            | "ogg"
            | "flac"
            | "wma"
            | "jpg"
            | "jpeg"
            | "png"
            | "webp"
            | "gif"
            | "zip"
            | "7z"
            | "gz"
            | "tgz"
            | "bz2"
            | "tbz2"
            | "xz"
            | "txz"
            | "zst"
            | "tzst"
            | "pdf"
            | "docx"
            | "xlsx"
            | "pptx"
    )
}

fn validate_dest_vault(dest_path: &Path, overwrite: bool) -> Result<(), ArchiveError> {
    crate::engine::validate_file_output_path(dest_path)?;
    validate_path_ancestors_no_symlinks(dest_path)?;
    match fs::symlink_metadata(dest_path) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) {
                return Err(ArchiveError::Crypto(CryptoError::SymlinkRejected {
                    path: dest_path.display().to_string(),
                }));
            }
            if meta.is_dir() {
                return Err(ArchiveError::Crypto(CryptoError::InvalidDestinationType {
                    message: String::from("destination path is a directory"),
                }));
            }
            if !overwrite {
                return Err(ArchiveError::Crypto(CryptoError::DestinationExists {
                    path: dest_path.display().to_string(),
                }));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ArchiveError::Io(err.to_string())),
    }
}

fn normalize_rel_path(p: &str) -> String {
    let mut s = String::with_capacity(p.len());
    for ch in p.chars() {
        s.push(if ch == '\\' { '/' } else { ch });
    }
    s.trim_matches('/').to_owned()
}

fn current_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(1_798_122_620)
}

fn check_cancel(cancel: Option<&AtomicBool>) -> Result<(), ArchiveError> {
    if let Some(flag) = cancel {
        if flag.load(Ordering::Relaxed) {
            return Err(ArchiveError::Crypto(CryptoError::Cancelled));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tempfile::tempdir;

    use crate::archive_formats::{
        ArchiveLimits, ArchiveOpenMode, ArchiveRamBudget, UniversalArchive,
    };
    use crate::viewer::ContainerKind;

    #[test]
    fn pack_paths_to_zip_tfs2_atomic_and_update_entries_zero_temp_zip() {
        let dir = tempdir().expect("tempdir");
        let src_dir = dir.path().join("my_secrets");
        fs::create_dir_all(src_dir.join("sub")).expect("mkdir");
        fs::write(src_dir.join("notes.txt"), "Пароли v1\nline2\n".repeat(40)).expect("write txt");
        fs::write(
            src_dir.join("sub").join("clip.mp4"),
            b"FAKE_MP4_DATA_STORE_CHECK",
        )
        .expect("write mp4");
        let extra_file = dir.path().join("added.txt");
        fs::write(&extra_file, b"Added from disk!").expect("write extra");

        let vault_path = dir.path().join("backup.zip.tfs2");
        let pw = b"VaultKey#2026";

        let sum = pack_paths_to_zip_tfs2_atomic(&[src_dir], &vault_path, pw, true, false, None)
            .expect("pack zip.tfs2");
        assert_eq!(sum.entry_count, 2);

        // Verify 0 leftover .tmp or plaintext .zip files in dir.
        for entry in fs::read_dir(dir.path()).expect("read_dir") {
            let name = entry.expect("e").file_name().to_string_lossy().into_owned();
            assert!(!name.ends_with(".tmp"), "leftover tmp: {name}");
            assert!(
                !name.ends_with(".zip"),
                "plaintext zip must never touch disk: {name}"
            );
        }

        // Open streaming archive over TFS2 and verify Store video + Deflate text!
        let budget = Arc::new(ArchiveRamBudget::default_budget());
        let ra = SecureRandomAccessReader::open(&vault_path, pw, None).expect("open ra");
        let mut arc = UniversalArchive::open(
            SecureSeekSource::from_random_access(ra),
            "backup.zip.tfs2",
            None,
            ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open packed vault");
        let mp4_idx = arc
            .find_entry_index("my_secrets/sub/clip.mp4")
            .expect("find mp4");
        assert!(
            arc.entries()[mp4_idx].direct_streamable,
            "media entries in .zip.tfs2 must be stored as directly streamable Store (0)"
        );
        let mut sub = arc.open_store_subrange(mp4_idx).expect("stream mp4");
        let mut mp4_got = Vec::new();
        sub.read_to_end(&mut mp4_got).expect("read mp4");
        assert_eq!(mp4_got, b"FAKE_MP4_DATA_STORE_CHECK");
        drop(sub);
        drop(arc);

        // Atomically update: edit notes.txt, add added.txt, delete clip.mp4!
        let upd = update_tfs2_zip_atomic(
            &vault_path,
            pw,
            &[
                ZipVaultMutation::PutBytes {
                    path: Zeroizing::new(String::from("my_secrets/notes.txt")),
                    data: Zeroizing::new(b"Updated secret v2!".to_vec()),
                    compress: true,
                },
                ZipVaultMutation::AddDiskFile {
                    archive_path: Zeroizing::new(String::from("extra/added.txt")),
                    disk_path: extra_file,
                    compress: true,
                },
                ZipVaultMutation::DeleteEntry {
                    path: Zeroizing::new(String::from("my_secrets/sub/clip.mp4")),
                },
            ],
            DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES,
            None,
        )
        .expect("atomic update zip.tfs2");
        assert_eq!(upd.entry_count, 2);

        // Reopen and verify exact updated contents!
        let ra2 = SecureRandomAccessReader::open(&vault_path, pw, None).expect("open ra2");
        let mut arc2 = UniversalArchive::open(
            SecureSeekSource::from_random_access(ra2),
            "backup.zip.tfs2",
            None,
            ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open updated vault");
        assert!(arc2.find_entry_index("my_secrets/sub/clip.mp4").is_none());
        let n_idx = arc2
            .find_entry_index("my_secrets/notes.txt")
            .expect("notes");
        assert_eq!(
            arc2.extract_entry_locked(n_idx, None)
                .expect("extract notes")
                .0
                .as_bytes(),
            b"Updated secret v2!"
        );
        let a_idx = arc2.find_entry_index("extra/added.txt").expect("added");
        assert_eq!(
            arc2.extract_entry_locked(a_idx, None)
                .expect("extract added")
                .0
                .as_bytes(),
            b"Added from disk!"
        );

        // Verify honest size-bound guard rejects rewrite when limit is smaller than archive!
        drop(arc2);
        let tiny_guard = update_tfs2_zip_atomic(&vault_path, pw, &[], 10, None)
            .expect_err("must reject when exceeding safe rewrite limit");
        assert!(matches!(
            tiny_guard,
            ArchiveError::ArchiveTooLargeForRewrite { .. }
        ));
    }

    #[test]
    fn pack_paths_rejects_nonexistent_output_inside_input_and_symlink_ancestors() {
        let dir = tempdir().expect("tempdir");
        let src_dir = dir.path().join("probe_src");
        fs::create_dir_all(&src_dir).expect("mkdir src");
        let src_file = src_dir.join("secret.txt");
        fs::write(&src_file, b"SRC_DATA").expect("write");
        let pw = b"pack-guard-pass";

        // 1. Non-existent destination directly inside input directory MUST fail with OutputInsideInput (`KB-07-01`).
        let nested_out = src_dir.join("nested_out.zip.tfs2");
        let err1 = pack_paths_to_zip_tfs2_atomic(
            std::slice::from_ref(&src_dir),
            &nested_out,
            pw,
            true,
            true,
            None,
        )
        .expect_err("nonexistent dest inside input dir must fail");
        assert!(matches!(
            err1,
            ArchiveError::Crypto(CryptoError::OutputInsideInput)
        ));
        assert!(!nested_out.exists());

        // 2. Deep non-existent destination under nonexistent subdir inside input dir MUST fail too.
        let deep_out = src_dir.join("new_sub").join("deep.zip.tfs2");
        let err2 = pack_paths_to_zip_tfs2_atomic(
            std::slice::from_ref(&src_dir),
            &deep_out,
            pw,
            true,
            true,
            None,
        )
        .expect_err("deep nonexistent dest inside input dir must fail");
        assert!(matches!(
            err2,
            ArchiveError::Crypto(CryptoError::OutputInsideInput)
        ));
        assert!(!src_dir.join("new_sub").exists());

        // 3. Same input file and destination path MUST fail with SameInputAndOutput.
        let err3 = pack_paths_to_zip_tfs2_atomic(
            std::slice::from_ref(&src_file),
            &src_file,
            pw,
            true,
            true,
            None,
        )
        .expect_err("same file must fail");
        assert!(matches!(
            err3,
            ArchiveError::Crypto(CryptoError::SameInputAndOutput)
        ));

        // 4. Existing NTFS junction ancestor of dest MUST fail with SymlinkRejected (`KB-07-01`).
        #[cfg(windows)]
        {
            let target_dir = dir.path().join("real_target");
            fs::create_dir(&target_dir).expect("mkdir target");
            let junc_dir = dir.path().join("junc_out");
            let ok = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    junc_dir.to_str().expect("utf8"),
                    target_dir.to_str().expect("utf8"),
                ])
                .output()
                .is_ok_and(|o| o.status.success());
            if ok {
                let junc_dest = junc_dir.join("sub").join("vault.zip.tfs2");
                let err4 = pack_paths_to_zip_tfs2_atomic(
                    std::slice::from_ref(&src_file),
                    &junc_dest,
                    pw,
                    true,
                    true,
                    None,
                )
                .expect_err("junction ancestor must be rejected");
                assert!(matches!(
                    err4,
                    ArchiveError::Crypto(CryptoError::SymlinkRejected { .. })
                ));
                assert!(!target_dir.join("sub").exists());
                let _ = fs::remove_dir(&junc_dir);
            }
        }
    }

    #[test]
    fn update_tfs2_zip_normalizes_dd_bit3_cp437_utf8_and_deduplicates_mutations() {
        let dir = tempdir().expect("tempdir");
        let pw = b"dd-cp437-dedup-pass";
        let vault_path = dir.path().join("mixed_flags.zip.tfs2");

        // Build a raw ZIP with:
        //  (1) `keep_dd.txt`: bit-3 Data Descriptor flag 0x0808, LFH crc/sizes = 0, trailing PK\x07\x08 DD
        //  (2) `\x8F\xE0\xA8\xA2\xA5\xE2.txt`: legacy DOS CP866 Cyrillic ("Привет.txt"), flags = 0x0000 (NO UTF-8 flag)
        //  (3) `edit_me.txt`: ordinary entry to be replaced via duplicate mutations
        let dd_data = b"DATA_DESCRIPTOR_PRESERVED_CONTENT";
        let dd_crc = crc32fast::hash(dd_data);
        let cp866_name = b"\x8F\xE0\xA8\xA2\xA5\xE2.txt";
        let cp866_data = b"CP866_PRIVET_CONTENT";
        let cp866_crc = crc32fast::hash(cp866_data);
        let edit_data = b"OLD_V0";
        let edit_crc = crc32fast::hash(edit_data);

        let mut raw_zip: Vec<u8> = Vec::new();
        // LFH 1 (Data Descriptor, flags 0x0808)
        let off1 = raw_zip.len() as u32;
        raw_zip.extend_from_slice(&SIG_LOCAL_FILE_HEADER.to_le_bytes());
        raw_zip.extend_from_slice(&20u16.to_le_bytes());
        raw_zip.extend_from_slice(&0x0808u16.to_le_bytes());
        raw_zip.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u32.to_le_bytes()); // crc = 0 in LFH
        raw_zip.extend_from_slice(&0u32.to_le_bytes()); // comp = 0 in LFH
        raw_zip.extend_from_slice(&0u32.to_le_bytes()); // uncomp = 0 in LFH
        raw_zip.extend_from_slice(&(b"keep_dd.txt".len() as u16).to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(b"keep_dd.txt");
        raw_zip.extend_from_slice(dd_data);
        raw_zip.extend_from_slice(&0x0807_4b50u32.to_le_bytes()); // DD signature
        raw_zip.extend_from_slice(&dd_crc.to_le_bytes());
        raw_zip.extend_from_slice(&(dd_data.len() as u32).to_le_bytes());
        raw_zip.extend_from_slice(&(dd_data.len() as u32).to_le_bytes());

        // LFH 2 (CP866 non-ASCII name, flags 0x0000)
        let off2 = raw_zip.len() as u32;
        raw_zip.extend_from_slice(&SIG_LOCAL_FILE_HEADER.to_le_bytes());
        raw_zip.extend_from_slice(&20u16.to_le_bytes());
        raw_zip.extend_from_slice(&0x0000u16.to_le_bytes());
        raw_zip.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&cp866_crc.to_le_bytes());
        raw_zip.extend_from_slice(&(cp866_data.len() as u32).to_le_bytes());
        raw_zip.extend_from_slice(&(cp866_data.len() as u32).to_le_bytes());
        raw_zip.extend_from_slice(&(cp866_name.len() as u16).to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(cp866_name);
        raw_zip.extend_from_slice(cp866_data);

        // LFH 3 (edit_me.txt, flags 0x0800)
        let off3 = raw_zip.len() as u32;
        raw_zip.extend_from_slice(&SIG_LOCAL_FILE_HEADER.to_le_bytes());
        raw_zip.extend_from_slice(&20u16.to_le_bytes());
        raw_zip.extend_from_slice(&0x0800u16.to_le_bytes());
        raw_zip.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&edit_crc.to_le_bytes());
        raw_zip.extend_from_slice(&(edit_data.len() as u32).to_le_bytes());
        raw_zip.extend_from_slice(&(edit_data.len() as u32).to_le_bytes());
        raw_zip.extend_from_slice(&(b"edit_me.txt".len() as u16).to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(b"edit_me.txt");
        raw_zip.extend_from_slice(edit_data);

        let cd_offset = raw_zip.len() as u32;
        let cd_entries: [(&[u8], u16, u32, u32, u32); 3] = [
            (b"keep_dd.txt", 0x0808, dd_crc, dd_data.len() as u32, off1),
            (cp866_name, 0x0000, cp866_crc, cp866_data.len() as u32, off2),
            (
                b"edit_me.txt",
                0x0800,
                edit_crc,
                edit_data.len() as u32,
                off3,
            ),
        ];
        for (name, flags, crc, len, off) in cd_entries {
            raw_zip.extend_from_slice(&SIG_CENTRAL_DIR_HEADER.to_le_bytes());
            raw_zip.extend_from_slice(&20u16.to_le_bytes());
            raw_zip.extend_from_slice(&20u16.to_le_bytes());
            raw_zip.extend_from_slice(&flags.to_le_bytes());
            raw_zip.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
            raw_zip.extend_from_slice(&0u16.to_le_bytes());
            raw_zip.extend_from_slice(&0u16.to_le_bytes());
            raw_zip.extend_from_slice(&crc.to_le_bytes());
            raw_zip.extend_from_slice(&len.to_le_bytes());
            raw_zip.extend_from_slice(&len.to_le_bytes());
            raw_zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
            raw_zip.extend_from_slice(&0u16.to_le_bytes());
            raw_zip.extend_from_slice(&0u16.to_le_bytes());
            raw_zip.extend_from_slice(&0u16.to_le_bytes());
            raw_zip.extend_from_slice(&0u16.to_le_bytes());
            raw_zip.extend_from_slice(&0u32.to_le_bytes());
            raw_zip.extend_from_slice(&off.to_le_bytes());
            raw_zip.extend_from_slice(name);
        }
        let cd_size = (raw_zip.len() as u32) - cd_offset;
        raw_zip.extend_from_slice(&SIG_EOCD.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&3u16.to_le_bytes());
        raw_zip.extend_from_slice(&3u16.to_le_bytes());
        raw_zip.extend_from_slice(&cd_size.to_le_bytes());
        raw_zip.extend_from_slice(&cd_offset.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());

        crate::viewer::encrypt_bytes_to_tfs2_atomic(&raw_zip, &vault_path, pw, true, None)
            .expect("encrypt raw zip");

        // Update with duplicate case-insensitive mutations + Put-then-Delete (`KB-07-05`).
        let summary = update_tfs2_zip_atomic(
            &vault_path,
            pw,
            &[
                ZipVaultMutation::PutBytes {
                    path: Zeroizing::new(String::from("edit_me.txt")),
                    data: Zeroizing::new(b"STALE_V1".to_vec()),
                    compress: false,
                },
                ZipVaultMutation::PutBytes {
                    path: Zeroizing::new(String::from("EDIT_ME.TXT")),
                    data: Zeroizing::new(b"FINAL_V2".to_vec()),
                    compress: false,
                },
                ZipVaultMutation::PutBytes {
                    path: Zeroizing::new(String::from("transient.txt")),
                    data: Zeroizing::new(b"GONE".to_vec()),
                    compress: false,
                },
                ZipVaultMutation::DeleteEntry {
                    path: Zeroizing::new(String::from("transient.txt")),
                },
            ],
            DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES,
            None,
        )
        .expect("update mixed flags zip");
        assert_eq!(
            summary.entry_count, 3,
            "deduplicated entries: keep_dd.txt + café.txt + EDIT_ME.TXT"
        );

        // Decrypt raw resulting ZIP bytes and verify EVERY LFH and CD flag!
        let dec = crate::viewer::decrypt_to_zeroizing_vec(&vault_path, pw, 4 * 1024 * 1024, None)
            .expect("decrypt updated zip");
        let zip_bytes = dec.as_bytes();
        let mut cursor = 0usize;
        let mut lfh_count = 0usize;
        while cursor + 30 <= zip_bytes.len()
            && u32::from_le_bytes([
                zip_bytes[cursor],
                zip_bytes[cursor + 1],
                zip_bytes[cursor + 2],
                zip_bytes[cursor + 3],
            ]) == SIG_LOCAL_FILE_HEADER
        {
            let flags = u16::from_le_bytes([zip_bytes[cursor + 6], zip_bytes[cursor + 7]]);
            let comp_len = u32::from_le_bytes([
                zip_bytes[cursor + 18],
                zip_bytes[cursor + 19],
                zip_bytes[cursor + 20],
                zip_bytes[cursor + 21],
            ]) as usize;
            let name_len =
                u16::from_le_bytes([zip_bytes[cursor + 26], zip_bytes[cursor + 27]]) as usize;
            let extra_len =
                u16::from_le_bytes([zip_bytes[cursor + 28], zip_bytes[cursor + 29]]) as usize;
            assert_eq!(
                flags & 0x0008,
                0,
                "LFH #{lfh_count} must NOT have bit-3 Data Descriptor flag set"
            );
            assert_ne!(
                flags & 0x0800,
                0,
                "LFH #{lfh_count} must set bit-11 UTF-8 EFS flag"
            );
            cursor += 30 + name_len + extra_len + comp_len;
            lfh_count += 1;
        }
        assert_eq!(lfh_count, 3);

        // Verify via UniversalArchive integrity & exact UTF-8 entry contents.
        let budget = Arc::new(ArchiveRamBudget::default_budget());
        let mut arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(crate::secure_mem::LockedBytes::from_slice(
                zip_bytes,
            )),
            "mixed_flags.zip",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            budget,
            None,
        )
        .expect("reopen updated zip");
        let report = arc.verify_integrity(None).expect("verify updated zip");
        assert_eq!(report.verified_entries, 3);
        let dd_idx = arc.find_entry_index("keep_dd.txt").expect("keep_dd");
        assert_eq!(
            arc.extract_entry_locked(dd_idx, None)
                .expect("dd")
                .0
                .as_bytes(),
            dd_data
        );
        let privet_idx = arc.find_entry_index("Привет.txt").expect("Привет.txt");
        assert_eq!(
            arc.extract_entry_locked(privet_idx, None)
                .expect("privet")
                .0
                .as_bytes(),
            cp866_data
        );
        let edit_idx = arc.find_entry_index("EDIT_ME.TXT").expect("EDIT_ME.TXT");
        assert_eq!(
            arc.extract_entry_locked(edit_idx, None)
                .expect("edit")
                .0
                .as_bytes(),
            b"FINAL_V2"
        );
        assert!(arc.find_entry_index("transient.txt").is_none());
    }

    #[test]
    fn ext03_update_tfs2_zip_preserves_bit3_legacy_zipcrypto_entries_losslessly() {
        // Construct a streaming-style legacy ZipCrypto entry with bit 3 (`0x0008`) set where
        // `(dos_time >> 8) != (crc32 >> 24)`. Stripping bit 3 during atomic `.zip.tfs2` rewrite
        // would switch check-byte expectation from `hi(dos_time)` to `hi(crc32)` and permanently
        // corrupt the untouched entry (`EXT-03`).
        fn zipcrypto_crc32_byte(crc: u32, b: u8) -> u32 {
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

        fn zipcrypto_encrypt_stream(pw: &[u8], check_byte: u8, plain: &[u8]) -> Vec<u8> {
            let mut keys = [0x1234_5678u32, 0x2345_6789u32, 0x3456_7890u32];
            let update = |ks: &mut [u32; 3], p: u8| {
                ks[0] = zipcrypto_crc32_byte(ks[0], p);
                ks[1] = ks[1]
                    .wrapping_add(ks[0] & 0xFF)
                    .wrapping_mul(134_775_813)
                    .wrapping_add(1);
                let [_, _, _, top] = ks[1].to_le_bytes();
                ks[2] = zipcrypto_crc32_byte(ks[2], top);
            };
            for &b in pw {
                update(&mut keys, b);
            }
            let mut out = Vec::with_capacity(12 + plain.len());
            let mut hdr = [
                0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, check_byte,
            ];
            for &p in hdr.iter().chain(plain.iter()) {
                let temp = (keys[2] & 0xFFFF) | 2;
                let [_, ks_byte, _, _] = temp.wrapping_mul(temp ^ 1).to_le_bytes();
                out.push(p ^ ks_byte);
                update(&mut keys, p);
            }
            hdr.zeroize();
            out
        }

        let dir = tempdir().expect("tempdir");
        let outer_pw = b"outer-tfs2-vault-pass";
        let inner_pw = b"legacy-zipcrypto-bit3-pass";
        let vault_path = dir.path().join("legacy_bit3_zipcrypto.zip.tfs2");

        let secret_plain = b"UNTOUCHED_BIT3_ZIPCRYPTO_SECRET_PAYLOAD_EXT03";
        let secret_crc = crc32fast::hash(secret_plain);
        let crc_hi = (secret_crc >> 24) as u8;
        // Pick a valid DOS time whose high byte strictly differs from `crc32 >> 24`.
        let dos_time_hi = crc_hi.wrapping_add(0x21) & 0x7F;
        let dos_time = (u16::from(dos_time_hi) << 8) | 0x0004;
        assert_ne!(
            (dos_time >> 8) as u8,
            crc_hi,
            "regression precondition: hi(dos_time) must differ from hi(crc32)"
        );
        let dos_date: u16 = (46 << 9) | (12 << 5) | 25;
        let enc_payload = zipcrypto_encrypt_stream(inner_pw, (dos_time >> 8) as u8, secret_plain);

        let mut raw_zip = Vec::new();
        let off1 = raw_zip.len() as u32;
        let name1 = b"keep_zipcrypto.txt";
        // flags = bit 0 (encrypted 0x0001) | bit 3 (data descriptor 0x0008) | bit 11 (UTF-8 0x0800)
        let flags1: u16 = 0x0809;
        raw_zip.extend_from_slice(&SIG_LOCAL_FILE_HEADER.to_le_bytes());
        raw_zip.extend_from_slice(&20u16.to_le_bytes());
        raw_zip.extend_from_slice(&flags1.to_le_bytes());
        raw_zip.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
        raw_zip.extend_from_slice(&dos_time.to_le_bytes());
        raw_zip.extend_from_slice(&dos_date.to_le_bytes());
        raw_zip.extend_from_slice(&0u32.to_le_bytes());
        raw_zip.extend_from_slice(&0u32.to_le_bytes());
        raw_zip.extend_from_slice(&0u32.to_le_bytes());
        raw_zip.extend_from_slice(&(name1.len() as u16).to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(name1);
        raw_zip.extend_from_slice(&enc_payload);
        raw_zip.extend_from_slice(&SIG_DATA_DESCRIPTOR.to_le_bytes());
        raw_zip.extend_from_slice(&secret_crc.to_le_bytes());
        raw_zip.extend_from_slice(&(enc_payload.len() as u32).to_le_bytes());
        raw_zip.extend_from_slice(&(secret_plain.len() as u32).to_le_bytes());

        let cd_offset = raw_zip.len() as u32;
        raw_zip.extend_from_slice(&SIG_CENTRAL_DIR_HEADER.to_le_bytes());
        raw_zip.extend_from_slice(&20u16.to_le_bytes());
        raw_zip.extend_from_slice(&20u16.to_le_bytes());
        raw_zip.extend_from_slice(&flags1.to_le_bytes());
        raw_zip.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
        raw_zip.extend_from_slice(&dos_time.to_le_bytes());
        raw_zip.extend_from_slice(&dos_date.to_le_bytes());
        raw_zip.extend_from_slice(&secret_crc.to_le_bytes());
        raw_zip.extend_from_slice(&(enc_payload.len() as u32).to_le_bytes());
        raw_zip.extend_from_slice(&(secret_plain.len() as u32).to_le_bytes());
        raw_zip.extend_from_slice(&(name1.len() as u16).to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u32.to_le_bytes());
        raw_zip.extend_from_slice(&off1.to_le_bytes());
        raw_zip.extend_from_slice(name1);
        let cd_size = (raw_zip.len() as u32) - cd_offset;

        raw_zip.extend_from_slice(&SIG_EOCD.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&1u16.to_le_bytes());
        raw_zip.extend_from_slice(&1u16.to_le_bytes());
        raw_zip.extend_from_slice(&cd_size.to_le_bytes());
        raw_zip.extend_from_slice(&cd_offset.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());

        crate::viewer::encrypt_bytes_to_tfs2_atomic(&raw_zip, &vault_path, outer_pw, true, None)
            .expect("encrypt initial bit-3 zipcrypto vault");

        // Mutate the vault by adding an unrelated plaintext note.
        let sum = update_tfs2_zip_atomic(
            &vault_path,
            outer_pw,
            &[ZipVaultMutation::PutBytes {
                path: Zeroizing::new(String::from("unrelated_note.txt")),
                data: Zeroizing::new(b"ADDED_NOTE_OK".to_vec()),
                compress: true,
            }],
            DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES,
            None,
        )
        .expect("atomic update must preserve bit-3 zipcrypto entry");
        assert_eq!(sum.entry_count, 2);

        // Reopen updated vault and decrypt BOTH entries; untouched bit-3 ZipCrypto requires opt-in (`CRT-14`).
        let ra = SecureRandomAccessReader::open(&vault_path, outer_pw, None).expect("reopen ra");
        let budget = Arc::new(ArchiveRamBudget::default_budget());
        let mut arc = UniversalArchive::open(
            SecureSeekSource::from_random_access(ra),
            "legacy_bit3_zipcrypto.zip.tfs2",
            None,
            ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
            ArchiveLimits {
                allow_weak_zipcrypto: true,
                ..ArchiveLimits::default()
            },
            budget,
            None,
        )
        .expect("reopen updated zip");

        let keep_idx = arc
            .find_entry_index("keep_zipcrypto.txt")
            .expect("find keep_zipcrypto.txt");
        let (dec_secret, _lease) = arc
            .extract_entry_locked(keep_idx, Some(inner_pw))
            .expect("bit-3 ZipCrypto entry must remain decryptable after atomic vault mutation");
        assert_eq!(dec_secret.as_bytes(), secret_plain);

        let note_idx = arc
            .find_entry_index("unrelated_note.txt")
            .expect("find unrelated_note.txt");
        let (dec_note, _lease2) = arc
            .extract_entry_locked(note_idx, None)
            .expect("extract unrelated_note.txt");
        assert_eq!(dec_note.as_bytes(), b"ADDED_NOTE_OK");

        // Also verify the raw updated ZIP contains a trailing PK\x07\x08 Data Descriptor right after
        // keep_zipcrypto.txt's encrypted payload and preserves bit 3 in LFH.
        let raw_updated =
            crate::viewer::decrypt_to_zeroizing_vec(&vault_path, outer_pw, 4 * 1024 * 1024, None)
                .expect("decrypt raw updated zip");
        let b = raw_updated.as_bytes();
        let lfh_flags = u16::from_le_bytes([b[6], b[7]]);
        assert_ne!(lfh_flags & 0x0008, 0, "LFH bit-3 flag must be preserved");
        let dd_off = 30 + name1.len() + enc_payload.len();
        let dd_sig = u32::from_le_bytes([b[dd_off], b[dd_off + 1], b[dd_off + 2], b[dd_off + 3]]);
        assert_eq!(
            dd_sig, SIG_DATA_DESCRIPTOR,
            "preserved bit-3 ZipCrypto entry must emit standard PK\\x07\\x08 Data Descriptor"
        );
    }

    #[test]
    fn ext24_deterministic_pass1_to_pass2_crc_toctou_and_committed_corrupt_crc_reject_shred() {
        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("toctou_det.bin");
        let orig = b"DETERMINISTIC_TOCTOU_PAYLOAD_1234567890_ABCDEF".to_vec();
        fs::write(&src, &orig).expect("write src");

        // 1. Pass-1 -> Pass-2 deterministic mutation: build PlannedZipEntry with Pass-1 CRC-32,
        //    mutate 1 byte on disk BEFORE Pass-2 streaming reads it, and verify ZipStreamReader
        //    deterministically rejects with InvalidData + modified_expected_bytes().is_some().
        let pass1_crc = crc32fast::hash(&orig);
        let entry = PlannedZipEntry {
            name: Zeroizing::new(b"toctou_det.bin".to_vec()),
            flags: 0x0800,
            raw_method: 0,
            dos_time: 0,
            dos_date: 0,
            crc32: pass1_crc,
            compressed_size: orig.len() as u64,
            uncompressed_size: orig.len() as u64,
            extra_non_z64: Vec::new(),
            local_header_offset: 0,
            needs_lfh_z64: false,
            needs_cd_z64: false,
            has_data_descriptor: false,
            payload: EmitPayload::DiskFile(src.clone()),
        };
        let (mut reader, _total, _z64) =
            ZipStreamReader::new(vec![entry], None).expect("build ZipStreamReader");

        // Mutate 1 byte in-place (same size!) between Pass 1 and Pass 2.
        let mut mutated = orig.clone();
        mutated[10] ^= 0xFF;
        fs::write(&src, &mutated).expect("mutate src");

        let mut sink = Vec::new();
        let read_err = io::Read::read_to_end(&mut reader, &mut sink)
            .expect_err("Pass-2 read MUST reject mutated DiskFile CRC-32 deterministically");
        assert_eq!(read_err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            reader.modified_expected_bytes(),
            Some(orig.len() as u64),
            "modified_expected_bytes must record expected size so pack-zip maps to InputFileModified"
        );
        // Release the cached file handle (`EXT-29`) before restoring `src` on Windows.
        drop(reader);

        // 2. Committed corrupt-CRC .zip.tfs2: valid TFS2 HMAC over a ZIP whose Store entry has a
        //    corrupted payload byte -> verify_zip_vault_and_shred_sources MUST fail closed and
        //    shred 0 bytes of the source file!
        fs::write(&src, &orig).expect("restore orig src");
        let mut corrupt_zip =
            crate::secure_zip::build_zip_in_memory(&[("toctou_det.bin", &orig)], false)
                .expect("build store zip");
        // Flip 1 byte in the raw Store payload (right after 30-byte LFH + 14-byte name = offset 44).
        let payload_off = 30 + "toctou_det.bin".len();
        corrupt_zip[payload_off + 5] ^= 0x5A;

        let vault = dir.path().join("corrupt_inner_crc.zip.tfs2");
        let pw = b"Ext24CorruptCrcPass#2026";
        crate::viewer::encrypt_bytes_to_tfs2_atomic(&corrupt_zip, &vault, pw, false, None)
            .expect("encrypt corrupt-crc zip into valid-HMAC TFS2");

        let packed_sources = vec![PackedDiskSource {
            archive_path_key: ZeroizedPathKey::from_ntfs_path("toctou_det.bin"),
            disk_path: src.clone(),
            expected_uncompressed_size: orig.len() as u64,
            expected_crc32: pass1_crc,
        }];
        let verify_err = verify_zip_vault_and_shred_sources(
            &vault,
            pw,
            corrupt_zip.len() as u64,
            &packed_sources,
            &[],
            &[],
            None,
        )
        .expect_err("verify_zip_vault_and_shred_sources must reject corrupted inner CRC-32");
        assert!(
            matches!(
                verify_err,
                ArchiveError::Zip(crate::ZipError::CrcMismatch { .. })
                    | ArchiveError::Crypto(CryptoError::AuthenticationFailed)
            ),
            "expected CrcMismatch or AuthenticationFailed, got {verify_err:?}"
        );
        assert_eq!(
            fs::read(&src).expect("source must remain intact"),
            orig,
            "EXT-24: source MUST NOT be shredded when committed ZIP inner CRC-32 fails"
        );
    }

    #[test]
    fn ext29_zip_stream_reader_rejects_name_exceeding_u16_max() {
        let too_long = vec![b'a'; usize::from(u16::MAX) + 1];
        let entry = PlannedZipEntry {
            name: Zeroizing::new(too_long),
            flags: 0x0800,
            raw_method: 0,
            dos_time: 0,
            dos_date: 0,
            crc32: 0,
            compressed_size: 0,
            uncompressed_size: 0,
            extra_non_z64: Vec::new(),
            local_header_offset: 0,
            needs_lfh_z64: false,
            needs_cd_z64: false,
            has_data_descriptor: false,
            payload: EmitPayload::Memory(Zeroizing::new(Vec::new())),
        };
        let err = match ZipStreamReader::new(vec![entry], None) {
            Ok(_) => panic!("entry name > u16::MAX must be rejected (EXT-29)"),
            Err(e) => e,
        };
        assert!(
            matches!(err, ArchiveError::UnsafePath { .. }),
            "expected UnsafePath for oversized ZIP entry name, got {err:?}"
        );
    }

    #[test]
    fn ext_final_06_pack_disk_enforces_cumulative_ram_budget_and_streams_excess() {
        let dir = tempdir().expect("tempdir");
        // Build 3 incompressible 10 KiB files and plan them under a 22 KiB RAM budget:
        // entries 1 & 2 fit in RAM (`20 KiB <= 22 KiB`), entry 3 (`10 KiB > 2 KiB remaining`)
        // MUST fall back to streaming `EmitPayload::DiskFile` (`ZIP_METHOD_STORED`).
        let mut files = Vec::new();
        for idx in 0..3u8 {
            let p = dir.path().join(format!("incomp_{idx}.dat"));
            let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ u64::from(idx);
            let mut data = vec![0u8; 10 * 1024];
            for b in &mut data {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                *b = (state >> 56) as u8;
            }
            fs::write(&p, &data).expect("write data");
            files.push((format!("incomp_{idx}.dat"), p, data));
        }

        let mut budget = 22 * 1024u64;
        let mut mem_bytes = 0u64;
        let mut disk_count = 0usize;
        for (name, p, _) in &files {
            let entry = plan_disk_pack_item(name, p, true, &mut budget, None).expect("plan");
            match entry.payload {
                EmitPayload::Memory(ref buf) => {
                    mem_bytes = mem_bytes.saturating_add(buf.len() as u64);
                }
                EmitPayload::DiskFile(_) => {
                    assert_eq!(entry.raw_method, ZIP_METHOD_STORED);
                    disk_count += 1;
                }
                EmitPayload::CopyFromSource { .. } => panic!("unexpected CopyFromSource"),
            }
        }
        assert!(
            mem_bytes <= 22 * 1024,
            "cumulative planned RAM bytes ({mem_bytes}) exceeded budget"
        );
        assert_eq!(
            disk_count, 1,
            "excess entry after RAM budget exhaustion must stream via EmitPayload::DiskFile"
        );
    }

    #[cfg(windows)]
    #[test]
    fn kb_12_01_open_disk_entry_read_deny_write_rejects_ancestor_ntfs_junction() {
        let dir = tempdir().expect("tempdir");
        let target_dir = dir.path().join("real_target");
        fs::create_dir_all(&target_dir).expect("mkdir target");
        let real_file = target_dir.join("payload.zip");
        fs::write(
            &real_file,
            b"PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        )
        .expect("write zip");

        let junc_dir = dir.path().join("junc_ancestor");
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junc_dir.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .status()
            .expect("spawn mklink /J");
        assert!(status.success(), "mklink /J must succeed");

        let through_junc = junc_dir.join("payload.zip");
        let err = open_disk_entry_read_deny_write(&through_junc)
            .expect_err("Pass-2 ZIP reopen through ancestor NTFS junction must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        // Sanity check: direct real file still opens cleanly.
        assert!(open_disk_entry_read_deny_write(&real_file).is_ok());
    }

    #[test]
    fn ext_p2_01_cancellable_verify_sink_write_all_returns_immediately_without_livelock() {
        let cancel = AtomicBool::new(true);
        let mut sink = CancellableVerifySink {
            cancel: Some(&cancel),
            cancelled: false,
        };
        let err = sink
            .write_all(b"verify payload bytes")
            .expect_err("write_all with cancel=true must return Err immediately");
        assert_ne!(
            err.kind(),
            io::ErrorKind::Interrupted,
            "EXT-P2-01: must never return ErrorKind::Interrupted inside Write::write_all"
        );
        assert!(sink.cancelled);
        let flush_err = sink
            .flush()
            .expect_err("flush with cancel=true must also return Err immediately");
        assert_ne!(flush_err.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn ext_p2_01_zip_vault_verify_cancels_mid_stream_with_cancelled_error() {
        use std::io::{Cursor, Seek, SeekFrom};
        use std::sync::Arc;

        // 1. Deterministic mid-stream cancel between `check_zip_cancel` and `sink.write_all`
        //    for both Stored and Deflated ZIP entries (Trigger 1 / Trigger 2).
        struct CancelOnSecondRead {
            inner: Cursor<Vec<u8>>,
            cancel: Arc<AtomicBool>,
            payload_reads: usize,
            arm_threshold: u64,
        }
        impl Read for CancelOnSecondRead {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let pos = self.inner.position();
                let n = self.inner.read(buf)?;
                if pos >= self.arm_threshold && n > 0 {
                    self.payload_reads += 1;
                    if self.payload_reads >= 2 {
                        self.cancel.store(true, Ordering::Release);
                    }
                }
                Ok(n)
            }
        }
        impl Seek for CancelOnSecondRead {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                self.inner.seek(pos)
            }
        }

        let payload = vec![0x5Au8; 200 * 1024];
        for compress in [false, true] {
            let zip_bytes =
                crate::build_zip_in_memory(&[("big.bin", &payload)], compress).expect("build zip");
            let cancel = Arc::new(AtomicBool::new(false));
            let reader = CancelOnSecondRead {
                inner: Cursor::new(zip_bytes.to_vec()),
                cancel: Arc::clone(&cancel),
                payload_reads: 0,
                arm_threshold: 0,
            };
            let mut zip =
                StreamingZipArchive::open(reader, StreamingZipLimits::default()).expect("open zip");
            // Reset cancel after CD parse and arm during entry streaming.
            cancel.store(false, Ordering::Release);
            let mut sink = CancellableVerifySink {
                cancel: Some(&cancel),
                cancelled: false,
            };
            let err = zip
                .stream_entry_to_writer_cancellable(0, None, &mut sink, Some(&cancel))
                .expect_err("mid-stream cancel must abort immediately");
            assert!(
                matches!(err, ZipError::Cancelled) || sink.cancelled,
                "EXT-P2-01 (compress={compress}): expected Cancelled, got {err:?}"
            );
        }

        // 2. End-to-end `verify_zip_vault_and_shred_sources` with cancel set returns
        //    `ArchiveError::Crypto(CryptoError::Cancelled)` and leaves source untouched.
        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("src_keep.bin");
        fs::write(&src, &payload).expect("write src");
        let vault = dir.path().join("vault.zip.tfs2");
        let pw = b"ExtP201VaultPass#2026";
        let summary = pack_paths_to_zip_tfs2_atomic(
            std::slice::from_ref(&src),
            &vault,
            pw,
            false,
            true,
            None,
        )
        .expect("build vault");

        let expected_crc = crc32fast::hash(&payload);
        let packed = vec![PackedDiskSource {
            archive_path_key: ZeroizedPathKey::from_ntfs_path("src_keep.bin"),
            disk_path: src.clone(),
            expected_uncompressed_size: payload.len() as u64,
            expected_crc32: expected_crc,
        }];
        let cancel_now = AtomicBool::new(true);
        let res = verify_zip_vault_and_shred_sources(
            &vault,
            pw,
            summary.zip_plaintext_bytes,
            &packed,
            &[],
            &[],
            Some(&cancel_now),
        );
        assert!(
            matches!(res, Err(ArchiveError::Crypto(CryptoError::Cancelled))),
            "expected ArchiveError::Crypto(CryptoError::Cancelled), got {res:?}"
        );
        assert!(
            src.is_file(),
            "cancelled verify must leave original source file intact"
        );
    }

    #[test]
    fn crt7_m3_zip_vault_detects_and_matches_greek_final_sigma_pairs() {
        let dir = tempdir().expect("tempdir");
        let pw = b"Crt7M3ZipVaultPass#2026";

        // 1. `pack_paths_to_zip_tfs2_atomic` must reject Greek Final Sigma collisions across two
        //    distinct source folders yielding the same archive basename (`AΣ` vs `Aσ`, `AΣ.123` vs
        //    `Aσ.123`, `Οσ` vs `ΟΣ`).
        for (idx, (a, b)) in [("AΣ", "Aσ"), ("AΣ.123", "Aσ.123"), ("Οσ", "ΟΣ")]
            .iter()
            .enumerate()
        {
            let d1 = dir.path().join(format!("p1_{idx}"));
            let d2 = dir.path().join(format!("p2_{idx}"));
            fs::create_dir_all(&d1).expect("mkdir d1");
            fs::create_dir_all(&d2).expect("mkdir d2");
            let fa = d1.join(a);
            let fb = d2.join(b);
            fs::write(&fa, b"alpha").expect("write fa");
            fs::write(&fb, b"beta").expect("write fb");
            let vault = dir.path().join(format!("pack_collide_{idx}.zip.tfs2"));
            let err = pack_paths_to_zip_tfs2_atomic(&[fa, fb], &vault, pw, true, false, None)
                .expect_err("expected PathCollision for Greek Final Sigma pair");
            assert!(
                matches!(err, ArchiveError::Crypto(CryptoError::PathCollision { .. })),
                "CRT7-M3 pack ({a:?}, {b:?}): expected PathCollision, got {err:?}"
            );
            assert!(!vault.exists());
        }

        // 2. `update_tfs2_zip_atomic` PutBytes, AddDiskFile, and DeleteEntry must match existing
        //    entries across ALL 4 Greek Final Sigma pairs without leaving duplicate entries!
        for (idx, (orig_name, mut_name)) in [
            ("AΣ", "Aσ"),
            ("AΣ.123", "Aσ.123"),
            ("AΣ/file.txt", "Aσ/file.txt"),
            ("Οσ", "ΟΣ"),
        ]
        .iter()
        .enumerate()
        {
            let vault = dir.path().join(format!("update_sigma_{idx}.zip.tfs2"));
            let items = vec![
                ZipPackItem::Memory {
                    archive_path: Zeroizing::new((*orig_name).to_owned()),
                    data: Zeroizing::new(b"v1-original".to_vec()),
                    modified_unix_secs: Some(1_700_000_000),
                    compress: true,
                },
                ZipPackItem::Memory {
                    archive_path: Zeroizing::new(String::from("keep.txt")),
                    data: Zeroizing::new(b"keep-me".to_vec()),
                    modified_unix_secs: Some(1_700_000_000),
                    compress: true,
                },
            ];
            pack_items_to_zip_tfs2_atomic(&items, &vault, pw, false, None).expect("pack init");

            // PutBytes with alternate sigma case must REPLACE (not duplicate) the entry.
            update_tfs2_zip_atomic(
                &vault,
                pw,
                &[ZipVaultMutation::PutBytes {
                    path: Zeroizing::new((*mut_name).to_owned()),
                    data: Zeroizing::new(b"v2-replaced".to_vec()),
                    compress: true,
                }],
                DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES,
                None,
            )
            .expect("PutBytes alternate sigma");

            let ra = SecureRandomAccessReader::open(&vault, pw, None).expect("open after PutBytes");
            let mut zip = StreamingZipArchive::open(
                SecureSeekSource::from_random_access(ra),
                StreamingZipLimits::default(),
            )
            .expect("zip open after PutBytes");
            assert_eq!(
                zip.entries().len(),
                2,
                "CRT7-M3 PutBytes ({orig_name:?} -> {mut_name:?}) must replace, not duplicate"
            );
            let idx_mut = zip
                .entries()
                .iter()
                .position(|e| e.name.as_str() == *mut_name)
                .expect("replaced entry present");
            let data_v2 = zip.read_entry_bytes(idx_mut, None).expect("extract v2");
            assert_eq!(data_v2.as_bytes(), b"v2-replaced");
            drop(zip);

            // AddDiskFile with original sigma case must REPLACE `mut_name`.
            let disk_src = dir.path().join(format!("disk_sigma_{idx}.bin"));
            fs::write(&disk_src, b"v3-from-disk").expect("write disk src");
            update_tfs2_zip_atomic(
                &vault,
                pw,
                &[ZipVaultMutation::AddDiskFile {
                    archive_path: Zeroizing::new((*orig_name).to_owned()),
                    disk_path: disk_src,
                    compress: true,
                }],
                DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES,
                None,
            )
            .expect("AddDiskFile alternate sigma");

            let ra2 = SecureRandomAccessReader::open(&vault, pw, None).expect("open after Add");
            let zip2 = StreamingZipArchive::open(
                SecureSeekSource::from_random_access(ra2),
                StreamingZipLimits::default(),
            )
            .expect("zip open after Add");
            assert_eq!(
                zip2.entries().len(),
                2,
                "CRT7-M3 AddDiskFile ({mut_name:?} -> {orig_name:?}) must replace, not duplicate"
            );
            drop(zip2);

            // DeleteEntry with alternate sigma case must DELETE `orig_name` (and for `AΣ/file.txt`,
            // deleting directory prefix `Aσ/` must also delete it!).
            update_tfs2_zip_atomic(
                &vault,
                pw,
                &[ZipVaultMutation::DeleteEntry {
                    path: Zeroizing::new((*mut_name).to_owned()),
                }],
                DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES,
                None,
            )
            .expect("DeleteEntry alternate sigma");

            let ra3 = SecureRandomAccessReader::open(&vault, pw, None).expect("open after Delete");
            let zip3 = StreamingZipArchive::open(
                SecureSeekSource::from_random_access(ra3),
                StreamingZipLimits::default(),
            )
            .expect("zip open after Delete");
            assert_eq!(
                zip3.entries().len(),
                1,
                "CRT7-M3 DeleteEntry ({orig_name:?} via {mut_name:?}) must delete entry"
            );
            assert_eq!(zip3.entries()[0].name.as_str(), "keep.txt");
        }
    }

    #[test]
    fn crt8_l07_pack_and_update_reject_file_vs_directory_ntfs_prefix_collisions_both_orders() {
        let dir = tempdir().expect("tempdir");
        let pw = b"Crt8L07PrefixCollision#2026";

        let d1 = dir.path().join("d1");
        let d2 = dir.path().join("d2");
        let sub_dir = d2.join("Aσ");
        fs::create_dir_all(&d1).expect("mkdir d1");
        fs::create_dir_all(&sub_dir).expect("mkdir d2/Aσ");
        let file_a = d1.join("AΣ");
        fs::write(&file_a, b"file-named-asigma").expect("write d1/AΣ");
        fs::write(sub_dir.join("child.txt"), b"child-inside-dir").expect("write child.txt");

        // Order 1: [file AΣ, dir Aσ/child.txt] -> PathCollision
        let vault1 = dir.path().join("collide_order1.zip.tfs2");
        let err1 = pack_paths_to_zip_tfs2_atomic(
            &[file_a.clone(), sub_dir.clone()],
            &vault1,
            pw,
            true,
            false,
            None,
        )
        .expect_err("CRT8-L07 order 1 must reject FILE AΣ + DIR Aσ/child.txt");
        assert!(
            matches!(
                err1,
                ArchiveError::Crypto(CryptoError::PathCollision { .. })
            ),
            "expected PathCollision (order 1), got {err1:?}"
        );
        assert!(!vault1.exists());

        // Order 2: [dir Aσ/child.txt, file AΣ] -> PathCollision
        let vault2 = dir.path().join("collide_order2.zip.tfs2");
        let err2 =
            pack_paths_to_zip_tfs2_atomic(&[sub_dir, file_a], &vault2, pw, true, false, None)
                .expect_err("CRT8-L07 order 2 must reject DIR Aσ/child.txt + FILE AΣ");
        assert!(
            matches!(
                err2,
                ArchiveError::Crypto(CryptoError::PathCollision { .. })
            ),
            "expected PathCollision (order 2), got {err2:?}"
        );
        assert!(!vault2.exists());

        // Order 3 & 4: `update_tfs2_zip_atomic` must reject adding `Aσ/child.txt` to vault with
        // `AΣ`, AND reject adding `AΣ` to vault with `Aσ/child.txt`.
        let vault3 = dir.path().join("update_file_then_dir.zip.tfs2");
        pack_items_to_zip_tfs2_atomic(
            &[ZipPackItem::Memory {
                archive_path: Zeroizing::new(String::from("AΣ")),
                data: Zeroizing::new(b"file-body".to_vec()),
                modified_unix_secs: Some(1_700_000_000),
                compress: true,
            }],
            &vault3,
            pw,
            false,
            None,
        )
        .expect("pack vault3");
        let err3 = update_tfs2_zip_atomic(
            &vault3,
            pw,
            &[ZipVaultMutation::PutBytes {
                path: Zeroizing::new(String::from("Aσ/child.txt")),
                data: Zeroizing::new(b"child-body".to_vec()),
                compress: true,
            }],
            DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES,
            None,
        )
        .expect_err("CRT8-L07 update must reject child under existing file AΣ");
        assert!(matches!(
            err3,
            ArchiveError::Crypto(CryptoError::PathCollision { .. })
        ));

        let vault4 = dir.path().join("update_dir_then_file.zip.tfs2");
        pack_items_to_zip_tfs2_atomic(
            &[ZipPackItem::Memory {
                archive_path: Zeroizing::new(String::from("Aσ/child.txt")),
                data: Zeroizing::new(b"child-body".to_vec()),
                modified_unix_secs: Some(1_700_000_000),
                compress: true,
            }],
            &vault4,
            pw,
            false,
            None,
        )
        .expect("pack vault4");
        let err4 = update_tfs2_zip_atomic(
            &vault4,
            pw,
            &[ZipVaultMutation::PutBytes {
                path: Zeroizing::new(String::from("AΣ")),
                data: Zeroizing::new(b"file-body".to_vec()),
                compress: true,
            }],
            DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES,
            None,
        )
        .expect_err("CRT8-L07 update must reject file colliding with existing dir prefix Aσ/");
        assert!(matches!(
            err4,
            ArchiveError::Crypto(CryptoError::PathCollision { .. })
        ));
    }

    #[test]
    fn crt9_l04_rejects_duplicate_explicit_empty_dirs_and_symmetric_empty_nonempty_root_dirs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pw = b"Crt9L04CollisionPass#2026";

        // 1. Duplicate explicit EmptyDir (`AΣ/` + `Aσ/`) must be rejected cleanly.
        let dup_empty_vault = dir.path().join("dup_empty.zip.tfs2");
        let err_dup = pack_items_to_zip_tfs2_atomic(
            &[
                ZipPackItem::EmptyDir {
                    archive_path: Zeroizing::new(String::from("A\u{03A3}/")),
                    modified_unix_secs: Some(1_700_000_000),
                },
                ZipPackItem::EmptyDir {
                    archive_path: Zeroizing::new(String::from("A\u{03C3}/")),
                    modified_unix_secs: Some(1_700_000_000),
                },
            ],
            &dup_empty_vault,
            pw,
            false,
            None,
        )
        .expect_err("CRT9-L04 must reject duplicate explicit EmptyDir AΣ/ + Aσ/");
        assert!(matches!(
            err_dup,
            ArchiveError::Crypto(CryptoError::PathCollision { .. })
        ));

        // 2. Valid parent explicit EmptyDir + child File update MUST remain allowed.
        let valid_parent_vault = dir.path().join("valid_parent.zip.tfs2");
        pack_items_to_zip_tfs2_atomic(
            &[
                ZipPackItem::EmptyDir {
                    archive_path: Zeroizing::new(String::from("folder/")),
                    modified_unix_secs: Some(1_700_000_000),
                },
                ZipPackItem::Memory {
                    archive_path: Zeroizing::new(String::from("folder/child.txt")),
                    data: Zeroizing::new(b"hello".to_vec()),
                    modified_unix_secs: Some(1_700_000_000),
                    compress: true,
                },
            ],
            &valid_parent_vault,
            pw,
            false,
            None,
        )
        .expect("CRT9-L04 valid parent EmptyDir + child File must succeed");
        update_tfs2_zip_atomic(
            &valid_parent_vault,
            pw,
            &[ZipVaultMutation::PutBytes {
                path: Zeroizing::new(String::from("folder/second.txt")),
                data: Zeroizing::new(b"second".to_vec()),
                compress: true,
            }],
            DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES,
            None,
        )
        .expect("CRT9-L04 update on vault with parent EmptyDir + child File must succeed");

        // 3. Colliding empty + non-empty root dirs MUST reject symmetrically in BOTH orders.
        let d1_foo = dir.path().join("d1").join("foo");
        let d2_foo = dir.path().join("d2").join("FOO");
        fs::create_dir_all(&d1_foo).expect("mkdir d1/foo");
        fs::create_dir_all(&d2_foo).expect("mkdir d2/FOO");
        fs::write(d2_foo.join("inside.txt"), b"non-empty-content").expect("write inside.txt");

        let out_order1 = dir.path().join("order1.zip.tfs2");
        let err_o1 = pack_paths_to_zip_tfs2_atomic(
            &[d1_foo.clone(), d2_foo.clone()],
            &out_order1,
            pw,
            true,
            false,
            None,
        )
        .expect_err("CRT9-L04 order [empty d1/foo, non-empty d2/FOO] must reject");
        assert!(matches!(
            err_o1,
            ArchiveError::Crypto(CryptoError::PathCollision { .. })
        ));

        let out_order2 = dir.path().join("order2.zip.tfs2");
        let err_o2 =
            pack_paths_to_zip_tfs2_atomic(&[d2_foo, d1_foo], &out_order2, pw, true, false, None)
                .expect_err("CRT9-L04 order [non-empty d2/FOO, empty d1/foo] must reject");
        assert!(matches!(
            err_o2,
            ArchiveError::Crypto(CryptoError::PathCollision { .. })
        ));
    }
}
