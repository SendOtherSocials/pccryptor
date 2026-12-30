pub mod age_format;
pub mod archive_formats;
pub mod cshake;
pub mod engine;
pub mod error;
pub mod format;
pub mod i18n;
pub mod io_util;
pub mod kdf;
pub mod office_docs;
pub mod password_gen;
pub mod secure_mem;
pub mod secure_zip;
pub mod sos_ssp1;
pub mod sos_tfs1;
pub mod streaming_zip;
pub mod threefish;
pub mod vault_ops;
pub mod viewer;
pub mod zip_vault;

pub use age_format::{
    decode_age_armor, decrypt_age_auto_bytes_to_memory, decrypt_age_bytes_locked,
    decrypt_age_bytes_to_memory, decrypt_age_file_atomic, decrypt_age_to_memory, encode_age_armor,
    encrypt_age_bytes, encrypt_age_file_atomic, encrypt_age_file_atomic_with_shred,
    encrypt_age_stream_to_writer, inspect_age_file, verify_age_file, AgeDecryptCredentials,
    AgeEncryptTarget, AgeInspected, AgeStanza, AgeX25519Identity, AgeX25519Recipient,
    AGE_ARMOR_BEGIN, AGE_ARMOR_END, AGE_FILE_KEY_BYTES, AGE_PAYLOAD_NONCE_BYTES,
    AGE_POLY1305_TAG_BYTES, AGE_STREAM_CHUNK_BYTES, AGE_VERSION_LINE,
    DEFAULT_AGE_SCRYPT_WORK_FACTOR, DEFAULT_MAX_AGE_SCRYPT_WORK_FACTOR, MIN_AGE_SCRYPT_WORK_FACTOR,
};

pub use archive_formats::{
    detect_archive_format, localize_crypto_format_reason_ru, localize_io_error_text_ru,
    localize_zip_archive_error_text_ru, natural_cmp, ArchiveEntryEncryption, ArchiveEntryInfo,
    ArchiveError, ArchiveFormat, ArchiveIntegrityReport, ArchiveLimits, ArchiveOpenMode,
    ArchiveRamBudget, ArchiveTree, ArchiveTreeItem, FileTypeFilter, NestedArchiveFrame,
    NestedArchiveStack, NestedContainerCredentials, NestedPushResult, RamBudgetLease, SortColumn,
    UniversalArchive, DEFAULT_ARCHIVE_CUMULATIVE_RAM_BUDGET, DEFAULT_ARCHIVE_DECODER_MEM_KB,
    DEFAULT_ARCHIVE_MAX_ENTRY_BYTES, DEFAULT_ARCHIVE_MAX_TOTAL_BYTES, MAX_ARCHIVE_NESTING_DEPTH,
    PLAIN_ARCHIVE_BANNER_RU, RAR_UNSUPPORTED_NOTICE_RU,
};
pub use engine::{
    canonicalize_best_effort, check_path_overlap, process_path,
    validate_dest_ancestors_no_symlinks, validate_file_output_path,
    validate_path_ancestors_no_symlinks, verify_path, BatchOptions, BatchSummary, LegacyTfs1Policy,
    OperationMode, ProgressSnapshot, SymlinkPolicy, VerifyBatchSummary, VerifyOptions,
};
pub use error::CryptoError;
pub use format::{
    decrypt_file_atomic, decrypt_file_atomic_with_legacy, decrypt_stream_auto,
    decrypt_stream_auto_with_legacy, encrypt_file_atomic, encrypt_stream,
    encrypt_tfs1_stream_with_salt, encrypt_tfs2_stream_with_salt, expected_ciphertext_len,
    expected_tfs1_total_len, expected_tfs2_total_len, inspect_file, is_reparse_or_symlink,
    path_asserts_authenticated_container, read_header, verify_file, verify_file_with_legacy,
    DecryptedSummary, FileFormat, InspectedFile, ParsedHeader, VerificationSummary, MAGIC_TFS1,
    MAGIC_TFS2, PAD_BYTE, TFS1_HEADER_LEN, TFS2_HEADER_LEN, TFS2_VERSION_1,
};
pub use i18n::{
    archive_open_mode_banner, container_kind_label, content_kind_label, detect_default_lang,
    detect_os_ui_lang, file_type_filter_label, format_archive_error, format_crypto_error,
    lang_from_win32_langid, legacy_tfs1_archive_banner, legacy_tfs1_no_mac_shred_notice,
    localize_crypto_format_reason, localize_io_error_text, localize_zip_archive_error_text,
    office_default_sheet_name, office_docx_empty_placeholder, office_embedded_images_heading,
    office_image_word, office_slide_banner, office_slide_images_heading,
    office_speaker_notes_heading, pick, plain_archive_banner, plural_bytes_for_lang,
    rar_unsupported_notice, shred_storage_notice_short, ssd_wear_leveling_notice,
    weak_zipcrypto_banner, Lang, ALL_LANGS,
};
pub use io_util::{
    ntfs_case_fold_zeroizing, read_dir_zeroizing, read_exact_or_clean_eof, read_full_or_eof,
    AtomicTempFile, ZeroizedPathKey, ZeroizingBufReader, ZeroizingBufWriter, ZeroizingDirEntry,
};
pub use kdf::{
    derive_tfs1_key, derive_tfs2_keys, generate_salt, pbkdf2_hmac_sha256, StreamingHmacSha256,
    Tfs2Keys, HMAC_SHA256_LEN, MASTER_KEY_LEN, PBKDF2_ITERATIONS, SALT_LEN, TFS1_CSHAKE_N,
    TFS1_CSHAKE_S, TFS2_CSHAKE_N, TFS2_ENC_CSHAKE_S, TFS2_MAC_CSHAKE_S, TFS2_MAC_KEY_LEN,
    THREEFISH_KEY_LEN,
};
pub use office_docs::{
    parse_docx, parse_pptx, parse_xlsx, plural_bytes_ru, DocxBlock, DocxDocument, EmbeddedImage,
    OfficeError, PptxPresentation, PptxSlide, XlsxSheet, XlsxWorkbook, MAX_OFFICE_XML_ATTRS,
};
pub use password_gen::{
    generate_password, GeneratedPassword, PasswordCharset, PasswordGenOptions, PasswordStyle,
    PASSWORD_GEN_DEFAULT_LEN, PASSWORD_GEN_MAX_LEN, PASSWORD_GEN_MIN_LEN,
};
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
pub use secure_mem::pccryptor_tls_thread_dacl_callback;
pub use secure_mem::{
    critical_startup_mitigations_degraded, dll_load_notification_registered,
    emergency_wipe_all_secrets, emergency_wipe_registry_overflow_count, ensure_rayon_pool_hardened,
    harden_current_thread_dacl, harden_process_startup, init_secure_memory,
    last_process_dacl_os_error, last_thread_dacl_os_error, last_virtual_lock_os_error,
    missing_critical_startup_mitigations, os_csprng_fill, process_dacl_hardened,
    process_dacl_hardening_failed, register_emergency_wipe_hook, startup_hardening_flags,
    sweep_process_threads_dacl, sweep_process_threads_dacl_if_dll_loaded,
    sweep_process_threads_dacl_throttled, thread_dacl_failure_count, virtual_lock_failure_count,
    working_set_status, LockedBytes, LockedSecret, LockedU64Array, ProcessHardeningReport,
    WorkingSetStatus, ZeroizingSystemAllocator, CRITICAL_STARTUP_MITIGATION_MASK,
};
pub use secure_zip::{
    build_zip_in_memory, is_windows_reserved_stem, sanitize_zip_entry_path, SecureZipArchive,
    ZipEntryMeta, ZipError, ZipLimits, DEFAULT_ZIP_MAX_COMPRESSION_RATIO, DEFAULT_ZIP_MAX_ENTRIES,
    DEFAULT_ZIP_MAX_ENTRY_BYTES, DEFAULT_ZIP_MAX_TOTAL_BYTES,
};
pub use sos_ssp1::{
    build_ssp1_hpke_info, compute_canonical_fingerprint, compute_recipient_key_id, crc32c_slices,
    decapsulate_with_seed, decode_base64url_nopad, decode_sospq1_c01, decrypt_ssp1_bytes_to_memory,
    decrypt_ssp1_file_atomic, decrypt_ssp1_text, decrypt_ssp1_to_memory, deterministic_chunk_count,
    encapsulate_deterministic, encapsulate_fresh, encode_base64url_nopad, encode_sospq1_c01,
    encrypt_ssp1_file_atomic, encrypt_ssp1_file_atomic_with_shred, encrypt_ssp1_stream_to_writer,
    encrypt_ssp1_text, inspect_ssp1_file, is_valid_encapsulation_key, is_valid_safe_basename,
    parse_ssp1_header_from_reader, sanitize_safe_basename, verify_ssp1_file, ContactTrustState,
    DecryptedSsp1FileMeta, DecryptedSsp1Text, FingerprintCard, HpkeBaseContext, PqKeyPair, PqSuite,
    PqVault, PublicKeyCard, Ssp1EncryptOptions, Ssp1Header, Ssp1RecipientSlot, VaultOwnKey,
    VaultPeerContact, VaultReplayEntry, CONTENT_TYPE_FILE, CONTENT_TYPE_SELF_ARCHIVE,
    CONTENT_TYPE_TEXT, FALLBACK_DECRYPTED_FILENAME, FLAG_CHUNKED, FLAG_HAS_RECIPIENT_HINT,
    MAX_ANONYMOUS_HINT_KEYS, MAX_NF20_RECIPIENTS, MLKEM_SEED_BYTES, SOSPQ1_ASCII_PREFIX,
    SSBK_MAGIC, SSBK_VERSION_1, SSFP1_ASCII_PREFIX, SSFP1_BINARY_BYTES, SSFP1_MAGIC, SSP1_MAGIC,
    SSP1_VERSION_1, SSP1_VERSION_2, SSPK1_ASCII_PREFIX, SSPK1_MAGIC,
};
pub use sos_tfs1::{
    decrypt_sos_tfs1_bytes_to_memory, decrypt_sos_tfs1_extract_to_dir, decrypt_sos_tfs1_to_memory,
    decrypt_sos_tfs1_to_zip_atomic, encrypt_file_to_sos_tfs1_compat_atomic,
    encrypt_file_to_sos_tfs1_compat_atomic_with_shred, encrypt_sos_tfs1_compat_atomic,
    inspect_sos_tfs1_file, is_sos_tfs1_file, SosTfs1ExtractSummary, SosTfs1Inspected,
    SOS_TFS1_HEADER_LEN, SOS_TFS1_PAD_BYTE,
};
pub use streaming_zip::{
    dos_datetime_to_unix, unix_to_dos_datetime, SecureSeekSource, SecureSubRangeReader,
    SecureTfsStreamReader, StreamingZipArchive, StreamingZipEntry, StreamingZipLimits,
    ZipEncryptionKind, DEFAULT_STREAM_ZIP_MAX_CENTRAL_DIR_BYTES,
    DEFAULT_STREAM_ZIP_MAX_COMPRESSION_RATIO, DEFAULT_STREAM_ZIP_MAX_DECLARED_ENTRY_BYTES,
    DEFAULT_STREAM_ZIP_MAX_ENTRIES, DEFAULT_STREAM_ZIP_MAX_EXTRACT_ENTRY_BYTES,
    WEAK_ZIPCRYPTO_BANNER_RU, ZIP_METHOD_DEFLATE, ZIP_METHOD_STORED, ZIP_METHOD_WINZIP_AES,
};
pub use threefish::{
    block_counter_tweak, Threefish1024, THREEFISH_BLOCK_BYTES, THREEFISH_TWEAK_BYTES,
};
pub use vault_ops::{
    audit_vault_path, delete_file_optional_zero_overwrite,
    delete_file_optional_zero_overwrite_cancellable, ensure_distinct_source_and_dest,
    reject_same_existing_file_identity, remove_empty_source_tree_safe, shred_file_best_effort,
    shred_file_best_effort_cancellable, shred_source_paths_dedup_safe,
    validate_dir_safe_to_shred_remove, verify_committed_tfs_and_shred,
    verify_committed_tfs_and_shred_with_hash, verify_dest_then_shred_source, VaultAuditCredentials,
    VaultAuditSummary, LEGACY_TFS1_NO_MAC_SHRED_NOTICE_RU, SHRED_STORAGE_NOTICE_SHORT_RU,
    SSD_WEAR_LEVELING_NOTICE_RU,
};
pub use viewer::{
    classify_container_bytes_for_entry, decrypt_container_bytes_to_memory,
    decrypt_container_bytes_to_memory_with_legacy, decrypt_tfs_bytes_to_memory,
    decrypt_tfs_bytes_to_memory_with_legacy, decrypt_to_zeroizing_vec,
    decrypt_to_zeroizing_vec_with_legacy, detect_container_kind, detect_container_kind_disk_prefix,
    detect_container_kind_from_bytes, detect_container_kind_from_name, detect_content_kind,
    detect_content_kind_full, encrypt_bytes_to_tfs1_atomic, encrypt_bytes_to_tfs2_atomic,
    list_sibling_encrypted_files, original_display_name, sniff_media_magic_kind,
    strip_outer_encrypted_suffixes, ContainerKind, ContentKind, DecryptedMemory,
    SecureRandomAccessReader, DEFAULT_RANDOM_ACCESS_WINDOW_BYTES, DEFAULT_VIEWER_MAX_RAM_BYTES,
    MAX_RANDOM_ACCESS_WINDOW_BYTES,
};
pub use zip_vault::{
    pack_items_to_zip_tfs2_atomic, pack_items_to_zip_tfs2_writer, pack_paths_to_zip_tfs2_atomic,
    pack_paths_to_zip_tfs2_atomic_with_shred, update_tfs2_zip_atomic,
    update_tfs2_zip_atomic_with_shred, ZipPackItem, ZipVaultMutation, ZipVaultSummary,
    DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES, STREAM_ZIP_VAULT_COMPRESS_THRESHOLD_BYTES,
};
