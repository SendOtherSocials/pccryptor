use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use aes_gcm::aead::{Aead, AeadInPlace, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};
use ml_kem::kem::{Decapsulate, EncapsulationKey};
use ml_kem::{
    Ciphertext, EncapsulateDeterministic, Encoded, EncodedSizeUser, KemCore, MlKem1024,
    MlKem1024Params, MlKem768, MlKem768Params, B32,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::cshake::cshake256_expand;
use crate::error::CryptoError;
use crate::format::{is_reparse_or_symlink, FormatStackScrubGuard};
use crate::io_util::{read_full_or_eof, AtomicTempFile, ZeroizingBufReader, ZeroizingBufWriter};
use crate::kdf::{
    generate_salt, pbkdf2_hmac_sha256_cancellable, StreamingHmacSha256, MASTER_KEY_LEN,
    PBKDF2_ITERATIONS, SALT_LEN,
};
use crate::secure_mem::{os_csprng_fill, LockedBox, LockedBytes, LockedSecret};
use crate::vault_ops::verify_dest_then_shred_source;
use crate::viewer::{ContainerKind, DecryptedMemory};

/// `SSP1` binary envelope magic bytes.
pub const SSP1_MAGIC: [u8; 4] = *b"SSP1";
/// Single-recipient `SendOtherSocials` `SSP1` envelope version (`0x01`).
pub const SSP1_VERSION_1: u8 = 0x01;
/// `NF-20` multi-recipient `SSP1` envelope version (`0x02`).
pub const SSP1_VERSION_2: u8 = 0x02;
/// Inner `SSP1` text/META frame version (`0x01`).
pub const SSP1_INNER_FRAME_VERSION: u8 = 0x01;

/// `SSP1` content type: single-shot UTF-8 text.
pub const CONTENT_TYPE_TEXT: u8 = 0x01;
/// `SSP1` content type: chunked file.
pub const CONTENT_TYPE_FILE: u8 = 0x02;
/// `SSP1` content type: self-archive (single-shot text or chunked file).
pub const CONTENT_TYPE_SELF_ARCHIVE: u8 = 0x03;

/// `SSP1` header flag bit 0: non-zero 8-byte recipient key ID hint present.
pub const FLAG_HAS_RECIPIENT_HINT: u8 = 0x01;
/// `SSP1` header flag bit 1: 64 KiB chunked streaming payload (`META` + `DATA` records).
pub const FLAG_CHUNKED: u8 = 0x02;
const RESERVED_FLAGS_MASK: u8 = 0xFC;

/// Chunked `SSP1` AAD role byte for `META` record (`seq = 0`).
pub const RECORD_ROLE_META: u8 = 0x01;
/// Chunked `SSP1` AAD role byte for `DATA` records (`seq = 1..=N`).
pub const RECORD_ROLE_DATA: u8 = 0x02;

/// Log2 chunk size for chunked `SSP1` files (`2^16 = 65,536` bytes).
pub const CHUNK_SIZE_LOG2_64K: u8 = 0x10;
/// Plaintext byte size of every non-final chunked `SSP1` `DATA` record.
pub const CHUNK_SIZE_BYTES: usize = 65_536;
/// AES-GCM authentication tag size in bytes.
pub const GCM_TAG_BYTES: usize = 16;
/// AES-GCM nonce size in bytes.
pub const GCM_NONCE_BYTES: usize = 12;

/// Maximum UTF-8 bytes allowed in single-shot `SSP1` text payload (`256 KiB`).
pub const MAX_TEXT_PLAINTEXT_BYTES: usize = 262_144;
/// Maximum zero-padding bytes allowed in single-shot `SSP1` text payload.
pub const MAX_TEXT_PAD_BYTES: usize = 255;
/// Minimum valid single-shot `SSP1` ciphertext length (`22B` inner frame + `16B` GCM tag).
pub const MIN_TEXT_CT_LEN: usize = 38;
/// Maximum valid single-shot `SSP1` ciphertext length (`22 + 262144 + 255 + 16`).
pub const MAX_TEXT_CT_LEN: usize = 262_437;
/// Minimum valid `SSP1` `META` ciphertext length (`28B` empty filename/MIME + `16B` tag).
pub const MIN_META_CT_LEN: usize = 44;
/// Maximum valid `SSP1` `META` ciphertext length (`28 + 255 + 127 + 16`).
pub const MAX_META_CT_LEN: usize = 426;
/// Maximum declared file size in `SSP1` `META` (`4 GiB`).
pub const MAX_FILE_SIZE_BYTES: u64 = 4_294_967_296;
/// Maximum UTF-8 byte length of filename in `SSP1` `META`.
pub const MAX_FILENAME_UTF8_BYTES: usize = 255;
/// Maximum ASCII byte length of MIME type in `SSP1` `META`.
pub const MAX_MIME_ASCII_BYTES: usize = 127;
/// Maximum recipients supported in an `NF-20` multi-recipient `SSP1 v2` envelope.
pub const MAX_NF20_RECIPIENTS: usize = 32;
/// Maximum anonymous-hint key trial cap matching `SendOtherSocials` `Ssp1Envelope.java`.
pub const MAX_ANONYMOUS_HINT_KEYS: usize = 8;
/// Fallback decrypted filename when `META` filename is empty.
pub const FALLBACK_DECRYPTED_FILENAME: &str = "decrypted_file.bin";

/// `SSPK1` public key card binary magic (`5` bytes).
pub const SSPK1_MAGIC: [u8; 5] = *b"SSPK1";
/// `SSFP1` verification fingerprint card binary magic (`5` bytes).
pub const SSFP1_MAGIC: [u8; 5] = *b"SSFP1";
/// ASCII prefix for `SSPK1` public key cards.
pub const SSPK1_ASCII_PREFIX: &str = "SOSPK1:";
/// ASCII prefix for `SSFP1` verification fingerprint cards.
pub const SSFP1_ASCII_PREFIX: &str = "SOSFP1:";
/// ASCII prefix for Layer-1 `C01` `SOSPQ1:` text transport framing (`L2 || CRC32C`).
pub const SOSPQ1_ASCII_PREFIX: &str = "SOSPQ1:";
/// Binary length of an `SSFP1` fingerprint card.
pub const SSFP1_BINARY_BYTES: usize = 48;
/// FIPS 203 ML-KEM seed byte length (`d || z = 64` bytes).
pub const MLKEM_SEED_BYTES: usize = 64;

/// `.ssbk` portable encrypted PQ vault backup magic (`4` bytes).
pub const SSBK_MAGIC: [u8; 4] = *b"SSBK";
/// `.ssbk` envelope version (`0x01`).
pub const SSBK_VERSION_1: u8 = 0x01;
const SSBK_HEADER_LEN: usize = 4 + 1 + SALT_LEN + GCM_NONCE_BYTES;
const SSBK_CSHAKE_N: &[u8] = b"KDF";
const SSBK_CSHAKE_S: &[u8] = b"SendOtherSocials/SSBK/EncKey/v1";

const HPKE_V1_PREFIX: &[u8] = b"HPKE-v1";
const HPKE_SUITE_PREFIX: &[u8] = b"HPKE";
const HPKE_KDF_HKDF_SHA256: u16 = 0x0001;
const HPKE_AEAD_AES_128_GCM: u16 = 0x0001;
const HPKE_AEAD_AES_256_GCM: u16 = 0x0002;
const INFO_DOMAIN_PREFIX: &[u8] = b"SendOtherSocials-PQ-Envelope-v1";
const KEY_ID_DOMAIN: &[u8] = b"SSPK1-ID";
const NF20_WRAP_DOMAIN: &[u8] = b"SSP1-NF20-WRAP";
const NF20_PAYLOAD_INFO: &[u8] = b"SSP1-NF20-PAYLOAD-v2";
const MLKEM_MODULUS_Q: u16 = 3329;
const IO_BUF_BYTES: usize = 256 * 1024;

/// Post-Quantum KEM suites supported by `SendOtherSocials` `SSP1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqSuite {
    /// `PQ-A` (`0x0101`): FIPS 203 `ML-KEM-768` + HPKE Base `AES-256-GCM`.
    PqA,
    /// `PQ-B` (`0x0102`): FIPS 203 `ML-KEM-1024` + HPKE Base `AES-256-GCM`.
    PqB,
}

impl PqSuite {
    /// Parses a wire `suite_id` (`0x0101` or `0x0102`).
    ///
    /// # Errors
    /// Returns [`CryptoError::UnsupportedSuite`] for unknown suite identifiers.
    pub const fn from_suite_id(suite_id: u16) -> Result<Self, CryptoError> {
        match suite_id {
            0x0101 => Ok(Self::PqA),
            0x0102 => Ok(Self::PqB),
            other => Err(CryptoError::UnsupportedSuite { suite_id: other }),
        }
    }

    /// Returns the 16-bit big-endian wire suite identifier.
    #[must_use]
    pub const fn suite_id(self) -> u16 {
        match self {
            Self::PqA => 0x0101,
            Self::PqB => 0x0102,
        }
    }

    /// Returns the `draft-ietf-hpke-pq-05` KEM identifier (`0x0041` / `0x0042`).
    #[must_use]
    pub const fn hpke_kem_id(self) -> u16 {
        match self {
            Self::PqA => 0x0041,
            Self::PqB => 0x0042,
        }
    }

    /// Returns the ML-KEM module rank `k` (`3` for 768, `4` for 1024).
    #[must_use]
    pub const fn rank_k(self) -> usize {
        match self {
            Self::PqA => 3,
            Self::PqB => 4,
        }
    }

    /// Returns the exact FIPS 203 encapsulation key byte length (`1184` or `1568`).
    #[must_use]
    pub const fn ek_len(self) -> usize {
        match self {
            Self::PqA => 1184,
            Self::PqB => 1568,
        }
    }

    /// Returns the exact FIPS 203 KEM ciphertext byte length (`1088` or `1568`).
    #[must_use]
    pub const fn enc_len(self) -> usize {
        match self {
            Self::PqA => 1088,
            Self::PqB => 1568,
        }
    }

    /// Returns the exact `SSPK1` binary card length (`1200` or `1584`).
    #[must_use]
    pub const fn sspk1_len(self) -> usize {
        16 + self.ek_len()
    }

    /// Returns a human-readable suite name.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::PqA => "PQ-A (ML-KEM-768)",
            Self::PqB => "PQ-B (ML-KEM-1024)",
        }
    }
}

/// Computes Castagnoli CRC-32C (`0x82F63B78`) over multiple byte slices.
#[must_use]
pub fn crc32c_slices(slices: &[&[u8]]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for slice in slices {
        for &b in *slice {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = 0u32.wrapping_sub(crc & 1);
                crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
            }
        }
    }
    !crc
}

const B64URL_ENCODE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes `input` into canonical unpadded RFC 4648 §5 `Base64URL`.
#[must_use]
pub fn encode_base64url_nopad(input: &[u8]) -> String {
    let out_len = (input.len().saturating_mul(4)).div_ceil(3);
    let mut out = String::with_capacity(out_len);
    let (chunks, rem) = input.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        let v = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        push_b64url(&mut out, ((v >> 18) & 0x3F) as usize);
        push_b64url(&mut out, ((v >> 12) & 0x3F) as usize);
        push_b64url(&mut out, ((v >> 6) & 0x3F) as usize);
        push_b64url(&mut out, (v & 0x3F) as usize);
    }
    match rem {
        [b0] => {
            let v = u32::from(*b0);
            push_b64url(&mut out, ((v >> 2) & 0x3F) as usize);
            push_b64url(&mut out, ((v & 0x03) << 4) as usize);
        }
        [b0, b1] => {
            let v = (u32::from(*b0) << 8) | u32::from(*b1);
            push_b64url(&mut out, ((v >> 10) & 0x3F) as usize);
            push_b64url(&mut out, ((v >> 4) & 0x3F) as usize);
            push_b64url(&mut out, ((v & 0x0F) << 2) as usize);
        }
        _ => {}
    }
    out
}

fn push_b64url(out: &mut String, idx: usize) {
    if let Some(&ch) = B64URL_ENCODE.get(idx) {
        out.push(char::from(ch));
    }
}

const fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Decodes strict canonical unpadded RFC 4648 §5 `Base64URL`, rejecting padding `=`,
/// non-alphabet characters, `len % 4 == 1`, and non-zero trailing pad bits.
///
/// # Errors
/// Returns [`CryptoError::InvalidFormat`] on any non-canonical `Base64URL` input.
pub fn decode_base64url_nopad(input: &str) -> Result<Vec<u8>, CryptoError> {
    let bytes = input.as_bytes();
    let rem_len = bytes.len() % 4;
    if rem_len == 1 {
        return Err(CryptoError::InvalidFormat {
            format: "Base64URL",
            reason: String::from("invalid unpadded Base64URL length (mod 4 == 1)"),
        });
    }
    let out_cap = (bytes.len() / 4) * 3
        + match rem_len {
            2 => 1,
            3 => 2,
            _ => 0,
        };
    let mut out = Vec::with_capacity(out_cap);

    let (chunks, rem) = bytes.as_chunks::<4>();
    for &[c0, c1, c2, c3] in chunks {
        let (Some(v0), Some(v1), Some(v2), Some(v3)) = (
            b64url_val(c0),
            b64url_val(c1),
            b64url_val(c2),
            b64url_val(c3),
        ) else {
            return Err(CryptoError::InvalidFormat {
                format: "Base64URL",
                reason: String::from("invalid Base64URL character"),
            });
        };
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
    }

    match rem {
        [c0, c1] => {
            let (Some(v0), Some(v1)) = (b64url_val(*c0), b64url_val(*c1)) else {
                return Err(CryptoError::InvalidFormat {
                    format: "Base64URL",
                    reason: String::from("invalid Base64URL character"),
                });
            };
            if (v1 & 0x0F) != 0 {
                return Err(CryptoError::InvalidFormat {
                    format: "Base64URL",
                    reason: String::from("non-canonical trailing bits in Base64URL"),
                });
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        [c0, c1, c2] => {
            let (Some(v0), Some(v1), Some(v2)) =
                (b64url_val(*c0), b64url_val(*c1), b64url_val(*c2))
            else {
                return Err(CryptoError::InvalidFormat {
                    format: "Base64URL",
                    reason: String::from("invalid Base64URL character"),
                });
            };
            if (v2 & 0x03) != 0 {
                return Err(CryptoError::InvalidFormat {
                    format: "Base64URL",
                    reason: String::from("non-canonical trailing bits in Base64URL"),
                });
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        _ => {}
    }

    Ok(out)
}

/// Encodes a Layer-2 binary `SSP1` envelope into Layer-1 `C01` ASCII transport framing:
/// `SOSPQ1:<Base64URL-no-pad(L2 || CRC32C_BE4(L2))>`.
#[must_use]
pub fn encode_sospq1_c01(l2_bytes: &[u8]) -> String {
    let crc = crc32c_slices(&[l2_bytes]);
    let mut framed = Vec::with_capacity(l2_bytes.len().saturating_add(4));
    framed.extend_from_slice(l2_bytes);
    framed.extend_from_slice(&crc.to_be_bytes());
    format!("{SOSPQ1_ASCII_PREFIX}{}", encode_base64url_nopad(&framed))
}

/// Decodes a Layer-1 `C01` `SOSPQ1:` ASCII transport string into raw Layer-2 `SSP1` bytes,
/// verifying canonical unpadded `Base64URL` and the trailing 4-byte Castagnoli CRC-32C checksum.
///
/// # Errors
/// Returns [`CryptoError::InvalidFormat`] on missing prefix, invalid symbols, truncation,
/// or CRC-32C transport mismatch.
pub fn decode_sospq1_c01(text: &str) -> Result<Vec<u8>, CryptoError> {
    let trimmed_start = text.trim_start_matches([' ', '\t', '\r', '\n']);
    let Some(body) = trimmed_start.strip_prefix(SOSPQ1_ASCII_PREFIX) else {
        return Err(CryptoError::InvalidFormat {
            format: "SOSPQ1",
            reason: String::from("missing 'SOSPQ1:' prefix"),
        });
    };
    let clean: String = body
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'))
        .collect();
    let framed = decode_base64url_nopad(&clean)?;
    let Some(payload_len) = framed.len().checked_sub(4) else {
        return Err(CryptoError::InvalidFormat {
            format: "SOSPQ1",
            reason: String::from("C01 carrier payload truncated (missing CRC-32C)"),
        });
    };
    let (Some(l2_bytes), Some(crc_slice)) = (
        framed.get(..payload_len),
        framed.get(payload_len..).and_then(|s| s.first_chunk::<4>()),
    ) else {
        return Err(CryptoError::InvalidFormat {
            format: "SOSPQ1",
            reason: String::from("C01 carrier slice failure"),
        });
    };
    let stored_crc = u32::from_be_bytes(*crc_slice);
    let computed_crc = crc32c_slices(&[l2_bytes]);
    if stored_crc != computed_crc {
        return Err(CryptoError::InvalidFormat {
            format: "SOSPQ1",
            reason: String::from("outer C01 CRC-32C mismatch (truncated or mangled text)"),
        });
    }
    Ok(l2_bytes.to_vec())
}

/// Validates a FIPS 203 ML-KEM encapsulation key: exact length AND every 12-bit coefficient of
/// `t_hat` strictly `< 3329` (FIPS 203 §7.2 encapsulation key check).
#[must_use]
pub fn is_valid_encapsulation_key(suite: PqSuite, ek: &[u8]) -> bool {
    if ek.len() != suite.ek_len() {
        return false;
    }
    let t_hat_bytes = 384 * suite.rank_k();
    let Some(t_hat) = ek.get(..t_hat_bytes) else {
        return false;
    };
    let (chunks, rem) = t_hat.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        let c0 = u16::from(b0) | (u16::from(b1 & 0x0F) << 8);
        let c1 = u16::from(b1 >> 4) | (u16::from(b2) << 4);
        if c0 >= MLKEM_MODULUS_Q || c1 >= MLKEM_MODULUS_Q {
            return false;
        }
    }
    rem.is_empty()
}

fn sha256_slices(slices: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for s in slices {
        hasher.update(s);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_slice());
    out
}

/// Computes the canonical 8-byte `SSPK1` recipient key ID (`SHA-256("SSPK1-ID" || suite_be || ek)[0..8]`).
#[must_use]
pub fn compute_recipient_key_id(suite: PqSuite, raw_ek: &[u8]) -> [u8; 8] {
    let suite_be = suite.suite_id().to_be_bytes();
    let hash = sha256_slices(&[KEY_ID_DOMAIN, &suite_be, raw_ek]);
    hash.first_chunk::<8>().copied().unwrap_or([0u8; 8])
}

fn build_sspk1_header12(suite: PqSuite) -> [u8; 12] {
    let mut hdr = [0u8; 12];
    let suite_be = suite.suite_id().to_be_bytes();
    let ek_len_be = u16::try_from(suite.ek_len()).unwrap_or(0).to_be_bytes();
    if let Some(m) = hdr.get_mut(0..5) {
        m.copy_from_slice(&SSPK1_MAGIC);
    }
    if let Some(v) = hdr.get_mut(5) {
        *v = 0x01;
    }
    if let Some(s) = hdr.get_mut(6..8) {
        s.copy_from_slice(&suite_be);
    }
    if let Some(l) = hdr.get_mut(8..10) {
        l.copy_from_slice(&ek_len_be);
    }
    // hdr[10..12] = flags = 0x0000
    hdr
}

/// Computes canonical NF-14 fingerprint: `SHA-256(SSPK1_header[0..12) || raw_ek)`.
#[must_use]
pub fn compute_canonical_fingerprint(suite: PqSuite, raw_ek: &[u8]) -> [u8; 32] {
    let hdr12 = build_sspk1_header12(suite);
    sha256_slices(&[&hdr12, raw_ek])
}

/// Canonical `SSPK1` (`SOSPK1:` / `.sspk`) public key card with validated FIPS 203 `ek`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyCard {
    suite: PqSuite,
    raw_ek: Vec<u8>,
    key_id8: [u8; 8],
    fingerprint: [u8; 32],
}

impl PublicKeyCard {
    /// Constructs a validated `PublicKeyCard` from a suite and raw FIPS 203 encapsulation key.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`] if `raw_ek` fails FIPS 203 §7.2 validation.
    pub fn new(suite: PqSuite, raw_ek: &[u8]) -> Result<Self, CryptoError> {
        if !is_valid_encapsulation_key(suite, raw_ek) {
            return Err(CryptoError::InvalidFormat {
                format: "SSPK1",
                reason: String::from("invalid FIPS 203 encapsulation key"),
            });
        }
        let key_id8 = compute_recipient_key_id(suite, raw_ek);
        let fingerprint = compute_canonical_fingerprint(suite, raw_ek);
        Ok(Self {
            suite,
            raw_ek: raw_ek.to_vec(),
            key_id8,
            fingerprint,
        })
    }

    #[must_use]
    pub const fn suite(&self) -> PqSuite {
        self.suite
    }

    #[must_use]
    pub fn raw_ek(&self) -> &[u8] {
        &self.raw_ek
    }

    #[must_use]
    pub const fn key_id8(&self) -> [u8; 8] {
        self.key_id8
    }

    #[must_use]
    pub fn key_id_hex(&self) -> String {
        bytes_to_lower_hex(&self.key_id8)
    }

    #[must_use]
    pub const fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    #[must_use]
    pub fn fingerprint_hex(&self) -> String {
        bytes_to_lower_hex(&self.fingerprint)
    }

    /// Encodes the canonical binary `SSPK1` card (`1,200 B` PQ-A / `1,584 B` PQ-B).
    #[must_use]
    pub fn encode_sspk1_binary(&self) -> Vec<u8> {
        let hdr12 = build_sspk1_header12(self.suite);
        let crc = crc32c_slices(&[&hdr12, &self.raw_ek]);
        let mut out = Vec::with_capacity(self.suite.sspk1_len());
        out.extend_from_slice(&hdr12);
        out.extend_from_slice(&crc.to_be_bytes());
        out.extend_from_slice(&self.raw_ek);
        out
    }

    /// Encodes the canonical ASCII `SOSPK1:<b64url>` public key card.
    #[must_use]
    pub fn encode_sspk1_ascii(&self) -> String {
        let bin = self.encode_sspk1_binary();
        format!("{SSPK1_ASCII_PREFIX}{}", encode_base64url_nopad(&bin))
    }

    /// Encodes the 48-byte binary `SSFP1` verification fingerprint card.
    #[must_use]
    pub fn encode_ssfp1_binary(&self) -> [u8; SSFP1_BINARY_BYTES] {
        let mut out = [0u8; SSFP1_BINARY_BYTES];
        if let Some(m) = out.get_mut(0..5) {
            m.copy_from_slice(&SSFP1_MAGIC);
        }
        if let Some(v) = out.get_mut(5) {
            *v = 0x01;
        }
        if let Some(s) = out.get_mut(6..8) {
            s.copy_from_slice(&self.suite.suite_id().to_be_bytes());
        }
        if let Some(k) = out.get_mut(8..16) {
            k.copy_from_slice(&self.key_id8);
        }
        if let Some(fp) = out.get_mut(16..48) {
            fp.copy_from_slice(&self.fingerprint);
        }
        out
    }

    /// Encodes the 71-character ASCII `SOSFP1:<b64url>` verification fingerprint card.
    #[must_use]
    pub fn encode_ssfp1_ascii(&self) -> String {
        let bin = self.encode_ssfp1_binary();
        format!("{SSFP1_ASCII_PREFIX}{}", encode_base64url_nopad(&bin))
    }

    /// Decodes a binary `SSPK1` public key card, verifying magic, version, flags, CRC-32C, and
    /// FIPS 203 §7.2 encapsulation key modulus bounds.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`] or [`CryptoError::UnsupportedSuite`].
    pub fn decode_sspk1_binary(data: &[u8]) -> Result<Self, CryptoError> {
        if data.len() < 16 {
            return Err(CryptoError::InvalidFormat {
                format: "SSPK1",
                reason: String::from("SSPK1 binary card truncated"),
            });
        }
        let Some(magic) = data.get(0..5) else {
            return Err(CryptoError::InvalidFormat {
                format: "SSPK1",
                reason: String::from("missing SSPK1 magic"),
            });
        };
        if magic != SSPK1_MAGIC {
            return Err(CryptoError::InvalidFormat {
                format: "SSPK1",
                reason: String::from("invalid SSPK1 magic"),
            });
        }
        let ver = data.get(5).copied().unwrap_or(0);
        if ver != 0x01 {
            return Err(CryptoError::UnsupportedVersion {
                format: "SSPK1",
                version: ver,
            });
        }
        let suite_be = data
            .get(6..8)
            .and_then(|s| s.first_chunk::<2>())
            .ok_or_else(|| CryptoError::InvalidFormat {
                format: "SSPK1",
                reason: String::from("truncated suite_id"),
            })?;
        let suite = PqSuite::from_suite_id(u16::from_be_bytes(*suite_be))?;
        let ek_len_be = data
            .get(8..10)
            .and_then(|s| s.first_chunk::<2>())
            .ok_or_else(|| CryptoError::InvalidFormat {
                format: "SSPK1",
                reason: String::from("truncated ek_len"),
            })?;
        let ek_len = usize::from(u16::from_be_bytes(*ek_len_be));
        let flags_be = data
            .get(10..12)
            .and_then(|s| s.first_chunk::<2>())
            .ok_or_else(|| CryptoError::InvalidFormat {
                format: "SSPK1",
                reason: String::from("truncated flags"),
            })?;
        if u16::from_be_bytes(*flags_be) != 0 {
            return Err(CryptoError::InvalidFormat {
                format: "SSPK1",
                reason: String::from("non-zero reserved SSPK1 flags"),
            });
        }
        if ek_len != suite.ek_len() || data.len() != 16 + ek_len {
            return Err(CryptoError::InvalidFormat {
                format: "SSPK1",
                reason: String::from("SSPK1 length mismatch"),
            });
        }
        let stored_crc_be = data
            .get(12..16)
            .and_then(|s| s.first_chunk::<4>())
            .ok_or_else(|| CryptoError::InvalidFormat {
                format: "SSPK1",
                reason: String::from("truncated crc32c"),
            })?;
        let stored_crc = u32::from_be_bytes(*stored_crc_be);
        let hdr12 = data.get(0..12).unwrap_or(&[]);
        let ek = data.get(16..).unwrap_or(&[]);
        let computed_crc = crc32c_slices(&[hdr12, ek]);
        if stored_crc != computed_crc {
            return Err(CryptoError::InvalidFormat {
                format: "SSPK1",
                reason: String::from("SSPK1 CRC-32C checksum mismatch"),
            });
        }
        Self::new(suite, ek)
    }

    /// Decodes an ASCII `SOSPK1:<b64url>` public key card (trimming outer whitespace).
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`] or [`CryptoError::UnsupportedSuite`].
    pub fn decode_sspk1_ascii(text: &str) -> Result<Self, CryptoError> {
        let trimmed = text.trim();
        let Some(payload) = trimmed.strip_prefix(SSPK1_ASCII_PREFIX) else {
            return Err(CryptoError::InvalidFormat {
                format: "SSPK1",
                reason: String::from("missing 'SOSPK1:' prefix"),
            });
        };
        let bin = decode_base64url_nopad(payload)?;
        Self::decode_sspk1_binary(&bin)
    }

    /// Auto-decodes a `.sspk` file or pasted string (supporting both binary `SSPK1` and ASCII `SOSPK1:`).
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`] or [`CryptoError::UnsupportedSuite`].
    pub fn decode_sspk1_auto(raw: &[u8]) -> Result<Self, CryptoError> {
        if raw.starts_with(&SSPK1_MAGIC) {
            return Self::decode_sspk1_binary(raw);
        }
        let text = core::str::from_utf8(raw).map_err(|_| CryptoError::InvalidFormat {
            format: "SSPK1",
            reason: String::from("invalid UTF-8 in ASCII SOSPK1 key card"),
        })?;
        Self::decode_sspk1_ascii(text)
    }
}

/// Decoded `SSFP1` (`SOSFP1:`) 48-byte verification fingerprint card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FingerprintCard {
    pub suite: PqSuite,
    pub key_id8: [u8; 8],
    pub fingerprint: [u8; 32],
}

impl FingerprintCard {
    /// Decodes an ASCII `SOSFP1:<b64url>` fingerprint card.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`] or [`CryptoError::UnsupportedSuite`].
    pub fn decode_ascii(text: &str) -> Result<Self, CryptoError> {
        let trimmed = text.trim();
        let Some(payload) = trimmed.strip_prefix(SSFP1_ASCII_PREFIX) else {
            return Err(CryptoError::InvalidFormat {
                format: "SSFP1",
                reason: String::from("missing 'SOSFP1:' prefix"),
            });
        };
        let bin = decode_base64url_nopad(payload)?;
        Self::decode_binary(&bin)
    }

    /// Decodes a 48-byte binary `SSFP1` fingerprint card.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`] or [`CryptoError::UnsupportedSuite`].
    pub fn decode_binary(data: &[u8]) -> Result<Self, CryptoError> {
        if data.len() != SSFP1_BINARY_BYTES {
            return Err(CryptoError::InvalidFormat {
                format: "SSFP1",
                reason: String::from("SSFP1 card must be exactly 48 bytes"),
            });
        }
        if data.get(0..5) != Some(SSFP1_MAGIC.as_slice()) {
            return Err(CryptoError::InvalidFormat {
                format: "SSFP1",
                reason: String::from("invalid SSFP1 magic"),
            });
        }
        let ver = data.get(5).copied().unwrap_or(0);
        if ver != 0x01 {
            return Err(CryptoError::UnsupportedVersion {
                format: "SSFP1",
                version: ver,
            });
        }
        let suite_be = data
            .get(6..8)
            .and_then(|s| s.first_chunk::<2>())
            .ok_or_else(|| CryptoError::InvalidFormat {
                format: "SSFP1",
                reason: String::from("truncated suite_id"),
            })?;
        let suite = PqSuite::from_suite_id(u16::from_be_bytes(*suite_be))?;
        let key_id8 = *data
            .get(8..16)
            .and_then(|s| s.first_chunk::<8>())
            .ok_or_else(|| CryptoError::InvalidFormat {
                format: "SSFP1",
                reason: String::from("truncated key_id"),
            })?;
        let fingerprint = *data
            .get(16..48)
            .and_then(|s| s.first_chunk::<32>())
            .ok_or_else(|| CryptoError::InvalidFormat {
                format: "SSFP1",
                reason: String::from("truncated fingerprint"),
            })?;
        Ok(Self {
            suite,
            key_id8,
            fingerprint,
        })
    }
}

/// Post-Quantum ML-KEM keypair holding its 64-byte `(d || z)` seed strictly in page-isolated
/// `VirtualLock`-backed [`LockedSecret<64>`].
pub struct PqKeyPair {
    suite: PqSuite,
    seed: LockedSecret<MLKEM_SEED_BYTES>,
    public_card: PublicKeyCard,
}

impl PqKeyPair {
    /// Generates a fresh FIPS 203 ML-KEM keypair using the OS CSPRNG directly into locked memory.
    ///
    /// # Errors
    /// Returns [`CryptoError::RngFailure`] if the OS CSPRNG fails.
    pub fn generate(suite: PqSuite) -> Result<Self, CryptoError> {
        let mut seed = LockedSecret::<MLKEM_SEED_BYTES>::new_zeroed();
        os_csprng_fill(seed.as_mut_slice())?;
        Self::from_seed_locked(suite, seed)
    }

    /// Deterministically derives a FIPS 203 ML-KEM keypair from a 64-byte `(d || z)` seed,
    /// copying the seed immediately into `VirtualLock`-backed [`LockedSecret<64>`].
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`] if key derivation fails validation.
    pub fn from_seed_slice(
        suite: PqSuite,
        seed64: &[u8; MLKEM_SEED_BYTES],
    ) -> Result<Self, CryptoError> {
        let mut locked = LockedSecret::<MLKEM_SEED_BYTES>::new_zeroed();
        locked.as_mut_slice().copy_from_slice(seed64);
        Self::from_seed_locked(suite, locked)
    }

    /// Derives a keypair taking ownership of an already-locked 64-byte `(d || z)` seed.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`] if derived public key fails validation.
    pub fn from_seed_locked(
        suite: PqSuite,
        seed: LockedSecret<MLKEM_SEED_BYTES>,
    ) -> Result<Self, CryptoError> {
        let _scrub = FormatStackScrubGuard;
        let ek = derive_ek_from_seed(suite, seed.as_array());
        let public_card = PublicKeyCard::new(suite, &ek)?;
        Ok(Self {
            suite,
            seed,
            public_card,
        })
    }

    #[must_use]
    pub const fn suite(&self) -> PqSuite {
        self.suite
    }

    #[must_use]
    pub const fn public_card(&self) -> &PublicKeyCard {
        &self.public_card
    }

    #[must_use]
    pub const fn seed_locked(&self) -> &LockedSecret<MLKEM_SEED_BYTES> {
        &self.seed
    }

    /// Decapsulates an ML-KEM ciphertext into a `VirtualLock`-backed 32-byte shared secret.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`] if `enc.len() != suite.enc_len()`.
    pub fn decapsulate(&self, enc: &[u8]) -> Result<LockedSecret<32>, CryptoError> {
        decapsulate_with_seed(self.suite, self.seed.as_array(), enc)
    }
}

impl std::fmt::Debug for PqKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqKeyPair")
            .field("suite", &self.suite)
            .field("key_id", &self.public_card.key_id_hex())
            .field("seed_locked", &self.seed.is_locked())
            .field("seed", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

struct MlKemSeedPair {
    d: B32,
    z: B32,
}

impl MlKemSeedPair {
    fn zeroed() -> Self {
        Self {
            d: B32::default(),
            z: B32::default(),
        }
    }
}

impl Zeroize for MlKemSeedPair {
    fn zeroize(&mut self) {
        self.d.as_mut_slice().zeroize();
        self.z.as_mut_slice().zeroize();
    }
}

/// Loads `(d, z)` directly into a `VirtualLock`-backed [`LockedBox<MlKemSeedPair>`] without
/// staging by-value `(B32, B32)` stack copies (`CRT-15`).
fn split_seed_b32_locked(seed64: &[u8; MLKEM_SEED_BYTES]) -> LockedBox<MlKemSeedPair> {
    // SAFETY: `MlKemSeedPair` contains two `[u8; 32]`-backed `B32` arrays with alignment 1;
    // all-zero bytes are a valid representation.
    let mut pair = unsafe { LockedBox::new_zeroed_unchecked(MlKemSeedPair::zeroed) };
    if let Some(d_src) = seed64.get(0..32) {
        pair.as_mut().d.as_mut_slice().copy_from_slice(d_src);
    }
    if let Some(z_src) = seed64.get(32..64) {
        pair.as_mut().z.as_mut_slice().copy_from_slice(z_src);
    }
    pair
}

fn derive_ek_from_seed(suite: PqSuite, seed64: &[u8; MLKEM_SEED_BYTES]) -> Vec<u8> {
    let pair = split_seed_b32_locked(seed64);
    let seed = pair.as_ref();
    let ek_vec = match suite {
        PqSuite::PqA => {
            let (dk, ek) = MlKem768::generate_deterministic(&seed.d, &seed.z);
            let bytes = ek.as_bytes().as_slice().to_vec();
            drop(dk);
            bytes
        }
        PqSuite::PqB => {
            let (dk, ek) = MlKem1024::generate_deterministic(&seed.d, &seed.z);
            let bytes = ek.as_bytes().as_slice().to_vec();
            drop(dk);
            bytes
        }
    };
    drop(pair);
    ek_vec
}

/// Decapsulates an ML-KEM ciphertext using a 64-byte FIPS 203 `(d || z)` seed into locked RAM.
///
/// # Errors
/// Returns [`CryptoError::InvalidFormat`] on ciphertext length mismatch.
pub fn decapsulate_with_seed(
    suite: PqSuite,
    seed64: &[u8; MLKEM_SEED_BYTES],
    enc: &[u8],
) -> Result<LockedSecret<32>, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    if enc.len() != suite.enc_len() {
        return Err(CryptoError::InvalidFormat {
            format: "ML-KEM",
            reason: format!(
                "invalid ML-KEM ciphertext length {} (expected {})",
                enc.len(),
                suite.enc_len()
            ),
        });
    }
    let pair = split_seed_b32_locked(seed64);
    let seed = pair.as_ref();
    let mut ss_locked = LockedSecret::<32>::new_zeroed();
    match suite {
        PqSuite::PqA => {
            let (dk, _ek) = MlKem768::generate_deterministic(&seed.d, &seed.z);
            let mut ct = Ciphertext::<MlKem768>::default();
            ct.as_mut_slice().copy_from_slice(enc);
            let Ok(mut ss) = dk.decapsulate(&ct) else {
                drop(dk);
                drop(pair);
                return Err(CryptoError::AuthenticationFailed);
            };
            ss_locked.as_mut_slice().copy_from_slice(ss.as_slice());
            ss.as_mut_slice().zeroize();
            drop(dk);
        }
        PqSuite::PqB => {
            let (dk, _ek) = MlKem1024::generate_deterministic(&seed.d, &seed.z);
            let mut ct = Ciphertext::<MlKem1024>::default();
            ct.as_mut_slice().copy_from_slice(enc);
            let Ok(mut ss) = dk.decapsulate(&ct) else {
                drop(dk);
                drop(pair);
                return Err(CryptoError::AuthenticationFailed);
            };
            ss_locked.as_mut_slice().copy_from_slice(ss.as_slice());
            ss.as_mut_slice().zeroize();
            drop(dk);
        }
    }
    drop(pair);
    Ok(ss_locked)
}

/// Encapsulates a fresh OS-CSPRNG shared secret to a validated FIPS 203 encapsulation key.
///
/// # Errors
/// Returns [`CryptoError::InvalidFormat`] on invalid `ek` or [`CryptoError::RngFailure`].
pub fn encapsulate_fresh(
    suite: PqSuite,
    raw_ek: &[u8],
) -> Result<(Vec<u8>, LockedSecret<32>), CryptoError> {
    let mut m = LockedSecret::<32>::new_zeroed();
    os_csprng_fill(m.as_mut_slice())?;
    encapsulate_deterministic(suite, raw_ek, m.as_array())
}

/// Deterministic FIPS 203 ML-KEM encapsulation (`m: [u8; 32]`) for KAT verification.
/// Production encryption ALWAYS calls [`encapsulate_fresh`] with OS CSPRNG randomness.
///
/// # Errors
/// Returns [`CryptoError::InvalidFormat`] if `raw_ek` fails FIPS 203 §7.2 validation.
pub fn encapsulate_deterministic(
    suite: PqSuite,
    raw_ek: &[u8],
    m_bytes: &[u8; 32],
) -> Result<(Vec<u8>, LockedSecret<32>), CryptoError> {
    let _scrub = FormatStackScrubGuard;
    if !is_valid_encapsulation_key(suite, raw_ek) {
        return Err(CryptoError::InvalidFormat {
            format: "ML-KEM",
            reason: String::from("invalid FIPS 203 encapsulation key"),
        });
    }
    let mut m = B32::default();
    m.as_mut_slice().copy_from_slice(m_bytes);
    let mut ss_locked = LockedSecret::<32>::new_zeroed();
    let enc = match suite {
        PqSuite::PqA => {
            let mut enc_ek = Encoded::<EncapsulationKey<MlKem768Params>>::default();
            enc_ek.as_mut_slice().copy_from_slice(raw_ek);
            let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&enc_ek);
            let Ok((ct, mut ss)) = ek.encapsulate_deterministic(&m) else {
                m.as_mut_slice().zeroize();
                return Err(CryptoError::AuthenticationFailed);
            };
            ss_locked.as_mut_slice().copy_from_slice(ss.as_slice());
            ss.as_mut_slice().zeroize();
            ct.as_slice().to_vec()
        }
        PqSuite::PqB => {
            let mut enc_ek = Encoded::<EncapsulationKey<MlKem1024Params>>::default();
            enc_ek.as_mut_slice().copy_from_slice(raw_ek);
            let ek = EncapsulationKey::<MlKem1024Params>::from_bytes(&enc_ek);
            let Ok((ct, mut ss)) = ek.encapsulate_deterministic(&m) else {
                m.as_mut_slice().zeroize();
                return Err(CryptoError::AuthenticationFailed);
            };
            ss_locked.as_mut_slice().copy_from_slice(ss.as_slice());
            ss.as_mut_slice().zeroize();
            ct.as_slice().to_vec()
        }
    };
    m.as_mut_slice().zeroize();
    Ok((enc, ss_locked))
}

/// RFC 9180 HPKE Base (`draft-ietf-hpke-pq-05`) AEAD context held in `VirtualLock` memory.
pub struct HpkeBaseContext {
    aead_id: u16,
    suite_id: [u8; 10],
    key: LockedSecret<32>,
    base_nonce: LockedSecret<GCM_NONCE_BYTES>,
    exporter_secret: LockedSecret<32>,
    next_seal_seq: Option<u64>,
}

impl HpkeBaseContext {
    /// Sets up an HPKE Base context for `suite` (`HKDF-SHA256` + `AES-256-GCM`).
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`] on unsupported KDF/AEAD parameters.
    pub fn setup_for_suite(
        suite: PqSuite,
        shared_secret: &[u8; 32],
        info: &[u8],
    ) -> Result<Self, CryptoError> {
        Self::setup_with_ids(
            suite.hpke_kem_id(),
            HPKE_KDF_HKDF_SHA256,
            HPKE_AEAD_AES_256_GCM,
            shared_secret,
            info,
        )
    }

    /// Sets up an HPKE Base context for explicit `(kem_id, kdf_id, aead_id)` IDs
    /// (supports `HKDF-SHA256` with `AES-128-GCM` or `AES-256-GCM` for RFC 9180 / IETF PQ KATs).
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`] on unsupported KDF or AEAD ID.
    pub fn setup_with_ids(
        kem_id: u16,
        kdf_id: u16,
        aead_id: u16,
        shared_secret: &[u8; 32],
        info: &[u8],
    ) -> Result<Self, CryptoError> {
        let _scrub = FormatStackScrubGuard;
        if kdf_id != HPKE_KDF_HKDF_SHA256 {
            return Err(CryptoError::InvalidFormat {
                format: "HPKE",
                reason: format!("unsupported HPKE KDF ID 0x{kdf_id:04x}"),
            });
        }
        let key_len = match aead_id {
            HPKE_AEAD_AES_128_GCM => 16usize,
            HPKE_AEAD_AES_256_GCM => 32usize,
            other => {
                return Err(CryptoError::InvalidFormat {
                    format: "HPKE",
                    reason: format!("unsupported HPKE AEAD ID 0x{other:04x}"),
                });
            }
        };

        let suite_id = build_hpke_suite_id(kem_id, kdf_id, aead_id);
        let psk_id_hash = hpke_labeled_extract(&suite_id, &[], b"psk_id_hash", &[]);
        let info_hash = hpke_labeled_extract(&suite_id, &[], b"info_hash", info);

        let mut ks_context = Zeroizing::new([0u8; 65]);
        if let Some(s) = ks_context.get_mut(1..33) {
            s.copy_from_slice(psk_id_hash.as_slice());
        }
        if let Some(s) = ks_context.get_mut(33..65) {
            s.copy_from_slice(info_hash.as_slice());
        }

        let secret = hpke_labeled_extract(&suite_id, shared_secret, b"secret", &[]);
        // CRT2-L2: Expand HPKE AEAD key, base_nonce, and exporter_secret directly into
        // `VirtualLock`-backed `LockedSecret` slices with zero unlocked-heap `Vec` staging.
        let mut key = LockedSecret::<32>::new_zeroed();
        let key_dst = key
            .as_mut_slice()
            .get_mut(..key_len)
            .ok_or(CryptoError::SizeOverflow)?;
        hpke_labeled_expand_into(
            &suite_id,
            secret.as_slice(),
            b"key",
            ks_context.as_slice(),
            key_dst,
        )?;

        let mut base_nonce = LockedSecret::<GCM_NONCE_BYTES>::new_zeroed();
        hpke_labeled_expand_into(
            &suite_id,
            secret.as_slice(),
            b"base_nonce",
            ks_context.as_slice(),
            base_nonce.as_mut_slice(),
        )?;

        let mut exporter_secret = LockedSecret::<32>::new_zeroed();
        hpke_labeled_expand_into(
            &suite_id,
            secret.as_slice(),
            b"exp",
            ks_context.as_slice(),
            exporter_secret.as_mut_slice(),
        )?;

        Ok(Self {
            aead_id,
            suite_id,
            key,
            base_nonce,
            exporter_secret,
            next_seal_seq: Some(0),
        })
    }

    /// Computes the 12-byte AEAD nonce for sequence number `seq` (`base_nonce XOR seq_be8`).
    #[must_use]
    pub fn compute_nonce(&self, seq: u64) -> [u8; GCM_NONCE_BYTES] {
        compute_hpke_nonce(self.base_nonce.as_array(), seq)
    }

    /// Returns the next monotonic sequence number that [`Self::seal`] will consume, or `None` if
    /// the sequence space is exhausted (`CRT-26`).
    #[must_use]
    pub const fn next_seal_seq(&self) -> Option<u64> {
        self.next_seal_seq
    }

    /// Seals plaintext with AES-GCM using the strictly monotonic internal sequence counter
    /// (RFC 9180 §5.2; `CRT-26` prevents caller-driven AES-GCM nonce reuse).
    ///
    /// # Errors
    /// Returns [`CryptoError::SizeOverflow`] if the sequence space is exhausted, or
    /// [`CryptoError::AuthenticationFailed`] if AEAD encryption fails.
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let Some(seq) = self.next_seal_seq else {
            return Err(CryptoError::SizeOverflow);
        };
        // Advance strictly BEFORE encryption so a nonce can never be reused even on error.
        self.next_seal_seq = seq.checked_add(1);
        let mut nonce_bytes = self.compute_nonce(seq);
        let res = match self.aead_id {
            HPKE_AEAD_AES_128_GCM => {
                let k16 = self.key.as_slice().get(..16).unwrap_or(&[]);
                let cipher = Aes128Gcm::new_from_slice(k16)
                    .map_err(|_| CryptoError::AuthenticationFailed)?;
                cipher
                    .encrypt(
                        Nonce::from_slice(&nonce_bytes),
                        Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|_| CryptoError::AuthenticationFailed)
            }
            HPKE_AEAD_AES_256_GCM => {
                let cipher = Aes256Gcm::new_from_slice(self.key.as_slice())
                    .map_err(|_| CryptoError::AuthenticationFailed)?;
                cipher
                    .encrypt(
                        Nonce::from_slice(&nonce_bytes),
                        Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|_| CryptoError::AuthenticationFailed)
            }
            _ => Err(CryptoError::AuthenticationFailed),
        };
        nonce_bytes.zeroize();
        res
    }

    /// Opens ciphertext + 16-byte GCM tag at sequence `seq` directly into a caller-provided
    /// `VirtualLock` slice without staging decrypted secret bytes on the unlocked heap (`CRT-09`).
    fn open_into_slice(
        &self,
        seq: u64,
        aad: &[u8],
        ciphertext_and_tag: &[u8],
        out_plain: &mut [u8],
    ) -> Result<(), CryptoError> {
        let Some(plain_len) = ciphertext_and_tag.len().checked_sub(GCM_TAG_BYTES) else {
            return Err(CryptoError::AuthenticationFailed);
        };
        if out_plain.len() != plain_len {
            return Err(CryptoError::AuthenticationFailed);
        }
        let (ct_body, tag_slice) = ciphertext_and_tag.split_at(plain_len);
        out_plain.copy_from_slice(ct_body);
        let mut nonce_bytes = self.compute_nonce(seq);
        let tag = Tag::from_slice(tag_slice);
        let res = match self.aead_id {
            HPKE_AEAD_AES_128_GCM => {
                let k16 = self.key.as_slice().get(..16).unwrap_or(&[]);
                let cipher = Aes128Gcm::new_from_slice(k16)
                    .map_err(|_| CryptoError::AuthenticationFailed)?;
                cipher
                    .decrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), aad, out_plain, tag)
                    .map_err(|_| CryptoError::AuthenticationFailed)
            }
            HPKE_AEAD_AES_256_GCM => {
                let cipher = Aes256Gcm::new_from_slice(self.key.as_slice())
                    .map_err(|_| CryptoError::AuthenticationFailed)?;
                cipher
                    .decrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), aad, out_plain, tag)
                    .map_err(|_| CryptoError::AuthenticationFailed)
            }
            _ => Err(CryptoError::AuthenticationFailed),
        };
        nonce_bytes.zeroize();
        if res.is_err() {
            out_plain.zeroize();
        }
        res
    }

    /// Opens ciphertext + 16-byte GCM tag at sequence `seq`, verifying tag in constant time.
    ///
    /// # Errors
    /// Returns [`CryptoError::AuthenticationFailed`] on authentication failure or truncation.
    pub fn open(
        &self,
        seq: u64,
        aad: &[u8],
        ciphertext_and_tag: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if ciphertext_and_tag.len() < GCM_TAG_BYTES {
            return Err(CryptoError::AuthenticationFailed);
        }
        let mut nonce_bytes = self.compute_nonce(seq);
        let res = match self.aead_id {
            HPKE_AEAD_AES_128_GCM => {
                let k16 = self.key.as_slice().get(..16).unwrap_or(&[]);
                let cipher = Aes128Gcm::new_from_slice(k16)
                    .map_err(|_| CryptoError::AuthenticationFailed)?;
                cipher
                    .decrypt(
                        Nonce::from_slice(&nonce_bytes),
                        Payload {
                            msg: ciphertext_and_tag,
                            aad,
                        },
                    )
                    .map(Zeroizing::new)
                    .map_err(|_| CryptoError::AuthenticationFailed)
            }
            HPKE_AEAD_AES_256_GCM => {
                let cipher = Aes256Gcm::new_from_slice(self.key.as_slice())
                    .map_err(|_| CryptoError::AuthenticationFailed)?;
                cipher
                    .decrypt(
                        Nonce::from_slice(&nonce_bytes),
                        Payload {
                            msg: ciphertext_and_tag,
                            aad,
                        },
                    )
                    .map(Zeroizing::new)
                    .map_err(|_| CryptoError::AuthenticationFailed)
            }
            _ => Err(CryptoError::AuthenticationFailed),
        };
        nonce_bytes.zeroize();
        res
    }

    /// Exports a secret of `length` bytes per RFC 9180 §5.3 (`Secret Export`).
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`] if `length` exceeds HKDF-SHA256 limits.
    pub fn export_secret(
        &self,
        exporter_context: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        hpke_labeled_expand(
            &self.suite_id,
            self.exporter_secret.as_slice(),
            b"sec",
            exporter_context,
            length,
        )
    }

    /// Exposes the derived key slice (16 or 32 bytes) strictly for RFC 9180 KAT verification
    /// (`CRT-16`: compiled out of release binaries unless `kat-internals` or `test` is enabled).
    #[cfg(any(test, feature = "kat-internals"))]
    #[must_use]
    pub fn key_bytes_for_kat(&self) -> &[u8] {
        let len = if self.aead_id == HPKE_AEAD_AES_128_GCM {
            16
        } else {
            32
        };
        self.key.as_slice().get(..len).unwrap_or(&[])
    }

    /// Exposes the derived 12-byte base nonce strictly for RFC 9180 KAT verification
    /// (`CRT-16`: compiled out of release binaries unless `kat-internals` or `test` is enabled).
    #[cfg(any(test, feature = "kat-internals"))]
    #[must_use]
    pub fn base_nonce_for_kat(&self) -> &[u8; GCM_NONCE_BYTES] {
        self.base_nonce.as_array()
    }

    /// Exposes the derived 32-byte exporter secret strictly for RFC 9180 KAT verification
    /// (`CRT-16`: compiled out of release binaries unless `kat-internals` or `test` is enabled).
    #[cfg(any(test, feature = "kat-internals"))]
    #[must_use]
    pub fn exporter_secret_for_kat(&self) -> &[u8; 32] {
        self.exporter_secret.as_array()
    }
}

fn compute_hpke_nonce(base_nonce: &[u8; GCM_NONCE_BYTES], seq: u64) -> [u8; GCM_NONCE_BYTES] {
    let mut nonce = *base_nonce;
    let seq_be = seq.to_be_bytes();
    if let Some(tail) = nonce.get_mut(4..12) {
        for (dst, &s) in tail.iter_mut().zip(seq_be.iter()) {
            *dst ^= s;
        }
    }
    nonce
}

fn build_hpke_suite_id(kem_id: u16, kdf_id: u16, aead_id: u16) -> [u8; 10] {
    let mut out = [0u8; 10];
    if let Some(p) = out.get_mut(0..4) {
        p.copy_from_slice(HPKE_SUITE_PREFIX);
    }
    if let Some(k) = out.get_mut(4..6) {
        k.copy_from_slice(&kem_id.to_be_bytes());
    }
    if let Some(d) = out.get_mut(6..8) {
        d.copy_from_slice(&kdf_id.to_be_bytes());
    }
    if let Some(a) = out.get_mut(8..10) {
        a.copy_from_slice(&aead_id.to_be_bytes());
    }
    out
}

fn hpke_labeled_extract(
    suite_id: &[u8; 10],
    salt: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> LockedSecret<32> {
    let zero_salt = [0u8; 32];
    let actual_salt = if salt.is_empty() {
        zero_salt.as_slice()
    } else {
        salt
    };
    let mut hmac = StreamingHmacSha256::new(actual_salt);
    hmac.update(HPKE_V1_PREFIX);
    hmac.update(suite_id);
    hmac.update(label);
    hmac.update(ikm);
    hmac.finalize_into_locked()
}

fn hpke_labeled_expand_into(
    suite_id: &[u8; 10],
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let length = out.len();
    let len_u16 = u16::try_from(length).map_err(|_| CryptoError::InvalidFormat {
        format: "HPKE",
        reason: String::from("HKDF expand length exceeds 65535"),
    })?;
    let blocks = length.div_ceil(32);
    if blocks > 255 {
        return Err(CryptoError::InvalidFormat {
            format: "HPKE",
            reason: String::from("HKDF expand exceeds 255 blocks"),
        });
    }
    let len_be = len_u16.to_be_bytes();
    let mut prev = LockedSecret::<32>::new_zeroed();
    let mut block = LockedSecret::<32>::new_zeroed();
    let mut has_prev = false;
    let mut pos = 0usize;

    for counter in 1..=blocks {
        let ctr_byte = u8::try_from(counter).map_err(|_| CryptoError::SizeOverflow)?;
        let mut hmac = StreamingHmacSha256::new(prk);
        if has_prev {
            hmac.update(prev.as_slice());
        }
        hmac.update(&len_be);
        hmac.update(HPKE_V1_PREFIX);
        hmac.update(suite_id);
        hmac.update(label);
        hmac.update(info);
        hmac.update(&[ctr_byte]);
        hmac.finalize_into(block.as_mut_array());
        let take = (length - pos).min(32);
        if let (Some(src), Some(dst)) = (block.as_slice().get(..take), out.get_mut(pos..pos + take))
        {
            dst.copy_from_slice(src);
        }
        prev.as_mut_slice().copy_from_slice(block.as_slice());
        has_prev = true;
        pos += take;
    }

    Ok(())
}

fn hpke_labeled_expand(
    suite_id: &[u8; 10],
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut okm = Zeroizing::new(vec![0u8; length]);
    hpke_labeled_expand_into(suite_id, prk, label, info, okm.as_mut_slice())?;
    Ok(okm)
}

/// Standard RFC 5869 HKDF-SHA256 helper used by `NF-20` multi-recipient `SSP1 v2` payload derivation.
fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
    let zero_salt = [0u8; 32];
    let actual_salt = if salt.is_empty() {
        zero_salt.as_slice()
    } else {
        salt
    };
    let mut extract = StreamingHmacSha256::new(actual_salt);
    extract.update(ikm);
    let prk = extract.finalize_into_locked();

    let blocks = out.len().div_ceil(32);
    if blocks > 255 {
        return Err(CryptoError::SizeOverflow);
    }
    let mut prev = LockedSecret::<32>::new_zeroed();
    let mut block = LockedSecret::<32>::new_zeroed();
    let mut has_prev = false;
    let mut pos = 0usize;
    for counter in 1..=blocks {
        let ctr = u8::try_from(counter).map_err(|_| CryptoError::SizeOverflow)?;
        let mut expand = StreamingHmacSha256::new(prk.as_slice());
        if has_prev {
            expand.update(prev.as_slice());
        }
        expand.update(info);
        expand.update(&[ctr]);
        expand.finalize_into(block.as_mut_array());
        let take = (out.len() - pos).min(32);
        if let (Some(src), Some(dst)) = (block.as_slice().get(..take), out.get_mut(pos..pos + take))
        {
            dst.copy_from_slice(src);
        }
        prev.as_mut_slice().copy_from_slice(block.as_slice());
        has_prev = true;
        pos += take;
    }
    Ok(())
}

/// Builds the 36-byte `SSP1 v1` HPKE `info` parameter.
#[must_use]
pub fn build_ssp1_hpke_info(version: u8, suite: PqSuite, content_type: u8, flags: u8) -> [u8; 36] {
    let mut info = [0u8; 36];
    if let Some(p) = info.get_mut(0..31) {
        p.copy_from_slice(INFO_DOMAIN_PREFIX);
    }
    if let Some(v) = info.get_mut(31) {
        *v = version;
    }
    if let Some(s) = info.get_mut(32..34) {
        s.copy_from_slice(&suite.suite_id().to_be_bytes());
    }
    if let Some(ct) = info.get_mut(34) {
        *ct = content_type;
    }
    if let Some(fl) = info.get_mut(35) {
        *fl = flags;
    }
    info
}

fn build_chunk_aad(canonical_header: &[u8], role: u8, seq: u64, is_final: u8) -> Vec<u8> {
    let mut aad = Vec::with_capacity(canonical_header.len() + 10);
    aad.extend_from_slice(canonical_header);
    aad.push(role);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.push(is_final);
    aad
}

/// Deterministic chunk count for an `SSP1` chunked file of `declared_size` bytes.
#[must_use]
pub const fn deterministic_chunk_count(declared_size: u64) -> u64 {
    if declared_size == 0 {
        1
    } else {
        declared_size.div_ceil(CHUNK_SIZE_BYTES as u64)
    }
}

/// Parsed recipient slot inside an `SSP1` header (`v1` has 1 slot; `v2` `NF-20` has `1..=32`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ssp1RecipientSlot {
    pub suite: PqSuite,
    pub recipient_key_id: [u8; 8],
    pub enc: Vec<u8>,
    /// Present only for `SSP1 v2` (`NF-20` multi-recipient): 48-byte AES-256-GCM wrapped DEK.
    pub wrapped_dek: Option<[u8; 48]>,
}

/// Parsed unverified header of an `SSP1` (`v1` or `v2` `NF-20`) envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ssp1Header {
    pub version: u8,
    pub content_type: u8,
    pub flags: u8,
    pub chunk_size_log2: u8,
    pub recipients: Vec<Ssp1RecipientSlot>,
    pub canonical_header: Vec<u8>,
}

impl Ssp1Header {
    #[must_use]
    pub const fn has_recipient_hint(&self) -> bool {
        (self.flags & FLAG_HAS_RECIPIENT_HINT) != 0
    }

    #[must_use]
    pub const fn is_chunked(&self) -> bool {
        (self.flags & FLAG_CHUNKED) != 0
    }

    #[must_use]
    pub fn primary_suite(&self) -> Option<PqSuite> {
        self.recipients.first().map(|r| r.suite)
    }
}

/// Decrypted `SSP1` single-shot UTF-8 text message (redacted `Debug`, zeroized on `Drop`, `CRT-16`).
#[derive(Clone, PartialEq, Eq)]
pub struct DecryptedSsp1Text {
    pub suite: PqSuite,
    pub content_type: u8,
    pub msg_id_hex: String,
    pub text: Zeroizing<String>,
    pub pad_len: u8,
}

impl std::fmt::Debug for DecryptedSsp1Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptedSsp1Text")
            .field("suite", &self.suite)
            .field("content_type", &self.content_type)
            .field("msg_id_hex", &"[REDACTED]")
            .field("text_len", &self.text.len())
            .field("text", &"[REDACTED]")
            .field("pad_len", &self.pad_len)
            .finish()
    }
}

impl Drop for DecryptedSsp1Text {
    fn drop(&mut self) {
        self.msg_id_hex.zeroize();
        self.text.zeroize();
    }
}

/// Authenticated file metadata from an `SSP1` chunked file decryption (redacted `Debug`, `CRT-16`).
#[derive(Clone, PartialEq, Eq)]
pub struct DecryptedSsp1FileMeta {
    pub version: u8,
    pub suite: PqSuite,
    pub content_type: u8,
    pub recipient_count: usize,
    pub msg_id_hex: String,
    pub declared_file_size: u64,
    pub filename: String,
    pub mime_type: String,
}

impl std::fmt::Debug for DecryptedSsp1FileMeta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptedSsp1FileMeta")
            .field("version", &self.version)
            .field("suite", &self.suite)
            .field("content_type", &self.content_type)
            .field("recipient_count", &self.recipient_count)
            .field("msg_id_hex", &"[REDACTED]")
            .field("declared_file_size", &self.declared_file_size)
            .field("filename", &"[REDACTED]")
            .field("mime_type", &"[REDACTED]")
            .finish()
    }
}

impl Drop for DecryptedSsp1FileMeta {
    fn drop(&mut self) {
        self.msg_id_hex.zeroize();
        self.filename.zeroize();
        self.mime_type.zeroize();
    }
}

fn read_exact_or_err<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), CryptoError> {
    let got = read_full_or_eof(reader, buf)?;
    if got < buf.len() {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: buf.len() as u64,
            actual_bytes: got as u64,
        });
    }
    Ok(())
}

fn read_u32_be<R: Read>(reader: &mut R) -> Result<u32, CryptoError> {
    let mut b = [0u8; 4];
    read_exact_or_err(reader, &mut b)?;
    Ok(u32::from_be_bytes(b))
}

/// Parses an `SSP1` (`v1` single-recipient or `v2` `NF-20` multi-recipient) header from a stream.
///
/// # Errors
/// Returns [`CryptoError::InvalidMagic`], [`CryptoError::UnsupportedVersion`],
/// [`CryptoError::UnsupportedSuite`], [`CryptoError::InvalidFormat`], [`CryptoError::TruncatedFile`],
/// or [`CryptoError::Io`].
pub fn parse_ssp1_header_from_reader<R: Read>(reader: &mut R) -> Result<Ssp1Header, CryptoError> {
    let mut prefix5 = [0u8; 5];
    read_exact_or_err(reader, &mut prefix5)?;
    let magic = [prefix5[0], prefix5[1], prefix5[2], prefix5[3]];
    if magic != SSP1_MAGIC {
        return Err(CryptoError::InvalidMagic { found: magic });
    }
    let version = prefix5[4];
    match version {
        SSP1_VERSION_1 => parse_ssp1_v1_header(reader, prefix5),
        SSP1_VERSION_2 => parse_ssp1_v2_header(reader, prefix5),
        other => Err(CryptoError::UnsupportedVersion {
            format: "SSP1",
            version: other,
        }),
    }
}

fn parse_ssp1_v1_header<R: Read>(
    reader: &mut R,
    prefix5: [u8; 5],
) -> Result<Ssp1Header, CryptoError> {
    let mut rest17 = [0u8; 17];
    read_exact_or_err(reader, &mut rest17)?;

    let suite = PqSuite::from_suite_id(u16::from_be_bytes([rest17[0], rest17[1]]))?;
    let content_type = rest17[2];
    if !matches!(
        content_type,
        CONTENT_TYPE_TEXT | CONTENT_TYPE_FILE | CONTENT_TYPE_SELF_ARCHIVE
    ) {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: format!("unsupported content_type 0x{content_type:02x}"),
        });
    }
    let flags = rest17[3];
    if (flags & RESERVED_FLAGS_MASK) != 0 {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("non-zero reserved SSP1 header flags"),
        });
    }
    let recipient_count = rest17[4];
    if recipient_count != 0x01 {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: format!("SSP1 v1 requires recipient_count == 1 (got {recipient_count})"),
        });
    }
    let header_ext_len = u16::from_be_bytes([rest17[5], rest17[6]]);
    if header_ext_len != 0 {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("SSP1 v1 requires header_ext_len == 0"),
        });
    }
    let mut rkid = [0u8; 8];
    if let Some(src) = rest17.get(7..15) {
        rkid.copy_from_slice(src);
    }
    if (flags & FLAG_HAS_RECIPIENT_HINT) == 0 && rkid != [0u8; 8] {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("anonymous-hint SSP1 envelope must have zero recipient_key_id"),
        });
    }
    let enc_len = usize::from(u16::from_be_bytes([rest17[15], rest17[16]]));
    if enc_len != suite.enc_len() {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: format!(
                "enc_len mismatch: got {enc_len}, expected {}",
                suite.enc_len()
            ),
        });
    }

    let mut enc = vec![0u8; enc_len];
    read_exact_or_err(reader, &mut enc)?;
    let mut chunk_tail = [0u8; 1];
    read_exact_or_err(reader, &mut chunk_tail)?;
    let chunk_size_log2 = chunk_tail[0];
    validate_chunk_log2(flags, chunk_size_log2)?;

    let mut canonical = Vec::with_capacity(23 + enc_len);
    canonical.extend_from_slice(&prefix5);
    canonical.extend_from_slice(&rest17);
    canonical.extend_from_slice(&enc);
    canonical.push(chunk_size_log2);

    Ok(Ssp1Header {
        version: SSP1_VERSION_1,
        content_type,
        flags,
        chunk_size_log2,
        recipients: vec![Ssp1RecipientSlot {
            suite,
            recipient_key_id: rkid,
            enc,
            wrapped_dek: None,
        }],
        canonical_header: canonical,
    })
}

fn parse_ssp1_v2_header<R: Read>(
    reader: &mut R,
    prefix5: [u8; 5],
) -> Result<Ssp1Header, CryptoError> {
    let mut meta4 = [0u8; 4];
    read_exact_or_err(reader, &mut meta4)?;
    let content_type = meta4[0];
    let flags = meta4[1];
    let recipient_count = usize::from(meta4[2]);
    let chunk_size_log2 = meta4[3];

    if !matches!(content_type, CONTENT_TYPE_FILE | CONTENT_TYPE_SELF_ARCHIVE) {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1v2",
            reason: format!("unsupported NF-20 content_type 0x{content_type:02x}"),
        });
    }
    if (flags & RESERVED_FLAGS_MASK) != 0 || (flags & FLAG_CHUNKED) == 0 {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1v2",
            reason: String::from("NF-20 SSP1 v2 requires CHUNKED flag and zero reserved bits"),
        });
    }
    if recipient_count == 0 || recipient_count > MAX_NF20_RECIPIENTS {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1v2",
            reason: format!(
                "NF-20 recipient_count {recipient_count} out of range 1..={MAX_NF20_RECIPIENTS}"
            ),
        });
    }
    if chunk_size_log2 != CHUNK_SIZE_LOG2_64K {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1v2",
            reason: String::from("NF-20 SSP1 v2 requires 64 KiB chunk_size_log2"),
        });
    }

    let mut canonical = Vec::with_capacity(9 + recipient_count * 1648);
    canonical.extend_from_slice(&prefix5);
    canonical.extend_from_slice(&meta4);

    let mut recipients = Vec::with_capacity(recipient_count);
    for _ in 0..recipient_count {
        let mut slot_hdr = [0u8; 12];
        read_exact_or_err(reader, &mut slot_hdr)?;
        let suite = PqSuite::from_suite_id(u16::from_be_bytes([slot_hdr[0], slot_hdr[1]]))?;
        let mut rkid = [0u8; 8];
        if let Some(src) = slot_hdr.get(2..10) {
            rkid.copy_from_slice(src);
        }
        if (flags & FLAG_HAS_RECIPIENT_HINT) == 0 && rkid != [0u8; 8] {
            return Err(CryptoError::InvalidFormat {
                format: "SSP1v2",
                reason: String::from("anonymous-hint NF-20 slot must have zero recipient_key_id"),
            });
        }
        let enc_len = usize::from(u16::from_be_bytes([slot_hdr[10], slot_hdr[11]]));
        if enc_len != suite.enc_len() {
            return Err(CryptoError::InvalidFormat {
                format: "SSP1v2",
                reason: String::from("NF-20 slot enc_len mismatch"),
            });
        }
        let mut enc = vec![0u8; enc_len];
        read_exact_or_err(reader, &mut enc)?;
        let mut wrapped_dek = [0u8; 48];
        read_exact_or_err(reader, &mut wrapped_dek)?;

        canonical.extend_from_slice(&slot_hdr);
        canonical.extend_from_slice(&enc);
        canonical.extend_from_slice(&wrapped_dek);

        recipients.push(Ssp1RecipientSlot {
            suite,
            recipient_key_id: rkid,
            enc,
            wrapped_dek: Some(wrapped_dek),
        });
    }

    Ok(Ssp1Header {
        version: SSP1_VERSION_2,
        content_type,
        flags,
        chunk_size_log2,
        recipients,
        canonical_header: canonical,
    })
}

fn validate_chunk_log2(flags: u8, chunk_size_log2: u8) -> Result<(), CryptoError> {
    if (flags & FLAG_CHUNKED) != 0 {
        if chunk_size_log2 != CHUNK_SIZE_LOG2_64K {
            return Err(CryptoError::InvalidFormat {
                format: "SSP1",
                reason: format!("invalid chunk_size_log2 0x{chunk_size_log2:02x} for chunked SSP1"),
            });
        }
    } else if chunk_size_log2 != 0x00 {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: format!(
                "single-shot SSP1 requires chunk_size_log2 == 0 (got 0x{chunk_size_log2:02x})"
            ),
        });
    }
    Ok(())
}

/// Inspects an `.ssp` file header on disk without requiring a private key (strictly unverified).
///
/// # Errors
/// Returns [`CryptoError`] on symlink/reparse rejection, non-regular file, or invalid `SSP1` header.
pub fn inspect_ssp1_file(path: &Path) -> Result<Ssp1Header, CryptoError> {
    let (mut file, _file_len) = crate::io_util::open_regular_file_no_follow(path)?;
    parse_ssp1_header_from_reader(&mut file)
}

/// Validates a safe basename matching `Ssp1Envelope.isValidSafeBasename`.
#[must_use]
pub fn is_valid_safe_basename(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_FILENAME_UTF8_BYTES || name == "." || name == ".." {
        return false;
    }
    for ch in name.chars() {
        let cp = u32::from(ch);
        if ch == '/' || ch == '\\' || ch == ':' || cp == 0 || cp < 0x20 || cp == 0x7F {
            return false;
        }
    }
    true
}

/// Sanitizes any filename into a safe basename accepted by [`is_valid_safe_basename`].
#[must_use]
pub fn sanitize_safe_basename(raw_name: &str) -> String {
    let trimmed = raw_name.trim();
    let tail = trimmed.rsplit(['/', '\\']).next().unwrap_or("file.bin");
    let mut clean = String::with_capacity(tail.len().min(MAX_FILENAME_UTF8_BYTES));
    for ch in tail.chars() {
        let cp = u32::from(ch);
        let mapped = if ch == '/' || ch == '\\' || ch == ':' || cp < 0x20 || cp == 0x7F {
            '_'
        } else {
            ch
        };
        if clean.len() + mapped.len_utf8() > MAX_FILENAME_UTF8_BYTES {
            break;
        }
        clean.push(mapped);
    }
    if clean.is_empty() || clean == "." || clean == ".." {
        String::from("file.bin")
    } else {
        clean
    }
}

fn is_valid_mime_ascii(mime: &[u8]) -> bool {
    if mime.len() > MAX_MIME_ASCII_BYTES {
        return false;
    }
    mime.iter().all(|&b| (0x21..=0x7E).contains(&b))
}

/// Encrypts a UTF-8 text message into a canonical `SSP1 v1` Layer-2 binary envelope.
///
/// # Errors
/// Returns [`CryptoError`] on invalid `content_type`, text exceeding 256 KiB, invalid `ek`,
/// or OS CSPRNG failure.
pub fn encrypt_ssp1_text(
    recipient: &PublicKeyCard,
    plaintext: &str,
    content_type: u8,
    include_recipient_hint: bool,
    pad_len: u8,
) -> Result<Vec<u8>, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    if content_type != CONTENT_TYPE_TEXT && content_type != CONTENT_TYPE_SELF_ARCHIVE {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("invalid single-shot text content_type"),
        });
    }
    let utf8 = plaintext.as_bytes();
    if utf8.len() > MAX_TEXT_PLAINTEXT_BYTES {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("text exceeds 256 KiB single-shot limit"),
        });
    }
    let flags = if include_recipient_hint {
        FLAG_HAS_RECIPIENT_HINT
    } else {
        0x00
    };
    let rkid = if include_recipient_hint {
        recipient.key_id8()
    } else {
        [0u8; 8]
    };

    let (enc, ss) = encapsulate_fresh(recipient.suite(), recipient.raw_ek())?;
    let mut header = Vec::with_capacity(23 + enc.len());
    header.extend_from_slice(&SSP1_MAGIC);
    header.push(SSP1_VERSION_1);
    header.extend_from_slice(&recipient.suite().suite_id().to_be_bytes());
    header.push(content_type);
    header.push(flags);
    header.push(0x01);
    header.extend_from_slice(&0u16.to_be_bytes());
    header.extend_from_slice(&rkid);
    header.extend_from_slice(
        &u16::try_from(enc.len())
            .map_err(|_| CryptoError::SizeOverflow)?
            .to_be_bytes(),
    );
    header.extend_from_slice(&enc);
    header.push(0x00);

    let mut msg_id = [0u8; 16];
    os_csprng_fill(&mut msg_id)?;

    let mut inner = Zeroizing::new(Vec::with_capacity(22 + utf8.len() + usize::from(pad_len)));
    inner.push(SSP1_INNER_FRAME_VERSION);
    inner.extend_from_slice(&msg_id);
    inner.extend_from_slice(
        &u32::try_from(utf8.len())
            .map_err(|_| CryptoError::SizeOverflow)?
            .to_be_bytes(),
    );
    inner.push(pad_len);
    inner.extend_from_slice(utf8);
    let padded_len = inner.len() + usize::from(pad_len);
    inner.resize(padded_len, 0u8);

    let info = build_ssp1_hpke_info(SSP1_VERSION_1, recipient.suite(), content_type, flags);
    let mut hpke = HpkeBaseContext::setup_for_suite(recipient.suite(), ss.as_array(), &info)?;
    drop(ss);
    let ct = hpke.seal(&header, &inner)?;
    let ct_len = u32::try_from(ct.len()).map_err(|_| CryptoError::SizeOverflow)?;

    let mut out = Vec::with_capacity(header.len() + 4 + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct_len.to_be_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}

struct DecryptedSsp1TextLocked {
    suite: PqSuite,
    content_type: u8,
    msg_id_hex: String,
    text_bytes: LockedBytes,
    pad_len: u8,
}

fn parse_ssp1_inner_text_frame(
    plain: &[u8],
    max_ram_bytes: Option<usize>,
) -> Result<(String, LockedBytes, u8), CryptoError> {
    if plain.len() < 22 || plain.first().copied() != Some(SSP1_INNER_FRAME_VERSION) {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("invalid inner text frame version or size"),
        });
    }
    let msg_id_hex = bytes_to_lower_hex(plain.get(1..17).unwrap_or(&[]));
    let text_len_be = plain
        .get(17..21)
        .and_then(|s| s.first_chunk::<4>())
        .ok_or_else(|| CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("truncated text_len"),
        })?;
    let text_len =
        usize::try_from(u32::from_be_bytes(*text_len_be)).map_err(|_| CryptoError::SizeOverflow)?;
    let pad_len = plain.get(21).copied().unwrap_or(0);
    if text_len > MAX_TEXT_PLAINTEXT_BYTES || plain.len() != 22 + text_len + usize::from(pad_len) {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("inner text canonical length mismatch"),
        });
    }
    let pad_slice = plain.get(22 + text_len..).unwrap_or(&[]);
    if !pad_slice.iter().all(|&b| b == 0) {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("non-zero padding byte in inner text frame"),
        });
    }
    let utf8_slice = plain.get(22..22 + text_len).unwrap_or(&[]);
    let _ = core::str::from_utf8(utf8_slice).map_err(|_| CryptoError::InvalidFormat {
        format: "SSP1",
        reason: String::from("invalid UTF-8 in inner text frame"),
    })?;
    if let Some(limit) = max_ram_bytes {
        if text_len > limit {
            return Err(CryptoError::MemoryLimitExceeded {
                size_bytes: text_len as u64,
                limit_bytes: limit as u64,
            });
        }
    }
    Ok((msg_id_hex, LockedBytes::from_slice(utf8_slice), pad_len))
}

/// Decrypts a canonical `SSP1 v1` Layer-2 single-shot text binary envelope directly into
/// `VirtualLock`-backed [`LockedBytes`] with optional pre-decapsulation + exact post-decrypt
/// `max_ram_bytes` enforcement (`CRT4-L2`).
fn decrypt_ssp1_text_to_locked(
    l2_bytes: &[u8],
    local_keys: &[&PqKeyPair],
    max_ram_bytes: Option<usize>,
) -> Result<DecryptedSsp1TextLocked, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    let mut cursor = Cursor::new(l2_bytes);
    let hdr = parse_ssp1_header_from_reader(&mut cursor)?;
    if hdr.version != SSP1_VERSION_1 {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("single-shot text decryption supports SSP1 v1 only"),
        });
    }
    if hdr.is_chunked() {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("chunked SSP1 envelope passed to text decrypt"),
        });
    }
    if hdr.content_type != CONTENT_TYPE_TEXT && hdr.content_type != CONTENT_TYPE_SELF_ARCHIVE {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("invalid single-shot content_type"),
        });
    }
    let ct_len =
        usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CryptoError::SizeOverflow)?;
    if !(MIN_TEXT_CT_LEN..=MAX_TEXT_CT_LEN).contains(&ct_len) {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: format!("single-shot ct_len {ct_len} out of bounds"),
        });
    }
    let ct_start = usize::try_from(cursor.position()).map_err(|_| CryptoError::SizeOverflow)?;
    let remaining = l2_bytes.len().saturating_sub(ct_start);
    if remaining < ct_len {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: ct_len as u64,
            actual_bytes: remaining as u64,
        });
    }
    let ct_end = ct_start
        .checked_add(ct_len)
        .ok_or(CryptoError::SizeOverflow)?;
    if ct_end != l2_bytes.len() {
        return Err(CryptoError::TrailingBytes {
            expected_bytes: ct_end as u64,
            actual_bytes: l2_bytes.len() as u64,
        });
    }
    let ct = l2_bytes
        .get(ct_start..ct_end)
        .ok_or(CryptoError::SizeOverflow)?;
    let plain_len = ct_len
        .checked_sub(GCM_TAG_BYTES)
        .ok_or(CryptoError::AuthenticationFailed)?;

    if let Some(limit) = max_ram_bytes {
        // CRT4-L2: Inner frame is `22 + text_len + pad_len` (`pad_len <= u8::MAX`), so
        // `plain_len.saturating_sub(22 + 255)` is an exact wire lower bound on `text_len`.
        // Reject oversized envelopes BEFORE ML-KEM decapsulation and `LockedBytes` allocation.
        let min_possible_text_len = plain_len.saturating_sub(22 + usize::from(u8::MAX));
        if min_possible_text_len > limit {
            return Err(CryptoError::MemoryLimitExceeded {
                size_bytes: min_possible_text_len as u64,
                limit_bytes: limit as u64,
            });
        }
    }

    let slot = hdr.recipients.first().ok_or(CryptoError::NoMatchingKey)?;
    let candidates = select_candidate_keys(
        slot.suite,
        hdr.has_recipient_hint(),
        slot.recipient_key_id,
        local_keys,
    )?;
    let info = build_ssp1_hpke_info(hdr.version, slot.suite, hdr.content_type, hdr.flags);

    let mut plain = LockedBytes::new_zeroed(plain_len);
    let mut opened = false;
    for kp in candidates {
        let ss = kp.decapsulate(&slot.enc)?;
        let hpke = HpkeBaseContext::setup_for_suite(slot.suite, ss.as_array(), &info)?;
        drop(ss);
        if hpke
            .open_into_slice(0, &hdr.canonical_header, ct, plain.as_mut_bytes())
            .is_ok()
        {
            opened = true;
            break;
        }
    }
    if !opened {
        plain.zeroize_in_place();
        return Err(CryptoError::AuthenticationFailed);
    }

    let parsed = parse_ssp1_inner_text_frame(plain.as_bytes(), max_ram_bytes);
    plain.zeroize_in_place();
    let (msg_id_hex, text_bytes, pad_len) = parsed?;

    Ok(DecryptedSsp1TextLocked {
        suite: slot.suite,
        content_type: hdr.content_type,
        msg_id_hex,
        text_bytes,
        pad_len,
    })
}

/// Decrypts a canonical `SSP1 v1` Layer-2 single-shot text binary envelope using `local_keys`.
///
/// # Errors
/// Returns [`CryptoError::NoMatchingKey`], [`CryptoError::AuthenticationFailed`],
/// [`CryptoError::InvalidFormat`], or [`CryptoError::TrailingBytes`].
pub fn decrypt_ssp1_text(
    l2_bytes: &[u8],
    local_keys: &[&PqKeyPair],
) -> Result<DecryptedSsp1Text, CryptoError> {
    let mut dec = decrypt_ssp1_text_to_locked(l2_bytes, local_keys, None)?;
    let text_res = core::str::from_utf8(dec.text_bytes.as_bytes())
        .map(|s| Zeroizing::new(s.to_owned()))
        .map_err(|_| CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("invalid UTF-8 in inner text frame"),
        });
    dec.text_bytes.zeroize_in_place();
    let text = text_res?;
    Ok(DecryptedSsp1Text {
        suite: dec.suite,
        content_type: dec.content_type,
        msg_id_hex: dec.msg_id_hex,
        text,
        pad_len: dec.pad_len,
    })
}

fn select_candidate_keys<'a>(
    suite: PqSuite,
    has_hint: bool,
    rkid: [u8; 8],
    local_keys: &[&'a PqKeyPair],
) -> Result<Vec<&'a PqKeyPair>, CryptoError> {
    if has_hint {
        let matched: Vec<&PqKeyPair> = local_keys
            .iter()
            .copied()
            .filter(|kp| kp.suite() == suite && kp.public_card().key_id8() == rkid)
            .collect();
        if matched.is_empty() {
            return Err(CryptoError::NoMatchingKey);
        }
        return Ok(matched);
    }
    let matching: Vec<&PqKeyPair> = local_keys
        .iter()
        .copied()
        .filter(|kp| kp.suite() == suite)
        .collect();
    if matching.is_empty() || matching.len() > MAX_ANONYMOUS_HINT_KEYS {
        return Err(CryptoError::NoMatchingKey);
    }
    Ok(matching)
}

fn encode_meta_plaintext(
    declared_file_size: u64,
    filename: &str,
    mime_type: &str,
) -> Result<(Zeroizing<Vec<u8>>, [u8; 16]), CryptoError> {
    if declared_file_size > MAX_FILE_SIZE_BYTES {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("file exceeds 4 GiB SSP1 limit"),
        });
    }
    let safe_fn = if filename.is_empty() {
        String::new()
    } else {
        sanitize_safe_basename(filename)
    };
    let fn_bytes = safe_fn.as_bytes();
    let mime_bytes = mime_type.as_bytes();
    if !is_valid_mime_ascii(mime_bytes) {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("invalid MIME ASCII string"),
        });
    }
    let mut msg_id = [0u8; 16];
    os_csprng_fill(&mut msg_id)?;

    let mut plain = Zeroizing::new(Vec::with_capacity(28 + fn_bytes.len() + mime_bytes.len()));
    plain.push(SSP1_INNER_FRAME_VERSION);
    plain.extend_from_slice(&msg_id);
    plain.extend_from_slice(&declared_file_size.to_be_bytes());
    plain.extend_from_slice(
        &u16::try_from(fn_bytes.len())
            .map_err(|_| CryptoError::SizeOverflow)?
            .to_be_bytes(),
    );
    plain.extend_from_slice(fn_bytes);
    plain.push(u8::try_from(mime_bytes.len()).map_err(|_| CryptoError::SizeOverflow)?);
    plain.extend_from_slice(mime_bytes);
    Ok((plain, msg_id))
}

struct DecodedMetaPlaintext {
    msg_id_hex: Zeroizing<String>,
    declared_file_size: u64,
    filename: Zeroizing<String>,
    mime_type: Zeroizing<String>,
}

fn decode_meta_plaintext(plain: &[u8]) -> Result<DecodedMetaPlaintext, CryptoError> {
    if plain.len() < 28 || plain.first().copied() != Some(SSP1_INNER_FRAME_VERSION) {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("invalid META frame version or size"),
        });
    }
    let msg_id_hex = Zeroizing::new(bytes_to_lower_hex(plain.get(1..17).unwrap_or(&[])));
    let size_be = plain
        .get(17..25)
        .and_then(|s| s.first_chunk::<8>())
        .ok_or_else(|| CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("truncated declared_file_size"),
        })?;
    let declared_size = u64::from_be_bytes(*size_be);
    if declared_size > MAX_FILE_SIZE_BYTES {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("META declared_file_size exceeds 4 GiB"),
        });
    }
    let fn_len_be = plain
        .get(25..27)
        .and_then(|s| s.first_chunk::<2>())
        .ok_or_else(|| CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("truncated filename_len"),
        })?;
    let fn_len = usize::from(u16::from_be_bytes(*fn_len_be));
    if fn_len > MAX_FILENAME_UTF8_BYTES || plain.len() < 28 + fn_len {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("META filename_len invalid"),
        });
    }
    let mime_len = usize::from(plain.get(27 + fn_len).copied().unwrap_or(0));
    if mime_len > MAX_MIME_ASCII_BYTES || plain.len() != 28 + fn_len + mime_len {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("META canonical length mismatch"),
        });
    }
    let fn_raw = core::str::from_utf8(plain.get(27..27 + fn_len).unwrap_or(&[])).map_err(|_| {
        CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("invalid UTF-8 filename in META"),
        }
    })?;
    let filename = Zeroizing::new(if fn_raw.is_empty() {
        String::from(FALLBACK_DECRYPTED_FILENAME)
    } else {
        if !is_valid_safe_basename(fn_raw) {
            return Err(CryptoError::InvalidFormat {
                format: "SSP1",
                reason: String::from("unsafe filename in META"),
            });
        }
        fn_raw.to_owned()
    });
    let mime_bytes = plain
        .get(28 + fn_len..28 + fn_len + mime_len)
        .unwrap_or(&[]);
    if !is_valid_mime_ascii(mime_bytes) {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("invalid MIME ASCII in META"),
        });
    }
    let mime = Zeroizing::new(
        core::str::from_utf8(mime_bytes)
            .map_err(|_| CryptoError::InvalidFormat {
                format: "SSP1",
                reason: String::from("invalid MIME UTF-8"),
            })?
            .to_owned(),
    );
    Ok(DecodedMetaPlaintext {
        msg_id_hex,
        declared_file_size: declared_size,
        filename,
        mime_type: mime,
    })
}

struct ChunkPayloadCipher {
    key: LockedSecret<32>,
    base_nonce: LockedSecret<GCM_NONCE_BYTES>,
    next_seal_seq: Option<u64>,
}

impl ChunkPayloadCipher {
    fn from_hpke(hpke: &HpkeBaseContext) -> Self {
        let mut key = LockedSecret::<32>::new_zeroed();
        key.as_mut_slice().copy_from_slice(hpke.key.as_slice());
        let mut base_nonce = LockedSecret::<GCM_NONCE_BYTES>::new_zeroed();
        base_nonce
            .as_mut_slice()
            .copy_from_slice(hpke.base_nonce.as_slice());
        Self {
            key,
            base_nonce,
            next_seal_seq: Some(0),
        }
    }

    fn from_nf20_dek(dek: &LockedSecret<32>, canonical_header: &[u8]) -> Result<Self, CryptoError> {
        let hdr_hash = sha256_slices(&[canonical_header]);
        let mut okm = LockedSecret::<44>::new_zeroed();
        hkdf_sha256(
            &hdr_hash,
            dek.as_slice(),
            NF20_PAYLOAD_INFO,
            okm.as_mut_slice(),
        )?;
        let mut key = LockedSecret::<32>::new_zeroed();
        let mut base_nonce = LockedSecret::<GCM_NONCE_BYTES>::new_zeroed();
        if let Some(k) = okm.as_slice().get(0..32) {
            key.as_mut_slice().copy_from_slice(k);
        }
        if let Some(n) = okm.as_slice().get(32..44) {
            base_nonce.as_mut_slice().copy_from_slice(n);
        }
        Ok(Self {
            key,
            base_nonce,
            next_seal_seq: Some(0),
        })
    }

    fn seal(
        &mut self,
        expected_seq: u64,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let Some(seq) = self.next_seal_seq else {
            return Err(CryptoError::SizeOverflow);
        };
        if seq != expected_seq {
            return Err(CryptoError::AuthenticationFailed);
        }
        self.next_seal_seq = seq.checked_add(1);
        let mut nonce = compute_hpke_nonce(self.base_nonce.as_array(), seq);
        let cipher = Aes256Gcm::new_from_slice(self.key.as_slice())
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let res = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed);
        nonce.zeroize();
        res
    }

    /// Opens ciphertext + 16-byte GCM tag at sequence `seq` directly into a caller-provided
    /// `VirtualLock` slice without staging decrypted chunk bytes on the unlocked heap (`CRT2-L6`).
    fn open_into_slice(
        &self,
        seq: u64,
        aad: &[u8],
        ciphertext_and_tag: &[u8],
        out_plain: &mut [u8],
    ) -> Result<(), CryptoError> {
        let Some(plain_len) = ciphertext_and_tag.len().checked_sub(GCM_TAG_BYTES) else {
            return Err(CryptoError::AuthenticationFailed);
        };
        if out_plain.len() != plain_len {
            return Err(CryptoError::AuthenticationFailed);
        }
        let (ct_body, tag_slice) = ciphertext_and_tag.split_at(plain_len);
        out_plain.copy_from_slice(ct_body);
        let mut nonce = compute_hpke_nonce(self.base_nonce.as_array(), seq);
        let cipher = Aes256Gcm::new_from_slice(self.key.as_slice())
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let tag = Tag::from_slice(tag_slice);
        let res = cipher
            .decrypt_in_place_detached(Nonce::from_slice(&nonce), aad, out_plain, tag)
            .map_err(|_| CryptoError::AuthenticationFailed);
        nonce.zeroize();
        if res.is_err() {
            out_plain.zeroize();
        }
        res
    }
}

fn build_nf20_wrap_aad(slot_idx: u8, suite: PqSuite, rkid: [u8; 8], enc: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(NF20_WRAP_DOMAIN.len() + 12 + enc.len());
    aad.extend_from_slice(NF20_WRAP_DOMAIN);
    aad.push(SSP1_VERSION_2);
    aad.push(slot_idx);
    aad.extend_from_slice(&suite.suite_id().to_be_bytes());
    aad.extend_from_slice(&rkid);
    aad.extend_from_slice(enc);
    aad
}

/// Options for encrypting a file into an `.ssp` container (single-recipient `SSP1 v1` or
/// `NF-20` multi-recipient `SSP1 v2` when `recipients.len() >= 2`).
pub struct Ssp1EncryptOptions<'a> {
    pub recipients: &'a [&'a PublicKeyCard],
    pub content_type: u8,
    pub include_recipient_hint: bool,
    pub filename: &'a str,
    pub mime_type: &'a str,
    pub overwrite: bool,
}

fn open_ssp1_regular_file_no_follow(path: &Path) -> Result<File, CryptoError> {
    let (file, _len) = crate::io_util::open_regular_file_no_follow(path)?;
    Ok(file)
}

/// Streams an encrypted `SSP1` container (`v1` or `NF-20` `v2`) from `reader` directly into any
/// `Write` sink (enabling deterministic `ENOSPC` / rollback verification without partial commits).
///
/// # Errors
/// Returns [`CryptoError`] on invalid options, truncated/modified input, cancellation, or I/O error.
pub fn encrypt_ssp1_stream_to_writer<R: Read, W: Write>(
    reader: &mut R,
    writer: W,
    declared_size: u64,
    opts: &Ssp1EncryptOptions<'_>,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    if opts.recipients.is_empty() || opts.recipients.len() > MAX_NF20_RECIPIENTS {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: format!(
                "recipient count must be 1..={MAX_NF20_RECIPIENTS} (got {})",
                opts.recipients.len()
            ),
        });
    }
    if opts.content_type != CONTENT_TYPE_FILE && opts.content_type != CONTENT_TYPE_SELF_ARCHIVE {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("chunked file content_type must be 0x02 or 0x03"),
        });
    }
    let (canonical_header, mut payload_cipher) = if opts.recipients.len() == 1 {
        let Some(&recipient) = opts.recipients.first() else {
            return Err(CryptoError::InvalidFormat {
                format: "SSP1",
                reason: String::from("missing recipient public key"),
            });
        };
        build_v1_file_header_and_cipher(recipient, opts.content_type, opts.include_recipient_hint)?
    } else {
        build_v2_nf20_header_and_cipher(
            opts.recipients,
            opts.content_type,
            opts.include_recipient_hint,
        )?
    };
    let (meta_plain, _msg_id) =
        encode_meta_plaintext(declared_size, opts.filename, opts.mime_type)?;
    let meta_aad = build_chunk_aad(&canonical_header, RECORD_ROLE_META, 0, 0x00);
    let meta_ct = payload_cipher.seal(0, &meta_aad, &meta_plain)?;
    write_ssp1_stream_to_writer(
        reader,
        writer,
        &canonical_header,
        &meta_ct,
        &mut payload_cipher,
        declared_size,
        cancel,
    )
}

/// Encrypts `input_path` atomically into an `.ssp` file (`SSP1 v1` for 1 recipient — 100%
/// `SendOtherSocials` Android/iOS compatible; `SSP1 v2` `NF-20` for `2..=32` recipients).
///
/// # Errors
/// Returns [`CryptoError`] on invalid recipients, symlink/reparse rejection, `in == out`,
/// existing destination without `overwrite`, cancellation, or I/O errors.
pub fn encrypt_ssp1_file_atomic(
    input_path: &Path,
    output_path: &Path,
    opts: &Ssp1EncryptOptions<'_>,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    encrypt_ssp1_file_atomic_with_shred(input_path, output_path, opts, false, cancel)
}

/// Encrypts `input_path` atomically into an `.ssp` file (`SSP1 v1` or `v2` `NF-20`) with opt-in
/// post-verification original shredding (`DEC-005`).
///
/// When `delete_source_after_verify == true`, re-opens and cryptographically authenticates the
/// committed `.ssp` file on disk (header + `META` + every 64 KiB AES-256-GCM chunk + EOF) using
/// the transient `VirtualLock` payload cipher BEFORE shredding `input_path`. Works even when
/// encrypting to an external peer's `SOSPK1:`/`.sspk` public key without holding the peer's
/// private ML-KEM key. On ANY error, verification mismatch, symlink, or cancellation, `0` bytes
/// of `input_path` are touched.
///
/// # Errors
/// Returns [`CryptoError`] on invalid recipients, symlink/reparse rejection, `in == out`,
/// existing destination without `overwrite`, verification failure, cancellation, or I/O errors.
pub fn encrypt_ssp1_file_atomic_with_shred(
    input_path: &Path,
    output_path: &Path,
    opts: &Ssp1EncryptOptions<'_>,
    delete_source_after_verify: bool,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    if opts.recipients.is_empty() || opts.recipients.len() > MAX_NF20_RECIPIENTS {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: format!(
                "recipient count must be 1..={MAX_NF20_RECIPIENTS} (got {})",
                opts.recipients.len()
            ),
        });
    }
    if opts.content_type != CONTENT_TYPE_FILE && opts.content_type != CONTENT_TYPE_SELF_ARCHIVE {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("chunked file content_type must be 0x02 or 0x03"),
        });
    }

    crate::engine::validate_path_ancestors_no_symlinks(input_path)?;
    crate::engine::validate_path_ancestors_no_symlinks(output_path)?;
    let in_meta = fs::symlink_metadata(input_path)?;
    if is_reparse_or_symlink(&in_meta) {
        return Err(CryptoError::SymlinkRejected {
            path: input_path.display().to_string(),
        });
    }
    if !in_meta.is_file() {
        return Err(CryptoError::NotARegularFile);
    }
    validate_output_dest(input_path, output_path, opts.overwrite)?;
    let declared_size = in_meta.len();

    let (canonical_header, mut payload_cipher) = if opts.recipients.len() == 1 {
        let Some(&recipient) = opts.recipients.first() else {
            return Err(CryptoError::InvalidFormat {
                format: "SSP1",
                reason: String::from("missing recipient public key"),
            });
        };
        build_v1_file_header_and_cipher(recipient, opts.content_type, opts.include_recipient_hint)?
    } else {
        build_v2_nf20_header_and_cipher(
            opts.recipients,
            opts.content_type,
            opts.include_recipient_hint,
        )?
    };

    let (meta_plain, _msg_id) =
        encode_meta_plaintext(declared_size, opts.filename, opts.mime_type)?;
    let meta_aad = build_chunk_aad(&canonical_header, RECORD_ROLE_META, 0, 0x00);
    let meta_ct = payload_cipher.seal(0, &meta_aad, &meta_plain)?;

    let in_file = open_ssp1_regular_file_no_follow(input_path)?;
    let mut reader = ZeroizingBufReader::with_capacity(IO_BUF_BYTES, in_file);
    let mut temp = AtomicTempFile::create_for_destination(output_path)?;
    write_ssp1_stream_to_writer(
        &mut reader,
        temp.file_mut()?,
        &canonical_header,
        &meta_ct,
        &mut payload_cipher,
        declared_size,
        cancel,
    )?;

    drop(reader);
    check_cancel(cancel)?;
    temp.commit(output_path, opts.overwrite)?;

    if delete_source_after_verify {
        let verify_res = verify_dest_then_shred_source(input_path, output_path, cancel, || {
            verify_committed_ssp1_on_disk(
                output_path,
                &canonical_header,
                &payload_cipher,
                declared_size,
                cancel,
            )
        });
        drop(payload_cipher);
        verify_res?;
    } else {
        drop(payload_cipher);
    }
    Ok(())
}

/// Independently verifies an `.ssp` (`SSP1 v1` or `v2` `NF-20`) file on disk using local ML-KEM
/// private keys (`0` plaintext bytes written to disk; every AES-256-GCM chunk authenticated).
///
/// # Errors
/// Returns [`CryptoError::SymlinkRejected`], [`CryptoError::NotARegularFile`],
/// [`CryptoError::NoMatchingKey`], [`CryptoError::AuthenticationFailed`],
/// [`CryptoError::Cancelled`], or format/I/O errors.
pub fn verify_ssp1_file(
    path: &Path,
    local_keys: &[&PqKeyPair],
    cancel: Option<&AtomicBool>,
) -> Result<DecryptedSsp1FileMeta, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    crate::engine::validate_path_ancestors_no_symlinks(path)?;
    let in_meta = fs::symlink_metadata(path)?;
    if is_reparse_or_symlink(&in_meta) {
        return Err(CryptoError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    if !in_meta.is_file() {
        return Err(CryptoError::NotARegularFile);
    }

    let in_file = open_ssp1_regular_file_no_follow(path)?;
    let mut reader = ZeroizingBufReader::with_capacity(IO_BUF_BYTES, in_file);
    let (hdr, payload_cipher, _suite, meta) = open_ssp1_chunk_session(&mut reader, local_keys)?;
    decrypt_ssp1_chunks_to_sink(
        &mut reader,
        &hdr.canonical_header,
        &payload_cipher,
        meta.declared_file_size,
        cancel,
        |_plain| Ok(()),
    )?;
    Ok(meta)
}

fn verify_committed_ssp1_on_disk(
    path: &Path,
    expected_canonical_header: &[u8],
    payload_cipher: &ChunkPayloadCipher,
    expected_declared_size: u64,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    check_cancel(cancel)?;
    crate::engine::validate_path_ancestors_no_symlinks(path)?;
    let in_meta = fs::symlink_metadata(path)?;
    if is_reparse_or_symlink(&in_meta) {
        return Err(CryptoError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    if !in_meta.is_file() {
        return Err(CryptoError::NotARegularFile);
    }

    let in_file = open_ssp1_regular_file_no_follow(path)?;
    let mut reader = ZeroizingBufReader::with_capacity(IO_BUF_BYTES, in_file);
    let hdr = parse_ssp1_header_from_reader(&mut reader)?;
    if !hdr.is_chunked() || hdr.canonical_header.as_slice() != expected_canonical_header {
        return Err(CryptoError::AuthenticationFailed);
    }

    let meta_ct_len =
        usize::try_from(read_u32_be(&mut reader)?).map_err(|_| CryptoError::SizeOverflow)?;
    if !(MIN_META_CT_LEN..=MAX_META_CT_LEN).contains(&meta_ct_len) {
        return Err(CryptoError::AuthenticationFailed);
    }
    let mut meta_ct = vec![0u8; meta_ct_len];
    read_exact_or_err(&mut reader, &mut meta_ct)?;
    let meta_aad = build_chunk_aad(&hdr.canonical_header, RECORD_ROLE_META, 0, 0x00);
    let meta_plain_len = meta_ct
        .len()
        .checked_sub(GCM_TAG_BYTES)
        .ok_or(CryptoError::AuthenticationFailed)?;
    let mut meta_plain = LockedBytes::new_zeroed(meta_plain_len);
    if let Err(err) =
        payload_cipher.open_into_slice(0, &meta_aad, &meta_ct, meta_plain.as_mut_bytes())
    {
        meta_plain.zeroize_in_place();
        return Err(err);
    }
    let decoded_res = decode_meta_plaintext(meta_plain.as_bytes());
    meta_plain.zeroize_in_place();
    let decoded = decoded_res?;
    if decoded.declared_file_size != expected_declared_size {
        return Err(CryptoError::AuthenticationFailed);
    }

    decrypt_ssp1_chunks_to_sink(
        &mut reader,
        &hdr.canonical_header,
        payload_cipher,
        expected_declared_size,
        cancel,
        |_plain| Ok(()),
    )
}

fn write_ssp1_stream_to_writer<R: Read, W: Write>(
    reader: &mut R,
    sink: W,
    canonical_header: &[u8],
    meta_ct: &[u8],
    payload_cipher: &mut ChunkPayloadCipher,
    declared_size: u64,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    let mut writer = ZeroizingBufWriter::with_capacity(IO_BUF_BYTES, sink);
    writer.write_all(canonical_header)?;
    writer.write_all(
        &u32::try_from(meta_ct.len())
            .map_err(|_| CryptoError::SizeOverflow)?
            .to_be_bytes(),
    )?;
    writer.write_all(meta_ct)?;

    let total_chunks = deterministic_chunk_count(declared_size);
    let mut plain_buf = Zeroizing::new(vec![0u8; CHUNK_SIZE_BYTES]);
    for seq in 1..=total_chunks {
        check_cancel(cancel)?;
        let _ = crate::secure_mem::sweep_process_threads_dacl_if_dll_loaded();
        let is_final = seq == total_chunks;
        let expected_plain_len = if declared_size == 0 {
            0usize
        } else if !is_final {
            CHUNK_SIZE_BYTES
        } else {
            usize::try_from(declared_size - (total_chunks - 1) * (CHUNK_SIZE_BYTES as u64))
                .map_err(|_| CryptoError::SizeOverflow)?
        };
        let plain_slice = plain_buf
            .get_mut(..expected_plain_len)
            .ok_or(CryptoError::SizeOverflow)?;
        if expected_plain_len > 0 {
            let got = read_full_or_eof(reader, plain_slice)?;
            if got != expected_plain_len {
                return Err(CryptoError::TruncatedFile {
                    expected_bytes: declared_size,
                    actual_bytes: (seq - 1) * (CHUNK_SIZE_BYTES as u64) + got as u64,
                });
            }
        }
        let aad = build_chunk_aad(canonical_header, RECORD_ROLE_DATA, seq, u8::from(is_final));
        let ct = payload_cipher.seal(seq, &aad, plain_slice)?;
        plain_slice.zeroize();
        writer.write_all(
            &u32::try_from(ct.len())
                .map_err(|_| CryptoError::SizeOverflow)?
                .to_be_bytes(),
        )?;
        writer.write_all(&ct)?;
    }

    let mut extra = [0u8; 1];
    if reader.read(&mut extra)? != 0 {
        return Err(CryptoError::InputFileModified {
            expected_bytes: declared_size,
        });
    }
    writer.flush()?;
    let _ = writer.into_inner()?;
    Ok(())
}

fn build_v1_file_header_and_cipher(
    recipient: &PublicKeyCard,
    content_type: u8,
    include_hint: bool,
) -> Result<(Vec<u8>, ChunkPayloadCipher), CryptoError> {
    let flags = FLAG_CHUNKED
        | if include_hint {
            FLAG_HAS_RECIPIENT_HINT
        } else {
            0
        };
    let rkid = if include_hint {
        recipient.key_id8()
    } else {
        [0u8; 8]
    };
    let (enc, ss) = encapsulate_fresh(recipient.suite(), recipient.raw_ek())?;
    let mut header = Vec::with_capacity(23 + enc.len());
    header.extend_from_slice(&SSP1_MAGIC);
    header.push(SSP1_VERSION_1);
    header.extend_from_slice(&recipient.suite().suite_id().to_be_bytes());
    header.push(content_type);
    header.push(flags);
    header.push(0x01);
    header.extend_from_slice(&0u16.to_be_bytes());
    header.extend_from_slice(&rkid);
    header.extend_from_slice(
        &u16::try_from(enc.len())
            .map_err(|_| CryptoError::SizeOverflow)?
            .to_be_bytes(),
    );
    header.extend_from_slice(&enc);
    header.push(CHUNK_SIZE_LOG2_64K);

    let info = build_ssp1_hpke_info(SSP1_VERSION_1, recipient.suite(), content_type, flags);
    let hpke = HpkeBaseContext::setup_for_suite(recipient.suite(), ss.as_array(), &info)?;
    drop(ss);
    Ok((header, ChunkPayloadCipher::from_hpke(&hpke)))
}

fn build_v2_nf20_header_and_cipher(
    recipients: &[&PublicKeyCard],
    content_type: u8,
    include_hint: bool,
) -> Result<(Vec<u8>, ChunkPayloadCipher), CryptoError> {
    let flags = FLAG_CHUNKED
        | if include_hint {
            FLAG_HAS_RECIPIENT_HINT
        } else {
            0
        };
    let count_u8 = u8::try_from(recipients.len()).map_err(|_| CryptoError::SizeOverflow)?;

    let mut dek = LockedSecret::<32>::new_zeroed();
    os_csprng_fill(dek.as_mut_slice())?;

    let mut header = Vec::with_capacity(9 + recipients.len() * 1648);
    header.extend_from_slice(&SSP1_MAGIC);
    header.push(SSP1_VERSION_2);
    header.push(content_type);
    header.push(flags);
    header.push(count_u8);
    header.push(CHUNK_SIZE_LOG2_64K);

    for (idx, recipient) in recipients.iter().enumerate() {
        let slot_idx = u8::try_from(idx).map_err(|_| CryptoError::SizeOverflow)?;
        let rkid = if include_hint {
            recipient.key_id8()
        } else {
            [0u8; 8]
        };
        let (enc, ss) = encapsulate_fresh(recipient.suite(), recipient.raw_ek())?;
        let info = build_ssp1_hpke_info(SSP1_VERSION_2, recipient.suite(), content_type, flags);
        let mut hpke = HpkeBaseContext::setup_for_suite(recipient.suite(), ss.as_array(), &info)?;
        drop(ss);
        let wrap_aad = build_nf20_wrap_aad(slot_idx, recipient.suite(), rkid, &enc);
        let wrapped = hpke.seal(&wrap_aad, dek.as_slice())?;
        if wrapped.len() != 48 {
            return Err(CryptoError::AuthenticationFailed);
        }
        header.extend_from_slice(&recipient.suite().suite_id().to_be_bytes());
        header.extend_from_slice(&rkid);
        header.extend_from_slice(
            &u16::try_from(enc.len())
                .map_err(|_| CryptoError::SizeOverflow)?
                .to_be_bytes(),
        );
        header.extend_from_slice(&enc);
        header.extend_from_slice(&wrapped);
    }

    let payload_cipher = ChunkPayloadCipher::from_nf20_dek(&dek, &header)?;
    drop(dek);
    Ok((header, payload_cipher))
}

fn open_ssp1_chunk_session<R: Read>(
    reader: &mut R,
    local_keys: &[&PqKeyPair],
) -> Result<
    (
        Ssp1Header,
        ChunkPayloadCipher,
        PqSuite,
        DecryptedSsp1FileMeta,
    ),
    CryptoError,
> {
    let hdr = parse_ssp1_header_from_reader(reader)?;
    if !hdr.is_chunked() {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("single-shot SSP1 envelope passed to chunked file decryptor"),
        });
    }
    if hdr.content_type != CONTENT_TYPE_FILE && hdr.content_type != CONTENT_TYPE_SELF_ARCHIVE {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("invalid chunked file content_type"),
        });
    }

    let meta_ct_len =
        usize::try_from(read_u32_be(reader)?).map_err(|_| CryptoError::SizeOverflow)?;
    if !(MIN_META_CT_LEN..=MAX_META_CT_LEN).contains(&meta_ct_len) {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: format!("META record length {meta_ct_len} out of bounds [44..426]"),
        });
    }
    let mut meta_ct = vec![0u8; meta_ct_len];
    read_exact_or_err(reader, &mut meta_ct)?;
    let meta_aad = build_chunk_aad(&hdr.canonical_header, RECORD_ROLE_META, 0, 0x00);

    let (payload_cipher, matched_suite, mut meta_plain) = if hdr.version == SSP1_VERSION_1 {
        let slot = hdr.recipients.first().ok_or(CryptoError::NoMatchingKey)?;
        let candidates = select_candidate_keys(
            slot.suite,
            hdr.has_recipient_hint(),
            slot.recipient_key_id,
            local_keys,
        )?;
        let info = build_ssp1_hpke_info(hdr.version, slot.suite, hdr.content_type, hdr.flags);
        let meta_plain_len = meta_ct
            .len()
            .checked_sub(GCM_TAG_BYTES)
            .ok_or(CryptoError::AuthenticationFailed)?;
        let mut mp = LockedBytes::new_zeroed(meta_plain_len);
        let mut found = None;
        for kp in candidates {
            let ss = kp.decapsulate(&slot.enc)?;
            let hpke = HpkeBaseContext::setup_for_suite(slot.suite, ss.as_array(), &info)?;
            drop(ss);
            let cipher = ChunkPayloadCipher::from_hpke(&hpke);
            if cipher
                .open_into_slice(0, &meta_aad, &meta_ct, mp.as_mut_bytes())
                .is_ok()
            {
                found = Some((cipher, slot.suite));
                break;
            }
        }
        let Some((cipher, suite)) = found else {
            mp.zeroize_in_place();
            return Err(CryptoError::AuthenticationFailed);
        };
        (cipher, suite, mp)
    } else {
        unwrap_nf20_session(&hdr, &meta_aad, &meta_ct, local_keys)?
    };

    let decoded_res = decode_meta_plaintext(meta_plain.as_bytes());
    meta_plain.zeroize_in_place();
    let mut decoded = decoded_res?;
    let meta = DecryptedSsp1FileMeta {
        version: hdr.version,
        suite: matched_suite,
        content_type: hdr.content_type,
        recipient_count: hdr.recipients.len(),
        msg_id_hex: core::mem::take(&mut *decoded.msg_id_hex),
        declared_file_size: decoded.declared_file_size,
        filename: core::mem::take(&mut *decoded.filename),
        mime_type: core::mem::take(&mut *decoded.mime_type),
    };
    Ok((hdr, payload_cipher, matched_suite, meta))
}

fn unwrap_nf20_session(
    hdr: &Ssp1Header,
    meta_aad: &[u8],
    meta_ct: &[u8],
    local_keys: &[&PqKeyPair],
) -> Result<(ChunkPayloadCipher, PqSuite, LockedBytes), CryptoError> {
    let meta_plain_len = meta_ct
        .len()
        .checked_sub(GCM_TAG_BYTES)
        .ok_or(CryptoError::AuthenticationFailed)?;
    let mut had_candidate = false;
    for (idx, slot) in hdr.recipients.iter().enumerate() {
        let Ok(candidates) = select_candidate_keys(
            slot.suite,
            hdr.has_recipient_hint(),
            slot.recipient_key_id,
            local_keys,
        ) else {
            continue;
        };
        had_candidate = true;
        let Some(wrapped) = slot.wrapped_dek else {
            continue;
        };
        let slot_idx = u8::try_from(idx).map_err(|_| CryptoError::SizeOverflow)?;
        let info = build_ssp1_hpke_info(hdr.version, slot.suite, hdr.content_type, hdr.flags);
        let wrap_aad = build_nf20_wrap_aad(slot_idx, slot.suite, slot.recipient_key_id, &slot.enc);
        for kp in candidates {
            let ss = kp.decapsulate(&slot.enc)?;
            let hpke = HpkeBaseContext::setup_for_suite(slot.suite, ss.as_array(), &info)?;
            drop(ss);
            let mut dek = LockedSecret::<32>::new_zeroed();
            if hpke
                .open_into_slice(0, &wrap_aad, &wrapped, dek.as_mut_slice())
                .is_ok()
            {
                let payload_cipher =
                    ChunkPayloadCipher::from_nf20_dek(&dek, &hdr.canonical_header)?;
                drop(dek);
                let mut mp = LockedBytes::new_zeroed(meta_plain_len);
                if payload_cipher
                    .open_into_slice(0, meta_aad, meta_ct, mp.as_mut_bytes())
                    .is_ok()
                {
                    return Ok((payload_cipher, slot.suite, mp));
                }
                mp.zeroize_in_place();
            }
        }
    }
    if had_candidate {
        Err(CryptoError::AuthenticationFailed)
    } else {
        Err(CryptoError::NoMatchingKey)
    }
}

/// Fail-closed atomic decryption of an `.ssp` (`SSP1 v1` or `v2` `NF-20`) file to `output_path`.
///
/// Every chunk (`META` + `DATA 1..=N`) is authenticated and EOF verified BEFORE committing the
/// atomic temp file; on any tamper, wrong key, truncation, or trailing bytes, `0` bytes are
/// published to `output_path`.
///
/// # Errors
/// Returns [`CryptoError`] on wrong key, authentication failure, truncation/trailing bytes,
/// destination conflicts, cancellation, or I/O errors.
pub fn decrypt_ssp1_file_atomic(
    input_path: &Path,
    output_path: &Path,
    local_keys: &[&PqKeyPair],
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptedSsp1FileMeta, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    crate::engine::validate_path_ancestors_no_symlinks(input_path)?;
    crate::engine::validate_path_ancestors_no_symlinks(output_path)?;
    let in_meta = fs::symlink_metadata(input_path)?;
    if is_reparse_or_symlink(&in_meta) {
        return Err(CryptoError::SymlinkRejected {
            path: input_path.display().to_string(),
        });
    }
    if !in_meta.is_file() {
        return Err(CryptoError::NotARegularFile);
    }
    validate_output_dest(input_path, output_path, overwrite)?;

    let in_file = open_ssp1_regular_file_no_follow(input_path)?;
    let mut reader = ZeroizingBufReader::with_capacity(IO_BUF_BYTES, in_file);
    let (hdr, payload_cipher, _suite, meta) = open_ssp1_chunk_session(&mut reader, local_keys)?;

    let mut temp = AtomicTempFile::create_for_destination(output_path)?;
    {
        let mut writer = ZeroizingBufWriter::with_capacity(IO_BUF_BYTES, temp.file_mut()?);
        decrypt_ssp1_chunks_to_sink(
            &mut reader,
            &hdr.canonical_header,
            &payload_cipher,
            meta.declared_file_size,
            cancel,
            |plain| {
                writer.write_all(plain)?;
                Ok(())
            },
        )?;
        writer.flush()?;
        let _ = writer.into_inner()?;
    }

    drop(reader);
    check_cancel(cancel)?;
    temp.commit(output_path, overwrite)?;
    Ok(meta)
}

/// Decrypts an `.ssp` (`SSP1 v1` or `v2` `NF-20`) file directly into `VirtualLock`-backed RAM
/// for the Zero-Trace Secure In-Memory Viewer (`0` bytes written to disk; fail-closed BEFORE
/// returning any plaintext).
///
/// # Errors
/// Returns [`CryptoError::MemoryLimitExceeded`], [`CryptoError::NoMatchingKey`],
/// [`CryptoError::AuthenticationFailed`], [`CryptoError::Cancelled`], or format/I/O errors.
pub fn decrypt_ssp1_to_memory(
    path: &Path,
    local_keys: &[&PqKeyPair],
    max_ram_bytes: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(DecryptedMemory, DecryptedSsp1FileMeta), CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    crate::engine::validate_path_ancestors_no_symlinks(path)?;
    let in_meta = fs::symlink_metadata(path)?;
    if is_reparse_or_symlink(&in_meta) {
        return Err(CryptoError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    if !in_meta.is_file() {
        return Err(CryptoError::NotARegularFile);
    }

    let in_file = open_ssp1_regular_file_no_follow(path)?;
    let mut reader = ZeroizingBufReader::with_capacity(IO_BUF_BYTES, in_file);
    let (hdr, payload_cipher, _suite, meta) = open_ssp1_chunk_session(&mut reader, local_keys)?;

    let limit_u64 = u64::try_from(max_ram_bytes).map_err(|_| CryptoError::SizeOverflow)?;
    if meta.declared_file_size > limit_u64 {
        return Err(CryptoError::MemoryLimitExceeded {
            size_bytes: meta.declared_file_size,
            limit_bytes: limit_u64,
        });
    }

    let total_len =
        usize::try_from(meta.declared_file_size).map_err(|_| CryptoError::SizeOverflow)?;
    let mut locked = LockedBytes::new_zeroed(total_len);

    let res = decrypt_ssp1_chunks_into_locked(
        &mut reader,
        &hdr.canonical_header,
        &payload_cipher,
        meta.declared_file_size,
        cancel,
        &mut locked,
    );
    if let Err(err) = res {
        locked.zeroize_in_place();
        return Err(err);
    }

    let mem = DecryptedMemory::from_locked_parts(
        locked,
        ContainerKind::Ssp1,
        true,
        Some(Zeroizing::new(meta.filename.clone())),
        path,
    );
    Ok((mem, meta))
}

/// Decrypts an in-memory `.ssp` (`SSP1 v1` single-shot or chunked, or `SSP1 v2` `NF-20` chunked)
/// byte slice directly into `VirtualLock`-backed RAM (`0` disk bytes; fail-closed BEFORE returning
/// any plaintext).
///
/// # Errors
/// Returns [`CryptoError::MemoryLimitExceeded`], [`CryptoError::NoMatchingKey`],
/// [`CryptoError::AuthenticationFailed`], [`CryptoError::Cancelled`], or format/I/O errors.
pub fn decrypt_ssp1_bytes_to_memory(
    raw: &[u8],
    name_hint: &str,
    local_keys: &[&PqKeyPair],
    max_ram_bytes: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(DecryptedMemory, DecryptedSsp1FileMeta), CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    let path_hint = Path::new(name_hint);

    let mut peek = Cursor::new(raw);
    let peek_hdr = parse_ssp1_header_from_reader(&mut peek)?;
    if !peek_hdr.is_chunked() {
        let dec = decrypt_ssp1_text_to_locked(raw, local_keys, Some(max_ram_bytes))?;
        let declared_file_size = dec.text_bytes.len() as u64;
        let meta = DecryptedSsp1FileMeta {
            version: peek_hdr.version,
            suite: dec.suite,
            content_type: dec.content_type,
            recipient_count: peek_hdr.recipients.len(),
            msg_id_hex: dec.msg_id_hex,
            declared_file_size,
            filename: String::from("message.txt"),
            mime_type: String::from("text/plain"),
        };
        let mem = DecryptedMemory::from_locked_parts(
            dec.text_bytes,
            ContainerKind::Ssp1,
            true,
            Some(Zeroizing::new(meta.filename.clone())),
            path_hint,
        );
        return Ok((mem, meta));
    }

    let mut reader = Cursor::new(raw);
    let (hdr, payload_cipher, _suite, meta) = open_ssp1_chunk_session(&mut reader, local_keys)?;

    let limit_u64 = u64::try_from(max_ram_bytes).map_err(|_| CryptoError::SizeOverflow)?;
    if meta.declared_file_size > limit_u64 {
        return Err(CryptoError::MemoryLimitExceeded {
            size_bytes: meta.declared_file_size,
            limit_bytes: limit_u64,
        });
    }

    let total_len =
        usize::try_from(meta.declared_file_size).map_err(|_| CryptoError::SizeOverflow)?;
    let mut locked = LockedBytes::new_zeroed(total_len);

    let res = decrypt_ssp1_chunks_into_locked(
        &mut reader,
        &hdr.canonical_header,
        &payload_cipher,
        meta.declared_file_size,
        cancel,
        &mut locked,
    );
    if let Err(err) = res {
        locked.zeroize_in_place();
        return Err(err);
    }

    let mem = DecryptedMemory::from_locked_parts(
        locked,
        ContainerKind::Ssp1,
        true,
        Some(Zeroizing::new(meta.filename.clone())),
        path_hint,
    );
    Ok((mem, meta))
}

fn read_ssp1_chunk_ciphertext<'a, R: Read>(
    reader: &mut R,
    ct_buf: &'a mut [u8],
    seq: u64,
    total_chunks: u64,
    declared_size: u64,
) -> Result<(usize, bool, &'a [u8]), CryptoError> {
    let is_final = seq == total_chunks;
    let expected_plain_len = if declared_size == 0 {
        0usize
    } else if !is_final {
        CHUNK_SIZE_BYTES
    } else {
        usize::try_from(declared_size - (total_chunks - 1) * (CHUNK_SIZE_BYTES as u64))
            .map_err(|_| CryptoError::SizeOverflow)?
    };
    let expected_ct_len = expected_plain_len + GCM_TAG_BYTES;
    let record_ct_len =
        usize::try_from(read_u32_be(reader)?).map_err(|_| CryptoError::SizeOverflow)?;
    if record_ct_len != expected_ct_len {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: format!(
                "chunk {seq} ciphertext length mismatch: got {record_ct_len}, expected {expected_ct_len}"
            ),
        });
    }
    let ct_slice = ct_buf
        .get_mut(..expected_ct_len)
        .ok_or(CryptoError::SizeOverflow)?;
    read_exact_or_err(reader, ct_slice)?;
    Ok((expected_plain_len, is_final, ct_slice))
}

fn verify_ssp1_stream_eof<R: Read>(
    reader: &mut R,
    total_written: u64,
    declared_size: u64,
) -> Result<(), CryptoError> {
    let mut trailing = [0u8; 1];
    if reader.read(&mut trailing)? != 0 {
        return Err(CryptoError::TrailingBytes {
            expected_bytes: declared_size,
            actual_bytes: declared_size.saturating_add(1),
        });
    }
    if total_written != declared_size {
        return Err(CryptoError::InvalidFormat {
            format: "SSP1",
            reason: String::from("total decrypted byte count mismatch with META"),
        });
    }
    Ok(())
}

/// Decrypts every `SSP1` chunk directly into the target `VirtualLock`-backed [`LockedBytes`]
/// destination with zero intermediate heap staging (`CRT2-L6`).
fn decrypt_ssp1_chunks_into_locked<R: Read>(
    reader: &mut R,
    canonical_header: &[u8],
    payload_cipher: &ChunkPayloadCipher,
    declared_size: u64,
    cancel: Option<&AtomicBool>,
    locked_dst: &mut LockedBytes,
) -> Result<(), CryptoError> {
    let total_chunks = deterministic_chunk_count(declared_size);
    let mut total_written = 0u64;
    let mut write_pos = 0usize;
    let mut ct_buf = vec![0u8; CHUNK_SIZE_BYTES + GCM_TAG_BYTES];

    for seq in 1..=total_chunks {
        check_cancel(cancel)?;
        let _ = crate::secure_mem::sweep_process_threads_dacl_if_dll_loaded();
        let (expected_plain_len, is_final, ct_slice) =
            read_ssp1_chunk_ciphertext(reader, &mut ct_buf, seq, total_chunks, declared_size)?;
        let aad = build_chunk_aad(canonical_header, RECORD_ROLE_DATA, seq, u8::from(is_final));
        let end = write_pos
            .checked_add(expected_plain_len)
            .ok_or(CryptoError::SizeOverflow)?;
        let dst = locked_dst
            .as_mut_bytes()
            .get_mut(write_pos..end)
            .ok_or(CryptoError::SizeOverflow)?;
        payload_cipher.open_into_slice(seq, &aad, ct_slice, dst)?;
        write_pos = end;
        total_written = total_written
            .checked_add(expected_plain_len as u64)
            .ok_or(CryptoError::SizeOverflow)?;
    }

    verify_ssp1_stream_eof(reader, total_written, declared_size)
}

fn decrypt_ssp1_chunks_to_sink<R, F>(
    reader: &mut R,
    canonical_header: &[u8],
    payload_cipher: &ChunkPayloadCipher,
    declared_size: u64,
    cancel: Option<&AtomicBool>,
    mut on_plain: F,
) -> Result<(), CryptoError>
where
    R: Read,
    F: FnMut(&[u8]) -> Result<(), CryptoError>,
{
    let total_chunks = deterministic_chunk_count(declared_size);
    let mut total_written = 0u64;
    let mut ct_buf = vec![0u8; CHUNK_SIZE_BYTES + GCM_TAG_BYTES];
    // CRT2-L6: Decrypt each chunk directly into a `VirtualLock`-backed scratch buffer (0 unlocked
    // heap `Vec` plaintext allocations).
    let mut plain_scratch = LockedBytes::new_zeroed(CHUNK_SIZE_BYTES);

    for seq in 1..=total_chunks {
        check_cancel(cancel)?;
        let _ = crate::secure_mem::sweep_process_threads_dacl_if_dll_loaded();
        let (expected_plain_len, is_final, ct_slice) =
            read_ssp1_chunk_ciphertext(reader, &mut ct_buf, seq, total_chunks, declared_size)?;
        let aad = build_chunk_aad(canonical_header, RECORD_ROLE_DATA, seq, u8::from(is_final));
        let plain_dst = plain_scratch
            .as_mut_bytes()
            .get_mut(..expected_plain_len)
            .ok_or(CryptoError::SizeOverflow)?;
        payload_cipher.open_into_slice(seq, &aad, ct_slice, plain_dst)?;
        if !plain_dst.is_empty() {
            let sink_res = on_plain(plain_dst);
            plain_dst.zeroize();
            sink_res?;
            total_written = total_written
                .checked_add(expected_plain_len as u64)
                .ok_or(CryptoError::SizeOverflow)?;
        }
    }
    plain_scratch.zeroize_in_place();

    verify_ssp1_stream_eof(reader, total_written, declared_size)
}

// ============================================================================
// Portable Password-Encrypted PQ Vault / Backup (`.ssbk`, matching PqVaultStore TLV)
// ============================================================================

/// Contact trust state matching `PublicKeyCard.ContactTrustState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactTrustState {
    Unverified = 0,
    VerifiedLocally = 1,
    KeyChangedBlocked = 2,
}

impl ContactTrustState {
    /// Parses a wire trust state code (`0`, `1`, or `2`).
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`] for unknown codes.
    pub fn from_wire_code(code: u8) -> Result<Self, CryptoError> {
        match code {
            0 => Ok(Self::Unverified),
            1 => Ok(Self::VerifiedLocally),
            2 => Ok(Self::KeyChangedBlocked),
            _ => Err(CryptoError::InvalidFormat {
                format: "SSBK",
                reason: String::from("unknown contact trust state code"),
            }),
        }
    }
}

/// Own ML-KEM identity stored inside an encrypted `.ssbk` vault backup (64B seed in `VirtualLock`).
pub struct VaultOwnKey {
    pub alias: String,
    pub created_at_epoch_ms: i64,
    pub keypair: PqKeyPair,
}

impl Drop for VaultOwnKey {
    fn drop(&mut self) {
        self.alias.zeroize();
    }
}

/// Trusted peer public key entry stored inside an encrypted `.ssbk` vault backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultPeerContact {
    pub contact_id: String,
    pub display_name: String,
    pub card: PublicKeyCard,
    pub trust_state: ContactTrustState,
    pub previous_fingerprint_hex: Option<String>,
    pub updated_at_epoch_ms: i64,
}

impl Drop for VaultPeerContact {
    fn drop(&mut self) {
        self.contact_id.zeroize();
        self.display_name.zeroize();
        if let Some(ref mut prev) = self.previous_fingerprint_hex {
            prev.zeroize();
        }
    }
}

/// Replay-protection entry matching `PqVaultStore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultReplayEntry {
    pub msg_id_hex: String,
    pub timestamp_epoch_ms: i64,
}

impl Drop for VaultReplayEntry {
    fn drop(&mut self) {
        self.msg_id_hex.zeroize();
    }
}

/// In-memory Post-Quantum Vault (own locked ML-KEM keypairs + peer `SSPK1` contacts + replay log).
///
/// NEVER written to disk in plaintext; persisted strictly via password-authenticated `.ssbk`
/// (`PBKDF2-HMAC-SHA256(300_000) -> cSHAKE256 -> AES-256-GCM`).
#[derive(Default)]
pub struct PqVault {
    pub own_keys: Vec<VaultOwnKey>,
    pub peers: Vec<VaultPeerContact>,
    pub replay_cache: Vec<VaultReplayEntry>,
}

impl PqVault {
    /// Returns immutable references to all own ML-KEM keypairs for `.ssp` decryption.
    #[must_use]
    pub fn own_keypairs(&self) -> Vec<&PqKeyPair> {
        self.own_keys.iter().map(|k| &k.keypair).collect()
    }

    /// Serializes the vault to the exact `PqVaultStore.java` binary TLV format inside `LockedBytes`.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`] or [`CryptoError::SizeOverflow`].
    pub fn serialize_tlv_locked(&self) -> Result<LockedBytes, CryptoError> {
        if self.own_keys.len() > 512 || self.peers.len() > 4096 || self.replay_cache.len() > 4096 {
            return Err(CryptoError::InvalidFormat {
                format: "SSBK",
                reason: String::from("vault entry count exceeds safe bounds"),
            });
        }

        // Pre-encode public-only peer cards and own key IDs so we can compute the exact TLV byte
        // length upfront and write directly into a single page-locked buffer with ZERO reallocs.
        let own_key_ids: Vec<String> = self
            .own_keys
            .iter()
            .map(|own| own.keypair.public_card().key_id_hex())
            .collect();
        let peer_cards_bin: Vec<Vec<u8>> = self
            .peers
            .iter()
            .map(|peer| peer.card.encode_sspk1_binary())
            .collect();

        let mut exact_len: usize = 1usize + 4usize; // version + own_keys count
        for (own, key_id) in self.own_keys.iter().zip(own_key_ids.iter()) {
            let ek_len = own.keypair.public_card().raw_ek().len();
            exact_len = exact_len
                .checked_add(4)
                .and_then(|n| n.checked_add(key_id.len()))
                .and_then(|n| n.checked_add(4))
                .and_then(|n| n.checked_add(own.alias.len()))
                .and_then(|n| n.checked_add(2 + 8 + 4))
                .and_then(|n| n.checked_add(ek_len))
                .and_then(|n| n.checked_add(4 + MLKEM_SEED_BYTES))
                .ok_or(CryptoError::SizeOverflow)?;
        }
        exact_len = exact_len.checked_add(4).ok_or(CryptoError::SizeOverflow)?; // peers count
        for (peer, card_bin) in self.peers.iter().zip(peer_cards_bin.iter()) {
            let prev_fp = peer.previous_fingerprint_hex.as_deref().unwrap_or("");
            exact_len = exact_len
                .checked_add(4)
                .and_then(|n| n.checked_add(peer.contact_id.len()))
                .and_then(|n| n.checked_add(4))
                .and_then(|n| n.checked_add(peer.display_name.len()))
                .and_then(|n| n.checked_add(4))
                .and_then(|n| n.checked_add(card_bin.len()))
                .and_then(|n| n.checked_add(1 + 4))
                .and_then(|n| n.checked_add(prev_fp.len()))
                .and_then(|n| n.checked_add(8))
                .ok_or(CryptoError::SizeOverflow)?;
        }
        exact_len = exact_len.checked_add(4).ok_or(CryptoError::SizeOverflow)?; // replay_cache count
        for entry in &self.replay_cache {
            exact_len = exact_len
                .checked_add(4)
                .and_then(|n| n.checked_add(entry.msg_id_hex.len()))
                .and_then(|n| n.checked_add(8))
                .ok_or(CryptoError::SizeOverflow)?;
        }

        let mut locked = LockedBytes::new_zeroed(exact_len);
        let mut writer = TlvWriter::new(locked.as_mut_bytes());
        writer.write_u8(SSBK_VERSION_1)?;
        writer.write_u32(
            u32::try_from(self.own_keys.len()).map_err(|_| CryptoError::SizeOverflow)?,
        )?;
        for (own, key_id) in self.own_keys.iter().zip(own_key_ids.iter()) {
            writer.write_str(key_id)?;
            writer.write_str(&own.alias)?;
            writer.write_u16(own.keypair.suite().suite_id())?;
            writer.write_i64(own.created_at_epoch_ms)?;
            let ek = own.keypair.public_card().raw_ek();
            writer.write_u32(u32::try_from(ek.len()).map_err(|_| CryptoError::SizeOverflow)?)?;
            writer.write_slice(ek)?;
            writer.write_u32(
                u32::try_from(MLKEM_SEED_BYTES).map_err(|_| CryptoError::SizeOverflow)?,
            )?;
            writer.write_slice(own.keypair.seed_locked().as_slice())?;
        }

        writer
            .write_u32(u32::try_from(self.peers.len()).map_err(|_| CryptoError::SizeOverflow)?)?;
        for (peer, card_bin) in self.peers.iter().zip(peer_cards_bin.iter()) {
            writer.write_str(&peer.contact_id)?;
            writer.write_str(&peer.display_name)?;
            writer
                .write_u32(u32::try_from(card_bin.len()).map_err(|_| CryptoError::SizeOverflow)?)?;
            writer.write_slice(card_bin)?;
            writer.write_u8(peer.trust_state as u8)?;
            writer.write_str(peer.previous_fingerprint_hex.as_deref().unwrap_or(""))?;
            writer.write_i64(peer.updated_at_epoch_ms)?;
        }

        writer.write_u32(
            u32::try_from(self.replay_cache.len()).map_err(|_| CryptoError::SizeOverflow)?,
        )?;
        for entry in &self.replay_cache {
            writer.write_str(&entry.msg_id_hex)?;
            writer.write_i64(entry.timestamp_epoch_ms)?;
        }

        if writer.remaining() != 0 {
            locked.zeroize_in_place();
            return Err(CryptoError::SizeOverflow);
        }
        Ok(locked)
    }

    /// Deserializes a `PqVaultStore.java`-compatible binary TLV strictly into locked memory.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`], [`CryptoError::UnsupportedVersion`], or
    /// [`CryptoError::UnsupportedSuite`].
    pub fn deserialize_tlv(plain: &[u8]) -> Result<Self, CryptoError> {
        let mut cursor = TlvReader::new(plain);
        let ver = cursor.read_u8()?;
        if ver != SSBK_VERSION_1 {
            return Err(CryptoError::UnsupportedVersion {
                format: "SSBK-TLV",
                version: ver,
            });
        }
        let own_keys = deserialize_tlv_own_keys(&mut cursor)?;
        let peers = deserialize_tlv_peers(&mut cursor)?;
        let replay_cache = deserialize_tlv_replay(&mut cursor)?;
        if cursor.remaining() != 0 {
            return Err(CryptoError::InvalidFormat {
                format: "SSBK",
                reason: String::from("trailing bytes in PQ vault TLV"),
            });
        }
        Ok(Self {
            own_keys,
            peers,
            replay_cache,
        })
    }

    /// Exports this vault as a password-authenticated `.ssbk` file atomically (ZERO plaintext
    /// seeds ever touch disk).
    ///
    /// # Errors
    /// Returns [`CryptoError`] on invalid password UTF-8, KDF/RNG/AEAD error, destination
    /// conflict, or I/O error.
    pub fn export_ssbk_atomic(
        &self,
        dest_path: &Path,
        password_utf8: &[u8],
        overwrite: bool,
    ) -> Result<u64, CryptoError> {
        self.export_ssbk_atomic_cancellable(dest_path, password_utf8, overwrite, None)
    }

    /// Exports this vault as a password-authenticated `.ssbk` file atomically with cooperative
    /// cancellation propagated into `PBKDF2-HMAC-SHA256` (`EXT-R3-02`).
    ///
    /// # Errors
    /// Returns [`CryptoError::Cancelled`] if cancelled, or [`CryptoError`] on invalid password
    /// UTF-8, symlink/junction path, KDF/RNG/AEAD error, destination conflict, or I/O error.
    pub fn export_ssbk_atomic_cancellable(
        &self,
        dest_path: &Path,
        password_utf8: &[u8],
        overwrite: bool,
        cancel: Option<&AtomicBool>,
    ) -> Result<u64, CryptoError> {
        let _scrub = FormatStackScrubGuard;
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(CryptoError::Cancelled);
        }
        if core::str::from_utf8(password_utf8).is_err() {
            return Err(CryptoError::InvalidPasswordUtf8);
        }
        crate::engine::validate_file_output_path(dest_path)?;
        crate::engine::validate_path_ancestors_no_symlinks(dest_path)?;
        if let Ok(meta) = fs::symlink_metadata(dest_path) {
            if is_reparse_or_symlink(&meta) {
                return Err(CryptoError::SymlinkRejected {
                    path: dest_path.display().to_string(),
                });
            }
            if meta.is_dir() {
                return Err(CryptoError::InvalidDestinationType {
                    message: format!("destination is a directory: {}", dest_path.display()),
                });
            }
            if !overwrite {
                return Err(CryptoError::DestinationExists {
                    path: dest_path.display().to_string(),
                });
            }
        }

        let mut tlv = self.serialize_tlv_locked()?;
        let salt = generate_salt()?;
        let mut nonce = [0u8; GCM_NONCE_BYTES];
        os_csprng_fill(&mut nonce)?;

        let key = derive_ssbk_key(password_utf8, &salt, cancel)?;
        let mut header = [0u8; SSBK_HEADER_LEN];
        if let Some(m) = header.get_mut(0..4) {
            m.copy_from_slice(&SSBK_MAGIC);
        }
        if let Some(v) = header.get_mut(4) {
            *v = SSBK_VERSION_1;
        }
        if let Some(s) = header.get_mut(5..5 + SALT_LEN) {
            s.copy_from_slice(&salt);
        }
        if let Some(n) = header.get_mut(5 + SALT_LEN..SSBK_HEADER_LEN) {
            n.copy_from_slice(&nonce);
        }

        let cipher = Aes256Gcm::new_from_slice(key.as_slice())
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: tlv.as_bytes(),
                    aad: &header,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        tlv.zeroize_in_place();
        drop(key);

        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(CryptoError::Cancelled);
        }

        let mut temp = AtomicTempFile::create_for_destination(dest_path)?;
        {
            let mut writer = ZeroizingBufWriter::with_capacity(64 * 1024, temp.file_mut()?);
            writer.write_all(&header)?;
            writer.write_all(&ct)?;
            writer.flush()?;
            let _ = writer.into_inner()?;
        }
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(CryptoError::Cancelled);
        }
        temp.commit(dest_path, overwrite)?;
        Ok((header.len() + ct.len()) as u64)
    }

    /// Imports a password-authenticated `.ssbk` backup strictly into `VirtualLock`-backed memory.
    ///
    /// # Errors
    /// Returns [`CryptoError::AuthenticationFailed`] on wrong password or tamper, or format/I/O errors.
    pub fn import_ssbk(path: &Path, password_utf8: &[u8]) -> Result<Self, CryptoError> {
        Self::import_ssbk_cancellable(path, password_utf8, None)
    }

    /// Imports a password-authenticated `.ssbk` backup strictly into `VirtualLock`-backed memory
    /// with cooperative cancellation propagated into `PBKDF2-HMAC-SHA256` and symlink/junction
    /// ancestor rejection (`EXT-R3-02`).
    ///
    /// # Errors
    /// Returns [`CryptoError::Cancelled`] if cancelled, [`CryptoError::AuthenticationFailed`] on
    /// wrong password or tamper, [`CryptoError::SymlinkRejected`] on symlink/junction paths, or
    /// format/I/O errors.
    pub fn import_ssbk_cancellable(
        path: &Path,
        password_utf8: &[u8],
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, CryptoError> {
        let _scrub = FormatStackScrubGuard;
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(CryptoError::Cancelled);
        }
        if core::str::from_utf8(password_utf8).is_err() {
            return Err(CryptoError::InvalidPasswordUtf8);
        }
        let raw = read_ssbk_file_checked(path)?;
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(CryptoError::Cancelled);
        }
        let header = raw
            .get(..SSBK_HEADER_LEN)
            .ok_or(CryptoError::TruncatedFile {
                expected_bytes: SSBK_HEADER_LEN as u64,
                actual_bytes: raw.len() as u64,
            })?;
        let magic = *header
            .first_chunk::<4>()
            .ok_or(CryptoError::InvalidMagic { found: [0; 4] })?;
        if magic != SSBK_MAGIC {
            return Err(CryptoError::InvalidMagic { found: magic });
        }
        let ver = header.get(4).copied().unwrap_or(0);
        if ver != SSBK_VERSION_1 {
            return Err(CryptoError::UnsupportedVersion {
                format: "SSBK",
                version: ver,
            });
        }
        let salt = *header
            .get(5..5 + SALT_LEN)
            .and_then(|s| s.first_chunk::<SALT_LEN>())
            .ok_or(CryptoError::AuthenticationFailed)?;
        let nonce = *header
            .get(5 + SALT_LEN..SSBK_HEADER_LEN)
            .and_then(|s| s.first_chunk::<GCM_NONCE_BYTES>())
            .ok_or(CryptoError::AuthenticationFailed)?;
        let ct = raw.get(SSBK_HEADER_LEN..).unwrap_or(&[]);

        let key = derive_ssbk_key(password_utf8, &salt, cancel)?;
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(CryptoError::Cancelled);
        }
        let cipher = Aes256Gcm::new_from_slice(key.as_slice())
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        // CRT-09: Decrypt `.ssbk` TLV directly into `VirtualLock`-backed `LockedBytes` so
        // ML-KEM 64-byte seeds never stage on the unlocked process heap.
        let Some(plain_len) = ct.len().checked_sub(GCM_TAG_BYTES) else {
            return Err(CryptoError::AuthenticationFailed);
        };
        let (ct_body, tag_slice) = ct.split_at(plain_len);
        let mut plain = LockedBytes::new_zeroed(plain_len);
        plain.as_mut_bytes().copy_from_slice(ct_body);
        if cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                header,
                plain.as_mut_bytes(),
                Tag::from_slice(tag_slice),
            )
            .is_err()
        {
            plain.zeroize_in_place();
            return Err(CryptoError::AuthenticationFailed);
        }
        drop(key);

        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            plain.zeroize_in_place();
            return Err(CryptoError::Cancelled);
        }
        let vault_res = Self::deserialize_tlv(plain.as_bytes());
        plain.zeroize_in_place();
        vault_res
    }
}

fn read_ssbk_file_checked(path: &Path) -> Result<Vec<u8>, CryptoError> {
    const MAX_SSBK_BYTES: u64 = 32 * 1024 * 1024;
    let (file, file_len) = crate::io_util::open_regular_file_no_follow(path)?;
    if file_len < (SSBK_HEADER_LEN + GCM_TAG_BYTES) as u64 {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: (SSBK_HEADER_LEN + GCM_TAG_BYTES) as u64,
            actual_bytes: file_len,
        });
    }
    if file_len > MAX_SSBK_BYTES {
        return Err(CryptoError::MemoryLimitExceeded {
            size_bytes: file_len,
            limit_bytes: MAX_SSBK_BYTES,
        });
    }
    let cap = usize::try_from(file_len).map_err(|_| CryptoError::SizeOverflow)?;
    let mut raw = Vec::with_capacity(cap);
    file.take(MAX_SSBK_BYTES + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_SSBK_BYTES {
        return Err(CryptoError::MemoryLimitExceeded {
            size_bytes: raw.len() as u64,
            limit_bytes: MAX_SSBK_BYTES,
        });
    }
    Ok(raw)
}

fn deserialize_tlv_own_keys(cursor: &mut TlvReader<'_>) -> Result<Vec<VaultOwnKey>, CryptoError> {
    let count = usize::try_from(cursor.read_u32()?).map_err(|_| CryptoError::SizeOverflow)?;
    if count > 512 {
        return Err(CryptoError::InvalidFormat {
            format: "SSBK",
            reason: String::from("own_keys count exceeds 512"),
        });
    }
    let mut own_keys = Vec::with_capacity(count);
    for _ in 0..count {
        let key_id_hex = cursor.read_utf8(128)?;
        let alias = cursor.read_utf8(256)?;
        let suite_id = cursor.read_u16()?;
        let suite = PqSuite::from_suite_id(suite_id)?;
        let created_at_epoch_ms = cursor.read_i64()?;
        let ek_len = usize::try_from(cursor.read_u32()?).map_err(|_| CryptoError::SizeOverflow)?;
        if ek_len != suite.ek_len() {
            return Err(CryptoError::InvalidFormat {
                format: "SSBK",
                reason: String::from("own key encapsulation key length mismatch"),
            });
        }
        let ek_bytes = cursor.read_slice(ek_len)?;
        let seed_len =
            usize::try_from(cursor.read_u32()?).map_err(|_| CryptoError::SizeOverflow)?;
        if seed_len != MLKEM_SEED_BYTES {
            return Err(CryptoError::InvalidFormat {
                format: "SSBK",
                reason: String::from("own key seed length must be 64 bytes"),
            });
        }
        let seed_bytes = cursor.read_slice(seed_len)?;
        let seed_arr = seed_bytes
            .first_chunk::<MLKEM_SEED_BYTES>()
            .ok_or_else(|| CryptoError::InvalidFormat {
                format: "SSBK",
                reason: String::from("own key seed length must be 64 bytes"),
            })?;
        let keypair = PqKeyPair::from_seed_slice(suite, seed_arr)?;
        if keypair.public_card().raw_ek() != ek_bytes {
            return Err(CryptoError::InvalidFormat {
                format: "SSBK",
                reason: String::from("stored encapsulation key does not match seed"),
            });
        }
        if !key_id_hex.is_empty() && key_id_hex != keypair.public_card().key_id_hex() {
            return Err(CryptoError::InvalidFormat {
                format: "SSBK",
                reason: String::from("stored key_id_hex does not match derived key"),
            });
        }
        own_keys.push(VaultOwnKey {
            alias,
            created_at_epoch_ms,
            keypair,
        });
    }
    Ok(own_keys)
}

fn deserialize_tlv_peers(cursor: &mut TlvReader<'_>) -> Result<Vec<VaultPeerContact>, CryptoError> {
    let count = usize::try_from(cursor.read_u32()?).map_err(|_| CryptoError::SizeOverflow)?;
    if count > 4096 {
        return Err(CryptoError::InvalidFormat {
            format: "SSBK",
            reason: String::from("peers count exceeds 4096"),
        });
    }
    let mut peers = Vec::with_capacity(count);
    for _ in 0..count {
        let contact_id = cursor.read_utf8(256)?;
        let display_name = cursor.read_utf8(256)?;
        let card_len =
            usize::try_from(cursor.read_u32()?).map_err(|_| CryptoError::SizeOverflow)?;
        if card_len > 4096 {
            return Err(CryptoError::InvalidFormat {
                format: "SSBK",
                reason: String::from("peer public key card exceeds 4096 bytes"),
            });
        }
        let card_bytes = cursor.read_slice(card_len)?;
        let card = PublicKeyCard::decode_sspk1_binary(card_bytes)?;
        let trust_state = ContactTrustState::from_wire_code(cursor.read_u8()?)?;
        let prev_fp = cursor.read_utf8(256)?;
        let previous_fingerprint_hex = if prev_fp.is_empty() {
            None
        } else {
            Some(prev_fp)
        };
        let updated_at_epoch_ms = cursor.read_i64()?;
        peers.push(VaultPeerContact {
            contact_id,
            display_name,
            card,
            trust_state,
            previous_fingerprint_hex,
            updated_at_epoch_ms,
        });
    }
    Ok(peers)
}

fn deserialize_tlv_replay(
    cursor: &mut TlvReader<'_>,
) -> Result<Vec<VaultReplayEntry>, CryptoError> {
    let count = usize::try_from(cursor.read_u32()?).map_err(|_| CryptoError::SizeOverflow)?;
    if count > 4096 {
        return Err(CryptoError::InvalidFormat {
            format: "SSBK",
            reason: String::from("replay_cache count exceeds 4096"),
        });
    }
    let mut replay_cache = Vec::with_capacity(count);
    for _ in 0..count {
        let msg_id_hex = cursor.read_utf8(256)?;
        let timestamp_epoch_ms = cursor.read_i64()?;
        replay_cache.push(VaultReplayEntry {
            msg_id_hex,
            timestamp_epoch_ms,
        });
    }
    Ok(replay_cache)
}

fn derive_ssbk_key(
    password_utf8: &[u8],
    salt: &[u8; SALT_LEN],
    cancel: Option<&AtomicBool>,
) -> Result<LockedSecret<32>, CryptoError> {
    let locked_pwd = LockedBytes::from_utf8_bytes(password_utf8)?;
    let mut master = LockedSecret::<MASTER_KEY_LEN>::new_zeroed();
    pbkdf2_hmac_sha256_cancellable(
        locked_pwd.as_bytes(),
        salt,
        PBKDF2_ITERATIONS,
        master.as_mut_slice(),
        cancel,
        None,
    )?;
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(CryptoError::Cancelled);
    }
    let mut key32 = LockedSecret::<32>::new_zeroed();
    cshake256_expand(
        master.as_slice(),
        SSBK_CSHAKE_N,
        SSBK_CSHAKE_S,
        key32.as_mut_slice(),
    );
    Ok(key32)
}

struct TlvWriter<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl<'a> TlvWriter<'a> {
    const fn new(out: &'a mut [u8]) -> Self {
        Self { out, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.out.len().saturating_sub(self.pos)
    }

    fn write_slice(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let end = self
            .pos
            .checked_add(data.len())
            .ok_or(CryptoError::SizeOverflow)?;
        let dst = self
            .out
            .get_mut(self.pos..end)
            .ok_or(CryptoError::SizeOverflow)?;
        dst.copy_from_slice(data);
        self.pos = end;
        Ok(())
    }

    fn write_u8(&mut self, v: u8) -> Result<(), CryptoError> {
        self.write_slice(&[v])
    }

    fn write_u16(&mut self, v: u16) -> Result<(), CryptoError> {
        self.write_slice(&v.to_be_bytes())
    }

    fn write_u32(&mut self, v: u32) -> Result<(), CryptoError> {
        self.write_slice(&v.to_be_bytes())
    }

    fn write_i64(&mut self, v: i64) -> Result<(), CryptoError> {
        self.write_slice(&v.to_be_bytes())
    }

    fn write_str(&mut self, s: &str) -> Result<(), CryptoError> {
        let bytes = s.as_bytes();
        self.write_u32(u32::try_from(bytes.len()).map_err(|_| CryptoError::SizeOverflow)?)?;
        self.write_slice(bytes)
    }
}

struct TlvReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> TlvReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], CryptoError> {
        let end = self.pos.checked_add(len).ok_or(CryptoError::SizeOverflow)?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| CryptoError::InvalidFormat {
                format: "SSBK",
                reason: String::from("truncated PQ vault TLV"),
            })?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, CryptoError> {
        let s = self.read_slice(1)?;
        Ok(s.first().copied().unwrap_or(0))
    }

    fn read_u16(&mut self) -> Result<u16, CryptoError> {
        let s = self.read_slice(2)?;
        let arr = s.first_chunk::<2>().ok_or(CryptoError::SizeOverflow)?;
        Ok(u16::from_be_bytes(*arr))
    }

    fn read_u32(&mut self) -> Result<u32, CryptoError> {
        let s = self.read_slice(4)?;
        let arr = s.first_chunk::<4>().ok_or(CryptoError::SizeOverflow)?;
        Ok(u32::from_be_bytes(*arr))
    }

    fn read_i64(&mut self) -> Result<i64, CryptoError> {
        let s = self.read_slice(8)?;
        let arr = s.first_chunk::<8>().ok_or(CryptoError::SizeOverflow)?;
        Ok(i64::from_be_bytes(*arr))
    }

    fn read_utf8(&mut self, max_len: usize) -> Result<String, CryptoError> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| CryptoError::SizeOverflow)?;
        if len > max_len {
            return Err(CryptoError::InvalidFormat {
                format: "SSBK",
                reason: String::from("TLV string exceeds max length"),
            });
        }
        let slice = self.read_slice(len)?;
        let s = core::str::from_utf8(slice).map_err(|_| CryptoError::InvalidFormat {
            format: "SSBK",
            reason: String::from("invalid UTF-8 in PQ vault TLV"),
        })?;
        Ok(s.to_owned())
    }
}

fn validate_output_dest(
    input_path: &Path,
    output_path: &Path,
    overwrite: bool,
) -> Result<(), CryptoError> {
    crate::engine::validate_file_output_path(output_path)?;
    crate::engine::validate_path_ancestors_no_symlinks(input_path)?;
    crate::engine::validate_path_ancestors_no_symlinks(output_path)?;
    if let (Ok(cin), Ok(cout)) = (fs::canonicalize(input_path), fs::canonicalize(output_path)) {
        if cin == cout {
            return Err(CryptoError::SameInputAndOutput);
        }
    }
    crate::vault_ops::reject_same_existing_file_identity(input_path, output_path)?;
    if let Ok(meta) = fs::symlink_metadata(output_path) {
        if is_reparse_or_symlink(&meta) {
            return Err(CryptoError::SymlinkRejected {
                path: output_path.display().to_string(),
            });
        }
        if meta.is_dir() {
            return Err(CryptoError::InvalidDestinationType {
                message: format!(
                    "destination is an existing directory: {}",
                    output_path.display()
                ),
            });
        }
        if !overwrite {
            return Err(CryptoError::DestinationExists {
                path: output_path.display().to_string(),
            });
        }
    }
    Ok(())
}

fn check_cancel(cancel: Option<&AtomicBool>) -> Result<(), CryptoError> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Err(CryptoError::Cancelled);
    }
    Ok(())
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if let Some(&hi) = HEX.get(usize::from(b >> 4)) {
            out.push(char::from(hi));
        }
        if let Some(&lo) = HEX.get(usize::from(b & 0x0F)) {
            out.push(char::from(lo));
        }
    }
    out
}

/// Constant-time 32-byte digest comparison helper.
#[must_use]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kb06_03_pq_vault_four_pqb_keys_and_peers_tlv_ssbk_roundtrip_over_4096_bytes() {
        let mut vault = PqVault::default();
        for idx in 0..4usize {
            let kp = PqKeyPair::generate(PqSuite::PqB).expect("gen pqb");
            vault.own_keys.push(VaultOwnKey {
                alias: format!("PC-PQB-{idx}"),
                created_at_epoch_ms: 1_766_500_000_000 + i64::try_from(idx).unwrap_or(0),
                keypair: kp,
            });
        }
        for idx in 0..3usize {
            let peer_kp = PqKeyPair::generate(PqSuite::PqB).expect("gen peer pqb");
            vault.peers.push(VaultPeerContact {
                contact_id: format!("peer-{idx}"),
                display_name: format!("Contact {idx}"),
                card: peer_kp.public_card().clone(),
                trust_state: ContactTrustState::VerifiedLocally,
                previous_fingerprint_hex: Some(format!("prev-fp-{idx}")),
                updated_at_epoch_ms: 1_766_500_100_000 + i64::try_from(idx).unwrap_or(0),
            });
        }
        for idx in 0..4usize {
            vault.replay_cache.push(VaultReplayEntry {
                msg_id_hex: format!("{idx:064x}"),
                timestamp_epoch_ms: 1_766_500_200_000 + i64::try_from(idx).unwrap_or(0),
            });
        }

        // Exact TLV size must exceed the old 4096 B buffer threshold without any heap reallocation.
        let tlv = vault.serialize_tlv_locked().expect("serialize exact tlv");
        assert!(
            tlv.len() > 10_000,
            "expected multi-key PQ-B vault TLV > 10 KiB, got {} B",
            tlv.len()
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let ssbk_path = dir.path().join("multi_pqb.ssbk");
        let pw = b"KB06-03-MultiKey-Vault-Pass!";
        vault
            .export_ssbk_atomic(&ssbk_path, pw, false)
            .expect("export ssbk");

        let restored = PqVault::import_ssbk(&ssbk_path, pw).expect("import ssbk");
        assert_eq!(restored.own_keys.len(), 4);
        assert_eq!(restored.peers.len(), 3);
        assert_eq!(restored.replay_cache.len(), 4);
        for i in 0..4 {
            assert_eq!(restored.own_keys[i].alias, vault.own_keys[i].alias);
            assert_eq!(
                restored.own_keys[i].keypair.public_card(),
                vault.own_keys[i].keypair.public_card()
            );
        }

        // Prove the 4th restored PQ-B private seed decrypts an .ssp file.
        let plain = dir.path().join("secret.bin");
        let ssp = dir.path().join("secret.ssp");
        let dec = dir.path().join("secret.dec");
        fs::write(&plain, b"KB-06-03 4th PQ-B key payload").expect("write plain");
        let fourth_card = [restored.own_keys[3].keypair.public_card()];
        let enc_opts = Ssp1EncryptOptions {
            recipients: &fourth_card,
            content_type: CONTENT_TYPE_FILE,
            include_recipient_hint: true,
            filename: "secret.bin",
            mime_type: "application/octet-stream",
            overwrite: false,
        };
        encrypt_ssp1_file_atomic(&plain, &ssp, &enc_opts, None).expect("enc ssp");
        let key_refs: Vec<&PqKeyPair> = restored.own_keys.iter().map(|k| &k.keypair).collect();
        decrypt_ssp1_file_atomic(&ssp, &dec, &key_refs, false, None).expect("dec ssp");
        assert_eq!(
            fs::read(&dec).expect("read dec"),
            b"KB-06-03 4th PQ-B key payload"
        );
    }

    #[test]
    fn ext_r3_02_ssbk_export_and_import_cancellable_and_junction_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ssbk_path = dir.path().join("cancel_test.ssbk");
        let pw = b"ExtR302CancelPass#2026!";

        let mut vault = PqVault::default();
        vault.own_keys.push(VaultOwnKey {
            alias: String::from("CancelKey"),
            created_at_epoch_ms: 1_766_500_000_000,
            keypair: PqKeyPair::generate(PqSuite::PqB).expect("gen key"),
        });

        // 1. Pre-cancelled export aborts immediately and leaves 0 files on disk.
        let pre_cancel = AtomicBool::new(true);
        assert!(matches!(
            vault.export_ssbk_atomic_cancellable(&ssbk_path, pw, false, Some(&pre_cancel)),
            Err(CryptoError::Cancelled)
        ));
        assert!(!ssbk_path.exists());

        // 2. Normal export + pre-cancelled import aborts immediately.
        vault
            .export_ssbk_atomic_cancellable(&ssbk_path, pw, false, None)
            .expect("export ssbk");
        assert!(matches!(
            PqVault::import_ssbk_cancellable(&ssbk_path, pw, Some(&pre_cancel)),
            Err(CryptoError::Cancelled)
        ));

        // 3. Normal cancellable import succeeds when cancel stays false.
        let live_cancel = AtomicBool::new(false);
        let restored = PqVault::import_ssbk_cancellable(&ssbk_path, pw, Some(&live_cancel))
            .expect("import ssbk");
        assert_eq!(restored.own_keys.len(), 1);

        // 4. NTFS directory junction ancestor on import MUST be rejected fail-closed (`EXT-R3-02`).
        #[cfg(windows)]
        {
            let real_dir = dir.path().join("real_vault_dir");
            let junc_dir = dir.path().join("junc_vault_dir");
            fs::create_dir_all(&real_dir).expect("mkdir real");
            let real_ssbk = real_dir.join("via_junc.ssbk");
            fs::copy(&ssbk_path, &real_ssbk).expect("copy ssbk");
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junc_dir.to_string_lossy(),
                    &real_dir.to_string_lossy(),
                ])
                .status()
                .expect("mklink /J");
            assert!(status.success(), "mklink /J failed");
            let res = PqVault::import_ssbk_cancellable(&junc_dir.join("via_junc.ssbk"), pw, None);
            let _ = fs::remove_dir(&junc_dir);
            assert!(
                matches!(res, Err(CryptoError::SymlinkRejected { .. })),
                "expected SymlinkRejected on junction ancestor, got err: {:?}",
                res.err()
            );
        }
    }

    #[test]
    fn crt4_l2_single_shot_ssp1_bytes_to_memory_enforces_max_ram_and_locked_roundtrip() {
        let owner_kp = PqKeyPair::generate(PqSuite::PqB).expect("gen owner key");
        let wrong_kp = PqKeyPair::generate(PqSuite::PqB).expect("gen wrong key");
        let payload = "CRT4-L2 locked single-shot payload! ".repeat(24); // 864 bytes (> 255-byte pad slack)
        let pad_len = 37u8;
        let envelope = encrypt_ssp1_text(
            owner_kp.public_card(),
            &payload,
            CONTENT_TYPE_TEXT,
            true,
            pad_len,
        )
        .expect("encrypt single-shot ssp1");

        // 1. Pre-decapsulation fail-fast: when `plain_len - (22 + 255) > limit`, rejection
        //    MUST happen BEFORE candidate matching / ML-KEM decapsulation — even when `local_keys`
        //    does not match the recipient hint (otherwise `NoMatchingKey` would be returned).
        let tiny_limit = 64usize;
        let Err(pre_err) = decrypt_ssp1_bytes_to_memory(
            &envelope,
            "oversized_single_shot.ssp",
            &[&wrong_kp],
            tiny_limit,
            None,
        ) else {
            panic!("oversized single-shot ssp1 must fail fast before decapsulation");
        };
        let expected_lower_bound =
            (22 + payload.len() + usize::from(pad_len)).saturating_sub(22 + usize::from(u8::MAX));
        assert!(
            matches!(
                pre_err,
                CryptoError::MemoryLimitExceeded {
                    size_bytes,
                    limit_bytes,
                } if size_bytes == expected_lower_bound as u64 && limit_bytes == tiny_limit as u64
            ),
            "expected pre-decapsulation MemoryLimitExceeded(size={expected_lower_bound}, limit={tiny_limit}), got: {pre_err:?}"
        );

        // 2. Post-decrypt exact check: when `limit == payload.len() - 1`, `min_possible_text_len <= limit`
        //    (inside the 255-byte pad slack), so the envelope decrypts directly into `LockedBytes`,
        //    scrubs it, and rejects with exact `text_len > limit`.
        let tight_limit = payload.len() - 1;
        let Err(post_err) = decrypt_ssp1_bytes_to_memory(
            &envelope,
            "tight_single_shot.ssp",
            &[&owner_kp],
            tight_limit,
            None,
        ) else {
            panic!("text_len == limit + 1 must fail with exact MemoryLimitExceeded");
        };
        assert!(
            matches!(
                post_err,
                CryptoError::MemoryLimitExceeded {
                    size_bytes,
                    limit_bytes,
                } if size_bytes == payload.len() as u64 && limit_bytes == tight_limit as u64
            ),
            "expected exact post-decrypt MemoryLimitExceeded(size={}, limit={tight_limit}), got: {post_err:?}",
            payload.len()
        );

        // 3. Exact-limit (`max_ram_bytes == payload.len()`) locked round-trip succeeds cleanly
        //    and matches both `decrypt_ssp1_bytes_to_memory` and public `decrypt_ssp1_text`.
        let (mem, meta) = decrypt_ssp1_bytes_to_memory(
            &envelope,
            "exact_single_shot.ssp",
            &[&owner_kp],
            payload.len(),
            None,
        )
        .expect("exact-limit single-shot ssp1 decrypt must succeed");
        assert_eq!(mem.as_bytes(), payload.as_bytes());
        assert_eq!(meta.version, SSP1_VERSION_1);
        assert_eq!(meta.suite, PqSuite::PqB);
        assert_eq!(meta.declared_file_size, payload.len() as u64);
        assert_eq!(meta.filename, "message.txt");

        let via_text_api = decrypt_ssp1_text(&envelope, &[&owner_kp])
            .expect("public decrypt_ssp1_text API must preserve exact parity");
        assert_eq!(via_text_api.text.as_str(), payload);
        assert_eq!(via_text_api.pad_len, pad_len);
        assert_eq!(via_text_api.msg_id_hex, meta.msg_id_hex);
    }
}
