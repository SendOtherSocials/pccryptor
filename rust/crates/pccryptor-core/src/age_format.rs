use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use scrypt::{scrypt, Params as ScryptParams};
use subtle::{Choice, ConstantTimeEq};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::CryptoError;
use crate::format::{is_reparse_or_symlink, FormatStackScrubGuard};
use crate::io_util::{read_full_or_eof, AtomicTempFile, ZeroizingBufWriter};
use crate::kdf::StreamingHmacSha256;
use crate::secure_mem::{os_csprng_fill, LockedBytes, LockedSecret};
use crate::vault_ops::verify_dest_then_shred_source;
use crate::viewer::{ContainerKind, DecryptedMemory};

/// Official `age` v1 header version line.
pub const AGE_VERSION_LINE: &str = "age-encryption.org/v1";
/// ASCII armor begin marker.
pub const AGE_ARMOR_BEGIN: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
/// ASCII armor end marker.
pub const AGE_ARMOR_END: &str = "-----END AGE ENCRYPTED FILE-----";

/// Minimum `scrypt` work factor (`2^16`) permitted for new `age` passphrase encryptions (`CRT-13`).
pub const MIN_AGE_SCRYPT_WORK_FACTOR: u32 = 16;
/// Default `scrypt` work factor (`2^18`) for new `age` passphrase encryptions.
pub const DEFAULT_AGE_SCRYPT_WORK_FACTOR: u32 = 18;
/// Anti-DoS maximum `scrypt` work factor (`2^20`) permitted on decryption.
pub const DEFAULT_MAX_AGE_SCRYPT_WORK_FACTOR: u32 = 20;

/// Plaintext byte size of every non-final `age` STREAM chunk (`64 KiB`).
pub const AGE_STREAM_CHUNK_BYTES: usize = 65_536;
/// Poly1305 tag length in bytes.
pub const AGE_POLY1305_TAG_BYTES: usize = 16;
/// File key length in bytes (`128`-bit file key per `age-encryption.org/v1`).
pub const AGE_FILE_KEY_BYTES: usize = 16;
/// STREAM payload nonce length in bytes.
pub const AGE_PAYLOAD_NONCE_BYTES: usize = 16;

const AGE_X25519_INFO: &[u8] = b"age-encryption.org/v1/X25519";
const AGE_SCRYPT_PREFIX: &[u8] = b"age-encryption.org/v1/scrypt";
const AGE_HEADER_INFO: &[u8] = b"header";
const AGE_PAYLOAD_INFO: &[u8] = b"payload";
const MAX_ARMOR_WHITESPACE: usize = 1024;
const MAX_HEADER_BYTES: usize = 1024 * 1024;

// ============================================================================
// BIP-173 Bech32 (strict canonical, lowercase `age1...` / uppercase `AGE-SECRET-KEY-1...`)
// ============================================================================

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk = 1u32;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() {
            // CRT-17: Constant-time bitmask eliminates secret-dependent branch on `top`.
            let mask = 0u32.wrapping_sub((top >> i) & 1);
            chk ^= g & mask;
        }
    }
    chk
}

/// Constant-time 5-bit value (`0..32`) -> Bech32 ASCII byte (`CRT-17`: zero secret-indexed table
/// lookup and zero secret-dependent branch on character case).
#[inline]
fn ct_bech32_5bit_to_char(v: u8, uppercase: bool) -> u8 {
    let mut ch = 0u8;
    for (idx, &c) in BECH32_CHARSET.iter().enumerate() {
        let idx_u8 = u8::try_from(idx).unwrap_or(0);
        let eq = v.ct_eq(&idx_u8);
        let mask = 0u8.wrapping_sub(eq.unwrap_u8());
        ch |= c & mask;
    }
    // Convert `'a'..='z'` to `'A'..='Z'` branchlessly when `uppercase` is true.
    let ge_a = u8::from(ch >= b'a');
    let le_z = u8::from(ch <= b'z');
    let up = u8::from(uppercase);
    let flip_mask = 0u8.wrapping_sub(ge_a & le_z & up);
    ch ^ (0x20 & flip_mask)
}

/// Constant-time Bech32 lowercase ASCII byte -> `(5-bit value, valid_choice)` (`CRT-17`: scans all
/// 32 entries without early-exit `.position()`).
#[inline]
fn ct_bech32_char_to_5bit(b: u8) -> (u8, Choice) {
    let mut val = 0u8;
    let mut found = Choice::from(0u8);
    for (idx, &c) in BECH32_CHARSET.iter().enumerate() {
        let idx_u8 = u8::try_from(idx).unwrap_or(0);
        let eq = b.ct_eq(&c);
        let mask = 0u8.wrapping_sub(eq.unwrap_u8());
        val |= idx_u8 & mask;
        found |= eq;
    }
    (val, found)
}

/// Branchless ASCII range classification and lowercasing for Bech32 decoding (`CRT-17`).
#[inline]
fn ct_bech32_classify_ascii(b: u8) -> (u8, Choice, Choice, Choice) {
    let valid_u8 = u8::from((33..=126).contains(&b));
    let lower_u8 = u8::from(b.is_ascii_lowercase());
    let upper_u8 = u8::from(b.is_ascii_uppercase());
    let to_lower_mask = 0u8.wrapping_sub(upper_u8);
    let lowered = b | (0x20 & to_lower_mask);
    (
        lowered,
        Choice::from(valid_u8),
        Choice::from(lower_u8),
        Choice::from(upper_u8),
    )
}

fn convert_bits_8_to_5(data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity((data.len() * 8).div_ceil(5)));
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    acc.zeroize();
    out
}

fn convert_bits_5_to_8_locked(data: &[u8]) -> Result<LockedBytes, CryptoError> {
    let out_len = (data.len() * 5) / 8;
    let mut out = LockedBytes::new_zeroed(out_len);
    let mut out_pos = 0usize;
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut invalid = Choice::from(0u8);
    for &v in data {
        invalid |= Choice::from(u8::from(v >= 32));
        acc = (acc << 5) | u32::from(v & 31);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            if let Some(slot) = out.as_mut_bytes().get_mut(out_pos) {
                *slot = ((acc >> bits) & 0xFF) as u8;
            }
            out_pos += 1;
        }
    }
    let bad_pad = Choice::from(u8::from(bits >= 5))
        | Choice::from(u8::from(((acc << (8 - bits)) & 0xFF) != 0));
    acc.zeroize();
    if bool::from(invalid | bad_pad) || out_pos != out_len {
        out.zeroize_in_place();
        return Err(CryptoError::InvalidFormat {
            format: "age-bech32",
            reason: String::from("non-canonical Bech32 5-bit payload or padding"),
        });
    }
    Ok(out)
}

fn bech32_encode(hrp_lower: &str, payload: &[u8], uppercase: bool) -> Zeroizing<String> {
    let data5 = convert_bits_8_to_5(payload);
    let mut values = Zeroizing::new(Vec::with_capacity(
        hrp_lower.len() * 2 + 1 + data5.len() + 6,
    ));
    for b in hrp_lower.bytes() {
        values.push(b >> 5);
    }
    values.push(0);
    for b in hrp_lower.bytes() {
        values.push(b & 31);
    }
    values.extend_from_slice(&data5);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ 1;

    let mut out = Zeroizing::new(String::with_capacity(hrp_lower.len() + 1 + data5.len() + 6));
    if uppercase {
        for b in hrp_lower.bytes() {
            out.push(char::from(b.to_ascii_uppercase()));
        }
    } else {
        out.push_str(hrp_lower);
    }
    out.push('1');
    for &v in data5.as_slice() {
        out.push(char::from(ct_bech32_5bit_to_char(v, uppercase)));
    }
    for i in 0..6 {
        let v = u8::try_from((polymod >> (5 * (5 - i))) & 31).unwrap_or(0);
        out.push(char::from(ct_bech32_5bit_to_char(v, uppercase)));
    }
    out
}

const MAX_BECH32_LEN: usize = 120;

fn bech32_verify_checksum(hrp_bytes: &[u8], data5_slice: &[u8]) -> Result<(), CryptoError> {
    let mut check_vals = Zeroizing::new([0u8; MAX_BECH32_LEN * 2 + 1]);
    let mut cpos = 0usize;
    for &b in hrp_bytes {
        if let Some(slot) = check_vals.get_mut(cpos) {
            *slot = b >> 5;
        }
        cpos += 1;
    }
    if let Some(slot) = check_vals.get_mut(cpos) {
        *slot = 0;
    }
    cpos += 1;
    for &b in hrp_bytes {
        if let Some(slot) = check_vals.get_mut(cpos) {
            *slot = b & 31;
        }
        cpos += 1;
    }
    let data_len = data5_slice.len();
    if let Some(dst) = check_vals.get_mut(cpos..cpos + data_len) {
        dst.copy_from_slice(data5_slice);
    }
    cpos += data_len;
    let check_slice = check_vals.get(..cpos).unwrap_or(&[]);
    if !bool::from(bech32_polymod(check_slice).ct_eq(&1u32)) {
        return Err(CryptoError::InvalidFormat {
            format: "age-bech32",
            reason: String::from("Bech32 checksum verification failed"),
        });
    }
    Ok(())
}

fn bech32_decode(encoded: &str) -> Result<(String, LockedBytes), CryptoError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_BECH32_LEN {
        return Err(CryptoError::InvalidFormat {
            format: "age-bech32",
            reason: String::from("Bech32 string empty or too long"),
        });
    }
    let mut has_lower = Choice::from(0u8);
    let mut has_upper = Choice::from(0u8);
    let mut all_ascii_valid = Choice::from(1u8);
    let mut lower_buf = Zeroizing::new([0u8; MAX_BECH32_LEN]);
    let trimmed_len = trimmed.len();
    for (idx, b) in trimmed.bytes().enumerate() {
        let (lowered, valid, is_lo, is_up) = ct_bech32_classify_ascii(b);
        all_ascii_valid &= valid;
        has_lower |= is_lo;
        has_upper |= is_up;
        if let Some(slot) = lower_buf.get_mut(idx) {
            *slot = lowered;
        }
    }
    if !bool::from(all_ascii_valid) {
        return Err(CryptoError::InvalidFormat {
            format: "age-bech32",
            reason: String::from("invalid ASCII character in Bech32"),
        });
    }
    if bool::from(has_lower & has_upper) {
        return Err(CryptoError::InvalidFormat {
            format: "age-bech32",
            reason: String::from("mixed-case Bech32 string rejected"),
        });
    }
    let lower_slice = lower_buf.get(..trimmed_len).unwrap_or(&[]);
    let Some(sep) = lower_slice.iter().rposition(|&b| b == b'1') else {
        return Err(CryptoError::InvalidFormat {
            format: "age-bech32",
            reason: String::from("missing Bech32 separator '1'"),
        });
    };
    if sep == 0 || sep + 7 > trimmed_len {
        return Err(CryptoError::InvalidFormat {
            format: "age-bech32",
            reason: String::from("invalid Bech32 HRP or checksum length"),
        });
    }
    let hrp_bytes = lower_slice.get(..sep).unwrap_or(&[]);
    let data_bytes = lower_slice.get(sep + 1..).unwrap_or(&[]);
    let data_len = data_bytes.len();
    let mut data5 = Zeroizing::new([0u8; MAX_BECH32_LEN]);
    let mut all_chars_valid = Choice::from(1u8);
    for (idx, &b) in data_bytes.iter().enumerate() {
        let (val, valid) = ct_bech32_char_to_5bit(b);
        all_chars_valid &= valid;
        if let Some(slot) = data5.get_mut(idx) {
            *slot = val;
        }
    }
    if !bool::from(all_chars_valid) {
        return Err(CryptoError::InvalidFormat {
            format: "age-bech32",
            reason: String::from("invalid Bech32 character"),
        });
    }

    let data5_slice = data5.get(..data_len).unwrap_or(&[]);
    bech32_verify_checksum(hrp_bytes, data5_slice)?;
    let payload5 = data5_slice.get(..data_len.saturating_sub(6)).unwrap_or(&[]);
    let bytes = convert_bits_5_to_8_locked(payload5)?;
    let hrp = core::str::from_utf8(hrp_bytes)
        .map_err(|_| CryptoError::InvalidFormat {
            format: "age-bech32",
            reason: String::from("invalid ASCII HRP"),
        })?
        .to_owned();
    Ok((hrp, bytes))
}

// ============================================================================
// Strict Canonical Standard Base64 (unpadded for header/MAC, padded for ASCII armor)
// ============================================================================

const B64_STD_ENCODE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const fn b64_std_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn push_b64_std(out: &mut String, idx: usize) {
    if let Some(&ch) = B64_STD_ENCODE.get(idx) {
        out.push(char::from(ch));
    }
}

fn encode_b64_nopad(input: &[u8]) -> String {
    let out_len = (input.len().saturating_mul(4)).div_ceil(3);
    let mut out = String::with_capacity(out_len);
    let (chunks, remainder) = input.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        let v = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        push_b64_std(&mut out, ((v >> 18) & 0x3F) as usize);
        push_b64_std(&mut out, ((v >> 12) & 0x3F) as usize);
        push_b64_std(&mut out, ((v >> 6) & 0x3F) as usize);
        push_b64_std(&mut out, (v & 0x3F) as usize);
    }
    match remainder {
        [b0] => {
            let v = u32::from(*b0);
            push_b64_std(&mut out, ((v >> 2) & 0x3F) as usize);
            push_b64_std(&mut out, ((v & 0x03) << 4) as usize);
        }
        [b0, b1] => {
            let v = (u32::from(*b0) << 8) | u32::from(*b1);
            push_b64_std(&mut out, ((v >> 10) & 0x3F) as usize);
            push_b64_std(&mut out, ((v >> 4) & 0x3F) as usize);
            push_b64_std(&mut out, ((v & 0x0F) << 2) as usize);
        }
        _ => {}
    }
    out
}

fn encode_b64_padded(input: &[u8]) -> String {
    let mut out = encode_b64_nopad(input);
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

fn decode_b64_nopad(input: &str) -> Result<Vec<u8>, CryptoError> {
    let bytes = input.as_bytes();
    let rem_len = bytes.len() % 4;
    if rem_len == 1 {
        return Err(CryptoError::InvalidFormat {
            format: "age-base64",
            reason: String::from("invalid unpadded Base64 length"),
        });
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 + rem_len);
    let (chunks, remainder) = bytes.as_chunks::<4>();
    for &[c0, c1, c2, c3] in chunks {
        let (Some(v0), Some(v1), Some(v2), Some(v3)) = (
            b64_std_val(c0),
            b64_std_val(c1),
            b64_std_val(c2),
            b64_std_val(c3),
        ) else {
            return Err(CryptoError::InvalidFormat {
                format: "age-base64",
                reason: String::from("invalid standard Base64 character"),
            });
        };
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
    }
    match remainder {
        [c0, c1] => {
            let (Some(v0), Some(v1)) = (b64_std_val(*c0), b64_std_val(*c1)) else {
                return Err(CryptoError::InvalidFormat {
                    format: "age-base64",
                    reason: String::from("invalid Base64 character"),
                });
            };
            if (v1 & 0x0F) != 0 {
                return Err(CryptoError::InvalidFormat {
                    format: "age-base64",
                    reason: String::from("non-canonical Base64 trailing bits"),
                });
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        [c0, c1, c2] => {
            let (Some(v0), Some(v1), Some(v2)) =
                (b64_std_val(*c0), b64_std_val(*c1), b64_std_val(*c2))
            else {
                return Err(CryptoError::InvalidFormat {
                    format: "age-base64",
                    reason: String::from("invalid Base64 character"),
                });
            };
            if (v2 & 0x03) != 0 {
                return Err(CryptoError::InvalidFormat {
                    format: "age-base64",
                    reason: String::from("non-canonical Base64 trailing bits"),
                });
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        _ => {}
    }
    Ok(out)
}

fn decode_b64_padded_strict(input: &str) -> Result<Vec<u8>, CryptoError> {
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return Err(CryptoError::InvalidFormat {
            format: "age-armor",
            reason: String::from("armored Base64 length is not a positive multiple of 4"),
        });
    }
    let stripped = input
        .strip_suffix("==")
        .or_else(|| input.strip_suffix('='))
        .unwrap_or(input);
    if stripped.contains('=') {
        return Err(CryptoError::InvalidFormat {
            format: "age-armor",
            reason: String::from("misplaced Base64 padding '=' inside armor"),
        });
    }
    decode_b64_nopad(stripped)
}

// ============================================================================
// ASCII Armor Encoding / Decoding (strict age-encryption.org/v1 PEM rules)
// ============================================================================

/// Wraps raw binary `.age` bytes into canonical `age` ASCII armor (`64`-char lines + `\n`).
#[must_use]
pub fn encode_age_armor(binary_age: &[u8]) -> String {
    let b64 = encode_b64_padded(binary_age);
    let mut out = String::with_capacity(
        AGE_ARMOR_BEGIN.len() + AGE_ARMOR_END.len() + b64.len() + b64.len() / 64 + 8,
    );
    out.push_str(AGE_ARMOR_BEGIN);
    out.push('\n');
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = core::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(AGE_ARMOR_END);
    out.push('\n');
    out
}

/// Decodes strict `age` ASCII armor into raw binary `.age` bytes.
///
/// Enforces all official `C2SP/CCTV` armor rules: bounded leading/trailing whitespace, exact
/// BEGIN/END markers, non-empty body, strictly 64-char non-final lines, canonical padded Base64,
/// and zero trailing garbage.
///
/// # Errors
/// Returns [`CryptoError::InvalidFormat`] on any armor framing or Base64 violation.
pub fn decode_age_armor(raw: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let text = core::str::from_utf8(raw).map_err(|_| CryptoError::InvalidFormat {
        format: "age-armor",
        reason: String::from("non-UTF-8 bytes in ASCII-armored age input"),
    })?;
    let trimmed_bom = text.strip_prefix('\u{FEFF}').unwrap_or(text);

    // Count and strip bounded leading whitespace.
    let start_idx = trimmed_bom
        .bytes()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .ok_or_else(|| CryptoError::InvalidFormat {
            format: "age-armor",
            reason: String::from("empty ASCII armor"),
        })?;
    if start_idx > MAX_ARMOR_WHITESPACE {
        return Err(CryptoError::InvalidFormat {
            format: "age-armor",
            reason: String::from("excessive leading whitespace before armor header"),
        });
    }
    let after_ws = trimmed_bom.get(start_idx..).unwrap_or("");
    let Some(after_begin) = after_ws.strip_prefix(AGE_ARMOR_BEGIN) else {
        return Err(CryptoError::InvalidFormat {
            format: "age-armor",
            reason: String::from("missing BEGIN AGE ENCRYPTED FILE header"),
        });
    };
    let rest = if let Some(r) = after_begin.strip_prefix("\r\n") {
        r
    } else if let Some(r) = after_begin.strip_prefix('\n') {
        r
    } else {
        return Err(CryptoError::InvalidFormat {
            format: "age-armor",
            reason: String::from("missing newline after armor BEGIN header"),
        });
    };

    let mut b64_acc = String::new();
    let mut seen_short_line = false;
    let mut found_end = false;
    let mut line_count = 0usize;
    let mut pos = 0usize;
    let rest_bytes = rest.as_bytes();

    while pos < rest_bytes.len() {
        let next_nl = rest_bytes
            .get(pos..)
            .and_then(|s| s.iter().position(|&b| b == b'\n'));
        let (line_raw, next_pos) = next_nl.map_or_else(
            || (rest.get(pos..).unwrap_or(""), rest_bytes.len()),
            |rel| (rest.get(pos..pos + rel).unwrap_or(""), pos + rel + 1),
        );
        let line = line_raw.strip_suffix('\r').unwrap_or(line_raw);
        pos = next_pos;

        if line == AGE_ARMOR_END {
            found_end = true;
            let trailing = rest.get(pos..).unwrap_or("");
            if trailing.len() > MAX_ARMOR_WHITESPACE
                || !trailing
                    .bytes()
                    .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            {
                return Err(CryptoError::InvalidFormat {
                    format: "age-armor",
                    reason: String::from("unexpected trailing data after armor END marker"),
                });
            }
            break;
        }
        if seen_short_line {
            return Err(CryptoError::InvalidFormat {
                format: "age-armor",
                reason: String::from("short Base64 line appeared before final armor line"),
            });
        }
        if line.is_empty() || line.len() > 64 {
            return Err(CryptoError::InvalidFormat {
                format: "age-armor",
                reason: String::from("invalid armor Base64 line length"),
            });
        }
        if line.len() < 64 {
            seen_short_line = true;
        }
        b64_acc.push_str(line);
        line_count += 1;
    }

    if !found_end || line_count == 0 {
        return Err(CryptoError::InvalidFormat {
            format: "age-armor",
            reason: String::from("incomplete or empty ASCII armor"),
        });
    }
    decode_b64_padded_strict(&b64_acc)
}

fn is_armored_prefix(raw: &[u8]) -> bool {
    let trimmed = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    let skipped = trimmed
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .and_then(|p| trimmed.get(p..))
        .unwrap_or(&[]);
    skipped.starts_with(AGE_ARMOR_BEGIN.as_bytes())
}

// ============================================================================
// X25519 Keys (`age1...` / `AGE-SECRET-KEY-1...`)
// ============================================================================

/// Parsed `age` X25519 public recipient (`age1...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgeX25519Recipient {
    pub public_bytes: [u8; 32],
}

impl AgeX25519Recipient {
    /// Parses a lowercase BIP-173 `age1...` recipient string.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`] on invalid Bech32, wrong HRP, uppercase, or wrong length.
    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        let trimmed = s.trim();
        if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(CryptoError::InvalidFormat {
                format: "age-recipient",
                reason: String::from("age1 recipient must be lowercase"),
            });
        }
        let (hrp, bytes) = bech32_decode(trimmed)?;
        if hrp != "age" || bytes.len() != 32 {
            return Err(CryptoError::InvalidFormat {
                format: "age-recipient",
                reason: String::from("invalid age1 X25519 recipient"),
            });
        }
        let mut public_bytes = [0u8; 32];
        public_bytes.copy_from_slice(bytes.as_bytes());
        Ok(Self { public_bytes })
    }

    /// Encodes the canonical lowercase `age1...` Bech32 recipient string.
    #[must_use]
    pub fn to_bech32(&self) -> String {
        bech32_encode("age", &self.public_bytes, false)
            .as_str()
            .to_owned()
    }
}

/// `age` X25519 secret identity (`AGE-SECRET-KEY-1...`) stored strictly in `VirtualLock`-backed
/// [`LockedSecret<32>`].
pub struct AgeX25519Identity {
    secret: LockedSecret<32>,
    public_bytes: [u8; 32],
}

/// Computes X25519 public key from a locked scalar inside a stack-scrubbed frame (`CRT-15`).
#[inline(never)]
fn x25519_public_from_locked(secret: &LockedSecret<32>) -> [u8; 32] {
    let _scrub = FormatStackScrubGuard;
    let mut raw = Zeroizing::new(*secret.as_array());
    let static_sk = StaticSecret::from(*raw);
    raw.zeroize();
    let pk = PublicKey::from(&static_sk);
    let out = pk.to_bytes();
    drop(static_sk);
    out
}

/// Computes X25519 Diffie-Hellman directly into `VirtualLock` memory inside a stack-scrubbed
/// frame, rejecting low-order all-zero outputs in constant time (`CRT-15`).
#[inline(never)]
fn x25519_dh_locked(
    secret: &LockedSecret<32>,
    peer_public: &[u8; 32],
) -> Result<LockedSecret<32>, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    let mut raw = Zeroizing::new(*secret.as_array());
    let static_sk = StaticSecret::from(*raw);
    raw.zeroize();
    let peer_pk = PublicKey::from(*peer_public);
    let shared = static_sk.diffie_hellman(&peer_pk);
    let mut locked_shared = LockedSecret::<32>::new_zeroed();
    locked_shared
        .as_mut_slice()
        .copy_from_slice(shared.as_bytes());
    drop(shared);
    drop(static_sk);
    if bool::from(locked_shared.as_slice().ct_eq(&[0u8; 32])) {
        return Err(CryptoError::AuthenticationFailed);
    }
    Ok(locked_shared)
}

impl AgeX25519Identity {
    /// Generates a fresh X25519 identity from the OS CSPRNG directly into locked memory.
    ///
    /// # Errors
    /// Returns [`CryptoError::RngFailure`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut secret = LockedSecret::<32>::new_zeroed();
        os_csprng_fill(secret.as_mut_slice())?;
        Ok(Self::from_locked_secret(secret))
    }

    /// Constructs an identity from an already-locked 32-byte raw X25519 secret scalar.
    #[must_use]
    pub fn from_locked_secret(secret: LockedSecret<32>) -> Self {
        let public_bytes = x25519_public_from_locked(&secret);
        Self {
            secret,
            public_bytes,
        }
    }

    /// Parses an uppercase `AGE-SECRET-KEY-1...` Bech32 identity string directly into
    /// `VirtualLock` memory (`CRT-13`: strictly rejects lowercase secret keys per `age` spec).
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidFormat`] on invalid Bech32, lowercase input, wrong HRP,
    /// or wrong key length.
    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        let trimmed = s.trim();
        if trimmed.bytes().any(|b| b.is_ascii_lowercase()) {
            return Err(CryptoError::InvalidFormat {
                format: "age-identity",
                reason: String::from("AGE-SECRET-KEY-1 identity must be uppercase"),
            });
        }
        let (hrp, mut bytes) = bech32_decode(trimmed)?;
        if hrp != "age-secret-key-" || bytes.len() != 32 {
            bytes.zeroize_in_place();
            return Err(CryptoError::InvalidFormat {
                format: "age-identity",
                reason: String::from("invalid AGE-SECRET-KEY-1 identity"),
            });
        }
        let mut secret = LockedSecret::<32>::new_zeroed();
        secret.as_mut_slice().copy_from_slice(bytes.as_bytes());
        bytes.zeroize_in_place();
        Ok(Self::from_locked_secret(secret))
    }

    /// Encodes this secret identity into a zeroizing `AGE-SECRET-KEY-1...` string.
    #[must_use]
    pub fn to_bech32_zeroizing(&self) -> Zeroizing<String> {
        bech32_encode("age-secret-key-", self.secret.as_slice(), true)
    }

    /// Returns the corresponding public `age1...` recipient.
    #[must_use]
    pub const fn to_recipient(&self) -> AgeX25519Recipient {
        AgeX25519Recipient {
            public_bytes: self.public_bytes,
        }
    }

    /// Reports whether the secret scalar holds Win32 `VirtualLock`.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.secret.is_locked()
    }
}

impl std::fmt::Debug for AgeX25519Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgeX25519Identity")
            .field("recipient", &self.to_recipient().to_bech32())
            .field("locked", &self.secret.is_locked())
            .field("secret", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

// ============================================================================
// Header Stanzas, HKDF-SHA256 & STREAM Encryption/Decryption
// ============================================================================

/// Parsed `age` recipient stanza.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgeStanza {
    pub tag: String,
    pub args: Vec<String>,
    pub body: Vec<u8>,
}

/// Structural metadata inspected from an `.age` file without requiring keys/passphrase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgeInspected {
    pub armored: bool,
    pub stanza_types: Vec<String>,
    pub has_scrypt: bool,
    pub scrypt_work_factor: Option<u32>,
    pub x25519_count: usize,
}

struct ParsedAgeHeader {
    stanzas: Vec<AgeStanza>,
    header_without_mac: Vec<u8>,
    mac: [u8; 32],
    payload_offset: usize,
}

/// Decryption credentials for an `.age` container (passphrase and/or X25519 identities).
pub struct AgeDecryptCredentials<'a> {
    pub passphrase: Option<&'a [u8]>,
    pub identities: &'a [&'a AgeX25519Identity],
    pub max_scrypt_work_factor: u32,
}

impl<'a> AgeDecryptCredentials<'a> {
    /// Creates passphrase-only credentials with the default anti-DoS `scrypt` cap (`2^20`).
    #[must_use]
    pub const fn passphrase(passphrase: &'a [u8]) -> Self {
        Self {
            passphrase: Some(passphrase),
            identities: &[],
            max_scrypt_work_factor: DEFAULT_MAX_AGE_SCRYPT_WORK_FACTOR,
        }
    }

    /// Creates X25519-identity credentials.
    #[must_use]
    pub const fn identities(identities: &'a [&'a AgeX25519Identity]) -> Self {
        Self {
            passphrase: None,
            identities,
            max_scrypt_work_factor: DEFAULT_MAX_AGE_SCRYPT_WORK_FACTOR,
        }
    }
}

/// Recipient mode for encrypting an `.age` container.
pub enum AgeEncryptTarget<'a> {
    /// `scrypt` passphrase mode (single stanza; cannot be combined with X25519 per `age` spec).
    Passphrase {
        passphrase: &'a [u8],
        work_factor: u32,
    },
    /// One or more X25519 `age1...` recipients.
    X25519(&'a [AgeX25519Recipient]),
}

fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> LockedSecret<32> {
    let zero_salt = [0u8; 32];
    let actual_salt = if salt.is_empty() {
        zero_salt.as_slice()
    } else {
        salt
    };
    let mut extract = StreamingHmacSha256::new(actual_salt);
    extract.update(ikm);
    let prk = extract.finalize_into_locked();

    let mut expand = StreamingHmacSha256::new(prk.as_slice());
    expand.update(info);
    expand.update(&[0x01]);
    expand.finalize_into_locked()
}

fn is_valid_age_vchar(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

fn parse_age_header_from_bytes(data: &[u8]) -> Result<ParsedAgeHeader, CryptoError> {
    let mut pos = 0usize;
    let first_line = read_lf_line(data, &mut pos)?;
    if first_line != AGE_VERSION_LINE {
        return Err(CryptoError::InvalidFormat {
            format: "age",
            reason: String::from("invalid age version line (expected 'age-encryption.org/v1')"),
        });
    }

    let mut stanzas = Vec::new();
    let mac_line_start: usize;
    let mac: [u8; 32];

    loop {
        if pos > MAX_HEADER_BYTES {
            return Err(CryptoError::InvalidFormat {
                format: "age",
                reason: String::from("age header exceeds 1 MiB safety bound"),
            });
        }
        let line_start = pos;
        let line = read_lf_line(data, &mut pos)?;
        if let Some(rest) = line.strip_prefix("--- ") {
            let decoded_mac = decode_b64_nopad(rest)?;
            if decoded_mac.len() != 32 {
                return Err(CryptoError::InvalidFormat {
                    format: "age",
                    reason: String::from("header MAC must decode to 32 bytes"),
                });
            }
            let mut mac_arr = [0u8; 32];
            mac_arr.copy_from_slice(&decoded_mac);
            mac_line_start = line_start;
            mac = mac_arr;
            break;
        }
        let Some(stanza_rest) = line.strip_prefix("-> ") else {
            return Err(CryptoError::InvalidFormat {
                format: "age",
                reason: String::from("expected recipient stanza '-> ' or MAC '--- '"),
            });
        };
        let parts: Vec<&str> = stanza_rest.split(' ').collect();
        if parts.is_empty() || parts.iter().any(|p| !is_valid_age_vchar(p)) {
            return Err(CryptoError::InvalidFormat {
                format: "age",
                reason: String::from("invalid stanza arguments"),
            });
        }
        let tag = parts.first().copied().unwrap_or("").to_owned();
        let args: Vec<String> = parts.iter().skip(1).map(|&s| s.to_owned()).collect();

        // Parse wrapped 64-char base64 body lines ending in a strictly short (<64 char) line.
        let mut body = Vec::new();
        loop {
            let bline = read_lf_line(data, &mut pos)?;
            if pos > MAX_HEADER_BYTES {
                return Err(CryptoError::InvalidFormat {
                    format: "age",
                    reason: String::from("age header exceeds 1 MiB safety bound"),
                });
            }
            if bline.len() > 64 {
                return Err(CryptoError::InvalidFormat {
                    format: "age",
                    reason: String::from("stanza body line exceeds 64 characters"),
                });
            }
            let chunk = decode_b64_nopad(bline)?;
            body.extend_from_slice(&chunk);
            if bline.len() < 64 {
                break;
            }
        }
        stanzas.push(AgeStanza { tag, args, body });
    }

    if stanzas.is_empty() {
        return Err(CryptoError::InvalidFormat {
            format: "age",
            reason: String::from("age header contains zero recipient stanzas"),
        });
    }
    let has_scrypt = stanzas.iter().any(|s| s.tag == "scrypt");
    if has_scrypt && stanzas.len() > 1 {
        return Err(CryptoError::InvalidFormat {
            format: "age",
            reason: String::from("scrypt stanza cannot be combined with other recipient stanzas"),
        });
    }

    // Header bytes covered by HMAC: from byte 0 through "---" (mac_line_start + 3).
    let mac_prefix_end = mac_line_start
        .checked_add(3)
        .ok_or(CryptoError::SizeOverflow)?;
    let header_without_mac = data
        .get(..mac_prefix_end)
        .ok_or(CryptoError::SizeOverflow)?
        .to_vec();

    Ok(ParsedAgeHeader {
        stanzas,
        header_without_mac,
        mac,
        payload_offset: pos,
    })
}

fn read_lf_line<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a str, CryptoError> {
    let slice = data.get(*pos..).ok_or_else(|| CryptoError::TruncatedFile {
        expected_bytes: (*pos as u64).saturating_add(1),
        actual_bytes: data.len() as u64,
    })?;
    let Some(nl_rel) = slice.iter().position(|&b| b == b'\n') else {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: (data.len() as u64).saturating_add(1),
            actual_bytes: data.len() as u64,
        });
    };
    let line_bytes = slice.get(..nl_rel).unwrap_or(&[]);
    if line_bytes.ends_with(b"\r") {
        return Err(CryptoError::InvalidFormat {
            format: "age",
            reason: String::from("CRLF line ending rejected inside binary age header"),
        });
    }
    let line = core::str::from_utf8(line_bytes).map_err(|_| CryptoError::InvalidFormat {
        format: "age",
        reason: String::from("non-UTF-8 byte in age header"),
    })?;
    *pos = pos
        .checked_add(nl_rel + 1)
        .ok_or(CryptoError::SizeOverflow)?;
    Ok(line)
}

fn parse_strict_scrypt_work_factor(s: &str) -> Result<u32, CryptoError> {
    if s.is_empty() || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CryptoError::InvalidFormat {
            format: "age",
            reason: String::from("invalid scrypt work factor decimal format"),
        });
    }
    let wf = s.parse::<u32>().map_err(|_| CryptoError::InvalidFormat {
        format: "age",
        reason: String::from("scrypt work factor integer overflow"),
    })?;
    if wf == 0 || wf > 64 {
        return Err(CryptoError::InvalidFormat {
            format: "age",
            reason: String::from("scrypt work factor out of range"),
        });
    }
    Ok(wf)
}

fn unwrap_file_key(
    stanzas: &[AgeStanza],
    creds: &AgeDecryptCredentials<'_>,
) -> Result<LockedSecret<AGE_FILE_KEY_BYTES>, CryptoError> {
    let mut had_matching_type = false;

    for stanza in stanzas {
        if stanza.tag == "scrypt" {
            if stanza.args.len() != 2
                || stanza.body.len() != AGE_FILE_KEY_BYTES + AGE_POLY1305_TAG_BYTES
            {
                return Err(CryptoError::InvalidFormat {
                    format: "age",
                    reason: String::from("malformed scrypt stanza"),
                });
            }
            let salt_b64 = stanza.args.first().map_or("", String::as_str);
            let wf_str = stanza.args.get(1).map_or("", String::as_str);
            let salt16 = decode_b64_nopad(salt_b64)?;
            if salt16.len() != 16 {
                return Err(CryptoError::InvalidFormat {
                    format: "age",
                    reason: String::from("scrypt stanza salt must be 16 bytes"),
                });
            }
            let wf = parse_strict_scrypt_work_factor(wf_str)?;
            if wf > creds.max_scrypt_work_factor {
                return Err(CryptoError::WorkFactorExceeded {
                    work_factor: wf,
                    max_allowed: creds.max_scrypt_work_factor,
                });
            }
            let Some(passphrase) = creds.passphrase else {
                continue;
            };
            had_matching_type = true;
            let wrap_key = derive_age_scrypt_wrap_key(passphrase, &salt16, wf)?;
            if let Ok(fk) = unwrap_age_chacha_key(&wrap_key, &stanza.body) {
                return Ok(fk);
            }
        } else if stanza.tag == "X25519" {
            if stanza.args.len() != 1
                || stanza.body.len() != AGE_FILE_KEY_BYTES + AGE_POLY1305_TAG_BYTES
            {
                return Err(CryptoError::InvalidFormat {
                    format: "age",
                    reason: String::from("malformed X25519 stanza"),
                });
            }
            let share_b64 = stanza.args.first().map_or("", String::as_str);
            let share_vec = decode_b64_nopad(share_b64)?;
            let share_arr: [u8; 32] = share_vec
                .first_chunk::<32>()
                .filter(|_| share_vec.len() == 32)
                .copied()
                .ok_or_else(|| CryptoError::InvalidFormat {
                    format: "age",
                    reason: String::from("X25519 ephemeral share must be 32 bytes"),
                })?;

            for id in creds.identities {
                had_matching_type = true;
                if let Ok(wrap_key) = derive_age_x25519_wrap_key_dec(id, &share_arr) {
                    if let Ok(fk) = unwrap_age_chacha_key(&wrap_key, &stanza.body) {
                        return Ok(fk);
                    }
                }
            }
        }
    }

    if had_matching_type {
        Err(CryptoError::AuthenticationFailed)
    } else {
        Err(CryptoError::NoMatchingKey)
    }
}

fn derive_age_scrypt_wrap_key(
    passphrase: &[u8],
    salt16: &[u8],
    work_factor: u32,
) -> Result<LockedSecret<32>, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    let log_n = u8::try_from(work_factor).map_err(|_| CryptoError::WorkFactorExceeded {
        work_factor,
        max_allowed: DEFAULT_MAX_AGE_SCRYPT_WORK_FACTOR,
    })?;
    let params = ScryptParams::new(log_n, 8, 1, 32).map_err(|_| CryptoError::InvalidFormat {
        format: "age",
        reason: String::from("invalid scrypt parameters"),
    })?;
    let mut full_salt = Zeroizing::new(Vec::with_capacity(AGE_SCRYPT_PREFIX.len() + salt16.len()));
    full_salt.extend_from_slice(AGE_SCRYPT_PREFIX);
    full_salt.extend_from_slice(salt16);

    let mut out = LockedSecret::<32>::new_zeroed();
    // KB-14I-01 / CRT6-H1: Sweep before & after real-strength single-threaded `scrypt` KDF
    // (`work_factor >= MIN_AGE_SCRYPT_WORK_FACTOR`) so no late startup `LdrpThreadPool`
    // (`SKIP_THREAD_ATTACH`) worker stays unhardened across the KDF window.
    if work_factor >= MIN_AGE_SCRYPT_WORK_FACTOR {
        let _ = crate::secure_mem::sweep_process_threads_dacl();
    } else {
        let _ = crate::secure_mem::sweep_process_threads_dacl_if_dll_loaded();
    }
    let scrypt_res = scrypt(passphrase, &full_salt, &params, out.as_mut_slice());
    if work_factor >= MIN_AGE_SCRYPT_WORK_FACTOR {
        let _ = crate::secure_mem::sweep_process_threads_dacl();
    } else {
        let _ = crate::secure_mem::sweep_process_threads_dacl_if_dll_loaded();
    }
    scrypt_res.map_err(|_| CryptoError::InvalidFormat {
        format: "age",
        reason: String::from("scrypt KDF failure"),
    })?;
    Ok(out)
}

fn derive_age_x25519_wrap_key_dec(
    id: &AgeX25519Identity,
    ephemeral_share: &[u8; 32],
) -> Result<LockedSecret<32>, CryptoError> {
    let shared = x25519_dh_locked(&id.secret, ephemeral_share)?;
    let mut salt = [0u8; 64];
    if let Some(a) = salt.get_mut(0..32) {
        a.copy_from_slice(ephemeral_share);
    }
    if let Some(b) = salt.get_mut(32..64) {
        b.copy_from_slice(&id.public_bytes);
    }
    Ok(hkdf_sha256_32(&salt, shared.as_slice(), AGE_X25519_INFO))
}

fn unwrap_age_chacha_key(
    wrap_key: &LockedSecret<32>,
    body: &[u8],
) -> Result<LockedSecret<AGE_FILE_KEY_BYTES>, CryptoError> {
    if body.len() != AGE_FILE_KEY_BYTES + AGE_POLY1305_TAG_BYTES {
        return Err(CryptoError::AuthenticationFailed);
    }
    let cipher = ChaCha20Poly1305::new_from_slice(wrap_key.as_slice())
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let zero_nonce = [0u8; 12];
    let (ct_body, tag_slice) = body.split_at(AGE_FILE_KEY_BYTES);
    // CRT-09: Decrypt the 16-byte file key in place inside `VirtualLock` memory (0 unlocked heap).
    let mut fk = LockedSecret::<AGE_FILE_KEY_BYTES>::new_zeroed();
    fk.as_mut_slice().copy_from_slice(ct_body);
    if cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&zero_nonce),
            b"",
            fk.as_mut_slice(),
            Tag::from_slice(tag_slice),
        )
        .is_err()
    {
        return Err(CryptoError::AuthenticationFailed);
    }
    Ok(fk)
}

fn wrap_age_chacha_key(
    wrap_key: &LockedSecret<32>,
    file_key: &LockedSecret<AGE_FILE_KEY_BYTES>,
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new_from_slice(wrap_key.as_slice())
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let zero_nonce = [0u8; 12];
    cipher
        .encrypt(
            Nonce::from_slice(&zero_nonce),
            Payload {
                msg: file_key.as_slice(),
                aad: b"",
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)
}

fn verify_age_header_mac(
    file_key: &LockedSecret<AGE_FILE_KEY_BYTES>,
    header_without_mac: &[u8],
    stored_mac: &[u8; 32],
) -> Result<(), CryptoError> {
    let mac_key = hkdf_sha256_32(&[], file_key.as_slice(), AGE_HEADER_INFO);
    let mut hmac = StreamingHmacSha256::new(mac_key.as_slice());
    hmac.update(header_without_mac);
    hmac.verify_tag(stored_mac)
}

fn make_stream_nonce(counter: u64, is_final: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    let be = counter.to_be_bytes();
    if let Some(slot) = nonce.get_mut(3..11) {
        slot.copy_from_slice(&be);
    }
    if let Some(last) = nonce.get_mut(11) {
        *last = u8::from(is_final);
    }
    nonce
}

fn format_stanza_lines(tag: &str, args: &[String], body: &[u8]) -> String {
    let mut out = String::new();
    out.push_str("-> ");
    out.push_str(tag);
    for a in args {
        out.push(' ');
        out.push_str(a);
    }
    out.push('\n');
    let b64 = encode_b64_nopad(body);
    let bytes = b64.as_bytes();
    if bytes.is_empty() {
        out.push('\n');
        return out;
    }
    let mut offset = 0usize;
    while offset < bytes.len() {
        let take = (bytes.len() - offset).min(64);
        if let Some(line_slice) = bytes.get(offset..offset + take) {
            if let Ok(line) = core::str::from_utf8(line_slice) {
                out.push_str(line);
                out.push('\n');
            }
        }
        offset += take;
    }
    if bytes.len().is_multiple_of(64) {
        out.push('\n');
    }
    out
}

fn build_age_header_for_target(
    file_key: &LockedSecret<AGE_FILE_KEY_BYTES>,
    target: &AgeEncryptTarget<'_>,
) -> Result<String, CryptoError> {
    let mut header = String::new();
    header.push_str(AGE_VERSION_LINE);
    header.push('\n');

    match target {
        AgeEncryptTarget::Passphrase {
            passphrase,
            work_factor,
        } => {
            if *work_factor > DEFAULT_MAX_AGE_SCRYPT_WORK_FACTOR {
                return Err(CryptoError::WorkFactorExceeded {
                    work_factor: *work_factor,
                    max_allowed: DEFAULT_MAX_AGE_SCRYPT_WORK_FACTOR,
                });
            }
            // CRT-13: Enforce strong minimum scrypt work factor (`>= 2^16`) on new encryptions.
            if *work_factor < MIN_AGE_SCRYPT_WORK_FACTOR {
                return Err(CryptoError::InvalidFormat {
                    format: "age",
                    reason: format!(
                        "scrypt work factor {work_factor} is below minimum allowed floor {MIN_AGE_SCRYPT_WORK_FACTOR}"
                    ),
                });
            }
            let mut salt16 = [0u8; 16];
            os_csprng_fill(&mut salt16)?;
            let wrap_key = derive_age_scrypt_wrap_key(passphrase, &salt16, *work_factor)?;
            let body = wrap_age_chacha_key(&wrap_key, file_key)?;
            let args = vec![encode_b64_nopad(&salt16), work_factor.to_string()];
            header.push_str(&format_stanza_lines("scrypt", &args, &body));
        }
        AgeEncryptTarget::X25519(recipients) => {
            if recipients.is_empty() {
                return Err(CryptoError::InvalidFormat {
                    format: "age",
                    reason: String::from("at least one X25519 recipient is required"),
                });
            }
            for recipient in *recipients {
                let mut eph_bytes = LockedSecret::<32>::new_zeroed();
                os_csprng_fill(eph_bytes.as_mut_slice())?;
                let ephemeral_share = x25519_public_from_locked(&eph_bytes);
                let shared =
                    x25519_dh_locked(&eph_bytes, &recipient.public_bytes).map_err(|_| {
                        CryptoError::InvalidFormat {
                            format: "age",
                            reason: String::from("low-order X25519 recipient rejected"),
                        }
                    })?;
                drop(eph_bytes);
                let mut salt = [0u8; 64];
                if let Some(a) = salt.get_mut(0..32) {
                    a.copy_from_slice(&ephemeral_share);
                }
                if let Some(b) = salt.get_mut(32..64) {
                    b.copy_from_slice(&recipient.public_bytes);
                }
                let wrap_key = hkdf_sha256_32(&salt, shared.as_slice(), AGE_X25519_INFO);
                let body = wrap_age_chacha_key(&wrap_key, file_key)?;
                let args = vec![encode_b64_nopad(&ephemeral_share)];
                header.push_str(&format_stanza_lines("X25519", &args, &body));
            }
        }
    }

    header.push_str("---");
    let mac_key = hkdf_sha256_32(&[], file_key.as_slice(), AGE_HEADER_INFO);
    let mut hmac = StreamingHmacSha256::new(mac_key.as_slice());
    hmac.update(header.as_bytes());
    let mac_tag = hmac.finalize_into_locked();
    header.push(' ');
    header.push_str(&encode_b64_nopad(mac_tag.as_slice()));
    header.push('\n');
    Ok(header)
}

/// Encrypts `plaintext` bytes into an `age-encryption.org/v1` binary or ASCII-armored container.
///
/// # Errors
/// Returns [`CryptoError`] on invalid target parameters, RNG failure, or AEAD failure.
pub fn encrypt_age_bytes(
    plaintext: &[u8],
    target: &AgeEncryptTarget<'_>,
    armored: bool,
) -> Result<Vec<u8>, CryptoError> {
    let (encrypted, file_key) = encrypt_age_bytes_returning_key(plaintext, target, armored)?;
    drop(file_key);
    Ok(encrypted)
}

fn encrypt_age_bytes_returning_key(
    plaintext: &[u8],
    target: &AgeEncryptTarget<'_>,
    armored: bool,
) -> Result<(Vec<u8>, LockedSecret<AGE_FILE_KEY_BYTES>), CryptoError> {
    let _scrub = FormatStackScrubGuard;
    let mut file_key = LockedSecret::<AGE_FILE_KEY_BYTES>::new_zeroed();
    os_csprng_fill(file_key.as_mut_slice())?;

    let header = build_age_header_for_target(&file_key, target)?;

    let mut payload_nonce = [0u8; AGE_PAYLOAD_NONCE_BYTES];
    os_csprng_fill(&mut payload_nonce)?;
    let stream_key = hkdf_sha256_32(&payload_nonce, file_key.as_slice(), AGE_PAYLOAD_INFO);
    let cipher = ChaCha20Poly1305::new_from_slice(stream_key.as_slice())
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let mut binary = Vec::with_capacity(
        header.len()
            + AGE_PAYLOAD_NONCE_BYTES
            + plaintext.len()
            + plaintext.len().div_ceil(AGE_STREAM_CHUNK_BYTES).max(1) * AGE_POLY1305_TAG_BYTES,
    );
    binary.extend_from_slice(header.as_bytes());
    binary.extend_from_slice(&payload_nonce);

    if plaintext.is_empty() {
        let nonce = make_stream_nonce(0, true);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: b"", aad: b"" })
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        binary.extend_from_slice(&ct);
    } else {
        let total_chunks = plaintext.len().div_ceil(AGE_STREAM_CHUNK_BYTES);
        for (idx, chunk) in plaintext.chunks(AGE_STREAM_CHUNK_BYTES).enumerate() {
            let _ = crate::secure_mem::sweep_process_threads_dacl_if_dll_loaded();
            let is_final = idx + 1 == total_chunks;
            let nonce = make_stream_nonce(idx as u64, is_final);
            let ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: chunk,
                        aad: b"",
                    },
                )
                .map_err(|_| CryptoError::AuthenticationFailed)?;
            binary.extend_from_slice(&ct);
        }
    }

    if armored {
        Ok((encode_age_armor(&binary).into_bytes(), file_key))
    } else {
        Ok((binary, file_key))
    }
}

/// Decrypts an `age-encryption.org/v1` binary or ASCII-armored byte slice strictly into
/// `VirtualLock`-backed [`LockedBytes`].
///
/// Constant-time header `HMAC-SHA256` verification runs strictly BEFORE decrypting a single
/// payload chunk; empty non-initial final STREAM chunks are strictly rejected.
///
/// # Errors
/// Returns [`CryptoError::AuthenticationFailed`], [`CryptoError::NoMatchingKey`],
/// [`CryptoError::WorkFactorExceeded`], [`CryptoError::InvalidFormat`], or [`CryptoError::TruncatedFile`].
pub fn decrypt_age_bytes_locked(
    raw_input: &[u8],
    creds: &AgeDecryptCredentials<'_>,
    max_ram_bytes: usize,
    cancel: Option<&AtomicBool>,
) -> Result<LockedBytes, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;

    let decoded_armor: Option<Vec<u8>> = if is_armored_prefix(raw_input) {
        Some(decode_age_armor(raw_input)?)
    } else {
        None
    };
    let data = decoded_armor.as_deref().unwrap_or(raw_input);

    let parsed = parse_age_header_from_bytes(data)?;
    let file_key = unwrap_file_key(&parsed.stanzas, creds)?;
    verify_age_header_mac(&file_key, &parsed.header_without_mac, &parsed.mac)?;

    let payload = data.get(parsed.payload_offset..).unwrap_or(&[]);
    if payload.len() < AGE_PAYLOAD_NONCE_BYTES + AGE_POLY1305_TAG_BYTES {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: (AGE_PAYLOAD_NONCE_BYTES + AGE_POLY1305_TAG_BYTES) as u64,
            actual_bytes: payload.len() as u64,
        });
    }
    let payload_nonce = payload
        .first_chunk::<AGE_PAYLOAD_NONCE_BYTES>()
        .ok_or(CryptoError::AuthenticationFailed)?;
    let stream_ct = payload.get(AGE_PAYLOAD_NONCE_BYTES..).unwrap_or(&[]);

    // Compute exact STREAM chunk layout and plaintext length up front so decryption writes
    // directly into `VirtualLock`-backed `LockedBytes` with `0` unlocked heap staging (`CRT-09`).
    let ct_chunk_max = AGE_STREAM_CHUNK_BYTES + AGE_POLY1305_TAG_BYTES;
    let full_chunks = stream_ct.len() / ct_chunk_max;
    let rem = stream_ct.len() % ct_chunk_max;
    if rem > 0 && rem < AGE_POLY1305_TAG_BYTES {
        return Err(CryptoError::AuthenticationFailed);
    }
    // Reject empty final chunk if counter > 0 (C2SP/CCTV `stream_last_chunk_empty`).
    if rem == AGE_POLY1305_TAG_BYTES && full_chunks > 0 {
        return Err(CryptoError::AuthenticationFailed);
    }
    let total_chunks = if rem == 0 {
        full_chunks
    } else {
        full_chunks + 1
    };
    if total_chunks == 0 {
        return Err(CryptoError::AuthenticationFailed);
    }
    let total_tags = total_chunks
        .checked_mul(AGE_POLY1305_TAG_BYTES)
        .ok_or(CryptoError::SizeOverflow)?;
    let exact_plain_len = stream_ct
        .len()
        .checked_sub(total_tags)
        .ok_or(CryptoError::AuthenticationFailed)?;
    if exact_plain_len > max_ram_bytes {
        return Err(CryptoError::MemoryLimitExceeded {
            size_bytes: exact_plain_len as u64,
            limit_bytes: max_ram_bytes as u64,
        });
    }

    let stream_key = hkdf_sha256_32(payload_nonce, file_key.as_slice(), AGE_PAYLOAD_INFO);
    drop(file_key);
    let cipher = ChaCha20Poly1305::new_from_slice(stream_key.as_slice())
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let mut locked = LockedBytes::new_zeroed(exact_plain_len);
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;

    for chunk_idx in 0..total_chunks {
        check_cancel(cancel)?;
        let _ = crate::secure_mem::sweep_process_threads_dacl_if_dll_loaded();
        let is_final = chunk_idx + 1 == total_chunks;
        let ct_len = if is_final && rem != 0 {
            rem
        } else {
            ct_chunk_max
        };
        let plain_len = ct_len
            .checked_sub(AGE_POLY1305_TAG_BYTES)
            .ok_or(CryptoError::AuthenticationFailed)?;
        let ct_chunk = stream_ct
            .get(in_pos..in_pos + ct_len)
            .ok_or(CryptoError::AuthenticationFailed)?;
        let (ct_body, tag_slice) = ct_chunk.split_at(plain_len);
        let dst = locked
            .as_mut_bytes()
            .get_mut(out_pos..out_pos + plain_len)
            .ok_or(CryptoError::SizeOverflow)?;
        dst.copy_from_slice(ct_body);

        let nonce = make_stream_nonce(chunk_idx as u64, is_final);
        if cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                b"",
                dst,
                Tag::from_slice(tag_slice),
            )
            .is_err()
        {
            locked.zeroize_in_place();
            return Err(CryptoError::AuthenticationFailed);
        }
        in_pos += ct_len;
        out_pos += plain_len;
    }

    Ok(locked)
}

fn decode_age_armor_prefix_for_inspect(raw: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let text = core::str::from_utf8(raw).map_err(|_| CryptoError::InvalidFormat {
        format: "age-armor",
        reason: String::from("ASCII armor prefix is not valid UTF-8"),
    })?;
    let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let leading_ws = trimmed
        .bytes()
        .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    if leading_ws > MAX_ARMOR_WHITESPACE {
        return Err(CryptoError::InvalidFormat {
            format: "age-armor",
            reason: String::from("leading armor whitespace exceeds 1024 bytes"),
        });
    }
    let after_ws = trimmed.get(leading_ws..).unwrap_or("");
    let Some(after_begin) = after_ws.strip_prefix(AGE_ARMOR_BEGIN) else {
        return Err(CryptoError::InvalidFormat {
            format: "age-armor",
            reason: String::from("missing BEGIN AGE ENCRYPTED FILE header"),
        });
    };
    let rest = after_begin
        .strip_prefix("\r\n")
        .or_else(|| after_begin.strip_prefix('\n'))
        .ok_or_else(|| CryptoError::InvalidFormat {
            format: "age-armor",
            reason: String::from("missing newline after armor BEGIN header"),
        })?;

    let mut b64_acc = String::with_capacity(rest.len());
    let rest_bytes = rest.as_bytes();
    let mut pos = 0usize;
    while pos < rest_bytes.len() {
        let Some(rel) = rest_bytes
            .get(pos..)
            .and_then(|s| s.iter().position(|&b| b == b'\n'))
        else {
            break;
        };
        let line_raw = rest.get(pos..pos + rel).unwrap_or("");
        let line = line_raw.strip_suffix('\r').unwrap_or(line_raw);
        pos += rel + 1;
        if line == AGE_ARMOR_END {
            break;
        }
        if line.is_empty() || line.len() > 64 {
            return Err(CryptoError::InvalidFormat {
                format: "age-armor",
                reason: String::from("invalid armor Base64 line length"),
            });
        }
        b64_acc.push_str(line);
        if b64_acc.len() >= (MAX_HEADER_BYTES * 4) / 3 + 256 {
            break;
        }
    }
    let complete_len = (b64_acc.len() / 4) * 4;
    if complete_len == 0 {
        return Err(CryptoError::InvalidFormat {
            format: "age-armor",
            reason: String::from("incomplete or empty ASCII armor"),
        });
    }
    decode_b64_padded_strict(b64_acc.get(..complete_len).unwrap_or(""))
}

fn max_age_raw_bytes_for_plain_limit(max_plain_bytes: usize, armored: bool) -> u64 {
    let plain_u64 = max_plain_bytes as u64;
    let chunks = plain_u64.div_ceil(AGE_STREAM_CHUNK_BYTES as u64).max(1);
    let binary_cap = plain_u64
        .saturating_add(MAX_HEADER_BYTES as u64)
        .saturating_add(AGE_PAYLOAD_NONCE_BYTES as u64)
        .saturating_add(chunks.saturating_mul(AGE_POLY1305_TAG_BYTES as u64))
        .saturating_add(64);
    if armored {
        // 4/3 Base64 expansion + CRLF per 64-char line + armor headers/whitespace.
        let b64_chars = binary_cap.div_ceil(3).saturating_mul(4);
        let line_breaks = b64_chars.div_ceil(64).saturating_mul(2);
        b64_chars.saturating_add(line_breaks).saturating_add(4096)
    } else {
        binary_cap
    }
}

fn read_age_file_bounded(path: &Path, max_plain_bytes: usize) -> Result<Vec<u8>, CryptoError> {
    let (mut f, file_len) = crate::io_util::open_regular_file_no_follow(path)?;

    let mut probe = [0u8; MAX_ARMOR_WHITESPACE + 64];
    let probe_len = read_full_or_eof(&mut f, &mut probe)?;
    let armored = is_armored_prefix(probe.get(..probe_len).unwrap_or(&[]));
    let max_raw = max_age_raw_bytes_for_plain_limit(max_plain_bytes, armored);

    if file_len > max_raw {
        return Err(CryptoError::MemoryLimitExceeded {
            size_bytes: file_len,
            limit_bytes: max_plain_bytes as u64,
        });
    }

    let cap = usize::try_from(file_len).map_err(|_| CryptoError::SizeOverflow)?;
    let mut raw = Vec::with_capacity(cap.max(probe_len));
    if let Some(p) = probe.get(..probe_len) {
        raw.extend_from_slice(p);
    }
    let remaining_cap = max_raw.saturating_sub(probe_len as u64).saturating_add(1);
    let mut limited = f.take(remaining_cap);
    limited.read_to_end(&mut raw)?;
    if (raw.len() as u64) > max_raw {
        return Err(CryptoError::MemoryLimitExceeded {
            size_bytes: raw.len() as u64,
            limit_bytes: max_plain_bytes as u64,
        });
    }
    Ok(raw)
}

/// Inspects an `.age` file header (binary or ASCII armor) without decrypting.
///
/// # Errors
/// Returns [`CryptoError`] on symlink/reparse rejection, non-regular file, or malformed `.age` header.
pub fn inspect_age_file(path: &Path) -> Result<AgeInspected, CryptoError> {
    const INSPECT_READ_CAP: u64 = 2 * 1024 * 1024;
    let (f, file_len) = crate::io_util::open_regular_file_no_follow(path)?;
    let read_cap = usize::try_from(file_len.min(INSPECT_READ_CAP)).unwrap_or(2 * 1024 * 1024);
    let mut head = Vec::with_capacity(read_cap);
    let mut limited = f.take(INSPECT_READ_CAP);
    limited.read_to_end(&mut head)?;

    let armored = is_armored_prefix(&head);
    let decoded = if armored {
        if file_len <= INSPECT_READ_CAP {
            decode_age_armor(&head)?
        } else {
            decode_age_armor_prefix_for_inspect(&head)?
        }
    } else {
        head
    };
    let parsed = parse_age_header_from_bytes(&decoded)?;
    if file_len <= INSPECT_READ_CAP {
        let min_payload = AGE_PAYLOAD_NONCE_BYTES + AGE_POLY1305_TAG_BYTES;
        if decoded.len().saturating_sub(parsed.payload_offset) < min_payload {
            return Err(CryptoError::InvalidFormat {
                format: "age",
                reason: String::from("truncated age STREAM payload"),
            });
        }
    }
    let mut stanza_types = Vec::with_capacity(parsed.stanzas.len());
    let mut has_scrypt = false;
    let mut scrypt_work_factor = None;
    let mut x25519_count = 0usize;
    for s in &parsed.stanzas {
        stanza_types.push(s.tag.clone());
        if s.tag == "scrypt" {
            has_scrypt = true;
            if let Some(wf) = s.args.get(1) {
                scrypt_work_factor = parse_strict_scrypt_work_factor(wf).ok();
            }
        } else if s.tag == "X25519" {
            x25519_count += 1;
        }
    }
    Ok(AgeInspected {
        armored,
        stanza_types,
        has_scrypt,
        scrypt_work_factor,
        x25519_count,
    })
}

/// Encrypts `plaintext` in `age-encryption.org/v1` format directly into `sink` via
/// [`ZeroizingBufWriter`] (enabling deterministic `ENOSPC` / rollback verification).
///
/// # Errors
/// Returns [`CryptoError`] on encryption or I/O failure.
pub fn encrypt_age_stream_to_writer<W: Write>(
    plaintext: &[u8],
    sink: W,
    target: &AgeEncryptTarget<'_>,
    armored: bool,
) -> Result<u64, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    let encrypted = encrypt_age_bytes(plaintext, target, armored)?;
    let out_len = encrypted.len() as u64;
    let mut writer = ZeroizingBufWriter::with_capacity(64 * 1024, sink);
    writer.write_all(&encrypted)?;
    writer.flush()?;
    let _ = writer.into_inner()?;
    Ok(out_len)
}

/// Atomically encrypts `input_path` to `output_path` in `age-encryption.org/v1` format.
///
/// # Errors
/// Returns [`CryptoError`] on symlink/reparse rejection, `in == out`, destination conflict,
/// cancellation, or encryption/I/O error.
pub fn encrypt_age_file_atomic(
    input_path: &Path,
    output_path: &Path,
    target: &AgeEncryptTarget<'_>,
    armored: bool,
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    encrypt_age_file_atomic_with_shred(
        input_path,
        output_path,
        target,
        armored,
        overwrite,
        false,
        cancel,
    )
}

/// Atomically encrypts `input_path` to `output_path` in `age-encryption.org/v1` format with
/// opt-in post-verification original shredding (`DEC-005`).
///
/// When `delete_source_after_verify == true`, re-reads and cryptographically verifies the committed
/// `.age` container on disk (header `HMAC-SHA256` + every `ChaCha20-Poly1305 STREAM` chunk) using
/// the transient `VirtualLock` file key BEFORE shredding `input_path`. Works for both `scrypt`
/// passphrase and external `X25519` public-key recipients. On ANY error, verification mismatch,
/// symlink, or cancellation, `0` bytes of `input_path` are touched.
///
/// # Errors
/// Returns [`CryptoError`] on symlink/reparse rejection, `in == out`, destination conflict,
/// verification failure, cancellation, or encryption/I/O error.
pub fn encrypt_age_file_atomic_with_shred(
    input_path: &Path,
    output_path: &Path,
    target: &AgeEncryptTarget<'_>,
    armored: bool,
    overwrite: bool,
    delete_source_after_verify: bool,
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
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
    validate_age_dest(input_path, output_path, overwrite)?;

    let (mut f, len_u64) = crate::io_util::open_regular_file_no_follow(input_path)?;
    let max_u64 = 256 * 1024 * 1024u64;
    if len_u64 > max_u64 {
        return Err(CryptoError::MemoryLimitExceeded {
            size_bytes: len_u64,
            limit_bytes: max_u64,
        });
    }
    let len_usize = usize::try_from(len_u64).map_err(|_| CryptoError::SizeOverflow)?;
    let mut locked_in = LockedBytes::new_zeroed(len_usize);
    {
        let got = read_full_or_eof(&mut f, locked_in.as_mut_bytes())?;
        if got != len_usize {
            return Err(CryptoError::TruncatedFile {
                expected_bytes: len_u64,
                actual_bytes: got as u64,
            });
        }
        let mut extra = [0u8; 1];
        if f.read(&mut extra)? != 0 {
            return Err(CryptoError::InputFileModified {
                expected_bytes: len_u64,
            });
        }
        drop(f);
    }

    let (encrypted, file_key) =
        encrypt_age_bytes_returning_key(locked_in.as_bytes(), target, armored)?;
    locked_in.zeroize_in_place();
    let out_len = encrypted.len() as u64;

    let mut temp = AtomicTempFile::create_for_destination(output_path)?;
    {
        let mut writer = ZeroizingBufWriter::with_capacity(64 * 1024, temp.file_mut()?);
        writer.write_all(&encrypted)?;
        writer.flush()?;
        let _ = writer.into_inner()?;
    }
    drop(encrypted);
    check_cancel(cancel)?;
    temp.commit(output_path, overwrite)?;

    if delete_source_after_verify {
        let verify_res = verify_dest_then_shred_source(input_path, output_path, cancel, || {
            verify_age_file_on_disk_with_file_key(output_path, &file_key, len_u64, cancel)
        });
        drop(file_key);
        verify_res?;
    } else {
        drop(file_key);
    }
    Ok(out_len)
}

/// Independently verifies an `.age` container on disk (header `HMAC-SHA256` + every
/// `ChaCha20-Poly1305 STREAM` chunk) without writing any plaintext to disk, returning the
/// authenticated plaintext byte length.
///
/// # Errors
/// Returns [`CryptoError`] on wrong key/passphrase, MAC failure, tamper, cancellation, or I/O error.
pub fn verify_age_file(
    path: &Path,
    creds: &AgeDecryptCredentials<'_>,
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    crate::engine::validate_path_ancestors_no_symlinks(path)?;
    let raw = read_age_file_bounded(path, 256 * 1024 * 1024)?;
    let decoded_armor: Option<Vec<u8>> = if is_armored_prefix(&raw) {
        Some(decode_age_armor(&raw)?)
    } else {
        None
    };
    let data = decoded_armor.as_deref().unwrap_or(&raw);
    let parsed = parse_age_header_from_bytes(data)?;
    // Enforce minimum 32-byte STREAM payload (16B nonce + 16B Poly1305 tag) strictly BEFORE
    // `unwrap_file_key` so header-only truncated `.age` files are never misclassified as
    // `NoMatchingKey` (`needs_key`) during credentialed vault audits (`EXT-P2-02`).
    let min_payload = AGE_PAYLOAD_NONCE_BYTES + AGE_POLY1305_TAG_BYTES;
    let payload_len = data.len().saturating_sub(parsed.payload_offset);
    if payload_len < min_payload {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: min_payload as u64,
            actual_bytes: payload_len as u64,
        });
    }
    let file_key = unwrap_file_key(&parsed.stanzas, creds)?;
    let verified_len = verify_age_bytes_with_file_key(data, &parsed, &file_key, cancel);
    drop(file_key);
    verified_len
}

fn verify_age_file_on_disk_with_file_key(
    path: &Path,
    file_key: &LockedSecret<AGE_FILE_KEY_BYTES>,
    expected_plain_len: u64,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    check_cancel(cancel)?;
    crate::engine::validate_path_ancestors_no_symlinks(path)?;
    let raw = read_age_file_bounded(path, 256 * 1024 * 1024)?;
    let decoded_armor: Option<Vec<u8>> = if is_armored_prefix(&raw) {
        Some(decode_age_armor(&raw)?)
    } else {
        None
    };
    let data = decoded_armor.as_deref().unwrap_or(&raw);
    let parsed = parse_age_header_from_bytes(data)?;
    let actual_plain_len = verify_age_bytes_with_file_key(data, &parsed, file_key, cancel)?;
    if actual_plain_len != expected_plain_len {
        return Err(CryptoError::AuthenticationFailed);
    }
    Ok(())
}

fn verify_age_bytes_with_file_key(
    data: &[u8],
    parsed: &ParsedAgeHeader,
    file_key: &LockedSecret<AGE_FILE_KEY_BYTES>,
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    verify_age_header_mac(file_key, &parsed.header_without_mac, &parsed.mac)?;

    let payload = data.get(parsed.payload_offset..).unwrap_or(&[]);
    if payload.len() < AGE_PAYLOAD_NONCE_BYTES + AGE_POLY1305_TAG_BYTES {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: (AGE_PAYLOAD_NONCE_BYTES + AGE_POLY1305_TAG_BYTES) as u64,
            actual_bytes: payload.len() as u64,
        });
    }
    let payload_nonce = payload
        .first_chunk::<AGE_PAYLOAD_NONCE_BYTES>()
        .ok_or(CryptoError::AuthenticationFailed)?;
    let stream_ct = payload.get(AGE_PAYLOAD_NONCE_BYTES..).unwrap_or(&[]);

    let stream_key = hkdf_sha256_32(payload_nonce, file_key.as_slice(), AGE_PAYLOAD_INFO);
    let cipher = ChaCha20Poly1305::new_from_slice(stream_key.as_slice())
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let mut cursor = Cursor::new(stream_ct);
    let ct_chunk_max = AGE_STREAM_CHUNK_BYTES + AGE_POLY1305_TAG_BYTES;
    let mut chunk_buf = vec![0u8; ct_chunk_max];
    // CRT-09: Verify STREAM chunks directly inside a single `VirtualLock`-backed scratch buffer.
    let mut plain_scratch = LockedBytes::new_zeroed(AGE_STREAM_CHUNK_BYTES);
    let mut counter = 0u64;
    let mut total_plain = 0u64;

    loop {
        check_cancel(cancel)?;
        let _ = crate::secure_mem::sweep_process_threads_dacl_if_dll_loaded();
        let got = read_full_or_eof(&mut cursor, &mut chunk_buf)?;
        if got < AGE_POLY1305_TAG_BYTES {
            return Err(CryptoError::AuthenticationFailed);
        }
        let pos = usize::try_from(cursor.position()).map_err(|_| CryptoError::SizeOverflow)?;
        let is_final = pos == stream_ct.len();
        if !is_final && got != ct_chunk_max {
            return Err(CryptoError::AuthenticationFailed);
        }
        if is_final && counter > 0 && got == AGE_POLY1305_TAG_BYTES {
            return Err(CryptoError::AuthenticationFailed);
        }
        let nonce = make_stream_nonce(counter, is_final);
        let plain_len = got - AGE_POLY1305_TAG_BYTES;
        let ct_slice = chunk_buf.get(..got).unwrap_or(&[]);
        let (ct_body, tag_slice) = ct_slice.split_at(plain_len);
        let scratch = plain_scratch
            .as_mut_bytes()
            .get_mut(..plain_len)
            .ok_or(CryptoError::SizeOverflow)?;
        scratch.copy_from_slice(ct_body);
        let res = cipher.decrypt_in_place_detached(
            Nonce::from_slice(&nonce),
            b"",
            scratch,
            Tag::from_slice(tag_slice),
        );
        scratch.zeroize();
        if res.is_err() {
            return Err(CryptoError::AuthenticationFailed);
        }
        total_plain = total_plain
            .checked_add(plain_len as u64)
            .ok_or(CryptoError::SizeOverflow)?;

        if is_final {
            break;
        }
        counter = counter.checked_add(1).ok_or(CryptoError::SizeOverflow)?;
    }

    Ok(total_plain)
}

/// Fail-closed atomic decryption of an `.age` file (binary or ASCII armor) to `output_path`.
///
/// # Errors
/// Returns [`CryptoError`] on wrong key/passphrase, MAC failure, tamper, destination conflict,
/// cancellation, or I/O errors.
pub fn decrypt_age_file_atomic(
    input_path: &Path,
    output_path: &Path,
    creds: &AgeDecryptCredentials<'_>,
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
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
    validate_age_dest(input_path, output_path, overwrite)?;

    let raw = read_age_file_bounded(input_path, 256 * 1024 * 1024)?;
    let mut locked = decrypt_age_bytes_locked(&raw, creds, 256 * 1024 * 1024, cancel)?;
    let out_len = locked.len() as u64;

    let mut temp = AtomicTempFile::create_for_destination(output_path)?;
    {
        let mut writer = ZeroizingBufWriter::with_capacity(64 * 1024, temp.file_mut()?);
        writer.write_all(locked.as_bytes())?;
        writer.flush()?;
        let _ = writer.into_inner()?;
    }
    locked.zeroize_in_place();
    check_cancel(cancel)?;
    temp.commit(output_path, overwrite)?;
    Ok(out_len)
}

/// Decrypts an `.age` file (binary or ASCII armor) directly into `VirtualLock`-backed RAM for
/// the Zero-Trace Secure In-Memory Viewer (`0` bytes written to disk).
///
/// # Errors
/// Returns [`CryptoError`] on authentication failure, memory cap exceeded, cancellation, or I/O error.
pub fn decrypt_age_to_memory(
    path: &Path,
    creds: &AgeDecryptCredentials<'_>,
    max_ram_bytes: usize,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptedMemory, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    crate::engine::validate_path_ancestors_no_symlinks(path)?;
    let raw = read_age_file_bounded(path, max_ram_bytes)?;
    let locked = decrypt_age_bytes_locked(&raw, creds, max_ram_bytes, cancel)?;
    Ok(DecryptedMemory::from_locked_parts(
        locked,
        ContainerKind::Age,
        true,
        None,
        path,
    ))
}

/// Decrypts an in-memory `.age` (binary or ASCII armor) byte slice directly into
/// `VirtualLock`-backed [`DecryptedMemory`] (`0` disk bytes).
///
/// # Errors
/// Returns [`CryptoError`] on authentication failure, memory cap exceeded, cancellation, or format error.
pub fn decrypt_age_bytes_to_memory(
    raw: &[u8],
    name_hint: &str,
    creds: &AgeDecryptCredentials<'_>,
    max_ram_bytes: usize,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptedMemory, CryptoError> {
    let locked = decrypt_age_bytes_locked(raw, creds, max_ram_bytes, cancel)?;
    Ok(DecryptedMemory::from_locked_parts(
        locked,
        ContainerKind::Age,
        true,
        None,
        Path::new(name_hint),
    ))
}

/// Decrypts an in-memory `.age` byte slice using either an `AGE-SECRET-KEY-1...` identity or a
/// passphrase, strictly into `VirtualLock`-backed [`DecryptedMemory`].
///
/// # Errors
/// Returns [`CryptoError`] on invalid identity, authentication failure, work-factor cap, or format error.
pub fn decrypt_age_auto_bytes_to_memory(
    raw: &[u8],
    name_hint: &str,
    secret_utf8: &[u8],
    max_ram_bytes: usize,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptedMemory, CryptoError> {
    if let Ok(s) = core::str::from_utf8(secret_utf8) {
        if s.trim().starts_with("AGE-SECRET-KEY-1") {
            let id = AgeX25519Identity::parse(s)?;
            let ids = [&id];
            let creds = AgeDecryptCredentials::identities(&ids);
            return decrypt_age_bytes_to_memory(raw, name_hint, &creds, max_ram_bytes, cancel);
        }
    }
    let creds = AgeDecryptCredentials::passphrase(secret_utf8);
    decrypt_age_bytes_to_memory(raw, name_hint, &creds, max_ram_bytes, cancel)
}

fn validate_age_dest(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kb06_02_bech32_identity_roundtrip_and_rejects_mixed_case_or_bad_checksum() {
        let id = AgeX25519Identity::generate().expect("generate x25519 identity");
        let encoded = id.to_bech32_zeroizing();
        assert!(encoded.starts_with("AGE-SECRET-KEY-1"));
        let parsed = AgeX25519Identity::parse(&encoded).expect("parse generated identity");
        assert_eq!(parsed.to_recipient(), id.to_recipient());

        // Mixed-case Bech32 must be rejected (flip guaranteed uppercase HRP prefix).
        let mixed = encoded.as_str().replacen("AGE", "age", 1);
        assert!(AgeX25519Identity::parse(&mixed).is_err());

        // Corrupt checksum character must be rejected.
        let mut corrupt = encoded.as_str().to_owned();
        let last = corrupt.pop().expect("non-empty");
        corrupt.push(if last == 'Q' { 'P' } else { 'Q' });
        assert!(AgeX25519Identity::parse(&corrupt).is_err());
    }

    #[test]
    fn kb06_06_read_age_file_bounded_rejects_oversized_and_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sub = dir.path().join("subdir");
        fs::create_dir(&sub).expect("mkdir");
        assert!(matches!(
            read_age_file_bounded(&sub, 1024),
            Err(CryptoError::NotARegularFile)
        ));

        let max_bin = usize::try_from(max_age_raw_bytes_for_plain_limit(1024, false))
            .expect("binary cap fits usize");
        let big = dir.path().join("oversized.age");
        fs::write(&big, vec![b'A'; max_bin + 1]).expect("write oversized binary");
        assert!(matches!(
            read_age_file_bounded(&big, 1024),
            Err(CryptoError::MemoryLimitExceeded {
                limit_bytes: 1024,
                ..
            })
        ));
        let exact = dir.path().join("exact.age");
        fs::write(&exact, vec![b'A'; max_bin]).expect("write exact binary");
        let ok = read_age_file_bounded(&exact, 1024).expect("exact binary limit passes");
        assert_eq!(ok.len(), max_bin);

        let max_armor = usize::try_from(max_age_raw_bytes_for_plain_limit(1024, true))
            .expect("armor cap fits usize");
        let mut armor_over = Vec::with_capacity(max_armor + 1);
        armor_over.extend_from_slice(AGE_ARMOR_BEGIN.as_bytes());
        armor_over.resize(max_armor + 1, b'A');
        let big_armor = dir.path().join("oversized_armor.age");
        fs::write(&big_armor, &armor_over).expect("write oversized armor");
        assert!(matches!(
            read_age_file_bounded(&big_armor, 1024),
            Err(CryptoError::MemoryLimitExceeded {
                limit_bytes: 1024,
                ..
            })
        ));
    }

    #[test]
    fn kb06_r3_03_read_age_file_bounded_detects_armor_with_leading_whitespace_over_128b() {
        let dir = tempfile::tempdir().expect("tempdir");
        let id = AgeX25519Identity::generate().expect("generate identity");
        let recip = id.to_recipient();
        // Payload large enough that armored size (~5.5 MiB) exceeds binary cap (~5.0 MiB)
        // for the same plain limit, proving armor detection succeeded beyond 128 B whitespace.
        let payload = vec![0x5Au8; 4 * 1024 * 1024];
        let armored = encrypt_age_bytes(&payload, &AgeEncryptTarget::X25519(&[recip]), true)
            .expect("encrypt armored");

        // Prepend 512 bytes of valid leading whitespace (> old 128 B probe, <= MAX_ARMOR_WHITESPACE).
        let mut padded = vec![b' '; 512];
        padded.extend_from_slice(&armored);
        let p512 = dir.path().join("leading_ws_512.age");
        fs::write(&p512, &padded).expect("write padded armor 512");

        let max_bin = max_age_raw_bytes_for_plain_limit(payload.len(), false);
        assert!(
            (padded.len() as u64) > max_bin,
            "test fixture must exceed binary cap so misclassification would fail"
        );
        let raw = read_age_file_bounded(&p512, payload.len()).expect(
            "armored file with 512B leading whitespace must not be misclassified as binary",
        );
        assert_eq!(raw.len(), padded.len());

        // Also test exact boundary MAX_ARMOR_WHITESPACE (1024 bytes).
        let mut padded_max = vec![b'\n'; MAX_ARMOR_WHITESPACE];
        padded_max.extend_from_slice(&armored);
        let p1024 = dir.path().join("leading_ws_1024.age");
        fs::write(&p1024, &padded_max).expect("write padded armor 1024");
        let raw_max = read_age_file_bounded(&p1024, payload.len())
            .expect("armored file with 1024B leading whitespace must pass bounded probe");
        assert_eq!(raw_max.len(), padded_max.len());
    }

    #[test]
    fn ext26_oversized_single_stanza_body_rejected_at_max_header_bytes() {
        // Craft a single stanza whose body exceeds MAX_HEADER_BYTES (1 MiB) before the MAC line.
        let mut raw = Vec::with_capacity(MAX_HEADER_BYTES + 8192);
        raw.extend_from_slice(
            b"age-encryption.org/v1\n-> X25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
        );
        let full_line = b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n";
        while raw.len() <= MAX_HEADER_BYTES + 4096 {
            raw.extend_from_slice(full_line);
        }
        raw.extend_from_slice(b"AA\n--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n");

        let Err(err) = parse_age_header_from_bytes(&raw) else {
            panic!("single stanza body exceeding MAX_HEADER_BYTES must be rejected (EXT-26)");
        };
        assert!(
            matches!(err, CryptoError::InvalidFormat { format: "age", .. }),
            "expected InvalidFormat(age), got {err:?}"
        );
    }

    #[test]
    fn kb_12_06_inspect_age_rejects_header_only_truncated_payload_and_allows_empty_plaintext() {
        let dir = tempfile::tempdir().expect("tempdir");
        let id = AgeX25519Identity::generate().expect("generate id");
        let recip = id.to_recipient();

        // 1. Valid 0-byte plaintext `.age` has exact 32-byte payload (16B nonce + 16B tag) -> OK.
        let valid_empty = encrypt_age_bytes(b"", &AgeEncryptTarget::X25519(&[recip]), false)
            .expect("encrypt empty age");
        let valid_path = dir.path().join("valid_empty.age");
        fs::write(&valid_path, &valid_empty).expect("write valid empty");
        assert!(
            inspect_age_file(&valid_path).is_ok(),
            "valid 0-byte plaintext .age must pass inspect_age_file"
        );

        // 2. Truncated header-only `.age` (strip the 32-byte payload) -> InvalidFormat + corrupted_count.
        let parsed = parse_age_header_from_bytes(&valid_empty).expect("parse header");
        let header_only_path = dir.path().join("header_only.age");
        fs::write(&header_only_path, &valid_empty[..parsed.payload_offset])
            .expect("write header-only age");
        assert!(
            matches!(
                inspect_age_file(&header_only_path),
                Err(CryptoError::InvalidFormat { format: "age", .. })
            ),
            "header-only truncated .age must fail inspect_age_file"
        );

        let no_creds = crate::vault_ops::VaultAuditCredentials {
            passwords: &[],
            pq_vault: None,
            age_identities: &[],
            verify_inner_archives: false,
            skip_symlinks: false,
            allow_weak_zipcrypto: false,
            max_ram_bytes: 1024 * 1024,
        };
        let summary =
            crate::vault_ops::audit_vault_path(&header_only_path, &no_creds, None).expect("audit");
        assert_eq!(summary.corrupted_count, 1);
        assert_eq!(summary.needs_key_count, 0);
    }

    #[test]
    fn ext_p2_02_credentialed_audit_classifies_header_only_truncated_age_as_corrupted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let id = AgeX25519Identity::generate().expect("generate id");
        let recip = id.to_recipient();
        let pw = b"ExtP202VaultPass#2026";

        // 1. Truncated header-only X25519 `.age` (0 bytes & 31 bytes payload) audited with
        //    password credentials MUST report corrupted_count=1, needs_key_count=0, has_failures=true.
        let valid_x25519 = encrypt_age_bytes(
            b"secret",
            &AgeEncryptTarget::X25519(std::slice::from_ref(&recip)),
            false,
        )
        .expect("encrypt x25519");
        let parsed_x = parse_age_header_from_bytes(&valid_x25519).expect("parse x25519 header");
        for (tag, extra) in [("0b", 0usize), ("31b", 31usize)] {
            let trunc_path = dir.path().join(format!("trunc_x25519_{tag}.age"));
            fs::write(
                &trunc_path,
                &valid_x25519[..parsed_x.payload_offset + extra],
            )
            .expect("write trunc x25519");
            assert!(
                matches!(
                    verify_age_file(&trunc_path, &AgeDecryptCredentials::passphrase(pw), None),
                    Err(CryptoError::TruncatedFile { .. })
                ),
                "verify_age_file must return TruncatedFile before unwrap_file_key ({tag})"
            );
            let pw_locked = vec![LockedBytes::from_slice(pw)];
            let pw_creds = crate::vault_ops::VaultAuditCredentials {
                passwords: &pw_locked,
                pq_vault: None,
                age_identities: &[],
                verify_inner_archives: false,
                skip_symlinks: false,
                allow_weak_zipcrypto: false,
                max_ram_bytes: 1024 * 1024,
            };
            let summary = crate::vault_ops::audit_vault_path(&trunc_path, &pw_creds, None)
                .expect("audit trunc x25519 with pw");
            assert_eq!(summary.corrupted_count, 1, "x25519 {tag} corrupted_count");
            assert_eq!(summary.needs_key_count, 0, "x25519 {tag} needs_key_count");
            assert!(summary.has_failures(), "x25519 {tag} has_failures");
        }

        // 2. Truncated header-only scrypt `.age` (0 bytes & 31 bytes payload) audited with
        //    X25519 identity credentials MUST report corrupted_count=1, needs_key_count=0, has_failures=true.
        let valid_scrypt = encrypt_age_bytes(
            b"secret",
            &AgeEncryptTarget::Passphrase {
                passphrase: pw,
                work_factor: MIN_AGE_SCRYPT_WORK_FACTOR,
            },
            false,
        )
        .expect("encrypt scrypt");
        let parsed_s = parse_age_header_from_bytes(&valid_scrypt).expect("parse scrypt header");
        for (tag, extra) in [("0b", 0usize), ("31b", 31usize)] {
            let trunc_path = dir.path().join(format!("trunc_scrypt_{tag}.age"));
            fs::write(
                &trunc_path,
                &valid_scrypt[..parsed_s.payload_offset + extra],
            )
            .expect("write trunc scrypt");
            let id_refs = [&id];
            assert!(
                matches!(
                    verify_age_file(
                        &trunc_path,
                        &AgeDecryptCredentials::identities(&id_refs),
                        None
                    ),
                    Err(CryptoError::TruncatedFile { .. })
                ),
                "verify_age_file must return TruncatedFile before unwrap_file_key ({tag})"
            );
            let id_creds = crate::vault_ops::VaultAuditCredentials {
                passwords: &[],
                pq_vault: None,
                age_identities: std::slice::from_ref(&id),
                verify_inner_archives: false,
                skip_symlinks: false,
                allow_weak_zipcrypto: false,
                max_ram_bytes: 1024 * 1024,
            };
            let summary = crate::vault_ops::audit_vault_path(&trunc_path, &id_creds, None)
                .expect("audit trunc scrypt with id");
            assert_eq!(summary.corrupted_count, 1, "scrypt {tag} corrupted_count");
            assert_eq!(summary.needs_key_count, 0, "scrypt {tag} needs_key_count");
            assert!(summary.has_failures(), "scrypt {tag} has_failures");
        }

        // 3. Control: valid 0-byte plaintext X25519 `.age` (exact 32B payload) audited with only
        //    password creds still reports needs_key_count=1, corrupted_count=0, has_failures=false.
        let valid_empty = encrypt_age_bytes(b"", &AgeEncryptTarget::X25519(&[recip]), false)
            .expect("encrypt empty x25519");
        let valid_empty_path = dir.path().join("valid_empty_x25519.age");
        fs::write(&valid_empty_path, &valid_empty).expect("write valid empty");
        let pw_locked = vec![LockedBytes::from_slice(pw)];
        let pw_creds = crate::vault_ops::VaultAuditCredentials {
            passwords: &pw_locked,
            pq_vault: None,
            age_identities: &[],
            verify_inner_archives: false,
            skip_symlinks: false,
            allow_weak_zipcrypto: false,
            max_ram_bytes: 1024 * 1024,
        };
        let summary_ok = crate::vault_ops::audit_vault_path(&valid_empty_path, &pw_creds, None)
            .expect("audit valid empty x25519 with pw");
        assert_eq!(summary_ok.corrupted_count, 0);
        assert_eq!(summary_ok.needs_key_count, 1);
        assert!(!summary_ok.has_failures());
    }
}
