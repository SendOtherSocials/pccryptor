use zeroize::{Zeroize, Zeroizing};

use crate::error::CryptoError;
use crate::secure_mem::{os_csprng_fill, LockedBytes};

/// Minimum allowed generated password length (`BLK-07C`).
pub const PASSWORD_GEN_MIN_LEN: usize = 12;

/// Maximum allowed generated password length (`BLK-07C`).
pub const PASSWORD_GEN_MAX_LEN: usize = 64;

/// Default generated password length (`BLK-07C`).
pub const PASSWORD_GEN_DEFAULT_LEN: usize = 24;

const UPPER_FULL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const UPPER_NO_AMBIG: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";

const LOWER_FULL: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const LOWER_NO_AMBIG: &[u8] = b"abcdefghijkmnpqrstuvwxyz";

const DIGITS_FULL: &[u8] = b"0123456789";
const DIGITS_NO_AMBIG: &[u8] = b"23456789";

const SYMBOLS_FULL: &[u8] = b"!@#$%^&*()-_=+[]{};:,.?";
const SYMBOLS_NO_AMBIG: &[u8] = b"!@#$%^&*()-_=+[]{};:,.?";

const PRONOUNCE_CONSONANTS: &[u8] = b"bcdfghjkmnpqrstvwxz";
const PRONOUNCE_VOWELS: &[u8] = b"aeiouy";
const PRONOUNCE_VOWELS_NO_AMBIG: &[u8] = b"aeuy";

/// Password generation algorithm mode (`BLK-07C`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PasswordStyle {
    #[default]
    Random,
    Pronounceable,
}

/// Bitmask of enabled character classes and ambiguity filter for [`PasswordGenOptions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordCharset(u8);

impl PasswordCharset {
    pub const UPPERCASE: u8 = 1 << 0;
    pub const LOWERCASE: u8 = 1 << 1;
    pub const DIGITS: u8 = 1 << 2;
    pub const SYMBOLS: u8 = 1 << 3;
    pub const EXCLUDE_AMBIGUOUS: u8 = 1 << 4;

    /// Standard full charset (`A-Z`, `a-z`, `0-9`, symbols).
    #[must_use]
    pub const fn all() -> Self {
        Self(Self::UPPERCASE | Self::LOWERCASE | Self::DIGITS | Self::SYMBOLS)
    }

    /// Empty charset mask.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Returns `true` if `flag` is enabled.
    #[must_use]
    pub const fn has(self, flag: u8) -> bool {
        (self.0 & flag) != 0
    }

    /// Sets or clears `flag` and returns the updated charset.
    #[must_use]
    pub const fn with(self, flag: u8, enabled: bool) -> Self {
        if enabled {
            Self(self.0 | flag)
        } else {
            Self(self.0 & !flag)
        }
    }

    /// Toggles `flag` in place.
    pub const fn toggle(&mut self, flag: u8) {
        self.0 ^= flag;
    }

    /// Returns `true` if at least one of `UPPERCASE`/`LOWERCASE`/`DIGITS`/`SYMBOLS` is active.
    #[must_use]
    pub const fn has_any_class(self) -> bool {
        (self.0 & (Self::UPPERCASE | Self::LOWERCASE | Self::DIGITS | Self::SYMBOLS)) != 0
    }
}

impl Default for PasswordCharset {
    fn default() -> Self {
        Self::all()
    }
}

/// Configuration for the built-in offline OS CSPRNG password generator (`Ctrl+G`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordGenOptions {
    pub length: usize,
    pub style: PasswordStyle,
    pub charset: PasswordCharset,
}

impl Default for PasswordGenOptions {
    fn default() -> Self {
        Self {
            length: PASSWORD_GEN_DEFAULT_LEN,
            style: PasswordStyle::Random,
            charset: PasswordCharset::all(),
        }
    }
}

impl PasswordGenOptions {
    /// Returns `length` clamped into `[PASSWORD_GEN_MIN_LEN, PASSWORD_GEN_MAX_LEN]`.
    #[must_use]
    pub const fn clamped_length(self) -> usize {
        if self.length < PASSWORD_GEN_MIN_LEN {
            PASSWORD_GEN_MIN_LEN
        } else if self.length > PASSWORD_GEN_MAX_LEN {
            PASSWORD_GEN_MAX_LEN
        } else {
            self.length
        }
    }
}

/// Generated password stored in `VirtualLock` + `ZeroizeOnDrop` memory (`LockedBytes`).
pub struct GeneratedPassword {
    bytes: LockedBytes,
    entropy_bits: u32,
}

impl GeneratedPassword {
    /// Returns the generated ASCII password slice (never copied unless caller asks).
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(self.bytes.as_bytes()).unwrap_or("")
    }

    /// Returns the raw UTF-8/ASCII bytes of the password.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_bytes()
    }

    /// Returns a conservative lower-bound entropy estimate in bits.
    #[must_use]
    pub const fn entropy_bits(&self) -> u32 {
        self.entropy_bits
    }

    /// Returns whether the backing memory page is pinned via Win32 `VirtualLock`.
    #[must_use]
    pub const fn is_virtual_locked(&self) -> bool {
        self.bytes.is_locked()
    }

    /// Deterministically zeroes and releases the locked password buffer.
    pub fn wipe(&mut self) {
        self.bytes.zeroize_in_place();
        self.entropy_bits = 0;
    }
}

/// Generates a cryptographically strong password strictly using the OS CSPRNG (`getrandom`).
///
/// Uses unbiased rejection sampling and Fisher-Yates shuffling; guarantees at least one character
/// from each selected character class in standard mode. All intermediate buffers are zeroized.
///
/// # Errors
/// Returns [`CryptoError::InvalidKdfParameters`] if length is out of `12..=64` or no character
/// class is enabled, or [`CryptoError::RngFailure`] if the OS CSPRNG fails.
pub fn generate_password(opts: &PasswordGenOptions) -> Result<GeneratedPassword, CryptoError> {
    if opts.length < PASSWORD_GEN_MIN_LEN || opts.length > PASSWORD_GEN_MAX_LEN {
        return Err(CryptoError::InvalidKdfParameters(
            "password length must be between 12 and 64 characters",
        ));
    }
    if !opts.charset.has_any_class() {
        return Err(CryptoError::InvalidKdfParameters(
            "at least one character set must be enabled",
        ));
    }

    if opts.style == PasswordStyle::Pronounceable {
        return generate_pronounceable(opts);
    }

    let no_ambig = opts.charset.has(PasswordCharset::EXCLUDE_AMBIGUOUS);
    let mut classes: Vec<&'static [u8]> = Vec::with_capacity(4);
    if opts.charset.has(PasswordCharset::UPPERCASE) {
        classes.push(if no_ambig { UPPER_NO_AMBIG } else { UPPER_FULL });
    }
    if opts.charset.has(PasswordCharset::LOWERCASE) {
        classes.push(if no_ambig { LOWER_NO_AMBIG } else { LOWER_FULL });
    }
    if opts.charset.has(PasswordCharset::DIGITS) {
        classes.push(if no_ambig {
            DIGITS_NO_AMBIG
        } else {
            DIGITS_FULL
        });
    }
    if opts.charset.has(PasswordCharset::SYMBOLS) {
        classes.push(if no_ambig {
            SYMBOLS_NO_AMBIG
        } else {
            SYMBOLS_FULL
        });
    }

    if classes.is_empty() {
        return Err(CryptoError::InvalidKdfParameters(
            "at least one character set must be enabled",
        ));
    }

    let mut pool: Vec<u8> = Vec::with_capacity(96);
    for cls in &classes {
        pool.extend_from_slice(cls);
    }

    let mut raw = Zeroizing::new(Vec::with_capacity(opts.length));
    // CRT-25: Pure uniform rejection sampling over `pool^L` conditioned on containing at least
    // one character from each enabled class (eliminates ~81x small-class bias of pre-pick+shuffle).
    loop {
        raw.zeroize();
        raw.clear();
        for _ in 0..opts.length {
            let ch = pick_uniform_byte(&pool)?;
            raw.push(ch);
        }
        let all_classes_hit = classes
            .iter()
            .all(|cls| raw.iter().any(|b| cls.contains(b)));
        if all_classes_hit {
            break;
        }
    }

    // Conservative min-entropy H_inf lower bound: subtract 1 bit when conditioning on multiple
    // classes (P(valid) >= 0.45 for L >= 12 and <= 4 classes, so -log2(P) < 1.15; subtract 2
    // bits for >= 3 classes at short lengths for a strict conservative lower bound).
    let class_penalty = match classes.len() {
        0 | 1 => 0u32,
        2 => 1u32,
        _ => 2u32,
    };
    let entropy_bits = estimate_entropy_bits(pool.len(), opts.length).saturating_sub(class_penalty);
    let bytes = LockedBytes::from_slice(&raw);
    raw.zeroize();
    Ok(GeneratedPassword {
        bytes,
        entropy_bits,
    })
}

fn generate_pronounceable(opts: &PasswordGenOptions) -> Result<GeneratedPassword, CryptoError> {
    if !opts.charset.has_any_class() {
        return Err(CryptoError::InvalidKdfParameters(
            "at least one character set must be enabled",
        ));
    }
    let want_upper = opts.charset.has(PasswordCharset::UPPERCASE);
    let want_lower = opts.charset.has(PasswordCharset::LOWERCASE);
    if !want_upper && !want_lower {
        return Err(CryptoError::InvalidKdfParameters(
            "pronounceable mode requires uppercase or lowercase letters",
        ));
    }
    let want_digits = opts.charset.has(PasswordCharset::DIGITS);
    let want_symbols = opts.charset.has(PasswordCharset::SYMBOLS);
    let no_ambig = opts.charset.has(PasswordCharset::EXCLUDE_AMBIGUOUS);
    let vowels = if no_ambig {
        PRONOUNCE_VOWELS_NO_AMBIG
    } else {
        PRONOUNCE_VOWELS
    };
    let digits = if no_ambig {
        DIGITS_NO_AMBIG
    } else {
        DIGITS_FULL
    };

    let mut raw = Zeroizing::new(Vec::with_capacity(opts.length));
    let mut syllables = 0usize;
    let mut entropy_num = 0u64;
    let mut last_char_entropy = 0u64;

    while raw.len() < opts.length {
        let remaining = opts.length.saturating_sub(raw.len());
        if syllables > 0 {
            let emit_digit = want_digits && remaining >= 2 && syllables % 2 == 1;
            let emit_symbol =
                want_symbols && remaining >= 3 && (!want_digits || syllables.is_multiple_of(2));
            if emit_digit {
                raw.push(pick_uniform_byte(digits)?);
                let d_ent = log2_scaled_100(digits.len());
                entropy_num = entropy_num.saturating_add(d_ent);
                last_char_entropy = d_ent;
            } else if emit_symbol {
                raw.push(b'-');
                last_char_entropy = 0;
            }
        }

        let rem_after = opts.length.saturating_sub(raw.len());
        if rem_after == 0 {
            break;
        }
        let mut cons = pick_uniform_byte(PRONOUNCE_CONSONANTS)?;
        let mut c_ent = log2_scaled_100(PRONOUNCE_CONSONANTS.len());
        if want_upper && want_lower {
            c_ent = c_ent.saturating_add(100);
            if csprng_uniform(2)? == 1 {
                cons = cons.to_ascii_uppercase();
            }
        } else if want_upper {
            cons = cons.to_ascii_uppercase();
        }
        entropy_num = entropy_num.saturating_add(c_ent);
        last_char_entropy = c_ent;
        raw.push(cons);

        if raw.len() < opts.length {
            let mut vow = pick_uniform_byte(vowels)?;
            let v_ent = log2_scaled_100(vowels.len());
            entropy_num = entropy_num.saturating_add(v_ent);
            last_char_entropy = v_ent;
            if want_upper && !want_lower {
                vow = vow.to_ascii_uppercase();
            }
            raw.push(vow);
        }
        syllables = syllables.saturating_add(1);
    }

    if want_digits && !raw.iter().any(u8::is_ascii_digit) {
        if let Some(last) = raw.last_mut() {
            *last = pick_uniform_byte(digits)?;
            entropy_num = entropy_num
                .saturating_sub(last_char_entropy)
                .saturating_add(log2_scaled_100(digits.len()));
        }
    }

    let entropy_bits = u32::try_from(entropy_num / 100).unwrap_or(u32::MAX);
    let bytes = LockedBytes::from_slice(&raw);
    raw.zeroize();
    Ok(GeneratedPassword {
        bytes,
        entropy_bits,
    })
}

fn pick_uniform_byte(pool: &[u8]) -> Result<u8, CryptoError> {
    let idx = csprng_uniform(pool.len())?;
    pool.get(idx)
        .copied()
        .ok_or_else(|| CryptoError::RngFailure(String::from("CSPRNG index out of bounds")))
}

/// Unbiased rejection sampling in `0..bound` strictly from OS CSPRNG (`os_csprng_fill`).
fn csprng_uniform(bound: usize) -> Result<usize, CryptoError> {
    let bound_u32 = u32::try_from(bound)
        .map_err(|_| CryptoError::RngFailure(String::from("CSPRNG bound overflow")))?;
    if bound_u32 == 0 {
        return Err(CryptoError::RngFailure(String::from("empty CSPRNG bound")));
    }
    if bound_u32 == 1 {
        return Ok(0);
    }
    let zone = u32::MAX - (u32::MAX % bound_u32);
    let mut buf = [0u8; 4];
    loop {
        os_csprng_fill(&mut buf)?;
        let val = u32::from_le_bytes(buf);
        buf.zeroize();
        if val < zone {
            return usize::try_from(val % bound_u32)
                .map_err(|_| CryptoError::RngFailure(String::from("CSPRNG cast failure")));
        }
    }
}

/// Conservative `floor(length * log2(pool_size))` without floating-point casts.
fn estimate_entropy_bits(pool_size: usize, length: usize) -> u32 {
    let per_char_100 = log2_scaled_100(pool_size);
    let total = per_char_100.saturating_mul(u64::try_from(length).unwrap_or(0)) / 100;
    u32::try_from(total).unwrap_or(u32::MAX)
}

/// Approximate `floor(100 * log2(n))` using integer arithmetic (conservative lower bound).
const fn log2_scaled_100(n: usize) -> u64 {
    if n <= 1 {
        return 0;
    }
    let bits = usize::BITS - 1 - n.leading_zeros();
    let base = 1usize << bits;
    let rem = n - base;
    let frac = (rem as u64).saturating_mul(100) / (base as u64);
    (bits as u64).saturating_mul(100).saturating_add(frac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_standard_passwords_with_required_classes_and_no_ambiguous() {
        let opts = PasswordGenOptions {
            length: 32,
            style: PasswordStyle::Random,
            charset: PasswordCharset::all().with(PasswordCharset::EXCLUDE_AMBIGUOUS, true),
        };
        let p1 = generate_password(&opts).expect("gen 1");
        let p2 = generate_password(&opts).expect("gen 2");
        assert_eq!(p1.as_str().len(), 32);
        assert_eq!(p2.as_str().len(), 32);
        assert_ne!(p1.as_bytes(), p2.as_bytes());
        assert!(p1.entropy_bits() >= 180);

        for forbidden in ['0', 'O', 'o', '1', 'l', 'I', '|'] {
            assert!(
                !p1.as_str().contains(forbidden),
                "ambiguous char '{forbidden}' leaked"
            );
        }
        assert!(p1.as_str().bytes().any(|b| b.is_ascii_uppercase()));
        assert!(p1.as_str().bytes().any(|b| b.is_ascii_lowercase()));
        assert!(p1.as_str().bytes().any(|b| b.is_ascii_digit()));
        assert!(p1.as_str().bytes().any(|b| SYMBOLS_NO_AMBIG.contains(&b)));
    }

    #[test]
    fn generates_pronounceable_and_enforces_length_and_charset_bounds() {
        let p_opts = PasswordGenOptions {
            length: 20,
            style: PasswordStyle::Pronounceable,
            charset: PasswordCharset::all(),
        };
        let pron = generate_password(&p_opts).expect("pronounceable");
        assert_eq!(pron.as_str().len(), 20);
        assert!(pron.entropy_bits() >= 45);
        assert!(pron.as_str().bytes().any(|b| b.is_ascii_digit()));

        let too_short = PasswordGenOptions {
            length: 11,
            ..PasswordGenOptions::default()
        };
        assert!(generate_password(&too_short).is_err());

        let too_long = PasswordGenOptions {
            length: 65,
            ..PasswordGenOptions::default()
        };
        assert!(generate_password(&too_long).is_err());

        let no_classes = PasswordGenOptions {
            length: 16,
            style: PasswordStyle::Random,
            charset: PasswordCharset::empty(),
        };
        assert!(generate_password(&no_classes).is_err());

        // Pronounceable mode MUST also reject empty charset and exclude-ambiguous-only (`KB-07-06`).
        let pron_empty = PasswordGenOptions {
            length: 16,
            style: PasswordStyle::Pronounceable,
            charset: PasswordCharset::empty(),
        };
        assert!(generate_password(&pron_empty).is_err());

        let pron_ambig_only = PasswordGenOptions {
            length: 16,
            style: PasswordStyle::Pronounceable,
            charset: PasswordCharset::empty().with(PasswordCharset::EXCLUDE_AMBIGUOUS, true),
        };
        assert!(generate_password(&pron_ambig_only).is_err());
    }

    #[test]
    fn blk10_ext14_pronounceable_respects_no_ambig_interleaves_digits_and_rejects_no_letters() {
        // 1. EXCLUDE_AMBIGUOUS must never emit '0', 'O', 'o', '1', 'l', 'I', 'i' in pronounceable
        //    mode — both in mixed-case and UPPERCASE-only configurations.
        for charset in [
            PasswordCharset::all().with(PasswordCharset::EXCLUDE_AMBIGUOUS, true),
            PasswordCharset::empty()
                .with(PasswordCharset::UPPERCASE, true)
                .with(PasswordCharset::DIGITS, true)
                .with(PasswordCharset::EXCLUDE_AMBIGUOUS, true),
            PasswordCharset::empty()
                .with(PasswordCharset::LOWERCASE, true)
                .with(PasswordCharset::EXCLUDE_AMBIGUOUS, true),
        ] {
            let opts = PasswordGenOptions {
                length: PASSWORD_GEN_MAX_LEN,
                style: PasswordStyle::Pronounceable,
                charset,
            };
            for _ in 0..32 {
                let pw = generate_password(&opts).expect("pronounceable no_ambig");
                assert_eq!(pw.as_str().len(), PASSWORD_GEN_MAX_LEN);
                for forbidden in ['0', 'O', 'o', '1', 'l', 'I', 'i', '|'] {
                    assert!(
                        !pw.as_str().contains(forbidden),
                        "pronounceable leaked forbidden ambiguous char '{forbidden}' in '{}'",
                        pw.as_str()
                    );
                }
            }
        }

        // 2. Interleaving digits + symbols under PasswordCharset::all() at min (12) and default (24)
        //    lengths must place digits naturally in the body (not starved to a single trailing overwrite)
        //    AND include '-' symbols.
        for len in [PASSWORD_GEN_MIN_LEN, PASSWORD_GEN_DEFAULT_LEN] {
            let opts = PasswordGenOptions {
                length: len,
                style: PasswordStyle::Pronounceable,
                charset: PasswordCharset::all(),
            };
            let pw = generate_password(&opts).expect("pronounceable all");
            assert_eq!(pw.as_str().len(), len);
            let digit_count = pw.as_str().bytes().filter(u8::is_ascii_digit).count();
            let sym_count = pw.as_str().bytes().filter(|&b| b == b'-').count();
            assert!(
                digit_count >= 2,
                "expected >= 2 interleaved digits for len={len}, got {digit_count} in '{}'",
                pw.as_str()
            );
            assert!(
                sym_count >= 1,
                "expected >= 1 interleaved '-' symbol for len={len}, got {sym_count} in '{}'",
                pw.as_str()
            );
            assert!(
                !pw.as_str().ends_with(|c: char| c.is_ascii_digit())
                    || pw
                        .as_str()
                        .bytes()
                        .take(len - 1)
                        .any(|b| b.is_ascii_digit()),
                "digits must appear before the final position in '{}'",
                pw.as_str()
            );
        }

        // 3. Disabling both UPPERCASE and LOWERCASE in Pronounceable mode MUST fail closed.
        let digits_and_symbols_only = PasswordGenOptions {
            length: 16,
            style: PasswordStyle::Pronounceable,
            charset: PasswordCharset::empty()
                .with(PasswordCharset::DIGITS, true)
                .with(PasswordCharset::SYMBOLS, true),
        };
        assert!(
            generate_password(&digits_and_symbols_only).is_err(),
            "pronounceable mode must reject charset with neither UPPERCASE nor LOWERCASE"
        );
    }
}
