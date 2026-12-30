use zeroize::{Zeroize, Zeroizing};

use crate::secure_mem::LockedBox;

/// Rate in bytes for cSHAKE256 / SHAKE256 (1088 bits = 136 bytes).
const RATE: usize = 136;

/// Page-isolated cSHAKE256 sponge state stored inside [`LockedBox`] so the 200-byte Keccak state
/// is never copied on the stack across moves and is deterministically zeroized before
/// `VirtualUnlock` + `VirtualFree` on drop.
#[derive(Zeroize)]
struct CShakeState {
    lanes: [u64; 25],
    pos: usize,
    is_cshake: bool,
}

impl CShakeState {
    const fn zeroed() -> Self {
        Self {
            lanes: [0u64; 25],
            pos: 0,
            is_cshake: false,
        }
    }
}

/// NIST SP 800-185 cSHAKE256 sponge backed by page-isolated `VirtualLock` memory (`LockedBox`)
/// with consuming finalization (preventing post-finalize misuse without any 200-byte stack moves).
pub struct CShake256 {
    state: LockedBox<CShakeState>,
}

impl CShake256 {
    /// Initializes a cSHAKE256 instance with function name `N` and customization string `S`.
    /// When both `N` and `S` are empty, behaves identically to SHAKE256 per NIST SP 800-185 §3.3.
    #[must_use]
    pub fn new(function_name: &[u8], customization: &[u8]) -> Self {
        let _scrub = CShakeStackScrubGuard;
        let is_cshake = !function_name.is_empty() || !customization.is_empty();
        // SAFETY: `CShakeState` consists solely of `[u64; 25]`, `usize`, and `bool` (all-zero
        // bytes represent valid zeroes / `false`) and has alignment 8 <= 4096.
        let mut state = unsafe { LockedBox::new_zeroed_unchecked(CShakeState::zeroed) };
        state.as_mut().is_cshake = is_cshake;
        let mut sponge = Self { state };
        if is_cshake {
            let (rate_enc, rate_len) = left_encode(RATE as u128);
            if let Some(slice) = rate_enc.get(..rate_len) {
                sponge.absorb(slice);
            }
            sponge.absorb_encoded_string(function_name);
            sponge.absorb_encoded_string(customization);
            sponge.pad_bytepad_block();
        }
        sponge
    }

    /// Reports whether the internal 200-byte sponge state holds Win32 `VirtualLock`.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.state.is_locked()
    }

    /// Absorbs arbitrary input bytes into the sponge.
    pub fn update(&mut self, data: &[u8]) {
        self.absorb(data);
    }

    /// Consumes the sponge (preventing post-finalize misuse at compile time), squeezes `out.len()`
    /// XOF bytes into `out`, and immediately zeroizes & frees the page-isolated sponge state
    /// without moving the 200-byte state through the stack.
    pub fn squeeze_into(self, out: &mut [u8]) {
        let _scrub = CShakeStackScrubGuard;
        let Self { mut state } = self;
        {
            let st = state.as_mut();
            let domain_sep: u8 = if st.is_cshake { 0x04 } else { 0x1F };
            xor_byte(&mut st.lanes, st.pos, domain_sep);
            xor_byte(&mut st.lanes, RATE - 1, 0x80);
            keccak::f1600(&mut st.lanes);

            let mut remaining = out;
            while !remaining.is_empty() {
                let take = remaining.len().min(RATE);
                let (chunk, rest) = remaining.split_at_mut(take);
                extract_bytes(&st.lanes, chunk);
                remaining = rest;
                if !remaining.is_empty() {
                    keccak::f1600(&mut st.lanes);
                }
            }
        }
        drop(state);
    }

    fn absorb_encoded_string(&mut self, bytes: &[u8]) {
        // Exact bit length in `u128` (never saturates for any valid `usize` slice length).
        let bit_len = (bytes.len() as u128).wrapping_mul(8);
        let (len_enc, len_bytes) = left_encode(bit_len);
        if let Some(slice) = len_enc.get(..len_bytes) {
            self.absorb(slice);
        }
        self.absorb(bytes);
    }

    fn pad_bytepad_block(&mut self) {
        let st = self.state.as_mut();
        if st.pos != 0 {
            keccak::f1600(&mut st.lanes);
            st.pos = 0;
        }
    }

    fn absorb(&mut self, data: &[u8]) {
        let st = self.state.as_mut();
        for &byte in data {
            xor_byte(&mut st.lanes, st.pos, byte);
            st.pos += 1;
            if st.pos == RATE {
                keccak::f1600(&mut st.lanes);
                st.pos = 0;
            }
        }
    }
}

/// Anti-DSE stack scrubber clearing `4,096` bytes of caller stack after Keccak-f1600
/// register spills (`BLK-04` RAM forensics hardening).
#[inline(never)]
fn scrub_cshake_stack() {
    let mut scratch = Zeroizing::new([0u64; 512]);
    let _ = core::hint::black_box(scratch.as_mut_ptr());
}

struct CShakeStackScrubGuard;

impl Drop for CShakeStackScrubGuard {
    fn drop(&mut self) {
        scrub_cshake_stack();
    }
}

/// One-shot cSHAKE256 expansion matching `BouncyCastle` `CSHAKEDigest(256, N, S)`.
pub fn cshake256_expand(input: &[u8], function_name: &[u8], customization: &[u8], out: &mut [u8]) {
    let _scrub = CShakeStackScrubGuard;
    let mut sponge = CShake256::new(function_name, customization);
    sponge.update(input);
    sponge.squeeze_into(out);
}

#[inline]
fn xor_byte(state: &mut [u64; 25], byte_index: usize, byte: u8) {
    let lane = byte_index / 8;
    let shift = (byte_index % 8) * 8;
    if let Some(word) = state.get_mut(lane) {
        *word ^= u64::from(byte) << shift;
    }
}

#[inline]
fn extract_bytes(state: &[u64; 25], out: &mut [u8]) {
    let mut remaining = out;
    let mut lane_bytes = Zeroizing::new([0u8; 8]);
    for &lane in state {
        if remaining.is_empty() {
            break;
        }
        *lane_bytes = lane.to_le_bytes();
        let copy_len = remaining.len().min(lane_bytes.len());
        let (dst, rest) = remaining.split_at_mut(copy_len);
        if let Some(src) = lane_bytes.get(..copy_len) {
            dst.copy_from_slice(src);
        }
        remaining = rest;
    }
}

/// NIST SP 800-185 `left_encode(x)` over exact `u128` returning `(buffer, valid_len)`.
fn left_encode(value: u128) -> ([u8; 17], usize) {
    let mut buf = [0u8; 17];
    if value == 0 {
        buf[0] = 1;
        buf[1] = 0;
        return (buf, 2);
    }
    let be = value.to_be_bytes();
    let first_nonzero = be.iter().position(|&b| b != 0).unwrap_or(15);
    let n = be.len().saturating_sub(first_nonzero);
    if let Ok(n_byte) = u8::try_from(n) {
        buf[0] = n_byte;
    }
    if let (Some(dst), Some(src)) = (buf.get_mut(1..=n), be.get(first_nonzero..)) {
        dst.copy_from_slice(src);
    }
    (buf, n + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_sp_800_185_cshake256_sample_vectors() {
        // NIST CSRC cSHAKE256 Sample #3: X = 00 01 02 03, N = "", S = "Email Signature", L = 512 bits.
        let mut out3 = [0u8; 64];
        cshake256_expand(
            &[0x00, 0x01, 0x02, 0x03],
            b"",
            b"Email Signature",
            &mut out3,
        );
        assert_eq!(
            hex::encode(out3),
            "d008828e2b80ac9d2218ffee1d070c48b8e4c87bff32c9699d5b6896eee0edd1\
             64020e2be0560858d9c00c037e34a96937c561a74c412bb4c746469527281c8c"
        );

        // NIST CSRC cSHAKE256 Sample #4: X = 00..C7 (200 bytes), N = "", S = "Email Signature", L = 512 bits.
        let input4: Vec<u8> = (0u8..200u8).collect();
        let mut out4 = [0u8; 64];
        cshake256_expand(&input4, b"", b"Email Signature", &mut out4);
        assert_eq!(
            hex::encode(out4),
            "07dc27b11e51fbac75bc7b3c1d983e8b4b85fb1defaf218912ac864302730917\
             27f42b17ed1df63e8ec118f04b23633c1dfb1574c8fb55cb45da8e25afb092bb"
        );

        // Empty N and empty S MUST fall back to standard FIPS 202 SHAKE256.
        let mut shake_empty = [0u8; 64];
        cshake256_expand(b"", b"", b"", &mut shake_empty);
        assert_eq!(
            hex::encode(shake_empty),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f\
             d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
        );

        // Verify left_encode(u128) handles > 64-bit bit lengths accurately without saturation.
        let big_bits: u128 = 1u128 << 66;
        let (enc, len) = left_encode(big_bits);
        assert_eq!(len, 10); // 1 length byte (9) + 9 value bytes (0x04, 8x 0x00)
        assert_eq!(&enc[..len], &[9, 0x04, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
}
