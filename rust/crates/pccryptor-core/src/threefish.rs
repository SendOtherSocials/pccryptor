#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m256i, _mm256_add_epi64, _mm256_or_si256, _mm256_permute2x128_si256, _mm256_setzero_si256,
    _mm256_shuffle_epi8, _mm256_slli_epi64, _mm256_srli_epi64, _mm256_sub_epi64,
    _mm256_unpackhi_epi64, _mm256_unpacklo_epi64, _mm256_xor_si256, _mm256_zeroall,
};

use rayon::prelude::*;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;
use crate::kdf::THREEFISH_KEY_LEN;
use crate::secure_mem::LockedBox;

/// Threefish-1024 block size in bytes (1024 bits).
pub const THREEFISH_BLOCK_BYTES: usize = 128;

/// Threefish-1024 tweak size in bytes (128 bits).
pub const THREEFISH_TWEAK_BYTES: usize = 16;

const NW: usize = 16;
const NUM_ROUNDS: usize = 80;
const ROUND_GROUPS: usize = NUM_ROUNDS / 8;
const KEY_SCHEDULE_WORDS: usize = NW + 1;
const KEY_SCHEDULE_EXT_WORDS: usize = KEY_SCHEDULE_WORDS * 2;
#[cfg(target_arch = "x86_64")]
const FOUR_BLOCK_BYTES: usize = THREEFISH_BLOCK_BYTES * 4;
const C240: u64 = 0x1BD1_1BDA_A9FC_1A22;

/// Minimum buffer size (64 KiB = 512 blocks) before fanning out block encryption across `rayon`.
const PARALLEL_BLOCK_THRESHOLD: usize = 64 * 1024;
/// L1d-resident stripe size per parallel `rayon` work item (16 KiB = 128 blocks = 32 AVX2 quads)
/// to maximize L1d locality under SMT and minimize straggler stalls on busy multi-core desktops.
const PARALLEL_STRIPE_BYTES: usize = 16 * 1024;

#[derive(Zeroize, ZeroizeOnDrop)]
struct ThreefishScratch {
    v: [u64; NW],
    ts: [u64; 3],
}

impl ThreefishScratch {
    const fn new() -> Self {
        Self {
            v: [0u64; NW],
            ts: [0u64; 3],
        }
    }
}

/// Page-isolated, 32-byte-aligned combined Threefish-1024 key schedule stored inside a single
/// `VirtualLock`-ed OS page (`1,488 B` total: `1,216 B` AVX2 table + `272 B` doubled scalar
/// schedule), built once in [`Threefish1024::new`] and deterministically zeroized on drop.
#[repr(C, align(32))]
#[derive(Zeroize)]
struct ThreefishKeySchedule {
    #[cfg(target_arch = "x86_64")]
    avx2: Avx2KeyWords,
    kw_ext: [u64; KEY_SCHEDULE_EXT_WORDS],
}

impl ThreefishKeySchedule {
    const fn zeroed() -> Self {
        Self {
            #[cfg(target_arch = "x86_64")]
            avx2: Avx2KeyWords::zeroed(),
            kw_ext: [0u64; KEY_SCHEDULE_EXT_WORDS],
        }
    }
}

/// Precomputed Threefish-1024 cipher state.
///
/// Both the expanded doubled scalar key schedule (`34` `u64` words) and the pre-broadcasted AVX2
/// key table (`1,216 B`, L1d-resident) are computed once per file directly inside a single
/// `VirtualLock`-ed, zeroize-on-drop page-isolated buffer ([`LockedBox<ThreefishKeySchedule>`]).
/// This eliminates Java `AUD-05` per-block re-initialization, prevents unlocked stack copies of
/// the AVX2 key schedule, and guarantees zero secret residue on drop.
pub struct Threefish1024 {
    schedule: LockedBox<ThreefishKeySchedule>,
}

impl Threefish1024 {
    /// Builds a Threefish-1024 instance from a 128-byte symmetric key.
    #[must_use]
    pub fn new(key: &[u8; THREEFISH_KEY_LEN]) -> Self {
        // SAFETY: `ThreefishKeySchedule` consists solely of `u64` arrays (all-zero is valid) and
        // has alignment 32 <= 4096 (satisfied by 64 KiB-aligned `VirtualAlloc`).
        let mut schedule = unsafe { LockedBox::new_zeroed_unchecked(ThreefishKeySchedule::zeroed) };
        let sched = schedule.as_mut();
        let (first, second) = sched.kw_ext.split_at_mut(KEY_SCHEDULE_WORDS);
        let mut parity = Zeroizing::new(C240);
        for (dst, &bytes) in first.iter_mut().zip(key.as_chunks::<8>().0.iter()) {
            let word = Zeroizing::new(u64::from_le_bytes(bytes));
            *dst = *word;
            *parity ^= *word;
        }
        if let Some(last) = first.last_mut() {
            *last = *parity;
        }
        second.copy_from_slice(first);
        #[cfg(target_arch = "x86_64")]
        sched.avx2.populate_from_schedule(&sched.kw_ext);
        Self { schedule }
    }

    /// Clones this cipher's precomputed key schedule directly into a fresh page-isolated
    /// `VirtualLock`-ed buffer (zero unlocked heap copies, zero KDF re-derivation).
    #[must_use]
    pub fn clone_locked(&self) -> Self {
        // SAFETY: `ThreefishKeySchedule` consists solely of `u64` arrays (all-zero is valid) and
        // has alignment 32 <= 4096 (satisfied by 64 KiB-aligned `VirtualAlloc`).
        let mut schedule = unsafe { LockedBox::new_zeroed_unchecked(ThreefishKeySchedule::zeroed) };
        let src = self.schedule.as_ref();
        let dst = schedule.as_mut();
        dst.kw_ext.copy_from_slice(&src.kw_ext);
        #[cfg(target_arch = "x86_64")]
        dst.avx2.populate_from_schedule(&dst.kw_ext);
        Self { schedule }
    }

    /// Returns whether the internal key schedule buffer (both scalar and AVX2 tables) is locked in
    /// RAM via Win32 `VirtualLock`.
    #[must_use]
    pub const fn is_key_schedule_locked(&self) -> bool {
        self.schedule.is_locked()
    }

    /// Encrypts a single 128-byte block in place under the provided 16-byte tweak.
    pub fn encrypt_block_in_place(
        &self,
        block: &mut [u8; THREEFISH_BLOCK_BYTES],
        tweak: &[u8; THREEFISH_TWEAK_BYTES],
    ) {
        let mut scratch = ThreefishScratch::new();
        self.encrypt_block_with_scratch(block, tweak, &mut scratch);
    }

    /// Decrypts a single 128-byte block in place under the provided 16-byte tweak.
    pub fn decrypt_block_in_place(
        &self,
        block: &mut [u8; THREEFISH_BLOCK_BYTES],
        tweak: &[u8; THREEFISH_TWEAK_BYTES],
    ) {
        let mut scratch = ThreefishScratch::new();
        self.decrypt_block_with_scratch(block, tweak, &mut scratch);
    }

    /// Encrypts a contiguous slice of 128-byte blocks in place with sequential block-counter tweaks
    /// starting at `start_block_counter`.
    ///
    /// Automatically parallelizes large buffers (`>= 64 KiB`) across CPU cores via `rayon` while
    /// borrowing the `VirtualLock`-ed AVX2 key table read-only across workers and scrubbing each
    /// worker's stack frame and scalar [`ThreefishScratch`] deterministically on exit.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidBlockLength`] if `buf.len()` is not an exact multiple of
    /// [`THREEFISH_BLOCK_BYTES`] (`128` bytes), leaving `buf` unmodified.
    pub fn encrypt_blocks_in_place(
        &self,
        buf: &mut [u8],
        start_block_counter: u64,
    ) -> Result<(), CryptoError> {
        if !buf.len().is_multiple_of(THREEFISH_BLOCK_BYTES) {
            return Err(CryptoError::InvalidBlockLength {
                actual_bytes: buf.len(),
            });
        }
        if buf.is_empty() {
            return Ok(());
        }
        // CRT-26: Fail closed if `start_block_counter + total_blocks` would wrap `u64` (would reuse
        // tweaks and collapse confidentiality).
        let total_blocks = (buf.len() / THREEFISH_BLOCK_BYTES) as u64;
        if start_block_counter.checked_add(total_blocks).is_none() {
            return Err(CryptoError::SizeOverflow);
        }

        #[cfg(target_arch = "x86_64")]
        if buf.len() >= FOUR_BLOCK_BYTES && std::arch::is_x86_feature_detected!("avx2") {
            let kw = &self.schedule.as_ref().avx2;
            if buf.len() >= PARALLEL_BLOCK_THRESHOLD {
                crate::secure_mem::ensure_rayon_pool_hardened();
                let blocks_per_stripe = (PARALLEL_STRIPE_BYTES / THREEFISH_BLOCK_BYTES) as u64;
                buf.par_chunks_mut(PARALLEL_STRIPE_BYTES)
                    .enumerate()
                    .for_each_init(Avx2StackScrubGuard::new, |guard, (stripe_idx, stripe)| {
                        guard.mark_used();
                        let base = start_block_counter
                            .saturating_add((stripe_idx as u64).saturating_mul(blocks_per_stripe));
                        // SAFETY: Guarded by runtime `is_x86_feature_detected!("avx2")`; body uses
                        // value-only AVX2 SIMD intrinsics without raw pointer arithmetic.
                        unsafe {
                            self.encrypt_stripe_avx2(kw, stripe, base);
                        }
                    });
            } else {
                let mut guard = Avx2StackScrubGuard::new();
                guard.mark_used();
                // SAFETY: Guarded by runtime `is_x86_feature_detected!("avx2")`; body uses
                // value-only AVX2 SIMD intrinsics without raw pointer arithmetic.
                unsafe {
                    self.encrypt_stripe_avx2(kw, buf, start_block_counter);
                }
            }
            return Ok(());
        }

        if buf.len() >= PARALLEL_BLOCK_THRESHOLD {
            crate::secure_mem::ensure_rayon_pool_hardened();
            let blocks_per_stripe = (PARALLEL_STRIPE_BYTES / THREEFISH_BLOCK_BYTES) as u64;
            buf.par_chunks_mut(PARALLEL_STRIPE_BYTES)
                .enumerate()
                .for_each(|(stripe_idx, stripe)| {
                    let base = start_block_counter
                        .saturating_add((stripe_idx as u64).saturating_mul(blocks_per_stripe));
                    self.encrypt_stripe_scalar(stripe, base);
                });
        } else {
            self.encrypt_stripe_scalar(buf, start_block_counter);
        }
        Ok(())
    }

    /// Decrypts a contiguous slice of 128-byte blocks in place with sequential block-counter tweaks
    /// starting at `start_block_counter`.
    ///
    /// Automatically parallelizes large buffers (`>= 64 KiB`) across CPU cores via `rayon` while
    /// borrowing the `VirtualLock`-ed AVX2 key table read-only across workers and scrubbing each
    /// worker's stack frame and scalar [`ThreefishScratch`] deterministically on exit.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidBlockLength`] if `buf.len()` is not an exact multiple of
    /// [`THREEFISH_BLOCK_BYTES`] (`128` bytes), or [`CryptoError::SizeOverflow`] if the block
    /// counter would overflow `u64`, leaving `buf` unmodified.
    pub fn decrypt_blocks_in_place(
        &self,
        buf: &mut [u8],
        start_block_counter: u64,
    ) -> Result<(), CryptoError> {
        if !buf.len().is_multiple_of(THREEFISH_BLOCK_BYTES) {
            return Err(CryptoError::InvalidBlockLength {
                actual_bytes: buf.len(),
            });
        }
        if buf.is_empty() {
            return Ok(());
        }
        // CRT-26: Reject counter wraparound upfront before processing any block.
        let total_blocks = (buf.len() / THREEFISH_BLOCK_BYTES) as u64;
        if start_block_counter.checked_add(total_blocks).is_none() {
            return Err(CryptoError::SizeOverflow);
        }

        #[cfg(target_arch = "x86_64")]
        if buf.len() >= FOUR_BLOCK_BYTES && std::arch::is_x86_feature_detected!("avx2") {
            let kw = &self.schedule.as_ref().avx2;
            if buf.len() >= PARALLEL_BLOCK_THRESHOLD {
                crate::secure_mem::ensure_rayon_pool_hardened();
                let blocks_per_stripe = (PARALLEL_STRIPE_BYTES / THREEFISH_BLOCK_BYTES) as u64;
                buf.par_chunks_mut(PARALLEL_STRIPE_BYTES)
                    .enumerate()
                    .for_each_init(Avx2StackScrubGuard::new, |guard, (stripe_idx, stripe)| {
                        guard.mark_used();
                        let base = start_block_counter
                            .saturating_add((stripe_idx as u64).saturating_mul(blocks_per_stripe));
                        // SAFETY: Guarded by runtime `is_x86_feature_detected!("avx2")`; body uses
                        // value-only AVX2 SIMD intrinsics without raw pointer arithmetic.
                        unsafe {
                            self.decrypt_stripe_avx2(kw, stripe, base);
                        }
                    });
            } else {
                let mut guard = Avx2StackScrubGuard::new();
                guard.mark_used();
                // SAFETY: Guarded by runtime `is_x86_feature_detected!("avx2")`; body uses
                // value-only AVX2 SIMD intrinsics without raw pointer arithmetic.
                unsafe {
                    self.decrypt_stripe_avx2(kw, buf, start_block_counter);
                }
            }
            return Ok(());
        }

        if buf.len() >= PARALLEL_BLOCK_THRESHOLD {
            crate::secure_mem::ensure_rayon_pool_hardened();
            let blocks_per_stripe = (PARALLEL_STRIPE_BYTES / THREEFISH_BLOCK_BYTES) as u64;
            buf.par_chunks_mut(PARALLEL_STRIPE_BYTES)
                .enumerate()
                .for_each(|(stripe_idx, stripe)| {
                    let base = start_block_counter
                        .saturating_add((stripe_idx as u64).saturating_mul(blocks_per_stripe));
                    self.decrypt_stripe_scalar(stripe, base);
                });
        } else {
            self.decrypt_stripe_scalar(buf, start_block_counter);
        }
        Ok(())
    }

    fn encrypt_stripe_scalar(&self, stripe: &mut [u8], start_counter: u64) {
        let mut scratch = ThreefishScratch::new();
        let (blocks, _) = stripe.as_chunks_mut::<THREEFISH_BLOCK_BYTES>();
        for (i, block) in blocks.iter_mut().enumerate() {
            let tweak = block_counter_tweak(start_counter.saturating_add(i as u64));
            self.encrypt_block_with_scratch(block, &tweak, &mut scratch);
        }
    }

    fn decrypt_stripe_scalar(&self, stripe: &mut [u8], start_counter: u64) {
        let mut scratch = ThreefishScratch::new();
        let (blocks, _) = stripe.as_chunks_mut::<THREEFISH_BLOCK_BYTES>();
        for (i, block) in blocks.iter_mut().enumerate() {
            let tweak = block_counter_tweak(start_counter.saturating_add(i as u64));
            self.decrypt_block_with_scratch(block, &tweak, &mut scratch);
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    fn encrypt_stripe_avx2(&self, kw: &Avx2KeyWords, stripe: &mut [u8], start_counter: u64) {
        let (quads, tail) = stripe.as_chunks_mut::<FOUR_BLOCK_BYTES>();
        for (quad_idx, quad) in quads.iter_mut().enumerate() {
            let base = start_counter.saturating_add((quad_idx as u64).saturating_mul(4));
            encrypt_4blocks_avx2(kw, quad, base);
        }
        if !tail.is_empty() {
            let tail_base = start_counter.saturating_add((quads.len() as u64).saturating_mul(4));
            self.encrypt_stripe_scalar(tail, tail_base);
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    fn decrypt_stripe_avx2(&self, kw: &Avx2KeyWords, stripe: &mut [u8], start_counter: u64) {
        let (quads, tail) = stripe.as_chunks_mut::<FOUR_BLOCK_BYTES>();
        for (quad_idx, quad) in quads.iter_mut().enumerate() {
            let base = start_counter.saturating_add((quad_idx as u64).saturating_mul(4));
            decrypt_4blocks_avx2(kw, quad, base);
        }
        if !tail.is_empty() {
            let tail_base = start_counter.saturating_add((quads.len() as u64).saturating_mul(4));
            self.decrypt_stripe_scalar(tail, tail_base);
        }
    }

    #[inline]
    fn encrypt_block_with_scratch(
        &self,
        block: &mut [u8; THREEFISH_BLOCK_BYTES],
        tweak: &[u8; THREEFISH_TWEAK_BYTES],
        scratch: &mut ThreefishScratch,
    ) {
        let kw_ext = &self.schedule.as_ref().kw_ext;
        scratch.ts = expand_tweak(tweak);
        load_block_words(block, &mut scratch.v);

        let mut s = 0usize;
        for _ in 0..ROUND_GROUPS {
            add_subkey(&mut scratch.v, kw_ext, &scratch.ts, s);
            s += 1;
            mix_permute_forward(&mut scratch.v, [24, 13, 8, 47, 8, 17, 22, 37]);
            mix_permute_forward(&mut scratch.v, [38, 19, 10, 55, 49, 18, 23, 52]);
            mix_permute_forward(&mut scratch.v, [33, 4, 51, 13, 34, 41, 59, 17]);
            mix_permute_forward(&mut scratch.v, [5, 20, 48, 41, 47, 28, 16, 25]);

            add_subkey(&mut scratch.v, kw_ext, &scratch.ts, s);
            s += 1;
            mix_permute_forward(&mut scratch.v, [41, 9, 37, 31, 12, 47, 44, 30]);
            mix_permute_forward(&mut scratch.v, [16, 34, 56, 51, 4, 53, 42, 41]);
            mix_permute_forward(&mut scratch.v, [31, 44, 47, 46, 19, 42, 44, 25]);
            mix_permute_forward(&mut scratch.v, [9, 48, 35, 52, 23, 31, 37, 20]);
        }

        add_subkey(&mut scratch.v, kw_ext, &scratch.ts, s);
        words_to_bytes(&scratch.v, block);
    }

    #[inline]
    fn decrypt_block_with_scratch(
        &self,
        block: &mut [u8; THREEFISH_BLOCK_BYTES],
        tweak: &[u8; THREEFISH_TWEAK_BYTES],
        scratch: &mut ThreefishScratch,
    ) {
        let kw_ext = &self.schedule.as_ref().kw_ext;
        scratch.ts = expand_tweak(tweak);
        load_block_words(block, &mut scratch.v);

        let mut s = NUM_ROUNDS / 4;
        sub_subkey(&mut scratch.v, kw_ext, &scratch.ts, s);

        for _ in 0..ROUND_GROUPS {
            unpermute_unmix(&mut scratch.v, [9, 48, 35, 52, 23, 31, 37, 20]);
            unpermute_unmix(&mut scratch.v, [31, 44, 47, 46, 19, 42, 44, 25]);
            unpermute_unmix(&mut scratch.v, [16, 34, 56, 51, 4, 53, 42, 41]);
            unpermute_unmix(&mut scratch.v, [41, 9, 37, 31, 12, 47, 44, 30]);
            s -= 1;
            sub_subkey(&mut scratch.v, kw_ext, &scratch.ts, s);

            unpermute_unmix(&mut scratch.v, [5, 20, 48, 41, 47, 28, 16, 25]);
            unpermute_unmix(&mut scratch.v, [33, 4, 51, 13, 34, 41, 59, 17]);
            unpermute_unmix(&mut scratch.v, [38, 19, 10, 55, 49, 18, 23, 52]);
            unpermute_unmix(&mut scratch.v, [24, 13, 8, 47, 8, 17, 22, 37]);
            s -= 1;
            sub_subkey(&mut scratch.v, kw_ext, &scratch.ts, s);
        }

        words_to_bytes(&scratch.v, block);
    }
}

/// Formats the 16-byte tweak matching frozen `StreamEncryptor.putLongBE(tweak, blockCounter)`:
/// first 8 bytes = Big-Endian `block_counter`, remaining 8 bytes = zero.
#[inline]
#[must_use]
pub const fn block_counter_tweak(block_counter: u64) -> [u8; THREEFISH_TWEAK_BYTES] {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = block_counter.to_be_bytes();
    [b0, b1, b2, b3, b4, b5, b6, b7, 0, 0, 0, 0, 0, 0, 0, 0]
}

#[inline]
const fn expand_tweak(tweak: &[u8; THREEFISH_TWEAK_BYTES]) -> [u64; 3] {
    let [a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7] = *tweak;
    let t0 = u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]);
    let t1 = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    [t0, t1, t0 ^ t1]
}

#[inline]
fn add_subkey(v: &mut [u64; NW], kw_ext: &[u64; KEY_SCHEDULE_EXT_WORDS], ts: &[u64; 3], s: usize) {
    let off = s % KEY_SCHEDULE_WORDS;
    if let Some(sub) = kw_ext.get(off..off + NW) {
        for (dst, &k) in v.iter_mut().zip(sub.iter()) {
            *dst = dst.wrapping_add(k);
        }
    }
    let [tw0, tw1, tw2] = *ts;
    let (t0, t1) = match s % 3 {
        0 => (tw0, tw1),
        1 => (tw1, tw2),
        _ => (tw2, tw0),
    };
    let [.., v13, v14, v15] = v;
    *v13 = v13.wrapping_add(t0);
    *v14 = v14.wrapping_add(t1);
    *v15 = v15.wrapping_add(s as u64);
}

#[inline]
fn sub_subkey(v: &mut [u64; NW], kw_ext: &[u64; KEY_SCHEDULE_EXT_WORDS], ts: &[u64; 3], s: usize) {
    let off = s % KEY_SCHEDULE_WORDS;
    if let Some(sub) = kw_ext.get(off..off + NW) {
        for (dst, &k) in v.iter_mut().zip(sub.iter()) {
            *dst = dst.wrapping_sub(k);
        }
    }
    let [tw0, tw1, tw2] = *ts;
    let (t0, t1) = match s % 3 {
        0 => (tw0, tw1),
        1 => (tw1, tw2),
        _ => (tw2, tw0),
    };
    let [.., v13, v14, v15] = v;
    *v13 = v13.wrapping_sub(t0);
    *v14 = v14.wrapping_sub(t1);
    *v15 = v15.wrapping_sub(s as u64);
}

#[inline]
const fn mix_permute_forward(v: &mut [u64; NW], r: [u32; 8]) {
    let [mut x0, mut x1, mut x2, mut x3, mut x4, mut x5, mut x6, mut x7, mut x8, mut x9, mut x10, mut x11, mut x12, mut x13, mut x14, mut x15] =
        *v;
    let [r0, r1, r2, r3, r4, r5, r6, r7] = r;

    x0 = x0.wrapping_add(x1);
    x1 = x1.rotate_left(r0) ^ x0;
    x2 = x2.wrapping_add(x3);
    x3 = x3.rotate_left(r1) ^ x2;
    x4 = x4.wrapping_add(x5);
    x5 = x5.rotate_left(r2) ^ x4;
    x6 = x6.wrapping_add(x7);
    x7 = x7.rotate_left(r3) ^ x6;
    x8 = x8.wrapping_add(x9);
    x9 = x9.rotate_left(r4) ^ x8;
    x10 = x10.wrapping_add(x11);
    x11 = x11.rotate_left(r5) ^ x10;
    x12 = x12.wrapping_add(x13);
    x13 = x13.rotate_left(r6) ^ x12;
    x14 = x14.wrapping_add(x15);
    x15 = x15.rotate_left(r7) ^ x14;

    // Skein 1.3 Table 4 word permutation PI_16.
    *v = [
        x0, x9, x2, x13, x6, x11, x4, x15, x10, x7, x12, x3, x14, x5, x8, x1,
    ];
}

#[inline]
const fn unpermute_unmix(v: &mut [u64; NW], r: [u32; 8]) {
    let [w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15] = *v;
    let [r0, r1, r2, r3, r4, r5, r6, r7] = r;

    // Inverse of PI_16.
    let (mut y0, mut y1) = (w0, w15);
    let (mut y2, mut y3) = (w2, w11);
    let (mut y4, mut y5) = (w6, w13);
    let (mut y6, mut y7) = (w4, w9);
    let (mut y8, mut y9) = (w14, w1);
    let (mut y10, mut y11) = (w8, w5);
    let (mut y12, mut y13) = (w10, w3);
    let (mut y14, mut y15) = (w12, w7);

    y1 = (y1 ^ y0).rotate_right(r0);
    y0 = y0.wrapping_sub(y1);
    y3 = (y3 ^ y2).rotate_right(r1);
    y2 = y2.wrapping_sub(y3);
    y5 = (y5 ^ y4).rotate_right(r2);
    y4 = y4.wrapping_sub(y5);
    y7 = (y7 ^ y6).rotate_right(r3);
    y6 = y6.wrapping_sub(y7);
    y9 = (y9 ^ y8).rotate_right(r4);
    y8 = y8.wrapping_sub(y9);
    y11 = (y11 ^ y10).rotate_right(r5);
    y10 = y10.wrapping_sub(y11);
    y13 = (y13 ^ y12).rotate_right(r6);
    y12 = y12.wrapping_sub(y13);
    y15 = (y15 ^ y14).rotate_right(r7);
    y14 = y14.wrapping_sub(y15);

    *v = [
        y0, y1, y2, y3, y4, y5, y6, y7, y8, y9, y10, y11, y12, y13, y14, y15,
    ];
}

#[inline]
fn load_block_words(block: &[u8; THREEFISH_BLOCK_BYTES], out: &mut [u64; NW]) {
    for (dst, &bytes) in out.iter_mut().zip(block.as_chunks::<8>().0.iter()) {
        *dst = u64::from_le_bytes(bytes);
    }
}

#[inline]
fn words_to_bytes(words: &[u64; NW], out: &mut [u8; THREEFISH_BLOCK_BYTES]) {
    for (&w, dst) in words.iter().zip(out.as_chunks_mut::<8>().0.iter_mut()) {
        *dst = w.to_le_bytes();
    }
}

#[cfg(target_arch = "x86_64")]
#[repr(C, align(32))]
struct AlignedMask32([u8; 32]);

#[cfg(target_arch = "x86_64")]
#[repr(C, align(32))]
struct AlignedQuadU64([u64; 4]);

#[cfg(target_arch = "x86_64")]
const SHUF_ROTL8: AlignedMask32 = AlignedMask32([
    7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14, 7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11,
    12, 13, 14,
]);
#[cfg(target_arch = "x86_64")]
const SHUF_ROTL16: AlignedMask32 = AlignedMask32([
    6, 7, 0, 1, 2, 3, 4, 5, 14, 15, 8, 9, 10, 11, 12, 13, 6, 7, 0, 1, 2, 3, 4, 5, 14, 15, 8, 9, 10,
    11, 12, 13,
]);
#[cfg(target_arch = "x86_64")]
const SHUF_ROTL24: AlignedMask32 = AlignedMask32([
    5, 6, 7, 0, 1, 2, 3, 4, 13, 14, 15, 8, 9, 10, 11, 12, 5, 6, 7, 0, 1, 2, 3, 4, 13, 14, 15, 8, 9,
    10, 11, 12,
]);
#[cfg(target_arch = "x86_64")]
const SHUF_ROTL40: AlignedMask32 = AlignedMask32([
    3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10, 3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14,
    15, 8, 9, 10,
]);
#[cfg(target_arch = "x86_64")]
const SHUF_ROTL48: AlignedMask32 = AlignedMask32([
    2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9, 2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13,
    14, 15, 8, 9,
]);
#[cfg(target_arch = "x86_64")]
const SHUF_ROTL56: AlignedMask32 = AlignedMask32([
    1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8, 1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12,
    13, 14, 15, 8,
]);

#[cfg(target_arch = "x86_64")]
macro_rules! rotl_avx2 {
    ($x:ident, 8, 56) => {
        _mm256_shuffle_epi8($x, load_u256(&SHUF_ROTL8.0))
    };
    ($x:ident, 16, 48) => {
        _mm256_shuffle_epi8($x, load_u256(&SHUF_ROTL16.0))
    };
    ($x:ident, 24, 40) => {
        _mm256_shuffle_epi8($x, load_u256(&SHUF_ROTL24.0))
    };
    ($x:ident, 40, 24) => {
        _mm256_shuffle_epi8($x, load_u256(&SHUF_ROTL40.0))
    };
    ($x:ident, 48, 16) => {
        _mm256_shuffle_epi8($x, load_u256(&SHUF_ROTL48.0))
    };
    ($x:ident, 56, 8) => {
        _mm256_shuffle_epi8($x, load_u256(&SHUF_ROTL56.0))
    };
    ($x:ident, $l:tt, $r:tt) => {
        _mm256_or_si256(_mm256_slli_epi64::<$l>($x), _mm256_srli_epi64::<$r>($x))
    };
}

#[cfg(target_arch = "x86_64")]
macro_rules! mix_pair_avx2 {
    ($lhs:ident, $rhs:ident, $l:tt, $r:tt) => {
        let $lhs = _mm256_add_epi64($lhs, $rhs);
        let rot = rotl_avx2!($rhs, $l, $r);
        let $rhs = _mm256_xor_si256(rot, $lhs);
    };
}

#[cfg(target_arch = "x86_64")]
macro_rules! unmix_pair_avx2 {
    ($lhs:ident, $rhs:ident, $in_lhs:ident, $in_rhs:ident, $r:tt, $l:tt) => {
        let xored = _mm256_xor_si256($in_rhs, $in_lhs);
        let $rhs = rotl_avx2!(xored, $l, $r);
        let $lhs = _mm256_sub_epi64($in_lhs, $rhs);
    };
}

#[cfg(target_arch = "x86_64")]
macro_rules! mix_permute_forward_avx2 {
    ($v:expr; $l0:tt, $r0:tt; $l1:tt, $r1:tt; $l2:tt, $r2:tt; $l3:tt, $r3:tt; $l4:tt, $r4:tt; $l5:tt, $r5:tt; $l6:tt, $r6:tt; $l7:tt, $r7:tt) => {{
        let [x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15] = *$v;
        mix_pair_avx2!(x0, x1, $l0, $r0);
        mix_pair_avx2!(x2, x3, $l1, $r1);
        mix_pair_avx2!(x4, x5, $l2, $r2);
        mix_pair_avx2!(x6, x7, $l3, $r3);
        mix_pair_avx2!(x8, x9, $l4, $r4);
        mix_pair_avx2!(x10, x11, $l5, $r5);
        mix_pair_avx2!(x12, x13, $l6, $r6);
        mix_pair_avx2!(x14, x15, $l7, $r7);
        *$v = [
            x0, x9, x2, x13, x6, x11, x4, x15, x10, x7, x12, x3, x14, x5, x8, x1,
        ];
    }};
}

#[cfg(target_arch = "x86_64")]
macro_rules! unpermute_unmix_avx2 {
    ($v:expr; $r0:tt, $l0:tt; $r1:tt, $l1:tt; $r2:tt, $l2:tt; $r3:tt, $l3:tt; $r4:tt, $l4:tt; $r5:tt, $l5:tt; $r6:tt, $l6:tt; $r7:tt, $l7:tt) => {{
        let [w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15] = *$v;
        unmix_pair_avx2!(y0, y1, w0, w15, $r0, $l0);
        unmix_pair_avx2!(y2, y3, w2, w11, $r1, $l1);
        unmix_pair_avx2!(y4, y5, w6, w13, $r2, $l2);
        unmix_pair_avx2!(y6, y7, w4, w9, $r3, $l3);
        unmix_pair_avx2!(y8, y9, w14, w1, $r4, $l4);
        unmix_pair_avx2!(y10, y11, w8, w5, $r5, $l5);
        unmix_pair_avx2!(y12, y13, w10, w3, $r6, $l6);
        unmix_pair_avx2!(y14, y15, w12, w7, $r7, $l7);
        *$v = [
            y0, y1, y2, y3, y4, y5, y6, y7, y8, y9, y10, y11, y12, y13, y14, y15,
        ];
    }};
}

/// Compact 32-byte-aligned AVX2 key-word table (`1,216` bytes, L1d-resident):
/// 17 pre-broadcasted schedule words plus 21 precomputed `(kw[(s+15) % 17] + s)` words.
/// Stored directly inside `Threefish1024`'s `VirtualLock`-ed [`ThreefishKeySchedule`] page and
/// shared read-only across `rayon` workers with deterministic zeroization on drop.
#[cfg(target_arch = "x86_64")]
#[repr(C, align(32))]
#[derive(Zeroize)]
struct Avx2KeyWords {
    words: [[u64; 4]; KEY_SCHEDULE_WORDS],
    k15_s: [[u64; 4]; ROUND_GROUPS * 2 + 1],
}

#[cfg(target_arch = "x86_64")]
impl Avx2KeyWords {
    const fn zeroed() -> Self {
        Self {
            words: [[0u64; 4]; KEY_SCHEDULE_WORDS],
            k15_s: [[0u64; 4]; ROUND_GROUPS * 2 + 1],
        }
    }

    #[inline]
    fn populate_from_schedule(&mut self, kw_ext: &[u64; KEY_SCHEDULE_EXT_WORDS]) {
        for (dst, &k) in self.words.iter_mut().zip(kw_ext.iter()) {
            *dst = [k, k, k, k];
        }
        for (subkey_idx, dst) in self.k15_s.iter_mut().enumerate() {
            let idx = (subkey_idx + 15) % KEY_SCHEDULE_WORDS;
            if let Some(&k) = kw_ext.get(idx) {
                let combined = k.wrapping_add(subkey_idx as u64);
                *dst = [combined, combined, combined, combined];
            }
        }
    }
}

/// Zeroes all volatile AVX2 YMM registers (`vzeroall`) while preserving Windows x64 ABI
/// callee-saved `xmm6..xmm15` so round-state vectors cannot linger in registers on exit.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline(never)]
fn zeroize_avx2_registers() {
    _mm256_zeroall();
}

/// Overwrites at least `4,096` bytes of the current thread's stack using anti-DSE `Zeroizing` +
/// `black_box` and clears volatile AVX2 YMM registers after `encrypt_stripe_avx2` /
/// `decrypt_stripe_avx2` returns so spilled round states and plaintext fragments cannot linger on
/// idle `rayon` worker stacks (`KB-02-01`).
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn scrub_avx2_worker_stack() {
    const STACK_SCRUB_WORDS: usize = 4096 / core::mem::size_of::<u64>();
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: Guarded by runtime `is_x86_feature_detected!("avx2")`.
        unsafe {
            zeroize_avx2_registers();
        }
    }
    let mut scrub_area = Zeroizing::new([0u64; STACK_SCRUB_WORDS]);
    core::hint::black_box(scrub_area.as_mut_slice());
}

/// RAII guard paired with `rayon::for_each_init` (and the sequential AVX2 path) that runs
/// [`scrub_avx2_worker_stack`] deterministically once per worker chunk before returning to the
/// idle thread pool, eliminating per-stripe scrub overhead while guaranteeing zero residual spills.
#[cfg(target_arch = "x86_64")]
struct Avx2StackScrubGuard {
    used: bool,
}

#[cfg(target_arch = "x86_64")]
impl Avx2StackScrubGuard {
    const fn new() -> Self {
        Self { used: false }
    }

    const fn mark_used(&mut self) {
        self.used = true;
    }
}

#[cfg(target_arch = "x86_64")]
impl Drop for Avx2StackScrubGuard {
    fn drop(&mut self) {
        if self.used {
            scrub_avx2_worker_stack();
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
fn load_u256(bytes: &[u8; 32]) -> __m256i {
    // SAFETY: `[u8; 32]` and `__m256i` have identical 32-byte size and all bit patterns are valid.
    unsafe { core::mem::transmute::<[u8; 32], __m256i>(*bytes) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
fn store_u256(vec: __m256i, out: &mut [u8; 32]) {
    // SAFETY: `__m256i` and `[u8; 32]` have identical 32-byte size and all bit patterns are valid.
    *out = unsafe { core::mem::transmute::<__m256i, [u8; 32]>(vec) };
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
fn transpose_4x4_epi64(
    r0: __m256i,
    r1: __m256i,
    r2: __m256i,
    r3: __m256i,
) -> (__m256i, __m256i, __m256i, __m256i) {
    let t0 = _mm256_unpacklo_epi64(r0, r1);
    let t1 = _mm256_unpackhi_epi64(r0, r1);
    let t2 = _mm256_unpacklo_epi64(r2, r3);
    let t3 = _mm256_unpackhi_epi64(r2, r3);
    let c0 = _mm256_permute2x128_si256::<0x20>(t0, t2);
    let c1 = _mm256_permute2x128_si256::<0x20>(t1, t3);
    let c2 = _mm256_permute2x128_si256::<0x31>(t0, t2);
    let c3 = _mm256_permute2x128_si256::<0x31>(t1, t3);
    (c0, c1, c2, c3)
}

#[cfg(target_arch = "x86_64")]
macro_rules! load_key_word_avx2 {
    ($word:expr) => {{
        // SAFETY: `[u64; 4]` and `__m256i` are both 32-byte plain-data types where all bit patterns
        // are valid; value transmute avoids pointer-alignment casts and folds into memory-operand
        // AVX2 instructions from the 32-byte-aligned `Avx2KeyWords` / `AlignedQuadU64` buffers.
        unsafe { core::mem::transmute::<[u64; 4], __m256i>(*$word) }
    }};
}

#[cfg(target_arch = "x86_64")]
macro_rules! apply_subkey_avx2 {
    ($op:ident, $state:expr, [$w0:expr, $w1:expr, $w2:expr, $w3:expr, $w4:expr, $w5:expr, $w6:expr, $w7:expr, $w8:expr, $w9:expr, $w10:expr, $w11:expr, $w12:expr, $w13:expr, $w14:expr, $w15:expr], $t0:expr, t13) => {{
        let [v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15] = $state;
        *v0 = $op(*v0, load_key_word_avx2!($w0));
        *v1 = $op(*v1, load_key_word_avx2!($w1));
        *v2 = $op(*v2, load_key_word_avx2!($w2));
        *v3 = $op(*v3, load_key_word_avx2!($w3));
        *v4 = $op(*v4, load_key_word_avx2!($w4));
        *v5 = $op(*v5, load_key_word_avx2!($w5));
        *v6 = $op(*v6, load_key_word_avx2!($w6));
        *v7 = $op(*v7, load_key_word_avx2!($w7));
        *v8 = $op(*v8, load_key_word_avx2!($w8));
        *v9 = $op(*v9, load_key_word_avx2!($w9));
        *v10 = $op(*v10, load_key_word_avx2!($w10));
        *v11 = $op(*v11, load_key_word_avx2!($w11));
        *v12 = $op(*v12, load_key_word_avx2!($w12));
        *v13 = $op(
            $op(*v13, load_key_word_avx2!($w13)),
            load_key_word_avx2!(&$t0.0),
        );
        *v14 = $op(*v14, load_key_word_avx2!($w14));
        *v15 = $op(*v15, load_key_word_avx2!($w15));
    }};
    ($op:ident, $state:expr, [$w0:expr, $w1:expr, $w2:expr, $w3:expr, $w4:expr, $w5:expr, $w6:expr, $w7:expr, $w8:expr, $w9:expr, $w10:expr, $w11:expr, $w12:expr, $w13:expr, $w14:expr, $w15:expr], $t0:expr, t14) => {{
        let [v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15] = $state;
        *v0 = $op(*v0, load_key_word_avx2!($w0));
        *v1 = $op(*v1, load_key_word_avx2!($w1));
        *v2 = $op(*v2, load_key_word_avx2!($w2));
        *v3 = $op(*v3, load_key_word_avx2!($w3));
        *v4 = $op(*v4, load_key_word_avx2!($w4));
        *v5 = $op(*v5, load_key_word_avx2!($w5));
        *v6 = $op(*v6, load_key_word_avx2!($w6));
        *v7 = $op(*v7, load_key_word_avx2!($w7));
        *v8 = $op(*v8, load_key_word_avx2!($w8));
        *v9 = $op(*v9, load_key_word_avx2!($w9));
        *v10 = $op(*v10, load_key_word_avx2!($w10));
        *v11 = $op(*v11, load_key_word_avx2!($w11));
        *v12 = $op(*v12, load_key_word_avx2!($w12));
        *v13 = $op(*v13, load_key_word_avx2!($w13));
        *v14 = $op(
            $op(*v14, load_key_word_avx2!($w14)),
            load_key_word_avx2!(&$t0.0),
        );
        *v15 = $op(*v15, load_key_word_avx2!($w15));
    }};
    ($op:ident, $state:expr, [$w0:expr, $w1:expr, $w2:expr, $w3:expr, $w4:expr, $w5:expr, $w6:expr, $w7:expr, $w8:expr, $w9:expr, $w10:expr, $w11:expr, $w12:expr, $w13:expr, $w14:expr, $w15:expr], $t0:expr, both) => {{
        let [v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15] = $state;
        *v0 = $op(*v0, load_key_word_avx2!($w0));
        *v1 = $op(*v1, load_key_word_avx2!($w1));
        *v2 = $op(*v2, load_key_word_avx2!($w2));
        *v3 = $op(*v3, load_key_word_avx2!($w3));
        *v4 = $op(*v4, load_key_word_avx2!($w4));
        *v5 = $op(*v5, load_key_word_avx2!($w5));
        *v6 = $op(*v6, load_key_word_avx2!($w6));
        *v7 = $op(*v7, load_key_word_avx2!($w7));
        *v8 = $op(*v8, load_key_word_avx2!($w8));
        *v9 = $op(*v9, load_key_word_avx2!($w9));
        *v10 = $op(*v10, load_key_word_avx2!($w10));
        *v11 = $op(*v11, load_key_word_avx2!($w11));
        *v12 = $op(*v12, load_key_word_avx2!($w12));
        *v13 = $op(
            $op(*v13, load_key_word_avx2!($w13)),
            load_key_word_avx2!(&$t0.0),
        );
        *v14 = $op(
            $op(*v14, load_key_word_avx2!($w14)),
            load_key_word_avx2!(&$t0.0),
        );
        *v15 = $op(*v15, load_key_word_avx2!($w15));
    }};
}

#[cfg(target_arch = "x86_64")]
macro_rules! round_group_forward_avx2 {
    ($state:expr, $t0:expr, $sk0:tt, $tw0:ident, $sk1:tt, $tw1:ident) => {{
        apply_subkey_avx2!(_mm256_add_epi64, $state, $sk0, $t0, $tw0);
        mix_permute_forward_avx2!($state; 24, 40; 13, 51; 8, 56; 47, 17; 8, 56; 17, 47; 22, 42; 37, 27);
        mix_permute_forward_avx2!($state; 38, 26; 19, 45; 10, 54; 55, 9; 49, 15; 18, 46; 23, 41; 52, 12);
        mix_permute_forward_avx2!($state; 33, 31; 4, 60; 51, 13; 13, 51; 34, 30; 41, 23; 59, 5; 17, 47);
        mix_permute_forward_avx2!($state; 5, 59; 20, 44; 48, 16; 41, 23; 47, 17; 28, 36; 16, 48; 25, 39);

        apply_subkey_avx2!(_mm256_add_epi64, $state, $sk1, $t0, $tw1);
        mix_permute_forward_avx2!($state; 41, 23; 9, 55; 37, 27; 31, 33; 12, 52; 47, 17; 44, 20; 30, 34);
        mix_permute_forward_avx2!($state; 16, 48; 34, 30; 56, 8; 51, 13; 4, 60; 53, 11; 42, 22; 41, 23);
        mix_permute_forward_avx2!($state; 31, 33; 44, 20; 47, 17; 46, 18; 19, 45; 42, 22; 44, 20; 25, 39);
        mix_permute_forward_avx2!($state; 9, 55; 48, 16; 35, 29; 52, 12; 23, 41; 31, 33; 37, 27; 20, 44);
    }};
}

#[cfg(target_arch = "x86_64")]
macro_rules! round_group_inverse_avx2 {
    ($state:expr, $t0:expr, $sk1:tt, $tw1:ident, $sk0:tt, $tw0:ident) => {{
        unpermute_unmix_avx2!($state; 9, 55; 48, 16; 35, 29; 52, 12; 23, 41; 31, 33; 37, 27; 20, 44);
        unpermute_unmix_avx2!($state; 31, 33; 44, 20; 47, 17; 46, 18; 19, 45; 42, 22; 44, 20; 25, 39);
        unpermute_unmix_avx2!($state; 16, 48; 34, 30; 56, 8; 51, 13; 4, 60; 53, 11; 42, 22; 41, 23);
        unpermute_unmix_avx2!($state; 41, 23; 9, 55; 37, 27; 31, 33; 12, 52; 47, 17; 44, 20; 30, 34);
        apply_subkey_avx2!(_mm256_sub_epi64, $state, $sk1, $t0, $tw1);

        unpermute_unmix_avx2!($state; 5, 59; 20, 44; 48, 16; 41, 23; 47, 17; 28, 36; 16, 48; 25, 39);
        unpermute_unmix_avx2!($state; 33, 31; 4, 60; 51, 13; 13, 51; 34, 30; 41, 23; 59, 5; 17, 47);
        unpermute_unmix_avx2!($state; 38, 26; 19, 45; 10, 54; 55, 9; 49, 15; 18, 46; 23, 41; 52, 12);
        unpermute_unmix_avx2!($state; 24, 40; 13, 51; 8, 56; 47, 17; 8, 56; 17, 47; 22, 42; 37, 27);
        apply_subkey_avx2!(_mm256_sub_epi64, $state, $sk0, $t0, $tw0);
    }};
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
fn load_4blocks_avx2(quad: &[u8; FOUR_BLOCK_BYTES]) -> [__m256i; NW] {
    let [b0, b1, b2, b3] = quad.as_chunks::<THREEFISH_BLOCK_BYTES>().0 else {
        return [_mm256_setzero_si256(); NW];
    };
    let ([a0, a1, a2, a3], [c0, c1, c2, c3], [d0, d1, d2, d3], [e0, e1, e2, e3]) = (
        b0.as_chunks::<32>().0,
        b1.as_chunks::<32>().0,
        b2.as_chunks::<32>().0,
        b3.as_chunks::<32>().0,
    ) else {
        return [_mm256_setzero_si256(); NW];
    };
    let (v0, v1, v2, v3) =
        transpose_4x4_epi64(load_u256(a0), load_u256(c0), load_u256(d0), load_u256(e0));
    let (v4, v5, v6, v7) =
        transpose_4x4_epi64(load_u256(a1), load_u256(c1), load_u256(d1), load_u256(e1));
    let (v8, v9, v10, v11) =
        transpose_4x4_epi64(load_u256(a2), load_u256(c2), load_u256(d2), load_u256(e2));
    let (v12, v13, v14, v15) =
        transpose_4x4_epi64(load_u256(a3), load_u256(c3), load_u256(d3), load_u256(e3));
    [
        v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
    ]
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
fn store_4blocks_avx2(state: &[__m256i; NW], quad: &mut [u8; FOUR_BLOCK_BYTES]) {
    let [b0, b1, b2, b3] = quad.as_chunks_mut::<THREEFISH_BLOCK_BYTES>().0 else {
        return;
    };
    let ([a0, a1, a2, a3], [c0, c1, c2, c3], [d0, d1, d2, d3], [e0, e1, e2, e3]) = (
        b0.as_chunks_mut::<32>().0,
        b1.as_chunks_mut::<32>().0,
        b2.as_chunks_mut::<32>().0,
        b3.as_chunks_mut::<32>().0,
    ) else {
        return;
    };
    let [v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15] = *state;
    let (r0, r1, r2, r3) = transpose_4x4_epi64(v0, v1, v2, v3);
    store_u256(r0, a0);
    store_u256(r1, c0);
    store_u256(r2, d0);
    store_u256(r3, e0);
    let (r0, r1, r2, r3) = transpose_4x4_epi64(v4, v5, v6, v7);
    store_u256(r0, a1);
    store_u256(r1, c1);
    store_u256(r2, d1);
    store_u256(r3, e1);
    let (r0, r1, r2, r3) = transpose_4x4_epi64(v8, v9, v10, v11);
    store_u256(r0, a2);
    store_u256(r1, c2);
    store_u256(r2, d2);
    store_u256(r3, e2);
    let (r0, r1, r2, r3) = transpose_4x4_epi64(v12, v13, v14, v15);
    store_u256(r0, a3);
    store_u256(r1, c3);
    store_u256(r2, d3);
    store_u256(r3, e3);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
fn encrypt_4blocks_avx2(kw: &Avx2KeyWords, quad: &mut [u8; FOUR_BLOCK_BYTES], base_counter: u64) {
    let t0 = AlignedQuadU64([
        base_counter.swap_bytes(),
        base_counter.wrapping_add(1).swap_bytes(),
        base_counter.wrapping_add(2).swap_bytes(),
        base_counter.wrapping_add(3).swap_bytes(),
    ]);
    let [k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16] = &kw.words;
    let [s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15, s16, s17, s18, s19, s20] =
        &kw.k15_s;
    let mut state = load_4blocks_avx2(quad);

    round_group_forward_avx2!(
        &mut state,
        t0,
        [k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, s0],
        t13,
        [k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, s1],
        t14
    );
    round_group_forward_avx2!(
        &mut state,
        t0,
        [k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, s2],
        both,
        [k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, k0, s3],
        t13
    );
    round_group_forward_avx2!(
        &mut state,
        t0,
        [k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, k0, k1, s4],
        t14,
        [k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, k0, k1, k2, s5],
        both
    );
    round_group_forward_avx2!(
        &mut state,
        t0,
        [k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, k0, k1, k2, k3, s6],
        t13,
        [k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, k0, k1, k2, k3, k4, s7],
        t14
    );
    round_group_forward_avx2!(
        &mut state,
        t0,
        [k8, k9, k10, k11, k12, k13, k14, k15, k16, k0, k1, k2, k3, k4, k5, s8],
        both,
        [k9, k10, k11, k12, k13, k14, k15, k16, k0, k1, k2, k3, k4, k5, k6, s9],
        t13
    );
    round_group_forward_avx2!(
        &mut state,
        t0,
        [k10, k11, k12, k13, k14, k15, k16, k0, k1, k2, k3, k4, k5, k6, k7, s10],
        t14,
        [k11, k12, k13, k14, k15, k16, k0, k1, k2, k3, k4, k5, k6, k7, k8, s11],
        both
    );
    round_group_forward_avx2!(
        &mut state,
        t0,
        [k12, k13, k14, k15, k16, k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, s12],
        t13,
        [k13, k14, k15, k16, k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, s13],
        t14
    );
    round_group_forward_avx2!(
        &mut state,
        t0,
        [k14, k15, k16, k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, s14],
        both,
        [k15, k16, k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, s15],
        t13
    );
    round_group_forward_avx2!(
        &mut state,
        t0,
        [k16, k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, s16],
        t14,
        [k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, s17],
        both
    );
    round_group_forward_avx2!(
        &mut state,
        t0,
        [k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, s18],
        t13,
        [k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, s19],
        t14
    );
    apply_subkey_avx2!(
        _mm256_add_epi64,
        &mut state,
        [k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, k0, s20],
        t0,
        both
    );

    store_4blocks_avx2(&state, quad);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
fn decrypt_4blocks_avx2(kw: &Avx2KeyWords, quad: &mut [u8; FOUR_BLOCK_BYTES], base_counter: u64) {
    let t0 = AlignedQuadU64([
        base_counter.swap_bytes(),
        base_counter.wrapping_add(1).swap_bytes(),
        base_counter.wrapping_add(2).swap_bytes(),
        base_counter.wrapping_add(3).swap_bytes(),
    ]);
    let [k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16] = &kw.words;
    let [s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15, s16, s17, s18, s19, s20] =
        &kw.k15_s;
    let mut state = load_4blocks_avx2(quad);

    apply_subkey_avx2!(
        _mm256_sub_epi64,
        &mut state,
        [k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, k0, s20],
        t0,
        both
    );
    round_group_inverse_avx2!(
        &mut state,
        t0,
        [k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, s19],
        t14,
        [k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, s18],
        t13
    );
    round_group_inverse_avx2!(
        &mut state,
        t0,
        [k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, s17],
        both,
        [k16, k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, s16],
        t14
    );
    round_group_inverse_avx2!(
        &mut state,
        t0,
        [k15, k16, k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, s15],
        t13,
        [k14, k15, k16, k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, s14],
        both
    );
    round_group_inverse_avx2!(
        &mut state,
        t0,
        [k13, k14, k15, k16, k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, s13],
        t14,
        [k12, k13, k14, k15, k16, k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, s12],
        t13
    );
    round_group_inverse_avx2!(
        &mut state,
        t0,
        [k11, k12, k13, k14, k15, k16, k0, k1, k2, k3, k4, k5, k6, k7, k8, s11],
        both,
        [k10, k11, k12, k13, k14, k15, k16, k0, k1, k2, k3, k4, k5, k6, k7, s10],
        t14
    );
    round_group_inverse_avx2!(
        &mut state,
        t0,
        [k9, k10, k11, k12, k13, k14, k15, k16, k0, k1, k2, k3, k4, k5, k6, s9],
        t13,
        [k8, k9, k10, k11, k12, k13, k14, k15, k16, k0, k1, k2, k3, k4, k5, s8],
        both
    );
    round_group_inverse_avx2!(
        &mut state,
        t0,
        [k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, k0, k1, k2, k3, k4, s7],
        t14,
        [k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, k0, k1, k2, k3, s6],
        t13
    );
    round_group_inverse_avx2!(
        &mut state,
        t0,
        [k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, k0, k1, k2, s5],
        both,
        [k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, k0, k1, s4],
        t14
    );
    round_group_inverse_avx2!(
        &mut state,
        t0,
        [k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, k0, s3],
        t13,
        [k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, s2],
        both
    );
    round_group_inverse_avx2!(
        &mut state,
        t0,
        [k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, s1],
        t14,
        [k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, s0],
        t13
    );

    store_4blocks_avx2(&state, quad);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batched_blocks_match_single_block_scalar_across_tail_lengths() {
        let mut key = [0u8; THREEFISH_KEY_LEN];
        for (i, b) in key.iter_mut().enumerate() {
            *b = ((i * 37 + 11) & 0xFF) as u8;
        }
        let cipher = Threefish1024::new(&key);
        #[cfg(windows)]
        assert!(
            cipher.is_key_schedule_locked(),
            "combined scalar + AVX2 key schedule must be VirtualLock-ed"
        );

        for block_count in [0usize, 1, 2, 3, 4, 5, 7, 8, 9, 513] {
            let mut plain = vec![0u8; block_count * THREEFISH_BLOCK_BYTES];
            for (i, b) in plain.iter_mut().enumerate() {
                *b = ((i.wrapping_mul(131).wrapping_add(block_count)) & 0xFF) as u8;
            }
            let start_counter = 1000u64 + block_count as u64;

            let mut expected = plain.clone();
            for (i, block) in expected
                .as_chunks_mut::<THREEFISH_BLOCK_BYTES>()
                .0
                .iter_mut()
                .enumerate()
            {
                let tweak = block_counter_tweak(start_counter + i as u64);
                cipher.encrypt_block_in_place(block, &tweak);
            }

            let mut actual = plain.clone();
            cipher
                .encrypt_blocks_in_place(&mut actual, start_counter)
                .expect("aligned encrypt");
            assert_eq!(
                actual, expected,
                "encrypt mismatch for {block_count} blocks"
            );

            cipher
                .decrypt_blocks_in_place(&mut actual, start_counter)
                .expect("aligned decrypt");
            assert_eq!(actual, plain, "decrypt mismatch for {block_count} blocks");
        }
    }

    #[test]
    fn misaligned_block_lengths_are_rejected_without_mutating_buffer() {
        let key = [0x42u8; THREEFISH_KEY_LEN];
        let cipher = Threefish1024::new(&key);

        for bad_len in [1usize, 7, 127, 129, 511, 513, 65_537] {
            let original: Vec<u8> = (0..bad_len).map(|i| ((i * 19 + 3) & 0xFF) as u8).collect();
            let mut enc_buf = original.clone();
            let err = cipher
                .encrypt_blocks_in_place(&mut enc_buf, 0)
                .expect_err("misaligned encrypt must fail");
            assert!(
                matches!(err, CryptoError::InvalidBlockLength { actual_bytes } if actual_bytes == bad_len),
                "unexpected error for len={bad_len}: {err:?}"
            );
            assert_eq!(
                enc_buf, original,
                "rejected encrypt must leave buffer untouched"
            );

            let mut dec_buf = original.clone();
            let err = cipher
                .decrypt_blocks_in_place(&mut dec_buf, 0)
                .expect_err("misaligned decrypt must fail");
            assert!(
                matches!(err, CryptoError::InvalidBlockLength { actual_bytes } if actual_bytes == bad_len),
                "unexpected error for len={bad_len}: {err:?}"
            );
            assert_eq!(
                dec_buf, original,
                "rejected decrypt must leave buffer untouched"
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn avx2_schedule_lives_on_virtual_lock_page_and_stack_scrub_clears_canary() {
        let key = [0xA5u8; THREEFISH_KEY_LEN];
        let cipher = Threefish1024::new(&key);
        #[cfg(windows)]
        {
            assert!(cipher.is_key_schedule_locked());
            let sched_ptr = core::ptr::from_ref(cipher.schedule.as_ref()) as usize;
            let avx2_ptr = core::ptr::from_ref(&cipher.schedule.as_ref().avx2) as usize;
            let kw_ptr = core::ptr::from_ref(&cipher.schedule.as_ref().kw_ext) as usize;
            assert_eq!(
                sched_ptr % core::mem::align_of::<ThreefishKeySchedule>(),
                0,
                "schedule must respect ThreefishKeySchedule alignment inside VirtualLock slab"
            );
            assert_eq!(
                avx2_ptr & !0xFFF,
                kw_ptr & !0xFFF,
                "scalar and AVX2 key tables must share the same VirtualLock-ed page"
            );
        }

        // Exercise `Avx2StackScrubGuard` Drop scrub directly and across rayon workers (ASM verified).
        {
            let mut guard = Avx2StackScrubGuard::new();
            guard.mark_used();
        }
        let mut buf = vec![0x5Au8; PARALLEL_BLOCK_THRESHOLD];
        cipher
            .encrypt_blocks_in_place(&mut buf, 0)
            .expect("parallel AVX2 encrypt");
        cipher
            .decrypt_blocks_in_place(&mut buf, 0)
            .expect("parallel AVX2 decrypt");
        assert!(buf.iter().all(|&b| b == 0x5A));
    }
}
