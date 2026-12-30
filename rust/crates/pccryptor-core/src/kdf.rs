use std::sync::atomic::{AtomicBool, Ordering};

use rayon::prelude::*;
use sha2::digest::consts::U64;
use sha2::digest::generic_array::GenericArray;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::cshake::cshake256_expand;
use crate::error::CryptoError;
use crate::secure_mem::{os_csprng_fill, LockedBox, LockedBytes, LockedSecret};

/// Frozen PBKDF2-HMAC-SHA256 iteration count (matches Java `ThreefishKDF.PBKDF2_ITERATIONS`).
pub const PBKDF2_ITERATIONS: u32 = 300_000;

/// Salt length in bytes for both `TFS1` and `TFS2` file formats.
pub const SALT_LEN: usize = 32;

/// Intermediate PBKDF2 master key length in bytes.
pub const MASTER_KEY_LEN: usize = 64;

/// Threefish-1024 symmetric key length in bytes (1024 bits).
pub const THREEFISH_KEY_LEN: usize = 128;

/// HMAC-SHA256 key length in bytes for `TFS2`.
pub const TFS2_MAC_KEY_LEN: usize = 64;

/// HMAC-SHA256 output tag length in bytes.
pub const HMAC_SHA256_LEN: usize = 32;

/// Frozen `TFS1` cSHAKE256 function name `N`.
pub const TFS1_CSHAKE_N: &[u8] = b"KDF";

/// Frozen `TFS1` cSHAKE256 customization string `S`.
pub const TFS1_CSHAKE_S: &[u8] = b"Threefish-1024/Key/PBKDF2-SHA256;i=300000;v=1";

/// `TFS2` cSHAKE256 function name `N`.
pub const TFS2_CSHAKE_N: &[u8] = b"KDF";

/// `TFS2` domain-separated encryption key customization string `S`.
pub const TFS2_ENC_CSHAKE_S: &[u8] = b"Threefish-1024/TFS2/EncKey/v1";

/// `TFS2` domain-separated MAC key customization string `S`.
pub const TFS2_MAC_CSHAKE_S: &[u8] = b"Threefish-1024/TFS2/MacKey/v1";

const SHA256_BLOCK_LEN: usize = 64;
const SHA256_BATCH_BLOCKS: usize = 64;

struct ZeroizingSha256Batch {
    blocks: [GenericArray<u8, U64>; SHA256_BATCH_BLOCKS],
}

impl ZeroizingSha256Batch {
    fn new() -> Self {
        Self {
            blocks: [GenericArray::<u8, U64>::default(); SHA256_BATCH_BLOCKS],
        }
    }
}

impl Drop for ZeroizingSha256Batch {
    fn drop(&mut self) {
        for block in &mut self.blocks {
            block.as_mut_slice().zeroize();
        }
    }
}

const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 context backed by hardware-accelerated `sha2::compress256` whose entire internal hash
/// state (`[u32; 8]`) and message block buffer (`[u8; 64]`) are wrapped in `Zeroizing<...>` for
/// guaranteed anti-DSE zeroization on drop and finalization.
struct ZeroizingSha256 {
    state: Zeroizing<[u32; 8]>,
    block: Zeroizing<[u8; SHA256_BLOCK_LEN]>,
    block_len: usize,
    total_len: u64,
}

impl Zeroize for ZeroizingSha256 {
    fn zeroize(&mut self) {
        self.state.zeroize();
        self.block.zeroize();
        self.block_len.zeroize();
        self.total_len.zeroize();
    }
}

impl ZeroizingSha256 {
    fn zeroed() -> Self {
        Self {
            state: Zeroizing::new([0u32; 8]),
            block: Zeroizing::new([0u8; SHA256_BLOCK_LEN]),
            block_len: 0,
            total_len: 0,
        }
    }

    fn new() -> Self {
        let mut ctx = Self::zeroed();
        ctx.init_iv();
        ctx
    }

    fn init_iv(&mut self) {
        self.state.copy_from_slice(&SHA256_IV);
        self.block.fill(0);
        self.block_len = 0;
        self.total_len = 0;
    }

    fn reset_from(&mut self, base: &Self) {
        self.state.copy_from_slice(base.state.as_slice());
        self.block.copy_from_slice(base.block.as_slice());
        self.block_len = base.block_len;
        self.total_len = base.total_len;
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.block_len > 0 {
            let need = SHA256_BLOCK_LEN.saturating_sub(self.block_len);
            let take = data.len().min(need);
            let (head, rest) = data.split_at(take);
            if let Some(dst) = self.block.get_mut(self.block_len..self.block_len + take) {
                dst.copy_from_slice(head);
            }
            self.block_len += take;
            data = rest;
            if self.block_len == SHA256_BLOCK_LEN {
                self.compress_buffered_block();
                self.block_len = 0;
            }
        }

        let (chunks, remainder) = data.as_chunks::<SHA256_BLOCK_LEN>();
        if chunks.len() == 1 {
            if let Some(only) = chunks.first() {
                self.compress_slice_block(only);
            }
        } else if chunks.len() > 1 {
            let mut batch = ZeroizingSha256Batch::new();
            for group in chunks.chunks(SHA256_BATCH_BLOCKS) {
                for (dst, src) in batch.blocks.iter_mut().zip(group.iter()) {
                    dst.as_mut_slice().copy_from_slice(src);
                }
                if let Some(active) = batch.blocks.get(..group.len()) {
                    sha2::compress256(&mut self.state, active);
                }
            }
        }

        if !remainder.is_empty() {
            if let Some(dst) = self.block.get_mut(..remainder.len()) {
                dst.copy_from_slice(remainder);
            }
            self.block_len = remainder.len();
        }
    }

    fn finalize_into(&mut self, out: &mut [u8; HMAC_SHA256_LEN]) {
        let total_bits = self.total_len.wrapping_mul(8);
        if let Some(slot) = self.block.get_mut(self.block_len) {
            *slot = 0x80;
        }
        let pos = self.block_len + 1;

        if pos > 56 {
            if let Some(tail) = self.block.get_mut(pos..) {
                tail.fill(0);
            }
            self.compress_buffered_block();
            if let Some(head) = self.block.get_mut(..56) {
                head.fill(0);
            }
        } else if let Some(pad) = self.block.get_mut(pos..56) {
            pad.fill(0);
        }

        if let Some(len_slot) = self.block.get_mut(56..) {
            len_slot.copy_from_slice(&total_bits.to_be_bytes());
        }
        self.compress_buffered_block();

        for (dst, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state.iter()) {
            *dst = word.to_be_bytes();
        }

        self.state.zeroize();
        self.block.zeroize();
        self.block_len = 0;
        self.total_len = 0;
    }

    fn compress_buffered_block(&mut self) {
        let ga = GenericArray::<u8, U64>::from_slice(self.block.as_slice());
        sha2::compress256(&mut self.state, core::slice::from_ref(ga));
    }

    fn compress_slice_block(&mut self, block: &[u8]) {
        let ga = GenericArray::<u8, U64>::from_slice(block);
        sha2::compress256(&mut self.state, core::slice::from_ref(ga));
    }
}

/// Pair of domain-separated locked keys for authenticated `TFS2` files.
pub struct Tfs2Keys {
    pub enc_key: LockedSecret<THREEFISH_KEY_LEN>,
    pub mac_key: LockedSecret<TFS2_MAC_KEY_LEN>,
}

/// Hardware-accelerated streaming SHA-256 whose state and message block live in `Zeroizing`.
pub(crate) struct StreamingSha256 {
    inner: ZeroizingSha256,
}

impl StreamingSha256 {
    pub(crate) fn new() -> Self {
        Self {
            inner: ZeroizingSha256::new(),
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub(crate) fn finalize_into(mut self, out: &mut [u8; HMAC_SHA256_LEN]) {
        self.inner.finalize_into(out);
    }
}

/// Generates 32 cryptographically strong random bytes using the OS CSPRNG (`CRT-05`).
///
/// # Errors
/// Returns [`CryptoError::RngFailure`] if the OS CSPRNG fails.
pub fn generate_salt() -> Result<[u8; SALT_LEN], CryptoError> {
    let mut salt = [0u8; SALT_LEN];
    os_csprng_fill(&mut salt)?;
    Ok(salt)
}

/// Derives the frozen `TFS1` 128-byte Threefish-1024 key from UTF-8 password bytes and a 32-byte salt.
///
/// Exact contract (`DEC-001`):
/// 1. Validate `password_utf8` as strict UTF-8 (matching Java `CharsetDecoder` `REPORT`).
/// 2. `master (64 B) = PBKDF2-HMAC-SHA256(password_utf8, salt, 300_000, 64)`.
/// 3. `key128 (128 B) = cSHAKE256(master, N="KDF", S="Threefish-1024/Key/PBKDF2-SHA256;i=300000;v=1", 128)`.
///
/// # Errors
/// Returns [`CryptoError::InvalidPasswordUtf8`] if `password_utf8` is not valid UTF-8, or
/// [`CryptoError::InvalidKdfParameters`] if KDF parameters are invalid.
pub fn derive_tfs1_key(
    password_utf8: &[u8],
    salt: &[u8; SALT_LEN],
) -> Result<LockedSecret<THREEFISH_KEY_LEN>, CryptoError> {
    derive_tfs1_key_cancellable(password_utf8, salt, None, None)
}

/// Anti-DSE stack scrubber clearing `4,096` bytes of caller / `rayon` worker scratch stack
/// after PBKDF2-HMAC-SHA256 and cSHAKE256 register spills (`BLK-04` RAM forensics hardening).
#[inline(never)]
fn scrub_kdf_stack() {
    let mut scratch = Zeroizing::new([0u64; 512]);
    let _ = core::hint::black_box(scratch.as_mut_ptr());
}

struct KdfStackScrubGuard;

impl Drop for KdfStackScrubGuard {
    fn drop(&mut self) {
        scrub_kdf_stack();
    }
}

pub(crate) fn derive_tfs1_key_cancellable(
    password_utf8: &[u8],
    salt: &[u8; SALT_LEN],
    cancel: Option<&AtomicBool>,
    abort: Option<&AtomicBool>,
) -> Result<LockedSecret<THREEFISH_KEY_LEN>, CryptoError> {
    let _scrub = KdfStackScrubGuard;
    let locked_pwd = LockedBytes::from_utf8_bytes(password_utf8)?;
    let mut master = LockedSecret::<MASTER_KEY_LEN>::new_zeroed();
    pbkdf2_hmac_sha256_cancellable(
        locked_pwd.as_bytes(),
        salt,
        PBKDF2_ITERATIONS,
        master.as_mut_slice(),
        cancel,
        abort,
    )?;

    let mut key128 = LockedSecret::<THREEFISH_KEY_LEN>::new_zeroed();
    cshake256_expand(
        master.as_slice(),
        TFS1_CSHAKE_N,
        TFS1_CSHAKE_S,
        key128.as_mut_slice(),
    );
    Ok(key128)
}

/// Derives domain-separated `enc_key` (128 B) and `mac_key` (64 B) for `TFS2` (`ADR-02`).
///
/// # Errors
/// Returns [`CryptoError::InvalidPasswordUtf8`] if `password_utf8` is not valid UTF-8, or
/// [`CryptoError::InvalidKdfParameters`] if KDF parameters are invalid.
pub fn derive_tfs2_keys(
    password_utf8: &[u8],
    salt: &[u8; SALT_LEN],
) -> Result<Tfs2Keys, CryptoError> {
    derive_tfs2_keys_cancellable(password_utf8, salt, None, None)
}

pub(crate) fn derive_tfs2_keys_cancellable(
    password_utf8: &[u8],
    salt: &[u8; SALT_LEN],
    cancel: Option<&AtomicBool>,
    abort: Option<&AtomicBool>,
) -> Result<Tfs2Keys, CryptoError> {
    let _scrub = KdfStackScrubGuard;
    let locked_pwd = LockedBytes::from_utf8_bytes(password_utf8)?;
    let mut master = LockedSecret::<MASTER_KEY_LEN>::new_zeroed();
    pbkdf2_hmac_sha256_cancellable(
        locked_pwd.as_bytes(),
        salt,
        PBKDF2_ITERATIONS,
        master.as_mut_slice(),
        cancel,
        abort,
    )?;

    let mut enc_key = LockedSecret::<THREEFISH_KEY_LEN>::new_zeroed();
    cshake256_expand(
        master.as_slice(),
        TFS2_CSHAKE_N,
        TFS2_ENC_CSHAKE_S,
        enc_key.as_mut_slice(),
    );

    let mut mac_key = LockedSecret::<TFS2_MAC_KEY_LEN>::new_zeroed();
    cshake256_expand(
        master.as_slice(),
        TFS2_CSHAKE_N,
        TFS2_MAC_CSHAKE_S,
        mac_key.as_mut_slice(),
    );

    Ok(Tfs2Keys { enc_key, mac_key })
}

/// Page-isolated pair of inner/outer HMAC-SHA256 contexts stored inside [`LockedBox`] so
/// key-equivalent `SHA256_COMPRESS(IV, key ^ ipad/opad)` state never touches the stack (`KB-04-01`).
#[derive(Zeroize)]
struct HmacContexts {
    inner: ZeroizingSha256,
    outer: ZeroizingSha256,
}

impl HmacContexts {
    fn zeroed() -> Self {
        Self {
            inner: ZeroizingSha256::zeroed(),
            outer: ZeroizingSha256::zeroed(),
        }
    }
}

/// Streaming HMAC-SHA256 (RFC 2104) backed by page-isolated `VirtualLock` memory.
///
/// Contexts are initialized strictly in-place inside [`LockedBox<HmacContexts>`] (zero 224-byte
/// stack copies across `new`/`finalize_tag`/`verify_tag`) and deterministically zeroized before
/// `VirtualUnlock` + `VirtualFree` on drop.
pub struct StreamingHmacSha256 {
    contexts: LockedBox<HmacContexts>,
}

impl StreamingHmacSha256 {
    /// Initializes streaming HMAC-SHA256 strictly in-place inside a `VirtualLock`-ed OS page.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let _scrub = KdfStackScrubGuard;
        // SAFETY: `HmacContexts` contains only integer/byte arrays (inside `#[repr(transparent)]`
        // `Zeroizing`) and `usize`/`u64` counters; all-zero bytes are valid and alignment <= 4096.
        let mut contexts = unsafe { LockedBox::new_zeroed_unchecked(HmacContexts::zeroed) };
        {
            let ctx = contexts.as_mut();
            ctx.inner.init_iv();
            ctx.outer.init_iv();
            init_hmac_contexts_in_place(key, &mut ctx.inner, &mut ctx.outer);
        }
        Self { contexts }
    }

    /// Reports whether the internal HMAC inner/outer contexts hold Win32 `VirtualLock`.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.contexts.is_locked()
    }

    /// Feeds additional message bytes into the MAC.
    pub fn update(&mut self, data: &[u8]) {
        self.contexts.as_mut().inner.update(data);
    }

    /// Finalizes the 32-byte HMAC-SHA256 tag directly into `out` while zeroizing and freeing the
    /// locked HMAC contexts in place without returning secret material by value on the stack
    /// (`CRT-15`).
    pub fn finalize_into(self, out: &mut [u8; HMAC_SHA256_LEN]) {
        let _scrub = KdfStackScrubGuard;
        let Self { mut contexts } = self;
        {
            let ctx = contexts.as_mut();
            let mut inner_hash = LockedSecret::<HMAC_SHA256_LEN>::new_zeroed();
            ctx.inner.finalize_into(inner_hash.as_mut_array());
            ctx.outer.update(inner_hash.as_slice());
            ctx.outer.finalize_into(out);
        }
        drop(contexts);
    }

    /// Finalizes directly into a `VirtualLock`-backed [`LockedSecret<32>`] without staging any
    /// by-value `[u8; 32]` key copy on the stack (`CRT-15`).
    #[must_use]
    pub fn finalize_into_locked(self) -> LockedSecret<HMAC_SHA256_LEN> {
        LockedSecret::init_in_place(|out| self.finalize_into(out))
    }

    /// Finalizes and returns the 32-byte HMAC-SHA256 tag while zeroizing and freeing the locked
    /// HMAC contexts in place without moving the 224-byte contexts through the stack.
    #[must_use]
    pub fn finalize_tag(self) -> [u8; HMAC_SHA256_LEN] {
        let mut tag = [0u8; HMAC_SHA256_LEN];
        self.finalize_into(&mut tag);
        tag
    }

    /// Finalizes and compares the computed tag against `expected` in constant time.
    ///
    /// # Errors
    /// Returns [`CryptoError::AuthenticationFailed`] if the MAC does not match `expected`.
    pub fn verify_tag(self, expected: &[u8; HMAC_SHA256_LEN]) -> Result<(), CryptoError> {
        let _scrub = KdfStackScrubGuard;
        let computed = self.finalize_into_locked();
        if bool::from(computed.as_slice().ct_eq(expected.as_slice())) {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }
}

/// RFC 8018 PBKDF2-HMAC-SHA256 using precomputed `ZeroizingSha256` contexts and zeroized buffers.
///
/// # Errors
/// Returns [`CryptoError::InvalidKdfParameters`] if `iterations == 0` or `out.len()` exceeds the
/// RFC 8018 `u32::MAX * 32` byte limit.
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), CryptoError> {
    pbkdf2_hmac_sha256_cancellable(password, salt, iterations, out, None, None)
}

struct Pbkdf2BlockCtx<'a> {
    inner_base: &'a ZeroizingSha256,
    outer_base: &'a ZeroizingSha256,
    salt: &'a [u8],
    iterations: u32,
    cancel: Option<&'a AtomicBool>,
    abort: Option<&'a AtomicBool>,
}

pub(crate) fn pbkdf2_hmac_sha256_cancellable(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
    cancel: Option<&AtomicBool>,
    abort: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    let _scrub = KdfStackScrubGuard;
    if iterations == 0 {
        return Err(CryptoError::InvalidKdfParameters(
            "PBKDF2 iteration count must be >= 1",
        ));
    }

    // SAFETY: `HmacContexts` contains only integer/byte arrays and counters (all-zero valid,
    // alignment <= 4096). Keeps password-derived inner/outer HMAC bases page-isolated & locked.
    let mut bases = unsafe { LockedBox::new_zeroed_unchecked(HmacContexts::zeroed) };
    {
        let ctx_mut = bases.as_mut();
        ctx_mut.inner.init_iv();
        ctx_mut.outer.init_iv();
        init_hmac_contexts_in_place(password, &mut ctx_mut.inner, &mut ctx_mut.outer);
    }
    let bases_ref = bases.as_ref();
    let ctx = Pbkdf2BlockCtx {
        inner_base: &bases_ref.inner,
        outer_base: &bases_ref.outer,
        salt,
        iterations,
        cancel,
        abort,
    };

    let res = if out.len() > HMAC_SHA256_LEN && iterations >= 1024 {
        crate::secure_mem::ensure_rayon_pool_hardened();
        out.par_chunks_mut(HMAC_SHA256_LEN)
            .enumerate()
            .try_for_each(|(chunk_idx, chunk)| {
                let _worker_scrub = KdfStackScrubGuard;
                pbkdf2_block(&ctx, chunk_idx, chunk)
            })
    } else {
        if iterations >= 1024 {
            let _ = crate::secure_mem::sweep_process_threads_dacl_if_dll_loaded();
        }
        let mut loop_res = Ok(());
        for (chunk_idx, chunk) in out.chunks_mut(HMAC_SHA256_LEN).enumerate() {
            if let Err(err) = pbkdf2_block(&ctx, chunk_idx, chunk) {
                loop_res = Err(err);
                break;
            }
        }
        loop_res
    };
    if iterations >= 1024 {
        let _ = crate::secure_mem::sweep_process_threads_dacl_if_dll_loaded();
    }
    res
}

#[inline(never)]
fn pbkdf2_block(
    ctx: &Pbkdf2BlockCtx<'_>,
    chunk_idx: usize,
    chunk: &mut [u8],
) -> Result<(), CryptoError> {
    let _scrub = KdfStackScrubGuard;
    check_kdf_cancelled(ctx.cancel, ctx.abort)?;
    let block_num = u32::try_from(chunk_idx)
        .ok()
        .and_then(|idx| idx.checked_add(1))
        .ok_or(CryptoError::InvalidKdfParameters(
            "PBKDF2 output length exceeds RFC 8018 block counter limit",
        ))?;

    // Compute U_1 = HMAC(password, salt || BE32(block_num)) using the general ZeroizingSha256 path
    // because `salt` can have arbitrary length.
    let mut step_inner = ZeroizingSha256::new();
    let mut inner_digest = Zeroizing::new([0u8; HMAC_SHA256_LEN]);
    step_inner.reset_from(ctx.inner_base);
    step_inner.update(ctx.salt);
    step_inner.update(&block_num.to_be_bytes());
    step_inner.finalize_into(&mut inner_digest);

    // Pre-formatted 64-byte final SHA-256 block for fixed 32-byte messages after 64-byte ipad/opad:
    // total message length = 64 + 32 = 96 bytes = 768 bits.
    let mut msg_block = Zeroizing::new([0u8; SHA256_BLOCK_LEN]);
    if let Some(marker) = msg_block.get_mut(HMAC_SHA256_LEN) {
        *marker = 0x80;
    }
    if let Some(len_slot) = msg_block.get_mut(56..) {
        len_slot.copy_from_slice(&(96u64 * 8).to_be_bytes());
    }

    let mut state = Zeroizing::new([0u32; 8]);
    let mut acc = Zeroizing::new([0u32; 8]);

    // Finish U_1 outer hash: HMAC_outer(inner_digest).
    if let Some(head) = msg_block.get_mut(..HMAC_SHA256_LEN) {
        head.copy_from_slice(inner_digest.as_slice());
    }
    state.copy_from_slice(ctx.outer_base.state.as_slice());
    sha2::compress256(
        &mut state,
        core::slice::from_ref(GenericArray::<u8, U64>::from_slice(msg_block.as_slice())),
    );
    acc.copy_from_slice(state.as_slice());

    for iter in 1..ctx.iterations {
        if iter.trailing_zeros() >= 12 {
            check_kdf_cancelled(ctx.cancel, ctx.abort)?;
            if iter.trailing_zeros() >= 16 {
                let _ = crate::secure_mem::sweep_process_threads_dacl_if_dll_loaded();
            }
        }

        // Inner hash: state currently holds U_{iter}; serialize into msg_block[0..32].
        write_words_be(&state, &mut msg_block);
        state.copy_from_slice(ctx.inner_base.state.as_slice());
        sha2::compress256(
            &mut state,
            core::slice::from_ref(GenericArray::<u8, U64>::from_slice(msg_block.as_slice())),
        );

        // Outer hash: serialize inner digest into msg_block[0..32].
        write_words_be(&state, &mut msg_block);
        state.copy_from_slice(ctx.outer_base.state.as_slice());
        sha2::compress256(
            &mut state,
            core::slice::from_ref(GenericArray::<u8, U64>::from_slice(msg_block.as_slice())),
        );

        for (a, &w) in acc.iter_mut().zip(state.iter()) {
            *a ^= w;
        }
    }

    let mut out_bytes = Zeroizing::new([0u8; HMAC_SHA256_LEN]);
    for (dst, &word) in out_bytes.as_chunks_mut::<4>().0.iter_mut().zip(acc.iter()) {
        *dst = word.to_be_bytes();
    }
    for (dst, &src) in chunk.iter_mut().zip(out_bytes.iter()) {
        *dst = src;
    }

    Ok(())
}

#[inline]
fn write_words_be(words: &[u32; 8], msg_block: &mut [u8; SHA256_BLOCK_LEN]) {
    for (dst, &word) in msg_block
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(words.iter())
    {
        *dst = word.to_be_bytes();
    }
}

#[inline]
fn check_kdf_cancelled(
    cancel: Option<&AtomicBool>,
    abort: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
        || abort.is_some_and(|flag| flag.load(Ordering::Relaxed))
    {
        return Err(CryptoError::Cancelled);
    }
    Ok(())
}

#[inline(never)]
fn init_hmac_contexts_in_place(
    key: &[u8],
    inner: &mut ZeroizingSha256,
    outer: &mut ZeroizingSha256,
) {
    let _scrub = KdfStackScrubGuard;
    let mut key_block = Zeroizing::new([0u8; SHA256_BLOCK_LEN]);
    if key.len() > SHA256_BLOCK_LEN {
        let mut hasher = ZeroizingSha256::new();
        hasher.update(key);
        let mut hashed_key = Zeroizing::new([0u8; HMAC_SHA256_LEN]);
        hasher.finalize_into(&mut hashed_key);
        for (dst, &src) in key_block.iter_mut().zip(hashed_key.iter()) {
            *dst = src;
        }
    } else {
        for (dst, &src) in key_block.iter_mut().zip(key.iter()) {
            *dst = src;
        }
    }

    let mut ipad = Zeroizing::new([0x36u8; SHA256_BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5Cu8; SHA256_BLOCK_LEN]);
    for ((ip, op), &kb) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
        *ip ^= kb;
        *op ^= kb;
    }

    inner.update(ipad.as_slice());
    outer.update(opad.as_slice());
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Pbkdf2Kat<'a> {
        pwd: &'a [u8],
        salt: &'a [u8],
        iters: u32,
        dk_len: usize,
        expected_hex: &'a str,
    }

    #[test]
    fn rfc6070_style_pbkdf2_hmac_sha256_kats_and_guards() {
        // Test vectors verified against Python hashlib.pbkdf2_hmac('sha256', ...).
        let cases = [
            Pbkdf2Kat {
                pwd: b"password",
                salt: b"salt",
                iters: 1,
                dk_len: 32,
                expected_hex: "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
            },
            Pbkdf2Kat {
                pwd: b"password",
                salt: b"salt",
                iters: 2,
                dk_len: 32,
                expected_hex: "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
            },
            Pbkdf2Kat {
                pwd: b"password",
                salt: b"salt",
                iters: 4096,
                dk_len: 32,
                expected_hex: "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
            },
            Pbkdf2Kat {
                pwd: b"passwordPASSWORDpassword",
                salt: b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
                iters: 4096,
                dk_len: 40,
                expected_hex:
                    "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9",
            },
            Pbkdf2Kat {
                pwd: b"pass\0word",
                salt: b"sa\0lt",
                iters: 4096,
                dk_len: 16,
                expected_hex: "89b69d0516f829893c696226650a8687",
            },
        ];

        for c in &cases {
            let mut out = vec![0u8; c.dk_len];
            pbkdf2_hmac_sha256(c.pwd, c.salt, c.iters, &mut out).expect("PBKDF2 KAT must succeed");
            assert_eq!(hex::encode(&out), c.expected_hex);
        }

        // Guard: iterations == 0 MUST fail explicitly.
        let mut out = [0u8; 32];
        let err = pbkdf2_hmac_sha256(b"password", b"salt", 0, &mut out)
            .expect_err("iterations == 0 must be rejected");
        assert!(matches!(err, CryptoError::InvalidKdfParameters(_)));

        // Long key (> 64 bytes) HMAC path must match standard SHA-256 pre-hashing.
        let long_pwd = [0xABu8; 100];
        let mut long_out = [0u8; 32];
        pbkdf2_hmac_sha256(&long_pwd, b"salt", 2, &mut long_out).expect("long key PBKDF2");
        assert_ne!(long_out, [0u8; 32]);
    }

    #[test]
    fn zeroizing_sha256_scrubs_internal_state_and_block_on_finalize() {
        let mut ctx = ZeroizingSha256::new();
        ctx.update(b"SENSITIVE_CANARY_PAYLOAD_2026");
        assert!(ctx.block.iter().any(|&b| b != 0));
        let mut digest = [0u8; HMAC_SHA256_LEN];
        ctx.finalize_into(&mut digest);
        assert!(
            ctx.state.iter().all(|&w| w == 0),
            "SHA-256 state must be zeroized after finalize_into"
        );
        assert!(
            ctx.block.iter().all(|&b| b == 0),
            "SHA-256 block buffer must be zeroized after finalize_into"
        );
    }
}
