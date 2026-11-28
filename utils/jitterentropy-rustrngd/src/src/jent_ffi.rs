//! FFI bindings for jitterentropy-library.
//!
//! Only the symbols required by this daemon are declared.

use libc::{c_char, c_int, c_uint, size_t, ssize_t};
use std::ptr::NonNull;
use zeroize::Zeroize;

/// Default minimum oversampling rate in jitterentropy-library 3.7.0.
pub const JENT_MIN_OSR: c_uint = 3;

/// Require the hardware timer during the self-test and entropy collection.
pub const JENT_DISABLE_INTERNAL_TIMER: c_uint = 1 << 4;

/// Force FIPS-140 / SP800-90B compliant mode.
pub const JENT_FORCE_FIPS: c_uint = 1 << 5;

/// Enable BSI AIS 20/31 NTG.1 mode.
pub const JENT_NTG1: c_uint = 1 << 6;

/// Size of the partial block buffer in jitterentropy's C context.
const SHA3_PARTIAL_SIZE: usize = 136;

pub const SHA3_512_DIGEST_SIZE: usize = 64;
pub const SHA3_512_BLOCK_SIZE: usize = (1600 - 2 * 512) / 8;

/// Opaque entropy collector handle returned by jent_entropy_collector_alloc().
#[repr(C)]
struct RandData {
    _data: [u8; 0],
    _marker: core::marker::PhantomData<(*mut u8, core::marker::PhantomPinned)>,
}

pub struct EntropyCollector(NonNull<RandData>);

impl EntropyCollector {
    /// # Safety
    /// The startup self-test must have succeeded. Collector allocation may
    /// reinitialize jitterentropy, so no other thread may use it concurrently.
    pub unsafe fn new(osr: c_uint, flags: c_uint) -> Option<Self> {
        let ptr = jent_entropy_collector_alloc(osr, flags);
        NonNull::new(ptr).map(Self)
    }

    /// Return the number of bytes written or a negative library error code.
    pub fn read(&mut self, buf: &mut [u8]) -> ssize_t {
        unsafe { jent_read_entropy(self.0.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) }
    }
}

impl Drop for EntropyCollector {
    fn drop(&mut self) {
        unsafe { jent_entropy_collector_free(self.0.as_ptr()) };
    }
}

/// SHA-3 hash context, matching `struct jent_sha_ctx` from jitterentropy-sha3.h.
///
/// Stack-allocated and passed to `jent_sha3_256_init` / `jent_sha3_update` /
/// `jent_sha3_final`. Layout is C-compatible (`#[repr(C)]`) so Rust and C
/// agree on field offsets and alignment for the target ABI.
#[repr(C)]
#[derive(Zeroize)]
pub struct Sha3Ctx {
    pub state: [u64; 25],
    pub partial: [u8; SHA3_PARTIAL_SIZE],
    pub msg_len: usize,
    pub r: u8,
    pub rword: u8,
    pub digestsize: u8,
    pub padding: u8,
    pub initially_seeded: u8,
}

impl Sha3Ctx {
    pub fn sha3_512() -> Self {
        let mut ctx = Self {
            state: [0; 25],
            partial: [0; SHA3_PARTIAL_SIZE],
            msg_len: 0,
            r: 0,
            rword: 0,
            digestsize: 0,
            padding: 0,
            initially_seeded: 0,
        };
        // Reuse the SHA-3 state initialization and padding. Update and final
        // read the rate and digest size from the context.
        unsafe { jent_sha3_256_init(&mut ctx) };
        ctx.r = SHA3_512_BLOCK_SIZE as u8;
        ctx.rword = (SHA3_512_BLOCK_SIZE / core::mem::size_of::<u64>()) as u8;
        ctx.digestsize = SHA3_512_DIGEST_SIZE as u8;
        ctx
    }
}

extern "C" {
    /// Run the SHA-3 known-answer test.
    /// Returns 0 on success, nonzero on failure.
    pub fn jent_sha3_tester() -> c_int;

    /// Run the jitterentropy self-test with the collector's configuration.
    /// Returns 0 on success, nonzero on failure.
    pub fn jent_entropy_init_ex(osr: c_uint, flags: c_uint) -> c_int;

    /// Allocate an entropy collector.
    ///
    /// # Parameters
    /// - `osr`: oversampling rate; pass JENT_MIN_OSR or higher
    /// - `flags`: bitfield; use JENT_FORCE_FIPS for SP800-90B compliance
    ///
    /// Returns NULL on failure.
    fn jent_entropy_collector_alloc(osr: c_uint, flags: c_uint) -> *mut RandData;

    /// Free an entropy collector.
    fn jent_entropy_collector_free(ec: *mut RandData);

    /// Read `len` bytes of entropy into `data`.
    ///
    /// Used (rather than jent_read_entropy_safe) when JENT_FORCE_FIPS is set,
    /// because _safe allows H_submitter to change, violating SP800-90B.
    ///
    /// Returns number of bytes written on success, negative error code on failure.
    fn jent_read_entropy(ec: *mut RandData, data: *mut c_char, len: size_t) -> ssize_t;

    /// Initialize a SHA3-256 hash context.
    pub fn jent_sha3_256_init(ctx: *mut Sha3Ctx);

    /// Absorb `inlen` bytes from `input` into the hash context.
    pub fn jent_sha3_update(ctx: *mut Sha3Ctx, input: *const u8, inlen: usize);

    /// Finalize the hash and write `ctx.digestsize` bytes to `digest`.
    pub fn jent_sha3_final(ctx: *mut Sha3Ctx, digest: *mut u8);
}
