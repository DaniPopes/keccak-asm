//! Hashing several messages at once, with one Keccak state per vector lane.
//!
//! Each of the 25 state words is a vector that holds that word for every message in the batch,
//! so one Keccak-f[1600] pass on the vectors permutes all states together.

use super::{tail, word, RC};
use core::{
    array,
    mem::{transmute, MaybeUninit},
    ptr,
};
use digest::{typenum::Unsigned, Output, OutputSizeUser};
use simd::*;

#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

#[cfg(target_arch = "x86_64")]
mod avx512_rt;

cfg_if::cfg_if! {
    if #[cfg(all(target_arch = "x86_64", target_feature = "avx512f"))] {
        mod avx512;
        use avx512 as simd;
    } else if #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))] {
        mod avx2;
        use avx2 as simd;
    } else if #[cfg(all(target_arch = "aarch64", target_feature = "neon", target_endian = "little"))] {
        mod neon;
        use neon as simd;
    } else {
        mod scalar;
        use scalar as simd;
    }
}

pub(crate) const BATCH_LANES: usize = LANES;

/// The largest rate in 64-bit words, used by Keccak-224.
const MAX_RATE_WORDS: usize = 18;

#[inline]
pub(crate) fn digest_batch<H: OutputSizeUser, const RATE: usize, const PAD: u8, T: AsRef<[u8]>>(
    inputs: &[T],
    out: &mut [Output<H>],
) {
    assert_eq!(inputs.len(), out.len(), "inputs and out must have the same length");
    #[cfg(target_arch = "x86_64")]
    if inputs.len() > 1 && avx512_rt::is_available() {
        unsafe { avx512_rt::digest_lanes::<H, RATE, PAD, T>(inputs, out) };
        return;
    }
    // A vector pass costs a little more than hashing one message alone.
    if LANES == 1 || inputs.len() <= 1 {
        for (input, out) in inputs.iter().zip(out) {
            *out = unsafe { super::digest::<H, RATE, PAD>(input.as_ref()) };
        }
        return;
    }
    unsafe { digest_lanes::<H, RATE, PAD, T>(inputs, out) }
}

#[inline(never)]
unsafe fn digest_lanes<H: OutputSizeUser, const RATE: usize, const PAD: u8, T: AsRef<[u8]>>(
    inputs: &[T],
    out: &mut [Output<H>],
) {
    // Specialize for common lengths to load input words directly into the state, as `digest`
    // does for one message.
    if const { RATE == 136 && PAD == crate::KECCAK } {
        let len = inputs[0].as_ref().len();
        if matches!(len, 20 | 32 | 64) && inputs.iter().all(|input| input.as_ref().len() == len) {
            for (inputs, out) in inputs.chunks(LANES).zip(out.chunks_mut(LANES)) {
                // Unused lanes repeat the first input. Each slice is read once: `as_ref` may
                // return a different one on every call.
                let ptrs = array::from_fn(|i| {
                    let input = inputs.get(i).unwrap_or(&inputs[0]).as_ref();
                    assert_eq!(input.len(), len, "`as_ref` returned a different length");
                    input.as_ptr()
                });
                let base = out.as_mut_ptr();
                let dst = array::from_fn(|i| {
                    if i < out.len() {
                        base.add(i).cast()
                    } else {
                        ptr::null_mut()
                    }
                });
                match len {
                    20 => digest_lanes_const::<H, RATE, PAD, 20>(ptrs, dst),
                    32 => digest_lanes_const::<H, RATE, PAD, 32>(ptrs, dst),
                    _ => digest_lanes_const::<H, RATE, PAD, 64>(ptrs, dst),
                }
            }
            return;
        }
    }
    digest_lanes_dyn::<H, RATE, PAD, T>(inputs, out)
}

#[inline(always)]
unsafe fn digest_lanes_const<
    H: OutputSizeUser,
    const RATE: usize,
    const PAD: u8,
    const LEN: usize,
>(
    ptrs: [*const u8; LANES],
    dst: [*mut u8; LANES],
) {
    const { assert!(LEN < RATE) };
    let tails = ptrs.map(|ptr| tail::<PAD>(ptr, LEN));
    let mut state = [set([0; LANES]); 25];
    seq!(i in 0..25 => {
        if i < RATE / 8 {
            state[i] = set(array::from_fn(|lane| word::<PAD>(ptrs[lane], LEN, RATE, i, tails[lane])));
        }
    });
    permute_out::<H>(&mut state);
    squeeze::<H>(&state, dst);
    #[cfg(feature = "zeroize")]
    state.zeroize();
}

/// Streams messages through the lanes: a lane takes the next message as soon as its message
/// finishes, so lanes stay busy whatever the mix of lengths.
#[inline(always)]
unsafe fn digest_lanes_dyn<H: OutputSizeUser, const RATE: usize, const PAD: u8, T: AsRef<[u8]>>(
    inputs: &[T],
    out: &mut [Output<H>],
) {
    let mut lanes = Lanes::<RATE, PAD, T> {
        feeder: Feeder::new(inputs),
        out: out.as_mut_ptr().cast(),
        out_len: H::OutputSize::USIZE,
        msg: [usize::MAX; LANES],
        ptr: [ptr::null(); LANES],
        rem: [0; LANES],
        pad: [MaybeUninit::uninit(); LANES],
    };
    // There are at least two inputs, so the first block exists, and it starts every busy lane.
    let block = lanes.next_block().unwrap_unchecked();
    let state = array::from_fn(|i| if i < RATE / 8 { block.cols[i] } else { set([0; LANES]) });
    // Wiped on unwinding too, since `as_ref` may panic.
    #[cfg(feature = "zeroize")]
    let mut state = zeroize::Zeroizing::new(state);
    #[cfg(not(feature = "zeroize"))]
    let mut state = state;
    let mut done = block.done;
    loop {
        // When no lane continues its message, only the digest words are read again.
        if lanes.msg == [usize::MAX; LANES] {
            permute_out::<H>(&mut state);
        } else {
            permute(&mut state);
        }
        if done != [ptr::null_mut(); LANES] {
            squeeze::<H>(&state, done);
        }
        let Some(block) = lanes.next_block() else { break };
        // Lanes that start a new message absorb into a zero state.
        let keep = set(block.fresh.map(|fresh| !fresh));
        for (word, col) in state.iter_mut().zip(&block.cols).take(RATE / 8) {
            *word = and_xor(*word, keep, *col);
        }
        if block.fresh != [0; LANES] {
            for word in &mut state[RATE / 8..] {
                *word = and(*word, keep);
            }
        }
        done = block.done;
    }
}

/// The next block of every lane, as state words.
struct Block {
    cols: [V; MAX_RATE_WORDS],
    /// All ones in lanes that start a new message with this block.
    fresh: [u64; LANES],
    /// Where to write the digest of lanes whose message ends with this block, or null.
    done: [*mut u8; LANES],
}

struct Lanes<'a, const RATE: usize, const PAD: u8, T> {
    feeder: Feeder<'a, RATE, T>,
    out: *mut u8,
    out_len: usize,
    /// Index of each lane's message, or `usize::MAX` for a free lane.
    msg: [usize; LANES],
    ptr: [*const u8; LANES],
    rem: [usize; LANES],
    /// The padded last block of each lane's message, written before it is read.
    pad: [MaybeUninit<[u64; MAX_RATE_WORDS]>; LANES],
}

#[cfg(feature = "zeroize")]
impl<const RATE: usize, const PAD: u8, T> Drop for Lanes<'_, RATE, PAD, T> {
    fn drop(&mut self) {
        self.pad.zeroize();
    }
}

impl<const RATE: usize, const PAD: u8, T: AsRef<[u8]>> Lanes<'_, RATE, PAD, T> {
    #[inline(always)]
    /// Returns `None` once every message is hashed.
    unsafe fn next_block(&mut self) -> Option<Block> {
        let mut fresh = [0; LANES];
        let mut done = [ptr::null_mut(); LANES];
        let mut active = false;
        let mut rows = [ptr::null::<u64>(); LANES];
        for lane in 0..LANES {
            if self.msg[lane] == usize::MAX {
                if let Some(i) = self.feeder.next() {
                    let input = self.feeder.inputs[i].as_ref();
                    self.msg[lane] = i;
                    self.ptr[lane] = input.as_ptr();
                    self.rem[lane] = input.len();
                    fresh[lane] = !0;
                }
            }
            if self.msg[lane] == usize::MAX {
                continue;
            }
            active = true;
            let rem = self.rem[lane];
            if rem >= RATE {
                rows[lane] = self.ptr[lane].cast();
                self.ptr[lane] = self.ptr[lane].add(RATE);
                self.rem[lane] = rem - RATE;
            } else {
                let block = self.pad[lane].as_mut_ptr().cast::<u8>();
                copy_tail::<RATE>(block, self.ptr[lane], rem);
                rows[lane] = block.cast();
                *block.add(rem) = PAD;
                *block.add(RATE - 1) |= 0x80;
                done[lane] = self.out.add(self.msg[lane] * self.out_len);
                self.msg[lane] = usize::MAX;
            }
        }
        if !active {
            return None;
        }
        // Free lanes load an active lane's row; what they absorb is never read.
        let any = rows.into_iter().find(|row| !row.is_null()).unwrap_unchecked();
        let cols = load_cols::<RATE>(rows.map(|row| if row.is_null() { any } else { row }));
        Some(Block { cols, fresh, done })
    }
}

/// Copies the last `len < RATE` bytes of a message to the start of `dst` and zeroes the rest of
/// its first `RATE` bytes.
#[inline(always)]
unsafe fn copy_tail<const RATE: usize>(dst: *mut u8, src: *const u8, len: usize) {
    cfg_if::cfg_if! {
        if #[cfg(all(target_arch = "x86_64", target_feature = "avx512bw"))] {
            use core::arch::x86_64::*;
            // Masked loads read only the message's bytes and zero the rest of each chunk.
            const { assert!(RATE <= 144) };
            let mask = |start: usize| match len.saturating_sub(start) {
                n @ 0..64 => (1 << n) - 1,
                _ => !0,
            };
            let lo = _mm512_maskz_loadu_epi8(mask(0), src.cast());
            let hi = _mm512_maskz_loadu_epi8(mask(64), src.wrapping_add(64).cast());
            _mm512_storeu_si512(dst.cast(), lo);
            _mm512_storeu_si512(dst.add(64).cast(), hi);
            if RATE > 128 {
                // A 512-bit load, since the 128-bit form also needs AVX-512VL.
                let top = _mm512_maskz_loadu_epi8(mask(128) & 0xffff, src.wrapping_add(128).cast());
                _mm_storeu_si128(dst.add(128).cast(), _mm512_castsi512_si128(top));
            }
        } else {
            ptr::write_bytes(dst, 0, RATE);
            ptr::copy_nonoverlapping(src, dst, len);
        }
    }
}

/// Loads one rate block from each row as state words.
#[inline(always)]
unsafe fn load_cols<const RATE: usize>(rows: [*const u64; LANES]) -> [V; MAX_RATE_WORDS] {
    let mut cols = [set([0; LANES]); MAX_RATE_WORDS];
    // Whole groups of `LANES` words load as rows and transpose into state words; the rest load
    // one word per row.
    let grouped = RATE / 8 / LANES * LANES;
    seq!(i in 0..18 => {
        if i < grouped && i.is_multiple_of(LANES) {
            let words = load_transposed(rows.map(|row| row.add(i)));
            cols[i..i + LANES].copy_from_slice(&words);
        } else if i >= grouped && i < RATE / 8 {
            cols[i] = set(rows.map(|row| row.add(i).read_unaligned()));
        }
    });
    cols
}

/// Block-count buckets for feeding long messages first; the last one holds everything longer.
const BUCKETS: usize = 5;

/// Batches at least this large are fed in input order: the lanes that idle at the end matter
/// little next to the total, and scanning the buckets would cost more than it saves.
const ORDERED_MIN: usize = 256;

/// Yields message indices from the most blocks to the fewest, without allocating, so that the
/// lanes finish close together.
struct Feeder<'a, const RATE: usize, T> {
    inputs: &'a [T],
    bucket: usize,
    pos: usize,
    /// Messages not yet yielded in each bucket, or `None` to feed in input order.
    left: Option<[usize; BUCKETS]>,
    /// The bucket of each message, read once since `as_ref` may change between calls.
    buckets: [MaybeUninit<u8>; ORDERED_MIN],
}

impl<'a, const RATE: usize, T: AsRef<[u8]>> Feeder<'a, RATE, T> {
    #[inline(always)]
    fn new(inputs: &'a [T]) -> Self {
        let mut buckets = [MaybeUninit::uninit(); ORDERED_MIN];
        let left = (inputs.len() < ORDERED_MIN).then(|| {
            let mut left = [0; BUCKETS];
            for (input, slot) in inputs.iter().zip(&mut buckets) {
                let bucket = (input.as_ref().len() / RATE).min(BUCKETS - 1);
                slot.write(bucket as u8);
                left[bucket] += 1;
            }
            left
        });
        let mut feeder = Self { inputs, bucket: BUCKETS - 1, pos: 0, left, buckets };
        feeder.skip_empty();
        feeder
    }

    #[inline(always)]
    fn skip_empty(&mut self) {
        if let Some(left) = &self.left {
            while self.bucket > 0 && left[self.bucket] == 0 {
                self.bucket -= 1;
                self.pos = 0;
            }
        }
    }

    #[inline(always)]
    fn next(&mut self) -> Option<usize> {
        let Some(left) = &mut self.left else {
            let i = self.pos;
            self.pos += 1;
            return (i < self.inputs.len()).then_some(i);
        };
        if left[self.bucket] == 0 {
            return None;
        }
        // SAFETY: `new` wrote the first `inputs.len()` buckets, and `left` counts exactly those.
        while unsafe { self.buckets[self.pos].assume_init() } as usize != self.bucket {
            self.pos += 1;
        }
        let i = self.pos;
        self.pos += 1;
        left[self.bucket] -= 1;
        self.skip_empty();
        Some(i)
    }
}

/// Writes the digest of each lane with a non-null destination.
#[inline(always)]
unsafe fn squeeze<H: OutputSizeUser>(state: &[V; 25], dst: [*mut u8; LANES]) {
    let len = H::OutputSize::USIZE;
    let mut words = [[0; LANES]; 8];
    seq!(i in 0..8 => {
        if i * 8 < len {
            words[i] = get(state[i]);
        }
    });
    for (lane, dst) in dst.into_iter().enumerate() {
        if dst.is_null() {
            continue;
        }
        seq!(i in 0..8 => {
            if i * 8 < len {
                let word = words[i][lane].to_le_bytes();
                ptr::copy_nonoverlapping(word.as_ptr(), dst.add(i * 8), (len - i * 8).min(8));
            }
        });
    }
}

#[inline(always)]
unsafe fn set(words: [u64; LANES]) -> V {
    transmute(words)
}

#[inline(always)]
unsafe fn get(v: V) -> [u64; LANES] {
    transmute(v)
}

#[inline(always)]
unsafe fn permute(a: &mut [V; 25]) {
    permute_rows::<5>(a)
}

/// Runs Keccak-f[1600], computing only the digest words of `H` in the last round.
#[inline(always)]
unsafe fn permute_out<H: OutputSizeUser>(a: &mut [V; 25]) {
    match H::OutputSize::USIZE.div_ceil(40) {
        1 => permute_rows::<1>(a),
        2 => permute_rows::<2>(a),
        _ => permute(a),
    }
}

/// Runs Keccak-f[1600], but computes only the first `ROWS` rows of the last round, enough for
/// the digest words that a squeeze reads.
#[inline(always)]
unsafe fn permute_rows<const ROWS: usize>(a: &mut [V; 25]) {
    let parity = |a: &[V; 25]| {
        array::from_fn::<_, 5, _>(|x| {
            xor3(xor(a[x], a[x + 5]), xor(a[x + 10], a[x + 15]), a[x + 20])
        })
    };
    let mut c = parity(a);
    for &rc in &RC[..23] {
        if !CARRY_PARITY {
            c = parity(a);
        }
        round::<5>(a, &mut c, rc);
    }
    if !CARRY_PARITY {
        c = parity(a);
    }
    round::<ROWS>(a, &mut c, RC[23]);
}

/// One round, computing only the first `ROWS` output rows. With [`CARRY_PARITY`], also turns
/// `c` into the column parities of the output.
#[inline(always)]
unsafe fn round<const ROWS: usize>(a: &mut [V; 25], c: &mut [V; 5], rc: u64) {
    let [c0, c1, c2, c3, c4] = *c;
    let d0 = theta(c4, c1);
    let d1 = theta(c0, c2);
    let d2 = theta(c1, c3);
    let d3 = theta(c2, c4);
    let d4 = theta(c3, c0);
    // Row-major: each output row needs only its five rotated words, which keeps register
    // pressure low.
    let [e0, e1, e2, e3, e4] = if ROWS > 0 {
        let b0 = xor(a[0], d0);
        let b1 = rho::<44, 20>(a[6], d1);
        let b2 = rho::<43, 21>(a[12], d2);
        let b3 = rho::<21, 43>(a[18], d3);
        let b4 = rho::<14, 50>(a[24], d4);
        [
            xor(chi(b0, b1, b2), splat(rc)),
            chi(b1, b2, b3),
            chi(b2, b3, b4),
            chi(b3, b4, b0),
            chi(b4, b0, b1),
        ]
    } else {
        [a[0], a[1], a[2], a[3], a[4]]
    };
    if CARRY_PARITY {
        *c = [e0, e1, e2, e3, e4];
    }
    let [e5, e6, e7, e8, e9] = if ROWS > 1 {
        let b5 = rho::<28, 36>(a[3], d3);
        let b6 = rho::<20, 44>(a[9], d4);
        let b7 = rho::<3, 61>(a[10], d0);
        let b8 = rho::<45, 19>(a[16], d1);
        let b9 = rho::<61, 3>(a[22], d2);
        [chi(b5, b6, b7), chi(b6, b7, b8), chi(b7, b8, b9), chi(b8, b9, b5), chi(b9, b5, b6)]
    } else {
        [a[5], a[6], a[7], a[8], a[9]]
    };
    if CARRY_PARITY {
        *c = array::from_fn(|x| xor(c[x], [e5, e6, e7, e8, e9][x]));
    }
    let [e10, e11, e12, e13, e14] = if ROWS > 2 {
        let b10 = rho::<1, 63>(a[1], d1);
        let b11 = rho::<6, 58>(a[7], d2);
        let b12 = rho::<25, 39>(a[13], d3);
        let b13 = rho::<8, 56>(a[19], d4);
        let b14 = rho::<18, 46>(a[20], d0);
        [
            chi(b10, b11, b12),
            chi(b11, b12, b13),
            chi(b12, b13, b14),
            chi(b13, b14, b10),
            chi(b14, b10, b11),
        ]
    } else {
        [a[10], a[11], a[12], a[13], a[14]]
    };
    if CARRY_PARITY {
        *c = array::from_fn(|x| xor(c[x], [e10, e11, e12, e13, e14][x]));
    }
    let [e15, e16, e17, e18, e19] = if ROWS > 3 {
        let b15 = rho::<27, 37>(a[4], d4);
        let b16 = rho::<36, 28>(a[5], d0);
        let b17 = rho::<10, 54>(a[11], d1);
        let b18 = rho::<15, 49>(a[17], d2);
        let b19 = rho::<56, 8>(a[23], d3);
        [
            chi(b15, b16, b17),
            chi(b16, b17, b18),
            chi(b17, b18, b19),
            chi(b18, b19, b15),
            chi(b19, b15, b16),
        ]
    } else {
        [a[15], a[16], a[17], a[18], a[19]]
    };
    if CARRY_PARITY {
        *c = array::from_fn(|x| xor(c[x], [e15, e16, e17, e18, e19][x]));
    }
    let [e20, e21, e22, e23, e24] = if ROWS > 4 {
        let b20 = rho::<62, 2>(a[2], d2);
        let b21 = rho::<55, 9>(a[8], d3);
        let b22 = rho::<39, 25>(a[14], d4);
        let b23 = rho::<41, 23>(a[15], d0);
        let b24 = rho::<2, 62>(a[21], d1);
        [
            chi(b20, b21, b22),
            chi(b21, b22, b23),
            chi(b22, b23, b24),
            chi(b23, b24, b20),
            chi(b24, b20, b21),
        ]
    } else {
        [a[20], a[21], a[22], a[23], a[24]]
    };
    if CARRY_PARITY {
        *c = array::from_fn(|x| xor(c[x], [e20, e21, e22, e23, e24][x]));
    }
    *a = [
        e0, e1, e2, e3, e4, e5, e6, e7, e8, e9, e10, e11, e12, e13, e14, e15, e16, e17, e18, e19,
        e20, e21, e22, e23, e24,
    ];
}
