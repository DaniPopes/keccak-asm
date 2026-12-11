//! Eight-way AVX-512F+VL+BW Keccak batch engine (usable both at compile time and via runtime
//! `#[target_feature]` dispatch).
//!
//! Uses Zen 5 / x86-64 optimal balanced 2-level parity (`30 vpternlogq` per round), pruned
//! final Round 23 (`permute_out`), sparse Round 0 + unnormalized 8x32 vectorized load/store
//! for 32-byte batches, and AVX-512BW masked tail loads (zero `memset`/`memcpy` calls).

use super::super::{tail, word, RC};
use core::{
    arch::x86_64::*,
    array,
    mem::{transmute, MaybeUninit},
    ptr,
};
use digest::{typenum::Unsigned, Output, OutputSizeUser};

#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

use core::sync::atomic::{AtomicU8, Ordering};

const UNKNOWN: u8 = 0;
const ABSENT: u8 = 1;
const PRESENT: u8 = 2;

static AVX512_VLBW: AtomicU8 = AtomicU8::new(UNKNOWN);

/// Returns whether the CPU and OS support AVX-512F + AVX-512VL + AVX-512BW at runtime.
#[inline(always)]
pub(super) fn is_available() -> bool {
    if cfg!(all(
        target_feature = "avx512f",
        target_feature = "avx512vl",
        target_feature = "avx512bw"
    )) {
        return false;
    }
    match AVX512_VLBW.load(Ordering::Relaxed) {
        UNKNOWN => detect(),
        state => state == PRESENT,
    }
}

#[cold]
#[inline(never)]
fn detect() -> bool {
    let present = unsafe { supported() };
    AVX512_VLBW.store(if present { PRESENT } else { ABSENT }, Ordering::Relaxed);
    present
}

unsafe fn supported() -> bool {
    const OSXSAVE: u32 = 1 << 27;
    const AVX512F: u32 = 1 << 16;
    const AVX512BW: u32 = 1 << 30;
    const AVX512VL: u32 = 1 << 31;
    // XMM, YMM, opmask, upper ZMM and ZMM16-31 state.
    const XCR0: u64 = 0xe6;

    if __cpuid(0).eax < 7 || __cpuid(1).ecx & OSXSAVE == 0 || xcr0() & XCR0 != XCR0 {
        return false;
    }
    let features = __cpuid_count(7, 0).ebx;
    features & (AVX512F | AVX512VL | AVX512BW) == (AVX512F | AVX512VL | AVX512BW)
}

#[target_feature(enable = "xsave")]
unsafe fn xcr0() -> u64 {
    _xgetbv(0)
}

const LANES: usize = 8;
const MAX_RATE_WORDS: usize = 18;
const BUCKETS: usize = 5;
const ORDERED_MIN: usize = 256;

#[target_feature(enable = "avx512f,avx512vl,avx512bw")]
#[inline]
unsafe fn splat(x: u64) -> __m512i {
    _mm512_set1_epi64(x as i64)
}

#[target_feature(enable = "avx512f,avx512vl,avx512bw")]
#[inline]
unsafe fn set(words: [u64; LANES]) -> __m512i {
    transmute(words)
}

#[target_feature(enable = "avx512f,avx512vl,avx512bw")]
#[inline]
unsafe fn get(v: __m512i) -> [u64; LANES] {
    transmute(v)
}

#[target_feature(enable = "avx512f,avx512vl,avx512bw")]
#[inline]
unsafe fn load_transposed(rows: [*const u64; LANES]) -> [__m512i; LANES] {
    let r = rows.map(|row| _mm512_loadu_si512(row.cast()));
    let t0 = _mm512_unpacklo_epi64(r[0], r[1]);
    let t1 = _mm512_unpackhi_epi64(r[0], r[1]);
    let t2 = _mm512_unpacklo_epi64(r[2], r[3]);
    let t3 = _mm512_unpackhi_epi64(r[2], r[3]);
    let t4 = _mm512_unpacklo_epi64(r[4], r[5]);
    let t5 = _mm512_unpackhi_epi64(r[4], r[5]);
    let t6 = _mm512_unpacklo_epi64(r[6], r[7]);
    let t7 = _mm512_unpackhi_epi64(r[6], r[7]);
    let u0 = _mm512_shuffle_i64x2::<0x88>(t0, t2);
    let u1 = _mm512_shuffle_i64x2::<0xdd>(t0, t2);
    let u2 = _mm512_shuffle_i64x2::<0x88>(t1, t3);
    let u3 = _mm512_shuffle_i64x2::<0xdd>(t1, t3);
    let u4 = _mm512_shuffle_i64x2::<0x88>(t4, t6);
    let u5 = _mm512_shuffle_i64x2::<0xdd>(t4, t6);
    let u6 = _mm512_shuffle_i64x2::<0x88>(t5, t7);
    let u7 = _mm512_shuffle_i64x2::<0xdd>(t5, t7);
    [
        _mm512_shuffle_i64x2::<0x88>(u0, u4),
        _mm512_shuffle_i64x2::<0x88>(u2, u6),
        _mm512_shuffle_i64x2::<0x88>(u1, u5),
        _mm512_shuffle_i64x2::<0x88>(u3, u7),
        _mm512_shuffle_i64x2::<0xdd>(u0, u4),
        _mm512_shuffle_i64x2::<0xdd>(u2, u6),
        _mm512_shuffle_i64x2::<0xdd>(u1, u5),
        _mm512_shuffle_i64x2::<0xdd>(u3, u7),
    ]
}

/// Balanced 2-level column parity + row-ordered Rho/Pi/Chi (30 `vpternlogq` per round).
#[target_feature(enable = "avx512f,avx512vl,avx512bw")]
#[inline]
unsafe fn round<const ROWS: usize>(a: &mut [__m512i; 25], rc: u64) {
    let c0 = _mm512_ternarylogic_epi64::<0x96>(
        _mm512_xor_si512(a[0], a[5]),
        _mm512_xor_si512(a[10], a[15]),
        a[20],
    );
    let c1 = _mm512_ternarylogic_epi64::<0x96>(
        _mm512_xor_si512(a[1], a[6]),
        _mm512_xor_si512(a[11], a[16]),
        a[21],
    );
    let c2 = _mm512_ternarylogic_epi64::<0x96>(
        _mm512_xor_si512(a[2], a[7]),
        _mm512_xor_si512(a[12], a[17]),
        a[22],
    );
    let c3 = _mm512_ternarylogic_epi64::<0x96>(
        _mm512_xor_si512(a[3], a[8]),
        _mm512_xor_si512(a[13], a[18]),
        a[23],
    );
    let c4 = _mm512_ternarylogic_epi64::<0x96>(
        _mm512_xor_si512(a[4], a[9]),
        _mm512_xor_si512(a[14], a[19]),
        a[24],
    );

    let d0 = _mm512_xor_si512(c4, _mm512_rol_epi64::<1>(c1));
    let d1 = _mm512_xor_si512(c0, _mm512_rol_epi64::<1>(c2));
    let d2 = _mm512_xor_si512(c1, _mm512_rol_epi64::<1>(c3));
    let d3 = _mm512_xor_si512(c2, _mm512_rol_epi64::<1>(c4));
    let d4 = _mm512_xor_si512(c3, _mm512_rol_epi64::<1>(c0));

    let b0 = _mm512_xor_si512(a[0], d0);
    let b1 = _mm512_rol_epi64::<44>(_mm512_xor_si512(a[6], d1));
    let b2 = _mm512_rol_epi64::<43>(_mm512_xor_si512(a[12], d2));
    let b3 = _mm512_rol_epi64::<21>(_mm512_xor_si512(a[18], d3));
    let b4 = _mm512_rol_epi64::<14>(_mm512_xor_si512(a[24], d4));
    let e0 = _mm512_xor_si512(_mm512_ternarylogic_epi64::<0xd2>(b0, b1, b2), splat(rc));
    let e1 = _mm512_ternarylogic_epi64::<0xd2>(b1, b2, b3);
    let e2 = _mm512_ternarylogic_epi64::<0xd2>(b2, b3, b4);
    let e3 = _mm512_ternarylogic_epi64::<0xd2>(b3, b4, b0);
    let e4 = if ROWS > 1 { _mm512_ternarylogic_epi64::<0xd2>(b4, b0, b1) } else { a[4] };

    if ROWS == 1 {
        a[0] = e0;
        a[1] = e1;
        a[2] = e2;
        a[3] = e3;
        return;
    }

    let b5 = _mm512_rol_epi64::<28>(_mm512_xor_si512(a[3], d3));
    let b6 = _mm512_rol_epi64::<20>(_mm512_xor_si512(a[9], d4));
    let b7 = _mm512_rol_epi64::<3>(_mm512_xor_si512(a[10], d0));
    let b8 = _mm512_rol_epi64::<45>(_mm512_xor_si512(a[16], d1));
    let b9 = _mm512_rol_epi64::<61>(_mm512_xor_si512(a[22], d2));
    let e5 = _mm512_ternarylogic_epi64::<0xd2>(b5, b6, b7);
    let e6 = _mm512_ternarylogic_epi64::<0xd2>(b6, b7, b8);
    let e7 = _mm512_ternarylogic_epi64::<0xd2>(b7, b8, b9);
    let e8 = if ROWS > 2 { _mm512_ternarylogic_epi64::<0xd2>(b8, b9, b5) } else { a[8] };
    let e9 = if ROWS > 2 { _mm512_ternarylogic_epi64::<0xd2>(b9, b5, b6) } else { a[9] };

    if ROWS == 2 {
        a[0] = e0;
        a[1] = e1;
        a[2] = e2;
        a[3] = e3;
        a[4] = e4;
        a[5] = e5;
        a[6] = e6;
        a[7] = e7;
        return;
    }

    let b10 = _mm512_rol_epi64::<1>(_mm512_xor_si512(a[1], d1));
    let b11 = _mm512_rol_epi64::<6>(_mm512_xor_si512(a[7], d2));
    let b12 = _mm512_rol_epi64::<25>(_mm512_xor_si512(a[13], d3));
    let b13 = _mm512_rol_epi64::<8>(_mm512_xor_si512(a[19], d4));
    let b14 = _mm512_rol_epi64::<18>(_mm512_xor_si512(a[20], d0));
    let e10 = _mm512_ternarylogic_epi64::<0xd2>(b10, b11, b12);
    let e11 = _mm512_ternarylogic_epi64::<0xd2>(b11, b12, b13);
    let e12 = _mm512_ternarylogic_epi64::<0xd2>(b12, b13, b14);
    let e13 = _mm512_ternarylogic_epi64::<0xd2>(b13, b14, b10);
    let e14 = _mm512_ternarylogic_epi64::<0xd2>(b14, b10, b11);

    let b15 = _mm512_rol_epi64::<27>(_mm512_xor_si512(a[4], d4));
    let b16 = _mm512_rol_epi64::<36>(_mm512_xor_si512(a[5], d0));
    let b17 = _mm512_rol_epi64::<10>(_mm512_xor_si512(a[11], d1));
    let b18 = _mm512_rol_epi64::<15>(_mm512_xor_si512(a[17], d2));
    let b19 = _mm512_rol_epi64::<56>(_mm512_xor_si512(a[23], d3));
    let e15 = _mm512_ternarylogic_epi64::<0xd2>(b15, b16, b17);
    let e16 = _mm512_ternarylogic_epi64::<0xd2>(b16, b17, b18);
    let e17 = _mm512_ternarylogic_epi64::<0xd2>(b17, b18, b19);
    let e18 = _mm512_ternarylogic_epi64::<0xd2>(b18, b19, b15);
    let e19 = _mm512_ternarylogic_epi64::<0xd2>(b19, b15, b16);

    let b20 = _mm512_rol_epi64::<62>(_mm512_xor_si512(a[2], d2));
    let b21 = _mm512_rol_epi64::<55>(_mm512_xor_si512(a[8], d3));
    let b22 = _mm512_rol_epi64::<39>(_mm512_xor_si512(a[14], d4));
    let b23 = _mm512_rol_epi64::<41>(_mm512_xor_si512(a[15], d0));
    let b24 = _mm512_rol_epi64::<2>(_mm512_xor_si512(a[21], d1));
    let e20 = _mm512_ternarylogic_epi64::<0xd2>(b20, b21, b22);
    let e21 = _mm512_ternarylogic_epi64::<0xd2>(b21, b22, b23);
    let e22 = _mm512_ternarylogic_epi64::<0xd2>(b22, b23, b24);
    let e23 = _mm512_ternarylogic_epi64::<0xd2>(b23, b24, b20);
    let e24 = _mm512_ternarylogic_epi64::<0xd2>(b24, b20, b21);

    *a = [
        e0, e1, e2, e3, e4, e5, e6, e7, e8, e9, e10, e11, e12, e13, e14, e15, e16, e17, e18, e19,
        e20, e21, e22, e23, e24,
    ];
}

#[target_feature(enable = "avx512f,avx512vl,avx512bw")]
#[inline]
unsafe fn permute(a: &mut [__m512i; 25]) {
    for &rc in &RC {
        round::<5>(a, rc);
    }
}

#[target_feature(enable = "avx512f,avx512vl,avx512bw")]
#[inline]
unsafe fn permute_out<H: OutputSizeUser>(a: &mut [__m512i; 25]) {
    for &rc in &RC[..23] {
        round::<5>(a, rc);
    }
    match H::OutputSize::USIZE.div_ceil(40) {
        1 => round::<1>(a, RC[23]),
        2 => round::<2>(a, RC[23]),
        _ => round::<5>(a, RC[23]),
    }
}

/// Sparse Round 0 + rounds 1..22 + pruned Round 23 for 8-way Keccak-256 of 32-byte inputs.
/// Uses unnormalized lane order `[0, 2, 1, 3, 4, 6, 5, 7]` to eliminate `vpermutexvar` shuffles.
#[target_feature(enable = "avx512f,avx512vl,avx512bw")]
#[inline]
unsafe fn digest_lanes_32b_keccak256(ptrs: [*const u8; LANES], out_base: *mut u8, count: usize) {
    // Load 4x64B pairs via two 32B loads per pair (inputs may be non-contiguous) in
    // [0,1],[2,3],[4,5],[6,7]
    let load_pair = |p0: *const u8, p1: *const u8| -> __m512i {
        let lo = _mm256_loadu_si256(p0.cast());
        let hi = _mm256_loadu_si256(p1.cast());
        _mm512_inserti64x4::<1>(_mm512_castsi256_si512(lo), hi)
    };
    let r0 = load_pair(ptrs[0], ptrs[1]);
    let r1 = load_pair(ptrs[2], ptrs[3]);
    let r2 = load_pair(ptrs[4], ptrs[5]);
    let r3 = load_pair(ptrs[6], ptrs[7]);

    // Transpose to unnormalized lane order [0, 2, 1, 3, 4, 6, 5, 7]
    let u0 = _mm512_unpacklo_epi64(r0, r1);
    let u1 = _mm512_unpackhi_epi64(r0, r1);
    let u2 = _mm512_unpacklo_epi64(r2, r3);
    let u3 = _mm512_unpackhi_epi64(r2, r3);
    let a0 = _mm512_shuffle_i64x2::<0x88>(u0, u2);
    let a1 = _mm512_shuffle_i64x2::<0x88>(u1, u3);
    let a2 = _mm512_shuffle_i64x2::<0xdd>(u0, u2);
    let a3 = _mm512_shuffle_i64x2::<0xdd>(u1, u3);

    let a4 = splat(0x01);
    let msb = splat(0x8000_0000_0000_0000);

    let c0 = a0;
    let c1 = _mm512_xor_si512(a1, msb);
    let c2 = a2;
    let c3 = a3;
    let c4 = a4;

    let d0 = _mm512_xor_si512(c4, _mm512_rol_epi64::<1>(c1));
    let d1 = _mm512_xor_si512(c0, _mm512_rol_epi64::<1>(c2));
    let d2 = _mm512_xor_si512(c1, _mm512_rol_epi64::<1>(c3));
    let d3 = _mm512_xor_si512(c2, splat(2));
    let d4 = _mm512_xor_si512(c3, _mm512_rol_epi64::<1>(c0));

    let b0 = _mm512_xor_si512(a0, d0);
    let b1 = _mm512_rol_epi64::<44>(d1);
    let b2 = _mm512_rol_epi64::<43>(d2);
    let b3 = _mm512_rol_epi64::<21>(d3);
    let b4 = _mm512_rol_epi64::<14>(d4);

    let b5 = _mm512_rol_epi64::<28>(_mm512_xor_si512(a3, d3));
    let b6 = _mm512_rol_epi64::<20>(d4);
    let b7 = _mm512_rol_epi64::<3>(d0);
    let b8 = _mm512_rol_epi64::<45>(_mm512_xor_si512(msb, d1));
    let b9 = _mm512_rol_epi64::<61>(d2);

    let b10 = _mm512_rol_epi64::<1>(_mm512_xor_si512(a1, d1));
    let b11 = _mm512_rol_epi64::<6>(d2);
    let b12 = _mm512_rol_epi64::<25>(d3);
    let b13 = _mm512_rol_epi64::<8>(d4);
    let b14 = _mm512_rol_epi64::<18>(d0);

    let b15 = _mm512_rol_epi64::<27>(_mm512_xor_si512(a4, d4));
    let b16 = _mm512_rol_epi64::<36>(d0);
    let b17 = _mm512_rol_epi64::<10>(d1);
    let b18 = _mm512_rol_epi64::<15>(d2);
    let b19 = _mm512_rol_epi64::<56>(d3);

    let b20 = _mm512_rol_epi64::<62>(_mm512_xor_si512(a2, d2));
    let b21 = _mm512_rol_epi64::<55>(d3);
    let b22 = _mm512_rol_epi64::<39>(d4);
    let b23 = _mm512_rol_epi64::<41>(d0);
    let b24 = _mm512_rol_epi64::<2>(d1);

    let mut state = [
        _mm512_xor_si512(_mm512_ternarylogic_epi64::<0xd2>(b0, b1, b2), splat(RC[0])),
        _mm512_ternarylogic_epi64::<0xd2>(b1, b2, b3),
        _mm512_ternarylogic_epi64::<0xd2>(b2, b3, b4),
        _mm512_ternarylogic_epi64::<0xd2>(b3, b4, b0),
        _mm512_ternarylogic_epi64::<0xd2>(b4, b0, b1),
        _mm512_ternarylogic_epi64::<0xd2>(b5, b6, b7),
        _mm512_ternarylogic_epi64::<0xd2>(b6, b7, b8),
        _mm512_ternarylogic_epi64::<0xd2>(b7, b8, b9),
        _mm512_ternarylogic_epi64::<0xd2>(b8, b9, b5),
        _mm512_ternarylogic_epi64::<0xd2>(b9, b5, b6),
        _mm512_ternarylogic_epi64::<0xd2>(b10, b11, b12),
        _mm512_ternarylogic_epi64::<0xd2>(b11, b12, b13),
        _mm512_ternarylogic_epi64::<0xd2>(b12, b13, b14),
        _mm512_ternarylogic_epi64::<0xd2>(b13, b14, b10),
        _mm512_ternarylogic_epi64::<0xd2>(b14, b10, b11),
        _mm512_ternarylogic_epi64::<0xd2>(b15, b16, b17),
        _mm512_ternarylogic_epi64::<0xd2>(b16, b17, b18),
        _mm512_ternarylogic_epi64::<0xd2>(b17, b18, b19),
        _mm512_ternarylogic_epi64::<0xd2>(b18, b19, b15),
        _mm512_ternarylogic_epi64::<0xd2>(b19, b15, b16),
        _mm512_ternarylogic_epi64::<0xd2>(b20, b21, b22),
        _mm512_ternarylogic_epi64::<0xd2>(b21, b22, b23),
        _mm512_ternarylogic_epi64::<0xd2>(b22, b23, b24),
        _mm512_ternarylogic_epi64::<0xd2>(b23, b24, b20),
        _mm512_ternarylogic_epi64::<0xd2>(b24, b20, b21),
    ];

    for &rc in &RC[1..23] {
        round::<5>(&mut state, rc);
    }
    round::<1>(&mut state, RC[23]);

    // Reverse transpose from unnormalized [0, 2, 1, 3, 4, 6, 5, 7]
    let t0 = _mm512_unpacklo_epi64(state[0], state[1]);
    let t1 = _mm512_unpackhi_epi64(state[0], state[1]);
    let t2 = _mm512_unpacklo_epi64(state[2], state[3]);
    let t3 = _mm512_unpackhi_epi64(state[2], state[3]);
    // Pair contiguous outputs (0,1), (2,3), (4,5), (6,7)
    let p01 = _mm512_shuffle_i64x2::<0x88>(
        _mm512_shuffle_i64x2::<0x44>(t0, t2),
        _mm512_shuffle_i64x2::<0x44>(t0, t2),
    );
    let _ = p01;
    let q0 = _mm512_shuffle_i64x2::<0x44>(t0, t2); // [0.01, 1.01, 0.23, 1.23]
    let q1 = _mm512_shuffle_i64x2::<0x44>(t1, t3); // [2.01, 3.01, 2.23, 3.23]
    let q2 = _mm512_shuffle_i64x2::<0xee>(t0, t2); // [4.01, 5.01, 4.23, 5.23]
    let q3 = _mm512_shuffle_i64x2::<0xee>(t1, t3); // [6.01, 7.01, 6.23, 7.23]
    let v01 = _mm512_shuffle_i64x2::<0xd8>(q0, q0); // [0, 1]
    let v23 = _mm512_shuffle_i64x2::<0xd8>(q1, q1); // [2, 3]
    let v45 = _mm512_shuffle_i64x2::<0xd8>(q2, q2); // [4, 5]
    let v67 = _mm512_shuffle_i64x2::<0xd8>(q3, q3); // [6, 7]

    if count == 8 {
        _mm512_storeu_si512(out_base.cast(), v01);
        _mm512_storeu_si512(out_base.add(64).cast(), v23);
        _mm512_storeu_si512(out_base.add(128).cast(), v45);
        _mm512_storeu_si512(out_base.add(192).cast(), v67);
    } else {
        let mut buf = MaybeUninit::<[[u8; 32]; 8]>::uninit();
        let bp = buf.as_mut_ptr().cast::<u8>();
        _mm512_storeu_si512(bp.cast(), v01);
        _mm512_storeu_si512(bp.add(64).cast(), v23);
        _mm512_storeu_si512(bp.add(128).cast(), v45);
        _mm512_storeu_si512(bp.add(192).cast(), v67);
        ptr::copy_nonoverlapping(bp, out_base, count * 32);
    }

    #[cfg(feature = "zeroize")]
    state.zeroize();
}

#[target_feature(enable = "avx512f,avx512vl,avx512bw")]
#[inline]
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

#[target_feature(enable = "avx512f,avx512vl,avx512bw")]
#[inline]
unsafe fn copy_tail<const RATE: usize>(dst: *mut u8, src: *const u8, len: usize) {
    const { assert!(RATE <= 144) };
    let mask = |start: usize| match len.saturating_sub(start) {
        n @ 0..64 => (1u64 << n) - 1,
        _ => !0u64,
    };
    let lo = _mm512_maskz_loadu_epi8(mask(0), src.cast());
    let hi = if len > 64 {
        _mm512_maskz_loadu_epi8(mask(64), src.add(64).cast())
    } else {
        _mm512_setzero_si512()
    };
    _mm512_storeu_si512(dst.cast(), lo);
    _mm512_storeu_si512(dst.add(64).cast(), hi);
    if RATE > 128 {
        let top = if len > 128 {
            _mm512_maskz_loadu_epi8(mask(128) & 0xffff, src.add(128).cast())
        } else {
            _mm512_setzero_si512()
        };
        _mm_storeu_si128(dst.add(128).cast(), _mm512_castsi512_si128(top));
    }
}

#[target_feature(enable = "avx512f,avx512vl,avx512bw")]
#[inline]
unsafe fn load_cols<const RATE: usize>(rows: [*const u64; LANES]) -> [__m512i; MAX_RATE_WORDS] {
    let mut cols = [set([0; LANES]); MAX_RATE_WORDS];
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

struct Block {
    cols: [__m512i; MAX_RATE_WORDS],
    fresh: [u64; LANES],
    done: [*mut u8; LANES],
}

struct Feeder<'a, const RATE: usize, T> {
    inputs: &'a [T],
    bucket: usize,
    pos: usize,
    left: Option<[usize; BUCKETS]>,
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

struct Lanes<'a, const RATE: usize, const PAD: u8, T> {
    feeder: Feeder<'a, RATE, T>,
    out: *mut u8,
    out_len: usize,
    msg: [usize; LANES],
    ptr: [*const u8; LANES],
    rem: [usize; LANES],
    pad: [MaybeUninit<[u64; MAX_RATE_WORDS]>; LANES],
}

#[cfg(feature = "zeroize")]
impl<const RATE: usize, const PAD: u8, T> Drop for Lanes<'_, RATE, PAD, T> {
    fn drop(&mut self) {
        self.pad.zeroize();
    }
}

impl<const RATE: usize, const PAD: u8, T: AsRef<[u8]>> Lanes<'_, RATE, PAD, T> {
    #[target_feature(enable = "avx512f,avx512vl,avx512bw")]
    #[inline]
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
        let any = rows.into_iter().find(|row| !row.is_null()).unwrap_unchecked();
        let cols = load_cols::<RATE>(rows.map(|row| if row.is_null() { any } else { row }));
        Some(Block { cols, fresh, done })
    }
}

#[target_feature(enable = "avx512f,avx512vl,avx512bw")]
#[inline]
unsafe fn squeeze<H: OutputSizeUser>(state: &[__m512i; 25], dst: [*mut u8; LANES]) {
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

#[target_feature(enable = "avx512f,avx512vl,avx512bw")]
pub(crate) unsafe fn digest_lanes<
    H: OutputSizeUser,
    const RATE: usize,
    const PAD: u8,
    T: AsRef<[u8]>,
>(
    inputs: &[T],
    out: &mut [Output<H>],
) {
    if const { RATE == 136 && PAD == crate::KECCAK } {
        let len = inputs[0].as_ref().len();
        if matches!(len, 20 | 32 | 64) && inputs.iter().all(|input| input.as_ref().len() == len) {
            for (inputs, out) in inputs.chunks(LANES).zip(out.chunks_mut(LANES)) {
                let ptrs = array::from_fn(|i| {
                    let input = inputs.get(i).unwrap_or(&inputs[0]).as_ref();
                    assert_eq!(input.len(), len, "`as_ref` returned a different length");
                    input.as_ptr()
                });
                if len == 32 {
                    digest_lanes_32b_keccak256(ptrs, out.as_mut_ptr().cast(), out.len());
                    continue;
                }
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
                    _ => digest_lanes_const::<H, RATE, PAD, 64>(ptrs, dst),
                }
            }
            return;
        }
    }

    let mut lanes = Lanes::<RATE, PAD, T> {
        feeder: Feeder::new(inputs),
        out: out.as_mut_ptr().cast(),
        out_len: H::OutputSize::USIZE,
        msg: [usize::MAX; LANES],
        ptr: [ptr::null(); LANES],
        rem: [0; LANES],
        pad: [MaybeUninit::uninit(); LANES],
    };
    let block = lanes.next_block().unwrap_unchecked();
    let state = array::from_fn(|i| if i < RATE / 8 { block.cols[i] } else { set([0; LANES]) });
    #[cfg(feature = "zeroize")]
    let mut state = zeroize::Zeroizing::new(state);
    #[cfg(not(feature = "zeroize"))]
    let mut state = state;
    let mut done = block.done;
    loop {
        if lanes.msg == [usize::MAX; LANES] {
            permute_out::<H>(&mut state);
        } else {
            permute(&mut state);
        }
        if done != [ptr::null_mut(); LANES] {
            squeeze::<H>(&state, done);
        }
        let Some(block) = lanes.next_block() else { break };
        let keep = set(block.fresh.map(|fresh| !fresh));
        for (word, col) in state.iter_mut().zip(&block.cols).take(RATE / 8) {
            *word = _mm512_ternarylogic_epi64::<0x6a>(*word, keep, *col);
        }
        if block.fresh != [0; LANES] {
            for word in &mut state[RATE / 8..] {
                *word = _mm512_and_si512(*word, keep);
            }
        }
        done = block.done;
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn avx512_batch_detection_matches_std() {
        let expected = std::is_x86_feature_detected!("avx512f")
            && std::is_x86_feature_detected!("avx512vl")
            && std::is_x86_feature_detected!("avx512bw");
        assert_eq!(unsafe { supported() }, expected);
    }
}
