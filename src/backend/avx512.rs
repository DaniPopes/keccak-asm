//! Keccak-f[1600] using one state lane per XMM register (25-XMM EVEX, zero ZMM).
//!
//! Uses unfolded `vpxorq` Theta with a balanced 2-level column parity tree (`30 vpternlogq` per
//! round instead of 60), destination-row-ordered Rho/Pi/Chi, sparse Round 0 for common fixed
//! lengths (20, 32, 64 bytes), pruned final Round 23, and 2x16B matched loads/stores for 32B.

use super::{Buffer, RC};
use core::{arch::x86_64::*, ptr};

#[cfg(feature = "zeroize")]
use zeroize::Zeroize;

#[inline(always)]
pub(crate) unsafe fn absorb(state: &mut Buffer, input: &[u8], rate: usize) -> usize {
    let mut lanes = Lanes::load(state);
    let rem = lanes.absorb(input.as_ptr(), input.len(), rate);
    lanes.store(state);
    rem
}

pub(super) struct Lanes {
    a0: __m128i,
    a1: __m128i,
    a2: __m128i,
    a3: __m128i,
    a4: __m128i,
    a5: __m128i,
    a6: __m128i,
    a7: __m128i,
    a8: __m128i,
    a9: __m128i,
    a10: __m128i,
    a11: __m128i,
    a12: __m128i,
    a13: __m128i,
    a14: __m128i,
    a15: __m128i,
    a16: __m128i,
    a17: __m128i,
    a18: __m128i,
    a19: __m128i,
    a20: __m128i,
    a21: __m128i,
    a22: __m128i,
    a23: __m128i,
    a24: __m128i,
}

macro_rules! xmm_round_rows {
    ($s:ident, $rc:expr, $rows:expr) => {{
        // Balanced 2-level column parity: 10 vpxorq + 5 vpternlogq (zero register copies).
        let c0 = _mm_ternarylogic_epi64::<0x96>(
            _mm_xor_si128($s.a0, $s.a5),
            _mm_xor_si128($s.a10, $s.a15),
            $s.a20,
        );
        let c1 = _mm_ternarylogic_epi64::<0x96>(
            _mm_xor_si128($s.a1, $s.a6),
            _mm_xor_si128($s.a11, $s.a16),
            $s.a21,
        );
        let c2 = _mm_ternarylogic_epi64::<0x96>(
            _mm_xor_si128($s.a2, $s.a7),
            _mm_xor_si128($s.a12, $s.a17),
            $s.a22,
        );
        let c3 = _mm_ternarylogic_epi64::<0x96>(
            _mm_xor_si128($s.a3, $s.a8),
            _mm_xor_si128($s.a13, $s.a18),
            $s.a23,
        );
        let c4 = _mm_ternarylogic_epi64::<0x96>(
            _mm_xor_si128($s.a4, $s.a9),
            _mm_xor_si128($s.a14, $s.a19),
            $s.a24,
        );

        let d0 = _mm_xor_si128(c4, _mm_rol_epi64::<1>(c1));
        let d1 = _mm_xor_si128(c0, _mm_rol_epi64::<1>(c2));
        let d2 = _mm_xor_si128(c1, _mm_rol_epi64::<1>(c3));
        let d3 = _mm_xor_si128(c2, _mm_rol_epi64::<1>(c4));
        let d4 = _mm_xor_si128(c3, _mm_rol_epi64::<1>(c0));

        // Row 0
        let b0 = _mm_xor_si128($s.a0, d0);
        let b1 = _mm_rol_epi64::<44>(_mm_xor_si128($s.a6, d1));
        let b2 = _mm_rol_epi64::<43>(_mm_xor_si128($s.a12, d2));
        let b3 = _mm_rol_epi64::<21>(_mm_xor_si128($s.a18, d3));
        let b4 = _mm_rol_epi64::<14>(_mm_xor_si128($s.a24, d4));
        let e0 = _mm_xor_si128(
            _mm_ternarylogic_epi64::<0xd2>(b0, b1, b2),
            _mm_cvtsi64_si128($rc as i64),
        );
        let e1 = _mm_ternarylogic_epi64::<0xd2>(b1, b2, b3);
        let e2 = _mm_ternarylogic_epi64::<0xd2>(b2, b3, b4);
        let e3 = _mm_ternarylogic_epi64::<0xd2>(b3, b4, b0);
        let e4 = if $rows > 1 { _mm_ternarylogic_epi64::<0xd2>(b4, b0, b1) } else { $s.a4 };

        if $rows == 1 {
            $s.a0 = e0;
            $s.a1 = e1;
            $s.a2 = e2;
            $s.a3 = e3;
        } else {
            // Row 1
            let b5 = _mm_rol_epi64::<28>(_mm_xor_si128($s.a3, d3));
            let b6 = _mm_rol_epi64::<20>(_mm_xor_si128($s.a9, d4));
            let b7 = _mm_rol_epi64::<3>(_mm_xor_si128($s.a10, d0));
            let b8 = _mm_rol_epi64::<45>(_mm_xor_si128($s.a16, d1));
            let b9 = _mm_rol_epi64::<61>(_mm_xor_si128($s.a22, d2));
            let e5 = _mm_ternarylogic_epi64::<0xd2>(b5, b6, b7);
            let e6 = _mm_ternarylogic_epi64::<0xd2>(b6, b7, b8);
            let e7 = _mm_ternarylogic_epi64::<0xd2>(b7, b8, b9);
            let e8 = if $rows > 2 { _mm_ternarylogic_epi64::<0xd2>(b8, b9, b5) } else { $s.a8 };
            let e9 = if $rows > 2 { _mm_ternarylogic_epi64::<0xd2>(b9, b5, b6) } else { $s.a9 };

            if $rows == 2 {
                $s.a0 = e0;
                $s.a1 = e1;
                $s.a2 = e2;
                $s.a3 = e3;
                $s.a4 = e4;
                $s.a5 = e5;
                $s.a6 = e6;
                $s.a7 = e7;
            } else {
                // Row 2
                let b10 = _mm_rol_epi64::<1>(_mm_xor_si128($s.a1, d1));
                let b11 = _mm_rol_epi64::<6>(_mm_xor_si128($s.a7, d2));
                let b12 = _mm_rol_epi64::<25>(_mm_xor_si128($s.a13, d3));
                let b13 = _mm_rol_epi64::<8>(_mm_xor_si128($s.a19, d4));
                let b14 = _mm_rol_epi64::<18>(_mm_xor_si128($s.a20, d0));
                let e10 = _mm_ternarylogic_epi64::<0xd2>(b10, b11, b12);
                let e11 = _mm_ternarylogic_epi64::<0xd2>(b11, b12, b13);
                let e12 = _mm_ternarylogic_epi64::<0xd2>(b12, b13, b14);
                let e13 = _mm_ternarylogic_epi64::<0xd2>(b13, b14, b10);
                let e14 = _mm_ternarylogic_epi64::<0xd2>(b14, b10, b11);

                // Row 3
                let b15 = _mm_rol_epi64::<27>(_mm_xor_si128($s.a4, d4));
                let b16 = _mm_rol_epi64::<36>(_mm_xor_si128($s.a5, d0));
                let b17 = _mm_rol_epi64::<10>(_mm_xor_si128($s.a11, d1));
                let b18 = _mm_rol_epi64::<15>(_mm_xor_si128($s.a17, d2));
                let b19 = _mm_rol_epi64::<56>(_mm_xor_si128($s.a23, d3));
                let e15 = _mm_ternarylogic_epi64::<0xd2>(b15, b16, b17);
                let e16 = _mm_ternarylogic_epi64::<0xd2>(b16, b17, b18);
                let e17 = _mm_ternarylogic_epi64::<0xd2>(b17, b18, b19);
                let e18 = _mm_ternarylogic_epi64::<0xd2>(b18, b19, b15);
                let e19 = _mm_ternarylogic_epi64::<0xd2>(b19, b15, b16);

                // Row 4
                let b20 = _mm_rol_epi64::<62>(_mm_xor_si128($s.a2, d2));
                let b21 = _mm_rol_epi64::<55>(_mm_xor_si128($s.a8, d3));
                let b22 = _mm_rol_epi64::<39>(_mm_xor_si128($s.a14, d4));
                let b23 = _mm_rol_epi64::<41>(_mm_xor_si128($s.a15, d0));
                let b24 = _mm_rol_epi64::<2>(_mm_xor_si128($s.a21, d1));
                let e20 = _mm_ternarylogic_epi64::<0xd2>(b20, b21, b22);
                let e21 = _mm_ternarylogic_epi64::<0xd2>(b21, b22, b23);
                let e22 = _mm_ternarylogic_epi64::<0xd2>(b22, b23, b24);
                let e23 = _mm_ternarylogic_epi64::<0xd2>(b23, b24, b20);
                let e24 = _mm_ternarylogic_epi64::<0xd2>(b24, b20, b21);

                $s.a0 = e0;
                $s.a1 = e1;
                $s.a2 = e2;
                $s.a3 = e3;
                $s.a4 = e4;
                $s.a5 = e5;
                $s.a6 = e6;
                $s.a7 = e7;
                $s.a8 = e8;
                $s.a9 = e9;
                $s.a10 = e10;
                $s.a11 = e11;
                $s.a12 = e12;
                $s.a13 = e13;
                $s.a14 = e14;
                $s.a15 = e15;
                $s.a16 = e16;
                $s.a17 = e17;
                $s.a18 = e18;
                $s.a19 = e19;
                $s.a20 = e20;
                $s.a21 = e21;
                $s.a22 = e22;
                $s.a23 = e23;
                $s.a24 = e24;
            }
        }
    }};
}

impl Lanes {
    #[inline(always)]
    pub(super) unsafe fn new() -> Self {
        unsafe { core::mem::zeroed() }
    }

    #[inline(always)]
    pub(super) unsafe fn load(state: &Buffer) -> Self {
        Self {
            a0: _mm_cvtsi64_si128(state[0] as i64),
            a1: _mm_cvtsi64_si128(state[1] as i64),
            a2: _mm_cvtsi64_si128(state[2] as i64),
            a3: _mm_cvtsi64_si128(state[3] as i64),
            a4: _mm_cvtsi64_si128(state[4] as i64),
            a5: _mm_cvtsi64_si128(state[5] as i64),
            a6: _mm_cvtsi64_si128(state[6] as i64),
            a7: _mm_cvtsi64_si128(state[7] as i64),
            a8: _mm_cvtsi64_si128(state[8] as i64),
            a9: _mm_cvtsi64_si128(state[9] as i64),
            a10: _mm_cvtsi64_si128(state[10] as i64),
            a11: _mm_cvtsi64_si128(state[11] as i64),
            a12: _mm_cvtsi64_si128(state[12] as i64),
            a13: _mm_cvtsi64_si128(state[13] as i64),
            a14: _mm_cvtsi64_si128(state[14] as i64),
            a15: _mm_cvtsi64_si128(state[15] as i64),
            a16: _mm_cvtsi64_si128(state[16] as i64),
            a17: _mm_cvtsi64_si128(state[17] as i64),
            a18: _mm_cvtsi64_si128(state[18] as i64),
            a19: _mm_cvtsi64_si128(state[19] as i64),
            a20: _mm_cvtsi64_si128(state[20] as i64),
            a21: _mm_cvtsi64_si128(state[21] as i64),
            a22: _mm_cvtsi64_si128(state[22] as i64),
            a23: _mm_cvtsi64_si128(state[23] as i64),
            a24: _mm_cvtsi64_si128(state[24] as i64),
        }
    }

    #[inline(always)]
    pub(super) unsafe fn absorb(
        &mut self,
        mut input: *const u8,
        mut len: usize,
        rate: usize,
    ) -> usize {
        while len >= rate {
            self.absorb_block::<0>(input, rate, rate);
            self.permute();
            input = input.add(rate);
            len -= rate;
        }
        len
    }

    #[inline(always)]
    pub(super) unsafe fn absorb_message<const RATE: usize, const PAD: u8>(
        &mut self,
        mut input: *const u8,
        mut len: usize,
    ) {
        let rows = ((200 - RATE) / 2).div_ceil(40);
        while len >= RATE {
            self.absorb_block::<0>(input, RATE, RATE);
            self.permute();
            input = input.add(RATE);
            len -= RATE;
        }
        self.absorb_block::<PAD>(input, len, RATE);
        match rows {
            1 => self.permute_rows::<1>(),
            2 => self.permute_rows::<2>(),
            _ => self.permute(),
        }
    }

    /// Sparse Round 0 + rounds 1..22 + pruned Round 23 for one-shot Keccak-256 of 20, 32, or 64
    /// bytes.
    #[inline(always)]
    pub(super) unsafe fn digest_keccak256_const<const LEN: usize>(
        input: *const u8,
        output: *mut u8,
    ) {
        let mut s = Self::new();
        let msb = _mm_cvtsi64_si128(0x8000_0000_0000_0000u64 as i64);

        if const { LEN == 32 } {
            // 2x16B matched loads avoid Zen 5 cross-width store-to-load forwarding stalls on
            // chained hashes.
            let v01 = _mm_loadu_si128(input.cast());
            let v23 = _mm_loadu_si128(input.add(16).cast());
            let a0 = v01;
            let a1 = _mm_unpackhi_epi64(v01, v01);
            let a2 = v23;
            let a3 = _mm_unpackhi_epi64(v23, v23);
            let a4 = _mm_cvtsi64_si128(0x01);

            let c0 = a0;
            let c1 = _mm_xor_si128(a1, msb);
            let c2 = a2;
            let c3 = a3;
            let c4 = a4;

            let d0 = _mm_xor_si128(c4, _mm_rol_epi64::<1>(c1));
            let d1 = _mm_xor_si128(c0, _mm_rol_epi64::<1>(c2));
            let d2 = _mm_xor_si128(c1, _mm_rol_epi64::<1>(c3));
            let d3 = _mm_xor_si128(c2, _mm_cvtsi64_si128(2));
            let d4 = _mm_xor_si128(c3, _mm_rol_epi64::<1>(c0));

            // Sparse Round 0 (19 of 25 lanes are zero before Theta)
            let b0 = _mm_xor_si128(a0, d0);
            let b1 = _mm_rol_epi64::<44>(d1);
            let b2 = _mm_rol_epi64::<43>(d2);
            let b3 = _mm_rol_epi64::<21>(d3);
            let b4 = _mm_rol_epi64::<14>(d4);
            s.a0 = _mm_xor_si128(
                _mm_ternarylogic_epi64::<0xd2>(b0, b1, b2),
                _mm_cvtsi64_si128(RC[0] as i64),
            );
            s.a1 = _mm_ternarylogic_epi64::<0xd2>(b1, b2, b3);
            s.a2 = _mm_ternarylogic_epi64::<0xd2>(b2, b3, b4);
            s.a3 = _mm_ternarylogic_epi64::<0xd2>(b3, b4, b0);
            s.a4 = _mm_ternarylogic_epi64::<0xd2>(b4, b0, b1);

            let b5 = _mm_rol_epi64::<28>(_mm_xor_si128(a3, d3));
            let b6 = _mm_rol_epi64::<20>(d4);
            let b7 = _mm_rol_epi64::<3>(d0);
            let b8 = _mm_rol_epi64::<45>(_mm_xor_si128(msb, d1));
            let b9 = _mm_rol_epi64::<61>(d2);
            s.a5 = _mm_ternarylogic_epi64::<0xd2>(b5, b6, b7);
            s.a6 = _mm_ternarylogic_epi64::<0xd2>(b6, b7, b8);
            s.a7 = _mm_ternarylogic_epi64::<0xd2>(b7, b8, b9);
            s.a8 = _mm_ternarylogic_epi64::<0xd2>(b8, b9, b5);
            s.a9 = _mm_ternarylogic_epi64::<0xd2>(b9, b5, b6);

            let b10 = _mm_rol_epi64::<1>(_mm_xor_si128(a1, d1));
            let b11 = _mm_rol_epi64::<6>(d2);
            let b12 = _mm_rol_epi64::<25>(d3);
            let b13 = _mm_rol_epi64::<8>(d4);
            let b14 = _mm_rol_epi64::<18>(d0);
            s.a10 = _mm_ternarylogic_epi64::<0xd2>(b10, b11, b12);
            s.a11 = _mm_ternarylogic_epi64::<0xd2>(b11, b12, b13);
            s.a12 = _mm_ternarylogic_epi64::<0xd2>(b12, b13, b14);
            s.a13 = _mm_ternarylogic_epi64::<0xd2>(b13, b14, b10);
            s.a14 = _mm_ternarylogic_epi64::<0xd2>(b14, b10, b11);

            let b15 = _mm_rol_epi64::<27>(_mm_xor_si128(a4, d4));
            let b16 = _mm_rol_epi64::<36>(d0);
            let b17 = _mm_rol_epi64::<10>(d1);
            let b18 = _mm_rol_epi64::<15>(d2);
            let b19 = _mm_rol_epi64::<56>(d3);
            s.a15 = _mm_ternarylogic_epi64::<0xd2>(b15, b16, b17);
            s.a16 = _mm_ternarylogic_epi64::<0xd2>(b16, b17, b18);
            s.a17 = _mm_ternarylogic_epi64::<0xd2>(b17, b18, b19);
            s.a18 = _mm_ternarylogic_epi64::<0xd2>(b18, b19, b15);
            s.a19 = _mm_ternarylogic_epi64::<0xd2>(b19, b15, b16);

            let b20 = _mm_rol_epi64::<62>(_mm_xor_si128(a2, d2));
            let b21 = _mm_rol_epi64::<55>(d3);
            let b22 = _mm_rol_epi64::<39>(d4);
            let b23 = _mm_rol_epi64::<41>(d0);
            let b24 = _mm_rol_epi64::<2>(d1);
            s.a20 = _mm_ternarylogic_epi64::<0xd2>(b20, b21, b22);
            s.a21 = _mm_ternarylogic_epi64::<0xd2>(b21, b22, b23);
            s.a22 = _mm_ternarylogic_epi64::<0xd2>(b22, b23, b24);
            s.a23 = _mm_ternarylogic_epi64::<0xd2>(b23, b24, b20);
            s.a24 = _mm_ternarylogic_epi64::<0xd2>(b24, b20, b21);
        } else if const { LEN == 20 } {
            let v01 = _mm_loadu_si128(input.cast());
            let a0 = v01;
            let a1 = _mm_unpackhi_epi64(v01, v01);
            let w2 = (ptr::read_unaligned(input.add(16).cast::<u32>()) as u64) | (0x01u64 << 32);
            let a2 = _mm_cvtsi64_si128(w2 as i64);

            let c0 = a0;
            let c1 = _mm_xor_si128(a1, msb);
            let c2 = a2;

            let d0 = _mm_rol_epi64::<1>(c1);
            let d1 = _mm_xor_si128(c0, _mm_rol_epi64::<1>(c2));
            let d2 = c1;
            let d3 = c2;
            let d4 = _mm_rol_epi64::<1>(c0);

            let b0 = _mm_xor_si128(a0, d0);
            let b1 = _mm_rol_epi64::<44>(d1);
            let b2 = _mm_rol_epi64::<43>(d2);
            let b3 = _mm_rol_epi64::<21>(d3);
            let b4 = _mm_rol_epi64::<14>(d4);
            s.a0 = _mm_xor_si128(
                _mm_ternarylogic_epi64::<0xd2>(b0, b1, b2),
                _mm_cvtsi64_si128(RC[0] as i64),
            );
            s.a1 = _mm_ternarylogic_epi64::<0xd2>(b1, b2, b3);
            s.a2 = _mm_ternarylogic_epi64::<0xd2>(b2, b3, b4);
            s.a3 = _mm_ternarylogic_epi64::<0xd2>(b3, b4, b0);
            s.a4 = _mm_ternarylogic_epi64::<0xd2>(b4, b0, b1);

            let b5 = _mm_rol_epi64::<28>(d3);
            let b6 = _mm_rol_epi64::<20>(d4);
            let b7 = _mm_rol_epi64::<3>(d0);
            let b8 = _mm_rol_epi64::<45>(_mm_xor_si128(msb, d1));
            let b9 = _mm_rol_epi64::<61>(d2);
            s.a5 = _mm_ternarylogic_epi64::<0xd2>(b5, b6, b7);
            s.a6 = _mm_ternarylogic_epi64::<0xd2>(b6, b7, b8);
            s.a7 = _mm_ternarylogic_epi64::<0xd2>(b7, b8, b9);
            s.a8 = _mm_ternarylogic_epi64::<0xd2>(b8, b9, b5);
            s.a9 = _mm_ternarylogic_epi64::<0xd2>(b9, b5, b6);

            let b10 = _mm_rol_epi64::<1>(_mm_xor_si128(a1, d1));
            let b11 = _mm_rol_epi64::<6>(d2);
            let b12 = _mm_rol_epi64::<25>(d3);
            let b13 = _mm_rol_epi64::<8>(d4);
            let b14 = _mm_rol_epi64::<18>(d0);
            s.a10 = _mm_ternarylogic_epi64::<0xd2>(b10, b11, b12);
            s.a11 = _mm_ternarylogic_epi64::<0xd2>(b11, b12, b13);
            s.a12 = _mm_ternarylogic_epi64::<0xd2>(b12, b13, b14);
            s.a13 = _mm_ternarylogic_epi64::<0xd2>(b13, b14, b10);
            s.a14 = _mm_ternarylogic_epi64::<0xd2>(b14, b10, b11);

            let b15 = _mm_rol_epi64::<27>(d4);
            let b16 = _mm_rol_epi64::<36>(d0);
            let b17 = _mm_rol_epi64::<10>(d1);
            let b18 = _mm_rol_epi64::<15>(d2);
            let b19 = _mm_rol_epi64::<56>(d3);
            s.a15 = _mm_ternarylogic_epi64::<0xd2>(b15, b16, b17);
            s.a16 = _mm_ternarylogic_epi64::<0xd2>(b16, b17, b18);
            s.a17 = _mm_ternarylogic_epi64::<0xd2>(b17, b18, b19);
            s.a18 = _mm_ternarylogic_epi64::<0xd2>(b18, b19, b15);
            s.a19 = _mm_ternarylogic_epi64::<0xd2>(b19, b15, b16);

            let b20 = _mm_rol_epi64::<62>(_mm_xor_si128(a2, d2));
            let b21 = _mm_rol_epi64::<55>(d3);
            let b22 = _mm_rol_epi64::<39>(d4);
            let b23 = _mm_rol_epi64::<41>(d0);
            let b24 = _mm_rol_epi64::<2>(d1);
            s.a20 = _mm_ternarylogic_epi64::<0xd2>(b20, b21, b22);
            s.a21 = _mm_ternarylogic_epi64::<0xd2>(b21, b22, b23);
            s.a22 = _mm_ternarylogic_epi64::<0xd2>(b22, b23, b24);
            s.a23 = _mm_ternarylogic_epi64::<0xd2>(b23, b24, b20);
            s.a24 = _mm_ternarylogic_epi64::<0xd2>(b24, b20, b21);
        } else {
            // LEN == 64: lanes 0..8 loaded, lane 8 = 0x01, lane 16 = msb; 15 lanes are zero.
            let v01 = _mm_loadu_si128(input.cast());
            let v23 = _mm_loadu_si128(input.add(16).cast());
            let v45 = _mm_loadu_si128(input.add(32).cast());
            let v67 = _mm_loadu_si128(input.add(48).cast());
            let a0 = v01;
            let a1 = _mm_unpackhi_epi64(v01, v01);
            let a2 = v23;
            let a3 = _mm_unpackhi_epi64(v23, v23);
            let a4 = v45;
            let a5 = _mm_unpackhi_epi64(v45, v45);
            let a6 = v67;
            let a7 = _mm_unpackhi_epi64(v67, v67);
            let a8 = _mm_cvtsi64_si128(0x01);

            let c0 = _mm_xor_si128(a0, a5);
            let c1 = _mm_ternarylogic_epi64::<0x96>(a1, a6, msb);
            let c2 = _mm_xor_si128(a2, a7);
            let c3 = _mm_xor_si128(a3, a8);
            let c4 = a4;

            let d0 = _mm_xor_si128(c4, _mm_rol_epi64::<1>(c1));
            let d1 = _mm_xor_si128(c0, _mm_rol_epi64::<1>(c2));
            let d2 = _mm_xor_si128(c1, _mm_rol_epi64::<1>(c3));
            let d3 = _mm_xor_si128(c2, _mm_rol_epi64::<1>(c4));
            let d4 = _mm_xor_si128(c3, _mm_rol_epi64::<1>(c0));

            let b0 = _mm_xor_si128(a0, d0);
            let b1 = _mm_rol_epi64::<44>(_mm_xor_si128(a6, d1));
            let b2 = _mm_rol_epi64::<43>(d2);
            let b3 = _mm_rol_epi64::<21>(d3);
            let b4 = _mm_rol_epi64::<14>(d4);
            s.a0 = _mm_xor_si128(
                _mm_ternarylogic_epi64::<0xd2>(b0, b1, b2),
                _mm_cvtsi64_si128(RC[0] as i64),
            );
            s.a1 = _mm_ternarylogic_epi64::<0xd2>(b1, b2, b3);
            s.a2 = _mm_ternarylogic_epi64::<0xd2>(b2, b3, b4);
            s.a3 = _mm_ternarylogic_epi64::<0xd2>(b3, b4, b0);
            s.a4 = _mm_ternarylogic_epi64::<0xd2>(b4, b0, b1);

            let b5 = _mm_rol_epi64::<28>(_mm_xor_si128(a3, d3));
            let b6 = _mm_rol_epi64::<20>(d4);
            let b7 = _mm_rol_epi64::<3>(d0);
            let b8 = _mm_rol_epi64::<45>(_mm_xor_si128(msb, d1));
            let b9 = _mm_rol_epi64::<61>(d2);
            s.a5 = _mm_ternarylogic_epi64::<0xd2>(b5, b6, b7);
            s.a6 = _mm_ternarylogic_epi64::<0xd2>(b6, b7, b8);
            s.a7 = _mm_ternarylogic_epi64::<0xd2>(b7, b8, b9);
            s.a8 = _mm_ternarylogic_epi64::<0xd2>(b8, b9, b5);
            s.a9 = _mm_ternarylogic_epi64::<0xd2>(b9, b5, b6);

            let b10 = _mm_rol_epi64::<1>(_mm_xor_si128(a1, d1));
            let b11 = _mm_rol_epi64::<6>(_mm_xor_si128(a7, d2));
            let b12 = _mm_rol_epi64::<25>(d3);
            let b13 = _mm_rol_epi64::<8>(d4);
            let b14 = _mm_rol_epi64::<18>(d0);
            s.a10 = _mm_ternarylogic_epi64::<0xd2>(b10, b11, b12);
            s.a11 = _mm_ternarylogic_epi64::<0xd2>(b11, b12, b13);
            s.a12 = _mm_ternarylogic_epi64::<0xd2>(b12, b13, b14);
            s.a13 = _mm_ternarylogic_epi64::<0xd2>(b13, b14, b10);
            s.a14 = _mm_ternarylogic_epi64::<0xd2>(b14, b10, b11);

            let b15 = _mm_rol_epi64::<27>(_mm_xor_si128(a4, d4));
            let b16 = _mm_rol_epi64::<36>(_mm_xor_si128(a5, d0));
            let b17 = _mm_rol_epi64::<10>(d1);
            let b18 = _mm_rol_epi64::<15>(d2);
            let b19 = _mm_rol_epi64::<56>(d3);
            s.a15 = _mm_ternarylogic_epi64::<0xd2>(b15, b16, b17);
            s.a16 = _mm_ternarylogic_epi64::<0xd2>(b16, b17, b18);
            s.a17 = _mm_ternarylogic_epi64::<0xd2>(b17, b18, b19);
            s.a18 = _mm_ternarylogic_epi64::<0xd2>(b18, b19, b15);
            s.a19 = _mm_ternarylogic_epi64::<0xd2>(b19, b15, b16);

            let b20 = _mm_rol_epi64::<62>(_mm_xor_si128(a2, d2));
            let b21 = _mm_rol_epi64::<55>(_mm_xor_si128(a8, d3));
            let b22 = _mm_rol_epi64::<39>(d4);
            let b23 = _mm_rol_epi64::<41>(d0);
            let b24 = _mm_rol_epi64::<2>(d1);
            s.a20 = _mm_ternarylogic_epi64::<0xd2>(b20, b21, b22);
            s.a21 = _mm_ternarylogic_epi64::<0xd2>(b21, b22, b23);
            s.a22 = _mm_ternarylogic_epi64::<0xd2>(b22, b23, b24);
            s.a23 = _mm_ternarylogic_epi64::<0xd2>(b23, b24, b20);
            s.a24 = _mm_ternarylogic_epi64::<0xd2>(b24, b20, b21);
        }

        for &rc in &RC[1..23] {
            xmm_round_rows!(s, rc, 5);
        }
        xmm_round_rows!(s, RC[23], 1);
        s.squeeze(output, 32);
        #[cfg(feature = "zeroize")]
        s.zeroize();
    }

    #[inline(always)]
    unsafe fn absorb_block<const PAD: u8>(&mut self, input: *const u8, len: usize, rate: usize) {
        let tail = super::tail::<PAD>(input, len);
        if 0 < rate / 8 {
            self.a0 = _mm_xor_si128(
                self.a0,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 0, tail) as i64),
            );
        }
        if 1 < rate / 8 {
            self.a1 = _mm_xor_si128(
                self.a1,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 1, tail) as i64),
            );
        }
        if 2 < rate / 8 {
            self.a2 = _mm_xor_si128(
                self.a2,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 2, tail) as i64),
            );
        }
        if 3 < rate / 8 {
            self.a3 = _mm_xor_si128(
                self.a3,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 3, tail) as i64),
            );
        }
        if 4 < rate / 8 {
            self.a4 = _mm_xor_si128(
                self.a4,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 4, tail) as i64),
            );
        }
        if 5 < rate / 8 {
            self.a5 = _mm_xor_si128(
                self.a5,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 5, tail) as i64),
            );
        }
        if 6 < rate / 8 {
            self.a6 = _mm_xor_si128(
                self.a6,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 6, tail) as i64),
            );
        }
        if 7 < rate / 8 {
            self.a7 = _mm_xor_si128(
                self.a7,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 7, tail) as i64),
            );
        }
        if 8 < rate / 8 {
            self.a8 = _mm_xor_si128(
                self.a8,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 8, tail) as i64),
            );
        }
        if 9 < rate / 8 {
            self.a9 = _mm_xor_si128(
                self.a9,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 9, tail) as i64),
            );
        }
        if 10 < rate / 8 {
            self.a10 = _mm_xor_si128(
                self.a10,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 10, tail) as i64),
            );
        }
        if 11 < rate / 8 {
            self.a11 = _mm_xor_si128(
                self.a11,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 11, tail) as i64),
            );
        }
        if 12 < rate / 8 {
            self.a12 = _mm_xor_si128(
                self.a12,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 12, tail) as i64),
            );
        }
        if 13 < rate / 8 {
            self.a13 = _mm_xor_si128(
                self.a13,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 13, tail) as i64),
            );
        }
        if 14 < rate / 8 {
            self.a14 = _mm_xor_si128(
                self.a14,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 14, tail) as i64),
            );
        }
        if 15 < rate / 8 {
            self.a15 = _mm_xor_si128(
                self.a15,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 15, tail) as i64),
            );
        }
        if 16 < rate / 8 {
            self.a16 = _mm_xor_si128(
                self.a16,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 16, tail) as i64),
            );
        }
        if 17 < rate / 8 {
            self.a17 = _mm_xor_si128(
                self.a17,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 17, tail) as i64),
            );
        }
        if 18 < rate / 8 {
            self.a18 = _mm_xor_si128(
                self.a18,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 18, tail) as i64),
            );
        }
        if 19 < rate / 8 {
            self.a19 = _mm_xor_si128(
                self.a19,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 19, tail) as i64),
            );
        }
        if 20 < rate / 8 {
            self.a20 = _mm_xor_si128(
                self.a20,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 20, tail) as i64),
            );
        }
        if 21 < rate / 8 {
            self.a21 = _mm_xor_si128(
                self.a21,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 21, tail) as i64),
            );
        }
        if 22 < rate / 8 {
            self.a22 = _mm_xor_si128(
                self.a22,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 22, tail) as i64),
            );
        }
        if 23 < rate / 8 {
            self.a23 = _mm_xor_si128(
                self.a23,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 23, tail) as i64),
            );
        }
        if 24 < rate / 8 {
            self.a24 = _mm_xor_si128(
                self.a24,
                _mm_cvtsi64_si128(super::word::<PAD>(input, len, rate, 24, tail) as i64),
            );
        }
    }

    #[inline(always)]
    unsafe fn permute(&mut self) {
        for &rc in &RC {
            xmm_round_rows!(self, rc, 5);
        }
    }

    #[inline(always)]
    unsafe fn permute_rows<const ROWS: usize>(&mut self) {
        for &rc in &RC[..23] {
            xmm_round_rows!(self, rc, 5);
        }
        xmm_round_rows!(self, RC[23], ROWS);
    }

    #[inline(always)]
    pub(super) unsafe fn store(&self, state: &mut Buffer) {
        state[0] = _mm_cvtsi128_si64(self.a0) as u64;
        state[1] = _mm_cvtsi128_si64(self.a1) as u64;
        state[2] = _mm_cvtsi128_si64(self.a2) as u64;
        state[3] = _mm_cvtsi128_si64(self.a3) as u64;
        state[4] = _mm_cvtsi128_si64(self.a4) as u64;
        state[5] = _mm_cvtsi128_si64(self.a5) as u64;
        state[6] = _mm_cvtsi128_si64(self.a6) as u64;
        state[7] = _mm_cvtsi128_si64(self.a7) as u64;
        state[8] = _mm_cvtsi128_si64(self.a8) as u64;
        state[9] = _mm_cvtsi128_si64(self.a9) as u64;
        state[10] = _mm_cvtsi128_si64(self.a10) as u64;
        state[11] = _mm_cvtsi128_si64(self.a11) as u64;
        state[12] = _mm_cvtsi128_si64(self.a12) as u64;
        state[13] = _mm_cvtsi128_si64(self.a13) as u64;
        state[14] = _mm_cvtsi128_si64(self.a14) as u64;
        state[15] = _mm_cvtsi128_si64(self.a15) as u64;
        state[16] = _mm_cvtsi128_si64(self.a16) as u64;
        state[17] = _mm_cvtsi128_si64(self.a17) as u64;
        state[18] = _mm_cvtsi128_si64(self.a18) as u64;
        state[19] = _mm_cvtsi128_si64(self.a19) as u64;
        state[20] = _mm_cvtsi128_si64(self.a20) as u64;
        state[21] = _mm_cvtsi128_si64(self.a21) as u64;
        state[22] = _mm_cvtsi128_si64(self.a22) as u64;
        state[23] = _mm_cvtsi128_si64(self.a23) as u64;
        state[24] = _mm_cvtsi128_si64(self.a24) as u64;
    }

    #[inline(always)]
    pub(super) unsafe fn squeeze(&self, output: *mut u8, len: usize) {
        if len == 32 {
            _mm_storeu_si128(output.cast(), _mm_unpacklo_epi64(self.a0, self.a1));
            _mm_storeu_si128(output.add(16).cast(), _mm_unpacklo_epi64(self.a2, self.a3));
            return;
        }
        if len > 0 {
            let word = (_mm_cvtsi128_si64(self.a0) as u64).to_le_bytes();
            ptr::copy_nonoverlapping(word.as_ptr(), output, len.min(8));
        }
        if len > 8 {
            let word = (_mm_cvtsi128_si64(self.a1) as u64).to_le_bytes();
            ptr::copy_nonoverlapping(word.as_ptr(), output.add(8), (len - 8).min(8));
        }
        if len > 16 {
            let word = (_mm_cvtsi128_si64(self.a2) as u64).to_le_bytes();
            ptr::copy_nonoverlapping(word.as_ptr(), output.add(16), (len - 16).min(8));
        }
        if len > 24 {
            let word = (_mm_cvtsi128_si64(self.a3) as u64).to_le_bytes();
            ptr::copy_nonoverlapping(word.as_ptr(), output.add(24), (len - 24).min(8));
        }
        if len > 32 {
            let word = (_mm_cvtsi128_si64(self.a4) as u64).to_le_bytes();
            ptr::copy_nonoverlapping(word.as_ptr(), output.add(32), (len - 32).min(8));
        }
        if len > 40 {
            let word = (_mm_cvtsi128_si64(self.a5) as u64).to_le_bytes();
            ptr::copy_nonoverlapping(word.as_ptr(), output.add(40), (len - 40).min(8));
        }
        if len > 48 {
            let word = (_mm_cvtsi128_si64(self.a6) as u64).to_le_bytes();
            ptr::copy_nonoverlapping(word.as_ptr(), output.add(48), (len - 48).min(8));
        }
        if len > 56 {
            let word = (_mm_cvtsi128_si64(self.a7) as u64).to_le_bytes();
            ptr::copy_nonoverlapping(word.as_ptr(), output.add(56), (len - 56).min(8));
        }
    }
}

#[cfg(feature = "zeroize")]
impl Zeroize for Lanes {
    fn zeroize(&mut self) {
        self.a0.zeroize();
        self.a1.zeroize();
        self.a2.zeroize();
        self.a3.zeroize();
        self.a4.zeroize();
        self.a5.zeroize();
        self.a6.zeroize();
        self.a7.zeroize();
        self.a8.zeroize();
        self.a9.zeroize();
        self.a10.zeroize();
        self.a11.zeroize();
        self.a12.zeroize();
        self.a13.zeroize();
        self.a14.zeroize();
        self.a15.zeroize();
        self.a16.zeroize();
        self.a17.zeroize();
        self.a18.zeroize();
        self.a19.zeroize();
        self.a20.zeroize();
        self.a21.zeroize();
        self.a22.zeroize();
        self.a23.zeroize();
        self.a24.zeroize();
    }
}

#[allow(dead_code)]
pub(crate) const IMPL: &str = "keccak1600-avx512vl-rust";
