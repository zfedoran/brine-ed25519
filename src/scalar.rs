//! Minimal scalar reduction for Ed25519 verification.
//!
//! Reduces the 64-byte SHA-512 challenge modulo the Ed25519 group order `L`
//! without pulling `curve25519-dalek` into Solana SBF builds. Canonicality of
//! `s` is checked natively by the `sol_curve_multiscalar_mul` syscall.
//!
//! Host unit tests cross-check every edge case and 1M+ random inputs against
//! `curve25519-dalek`.

/// Write `Scalar::from_bytes_mod_order_wide(input)` into `out`.
///
/// The out-param form lets callers place the reduced bytes directly into a
/// larger buffer (e.g. an MSM scalar array) rather than through a by-value
/// `[u8; 32]` return, which on sBPF tends to add a redundant stack copy.
#[inline(always)]
pub(crate) fn scalar_from_bytes_mod_order_wide_into(input: &[u8; 64], out: &mut [u8; 32]) {
    let words = reduce_words(input);
    let dst = out.as_mut_ptr() as *mut u64;

    // SAFETY: out is 32 bytes (four possibly unaligned u64 slots).
    unsafe {
        core::ptr::write_unaligned(dst, words[0].to_le());
        core::ptr::write_unaligned(dst.add(1), words[1].to_le());
        core::ptr::write_unaligned(dst.add(2), words[2].to_le());
        core::ptr::write_unaligned(dst.add(3), words[3].to_le());
    }
}

#[cfg(test)]
#[inline(always)]
fn reduce(input: &[u8; 64]) -> [u8; 32] {
    let mut out = [0u8; 32];
    scalar_from_bytes_mod_order_wide_into(input, &mut out);
    out
}

const BITS: u32 = 28;
const MASK: i64 = (1 << BITS) - 1;
/// c = L - 2^252 in 28-bit limbs, low first.
const C0: i64 = 0xcf5d3ed;
const C1: i64 = 0x12631a5;
const C2: i64 = 0x79cd658;
const C3: i64 = 0xf9dea2f;
const C4: i64 = 0x14de;

/// Limb `i` of the input, 28 bits from bit 28*i, in one unaligned u32 load; limb 18 is the last
/// byte.
#[inline(always)]
fn limb(input: &[u8; 64], i: usize) -> i64 {
    if i == 18 {
        return input[63] as i64;
    }
    let bit = BITS as usize * i;
    // SAFETY: bit / 8 <= 59, so the four bytes are inside the input.
    let word = unsafe { core::ptr::read_unaligned(input.as_ptr().add(bit / 8) as *const u32) };
    ((u32::from_le(word) >> (bit % 8)) as i64) & MASK
}

/// Reduces a 64-byte digest mod L = 2^252 + c with 28-bit limbs in output-stationary order.
///
/// Computing each target limb completely and propagating carries immediately keeps live values
/// within sBPF's 9 general-purpose registers and avoids loading limbs `0..5` until phase 2.
/// Floor carries (`(v & MASK, v >> 28)`) cost only 2 instructions per limb on sBPF.
///
/// Bounds (verified by interval arithmetic across all 64-byte inputs):
/// - Phase 1 sweeps `k = 5..=12` with floor carries into uncarried `s13 ∈ [-1.37e6, 2^28 - 1]`.
///   Max intermediate < 2^58; `s[5..=12] ∈ [0, 2^28)`.
/// - Phase 2 sweeps `k = 0..=7` with floor carries, then carries `t8` with a `+1` bias
///   (`top = (v + 1) >> 28`), placing `t8 ∈ [-1, 2^28 - 2]` and `top ∈ [-5343, 29]`.
/// - Phase 3 folds `top` with floor carries into `u[0..=8]`. Because
///   `sum(t_k * 2^(28k)) ∈ [-2^224, 2^252 - 2^224 - 1]` and `|top * c| < 2^138 << 2^224`,
///   `W1 ∈ (-2^225, 2^252) ⊂ (-L, L)` strictly for every input, so `mask ∈ {-1, 0}` (`-1` iff
///   `W1 < 0`, which occurs only when `t8 == -1`, ~1 in 2^28 hashes). Only in that rare case
///   do we add `L` (`C0..C4`), yielding the canonical residue in `[0, L)` with `r8 ∈ [0, 2^28]`.
#[inline(always)]
fn reduce_words(input: &[u8; 64]) -> [u64; 4] {
    #[inline(always)]
    fn floor_carry(v: i64) -> (i64, i64) {
        (v & MASK, v >> BITS)
    }

    // Phase 1: fold limbs 14..=18 into 5..=13, carrying sequentially into uncarried s13.
    let x14 = limb(input, 14);
    let x15 = limb(input, 15);
    let x16 = limb(input, 16);
    let x17 = limb(input, 17);
    let x18 = limb(input, 18);

    let (s5, c) = floor_carry(limb(input, 5) - x14 * C0);
    let (s6, c) = floor_carry(limb(input, 6) + c - x14 * C1 - x15 * C0);
    let (s7, c) = floor_carry(limb(input, 7) + c - x14 * C2 - x15 * C1 - x16 * C0);
    let (s8, c) = floor_carry(limb(input, 8) + c - x14 * C3 - x15 * C2 - x16 * C1 - x17 * C0);
    let (s9, c) =
        floor_carry(limb(input, 9) + c - x14 * C4 - x15 * C3 - x16 * C2 - x17 * C1 - x18 * C0);
    let (s10, c) = floor_carry(limb(input, 10) + c - x15 * C4 - x16 * C3 - x17 * C2 - x18 * C1);
    let (s11, c) = floor_carry(limb(input, 11) + c - x16 * C4 - x17 * C3 - x18 * C2);
    let (s12, c) = floor_carry(limb(input, 12) + c - x17 * C4 - x18 * C3);
    let s13 = limb(input, 13) + c - x18 * C4;

    // Phase 2: fold s9..=s13 into 0..=8, with a +1 bias on t8 so t8 ∈ [-1, 2^28 - 2] and W1 ∈ (-L, L).
    let (t0, c) = floor_carry(limb(input, 0) - s9 * C0);
    let (t1, c) = floor_carry(limb(input, 1) + c - s9 * C1 - s10 * C0);
    let (t2, c) = floor_carry(limb(input, 2) + c - s9 * C2 - s10 * C1 - s11 * C0);
    let (t3, c) = floor_carry(limb(input, 3) + c - s9 * C3 - s10 * C2 - s11 * C1 - s12 * C0);
    let (t4, c) =
        floor_carry(limb(input, 4) + c - s9 * C4 - s10 * C3 - s11 * C2 - s12 * C1 - s13 * C0);
    let (t5, c) = floor_carry(s5 + c - s10 * C4 - s11 * C3 - s12 * C2 - s13 * C1);
    let (t6, c) = floor_carry(s6 + c - s11 * C4 - s12 * C3 - s13 * C2);
    let (t7, c) = floor_carry(s7 + c - s12 * C4 - s13 * C3);
    let t8_raw = s8 + c - s13 * C4;
    let top = (t8_raw + 1) >> BITS;
    let t8 = t8_raw - (top << BITS);

    // Phase 3: fold `top` with floor carries; `mask` is -1 iff W1 < 0 (~1 in 2^28), else 0.
    let (mut r0, c) = floor_carry(t0 - top * C0);
    let (mut r1, c) = floor_carry(t1 + c - top * C1);
    let (mut r2, c) = floor_carry(t2 + c - top * C2);
    let (mut r3, c) = floor_carry(t3 + c - top * C3);
    let (mut r4, c) = floor_carry(t4 + c - top * C4);
    let (mut r5, c) = floor_carry(t5 + c);
    let (mut r6, c) = floor_carry(t6 + c);
    let (mut r7, c) = floor_carry(t7 + c);
    let (mut r8, mask) = floor_carry(t8 + c);

    // Rare correction when W1 < 0: add L = 2^252 + c (cancelling mask = -1 at 2^252).
    if mask != 0 {
        let (a0, c) = floor_carry(r0 + C0);
        let (a1, c) = floor_carry(r1 + c + C1);
        let (a2, c) = floor_carry(r2 + c + C2);
        let (a3, c) = floor_carry(r3 + c + C3);
        let (a4, c) = floor_carry(r4 + c + C4);
        let (a5, c) = floor_carry(r5 + c);
        let (a6, c) = floor_carry(r6 + c);
        let (a7, c) = floor_carry(r7 + c);
        r0 = a0;
        r1 = a1;
        r2 = a2;
        r3 = a3;
        r4 = a4;
        r5 = a5;
        r6 = a6;
        r7 = a7;
        r8 += c;
    }

    let (r0, r1, r2, r3, r4, r5, r6, r7, r8) = (
        r0 as u64, r1 as u64, r2 as u64, r3 as u64, r4 as u64, r5 as u64, r6 as u64, r7 as u64,
        r8 as u64,
    );
    [
        r0 | (r1 << 28) | (r2 << 56),
        (r2 >> 8) | (r3 << 20) | (r4 << 48),
        (r4 >> 16) | (r5 << 12) | (r6 << 40),
        (r6 >> 24) | (r7 << 4) | (r8 << 32),
    ]
}

#[cfg(test)]
mod raw {
    const L_BYTES: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    pub(super) fn scalar_from_canonical_bytes(bytes: [u8; 32]) -> Option<[u8; 32]> {
        if bytes[31] >> 7 != 0 {
            return None;
        }

        for i in (0..32).rev() {
            if bytes[i] < L_BYTES[i] {
                return Some(bytes);
            }
            if bytes[i] > L_BYTES[i] {
                return None;
            }
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::{raw, reduce};
    use rand::rngs::{OsRng, StdRng};
    use rand::{RngCore, SeedableRng};

    const FUZZ_RANDOM_CASES: u64 = 1_000_000;

    const L_BYTES: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    fn xorshift64(mut x: u64) -> u64 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    }

    fn generated_bytes<const N: usize>(seed: u64) -> [u8; N] {
        let mut state = seed | 1;
        let mut out = [0u8; N];
        let mut i = 0;

        while i < N {
            state = xorshift64(state);
            let block = state.to_le_bytes();
            let take = core::cmp::min(8, N - i);
            out[i..i + take].copy_from_slice(&block[..take]);
            i += take;
        }

        out
    }

    fn add_small_le(mut bytes: [u8; 32], value: u8) -> [u8; 32] {
        let mut carry = value as u16;
        for byte in &mut bytes {
            if carry == 0 {
                break;
            }

            let sum = *byte as u16 + carry;
            *byte = sum as u8;
            carry = sum >> 8;
        }
        bytes
    }

    fn sub_small_le(mut bytes: [u8; 32], value: u8) -> [u8; 32] {
        let mut borrow = value as u16;
        for byte in &mut bytes {
            if borrow == 0 {
                break;
            }

            let lhs = *byte as u16;
            if lhs >= borrow {
                *byte = (lhs - borrow) as u8;
                borrow = 0;
            } else {
                *byte = ((lhs + 256) - borrow) as u8;
                borrow = 1;
            }
        }
        bytes
    }

    fn dalek_canonical(bytes: [u8; 32]) -> Option<[u8; 32]> {
        Option::from(curve25519_dalek::scalar::Scalar::from_canonical_bytes(
            bytes,
        ))
        .map(|scalar: curve25519_dalek::scalar::Scalar| scalar.to_bytes())
    }

    fn dalek_wide(bytes: &[u8; 64]) -> [u8; 32] {
        curve25519_dalek::scalar::Scalar::from_bytes_mod_order_wide(bytes).to_bytes()
    }

    #[test]
    fn canonical_known() {
        let cases = [
            [0u8; 32],
            [1u8; 32],
            sub_small_le(L_BYTES, 2),
            sub_small_le(L_BYTES, 1),
            add_small_le(L_BYTES, 1),
            add_small_le(L_BYTES, 2),
            [
                0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
                0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x10,
            ],
            [
                0xec, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
                0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x10,
            ],
            [
                0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
                0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x90,
            ],
        ];

        for bytes in cases {
            let expected = dalek_canonical(bytes);
            assert_eq!(raw::scalar_from_canonical_bytes(bytes), expected);
        }
    }

    #[test]
    fn canonical_many() {
        for seed in 0..1024u64 {
            let bytes = generated_bytes::<32>(0x9e37_79b9_7f4a_7c15 ^ seed);
            assert_eq!(
                raw::scalar_from_canonical_bytes(bytes),
                dalek_canonical(bytes),
                "seed {seed} bytes {bytes:?}"
            );

            let mut high_bit_bytes = bytes;
            high_bit_bytes[31] |= 0x80;
            assert_eq!(
                raw::scalar_from_canonical_bytes(high_bit_bytes),
                dalek_canonical(high_bit_bytes),
                "seed {seed} high-bit bytes {high_bit_bytes:?}"
            );
        }
    }

    #[test]
    fn canonical_l_window() {
        for delta in 0..=255u8 {
            let below = sub_small_le(L_BYTES, delta);
            assert_eq!(
                raw::scalar_from_canonical_bytes(below),
                dalek_canonical(below),
                "below delta {delta} bytes {below:?}"
            );

            let above = add_small_le(L_BYTES, delta);
            assert_eq!(
                raw::scalar_from_canonical_bytes(above),
                dalek_canonical(above),
                "above delta {delta} bytes {above:?}"
            );
        }
    }

    #[test]
    fn reduce_wide_known() {
        let cases = [
            [0u8; 64],
            [0xffu8; 64],
            core::array::from_fn(|i| i as u8),
            core::array::from_fn(|i| (63 - i) as u8),
            core::array::from_fn(|i| i.wrapping_mul(37) as u8),
        ];

        for input in cases {
            let expected = dalek_wide(&input);
            assert_eq!(reduce(&input), expected);
        }
    }

    #[test]
    fn reduce_wide_many() {
        for seed in 0..512u64 {
            let input = generated_bytes::<64>(0xd1b5_4a32_d192_ed03 ^ seed);
            let reduced = reduce(&input);
            let expected = dalek_wide(&input);

            assert_eq!(reduced, expected, "seed {seed} input {input:?}");
            assert_eq!(
                raw::scalar_from_canonical_bytes(reduced),
                Some(reduced),
                "seed {seed} reduced {reduced:?}"
            );
        }
    }

    #[test]
    fn reduce_wide_single_bits() {
        for bit in 0..512usize {
            let mut input = [0u8; 64];
            input[bit / 8] = 1u8 << (bit % 8);

            let reduced = reduce(&input);
            let expected = dalek_wide(&input);

            assert_eq!(reduced, expected, "bit {bit} input {input:?}");
            assert_eq!(
                raw::scalar_from_canonical_bytes(reduced),
                Some(reduced),
                "bit {bit} reduced {reduced:?}"
            );
        }
    }

    #[test]
    #[ignore] // This is a long-running fuzz test
    fn fuzz_random_against_dalek() {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let mut rng = StdRng::from_seed(seed);

        for case in 0..FUZZ_RANDOM_CASES {
            let mut canonical = [0u8; 32];
            rng.fill_bytes(&mut canonical);

            assert_eq!(
                raw::scalar_from_canonical_bytes(canonical),
                dalek_canonical(canonical),
                "seed {seed:?} case {case} canonical {canonical:?}"
            );

            let mut wide = [0u8; 64];
            rng.fill_bytes(&mut wide);

            let expected = dalek_wide(&wide);

            let reduced = reduce(&wide);
            assert_eq!(
                reduced, expected,
                "seed {seed:?} case {case} ref10_28 {wide:?}"
            );
            assert_eq!(
                raw::scalar_from_canonical_bytes(reduced),
                Some(reduced),
                "seed {seed:?} case {case} reduced {reduced:?}"
            );
        }
    }

    /// Every check on one input: dalek's answer, and canonical.
    fn check_reduce(input: &[u8; 64]) {
        let expected = dalek_wide(input);
        assert_eq!(reduce(input), expected, "{input:?}");
        assert_eq!(raw::scalar_from_canonical_bytes(expected), Some(expected));
    }

    /// `bytes + value`, little-endian, at any width.
    fn add_le<const N: usize>(mut bytes: [u8; N], value: &[u8]) -> [u8; N] {
        let mut carry = 0u16;
        for (i, byte) in bytes.iter_mut().enumerate() {
            let sum = *byte as u16 + *value.get(i).unwrap_or(&0) as u16 + carry;
            *byte = sum as u8;
            carry = sum >> 8;
        }
        bytes
    }

    fn wide(bytes: &[u8]) -> [u8; 64] {
        let mut input = [0u8; 64];
        input[..bytes.len()].copy_from_slice(bytes);
        input
    }

    /// Every carry-heavy neighbourhood: 2^k ± 2 for every k, and L ± 255.
    #[test]
    fn reduce_wide_around_powers_and_l() {
        let mut minus_two = [0xff; 64];
        minus_two[0] = 0xfe;
        for k in 0..512usize {
            let mut power = [0u8; 64];
            power[k / 8] = 1 << (k % 8);
            check_reduce(&power);
            check_reduce(&add_le(power, &[1]));
            check_reduce(&add_le(power, &[2]));
            check_reduce(&add_le(power, &[0xff; 64]));
            check_reduce(&add_le(power, &minus_two));
        }
        for delta in 0..=255u8 {
            check_reduce(&wide(&sub_small_le(L_BYTES, delta)));
            check_reduce(&wide(&add_small_le(L_BYTES, delta)));
        }
    }

    /// Results in [2^252, L), where limb 8 holds 2^28, from the residue itself and from the
    /// residue plus a few multiples of L.
    #[test]
    fn reduce_wide_top_of_the_range() {
        let mut two_252 = [0u8; 32];
        two_252[31] = 0x10;
        let residues = [
            two_252,
            add_small_le(two_252, 1),
            add_small_le(two_252, 255),
            sub_small_le(L_BYTES, 1),
            sub_small_le(L_BYTES, 2),
        ];
        for residue in residues {
            let mut input = wide(&residue);
            for _ in 0..4 {
                check_reduce(&input);
                assert_eq!(reduce(&input), residue);
                input = add_le(input, &L_BYTES);
            }
        }
    }

    #[test]
    fn reduce_wide_1m_against_dalek() {
        for seed in 1..=1_000_000u64 {
            check_reduce(&generated_bytes::<64>(
                seed.wrapping_mul(0x9e37_79b9_7f4a_7c15),
            ));
        }
    }
}
