//! Small curve shim for this crate.
//!
//! This crate is mainly meant to run inside Solana. On `target_arch = "bpf"` or
//! `target_os = "solana"`, the point operations used by signature verification
//! go straight to Solana's native curve syscalls.
//!
//! We still support host builds for tests and off-chain callers, so the same
//! API is backed by `curve25519-dalek` there.

#[cfg(not(any(target_arch = "bpf", target_os = "solana")))]
mod imp {
    use curve25519_dalek::{
        edwards::{CompressedEdwardsY, EdwardsPoint},
        scalar::Scalar,
        traits::Identity,
    };

    #[inline(always)]
    pub(crate) fn multiscalar_multiply_edwards_into(
        scalars: &[[u8; 32]; 2],
        points: &[[u8; 32]; 2],
        out: &mut [u8; 32],
    ) -> bool {
        let mut acc = EdwardsPoint::identity();
        for (s, p) in scalars.iter().zip(points.iter()) {
            let Some(scalar) = Option::<Scalar>::from(Scalar::from_canonical_bytes(*s)) else {
                return false;
            };
            let Some(point) = CompressedEdwardsY(*p).decompress() else {
                return false;
            };
            acc = &acc + &(&scalar * &point);
        }
        *out = acc.compress().to_bytes();
        true
    }
}

#[cfg(any(target_arch = "bpf", target_os = "solana"))]
mod imp {
    use solana_define_syscall::{
        curve_constants::CURVE25519_EDWARDS, definitions::sol_curve_multiscalar_mul,
    };

    #[inline(always)]
    pub(crate) fn multiscalar_multiply_edwards_into(
        scalars: &[[u8; 32]; 2],
        points: &[[u8; 32]; 2],
        out: &mut [u8; 32],
    ) -> bool {
        let result = unsafe {
            sol_curve_multiscalar_mul(
                CURVE25519_EDWARDS,
                scalars.as_ptr() as *const u8,
                points.as_ptr() as *const u8,
                2,
                out.as_mut_ptr(),
            )
        };
        result == 0
    }
}

pub(crate) use imp::multiscalar_multiply_edwards_into;
