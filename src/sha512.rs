//! SHA-512 challenge hashing for Ed25519 verification.
//!
//! On Solana targets (`target_arch = "bpf"` or `target_os = "solana"`), this
//! calls the `sol_sha512` syscall directly with a stack-allocated slice list.
//! Host builds use `sha2::Sha512` for unit tests and off-chain callers.

use core::mem::MaybeUninit;
use solana_program_error::ProgramError;

#[cfg(any(target_arch = "bpf", target_os = "solana"))]
mod imp {
    use core::mem::MaybeUninit;
    use solana_define_syscall::definitions::sol_sha512;
    use solana_program_error::ProgramError;

    /// Maximum number of slices passed to `sol_sha512` (R, pubkey, plus up to 14 message slices).
    const MAX_SLICES: usize = 16;

    /// Syscall input descriptor `(address, length)` matching the SVM `SolBytes` layout.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Slice {
        addr: u64,
        len: u64,
    }

    #[inline(always)]
    pub(crate) fn hash_challenge_into(
        sig_r: &[u8; 32],
        pubkey: &[u8; 32],
        messages: &[&[u8]],
        out: &mut MaybeUninit<[u8; 64]>,
    ) -> Result<(), ProgramError> {
        if messages.len() == 1 {
            let slices = [
                Slice {
                    addr: sig_r.as_ptr() as u64,
                    len: 32,
                },
                Slice {
                    addr: pubkey.as_ptr() as u64,
                    len: 32,
                },
                Slice {
                    addr: messages[0].as_ptr() as u64,
                    len: messages[0].len() as u64,
                },
            ];
            unsafe {
                sol_sha512(
                    slices.as_ptr() as *const u8,
                    3,
                    out.as_mut_ptr() as *mut u8,
                );
            }
            return Ok(());
        }

        if messages.len() > MAX_SLICES - 2 {
            return Err(ProgramError::InvalidArgument);
        }

        let mut slices = [const { MaybeUninit::<Slice>::uninit() }; MAX_SLICES];
        slices[0].write(Slice {
            addr: sig_r.as_ptr() as u64,
            len: 32,
        });
        slices[1].write(Slice {
            addr: pubkey.as_ptr() as u64,
            len: 32,
        });
        let mut i = 0;
        while i < messages.len() {
            let msg = messages[i];
            slices[i + 2].write(Slice {
                addr: msg.as_ptr() as u64,
                len: msg.len() as u64,
            });
            i += 1;
        }

        unsafe {
            sol_sha512(
                slices.as_ptr() as *const u8,
                (messages.len() + 2) as u64,
                out.as_mut_ptr() as *mut u8,
            );
        }
        Ok(())
    }
}

#[cfg(not(any(target_arch = "bpf", target_os = "solana")))]
mod imp {
    use core::mem::MaybeUninit;
    use sha2::{Digest, Sha512};
    use solana_program_error::ProgramError;

    const MAX_SLICES: usize = 16;

    #[inline(always)]
    pub(crate) fn hash_challenge_into(
        sig_r: &[u8; 32],
        pubkey: &[u8; 32],
        messages: &[&[u8]],
        out: &mut MaybeUninit<[u8; 64]>,
    ) -> Result<(), ProgramError> {
        if messages.len() > MAX_SLICES - 2 {
            return Err(ProgramError::InvalidArgument);
        }
        let mut hasher = Sha512::new();
        hasher.update(sig_r);
        hasher.update(pubkey);
        for message in messages {
            hasher.update(message);
        }
        out.write(hasher.finalize().into());
        Ok(())
    }
}

#[inline(always)]
pub(crate) fn hash_challenge_into(
    sig_r: &[u8; 32],
    pubkey: &[u8; 32],
    messages: &[&[u8]],
    out: &mut MaybeUninit<[u8; 64]>,
) -> Result<(), ProgramError> {
    imp::hash_challenge_into(sig_r, pubkey, messages, out)
}
