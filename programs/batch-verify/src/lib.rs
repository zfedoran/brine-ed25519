#![cfg_attr(not(test), no_std)]
#![allow(unexpected_cfgs)]

//! Minimal batch Ed25519 signature verifier using `brine-ed25519`.
//!
//! Instruction data layout (zero headers):
//!   `[message_bytes...][sig_0 (64B)][sig_1 (64B)]...[sig_{N-1} (64B)]`
//!
//! Accounts:
//!   `accounts[0..N]` — the `N` public keys corresponding 1:1 with `sig_0..sig_{N-1}`.
//!   Each account may be a plain read-only, non-signer account (so verifying all `N`
//!   signatures costs only the single 5,000-lamport transaction base fee).

use brine_ed25519::Address;
#[cfg(not(feature = "strict"))]
use brine_ed25519::verify;
#[cfg(feature = "strict")]
use brine_ed25519::verify_strict as verify;
use pinocchio::{
    error::ProgramError, no_allocator, nostd_panic_handler, program_entrypoint, AccountView,
    ProgramResult,
};

program_entrypoint!(process_instruction, 64);
no_allocator!();
nostd_panic_handler!();

pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    let count = accounts.len();
    if count == 0 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }

    let sigs_len = count
        .checked_mul(64)
        .ok_or(ProgramError::InvalidInstructionData)?;

    if instruction_data.len() < sigs_len {
        return Err(ProgramError::InvalidInstructionData);
    }

    let msg_len = instruction_data.len() - sigs_len;
    let message = &instruction_data[..msg_len];
    let mut sig_ptr = unsafe { instruction_data.as_ptr().add(msg_len) };

    for account in accounts {
        // SAFETY: `sigs_len == accounts.len() * 64` and `msg_len + sigs_len == instruction_data.len()`.
        let sig = unsafe { &*(sig_ptr as *const [u8; 64]) };
        verify(account.address(), sig, &[message])?;
        sig_ptr = unsafe { sig_ptr.add(64) };
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, scalar::Scalar};
    use mollusk_svm::{result::Check, Mollusk};
    use sha2::{Digest, Sha512};
    use solana_account::Account;
    use solana_address::Address;
    use solana_instruction::{AccountMeta, Instruction};

    /// RFC 8032 Ed25519 signing for deterministic test fixtures (no external signing crate needed).
    fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> (Address, [u8; 64]) {
        let h: [u8; 64] = Sha512::digest(seed).into();
        let mut a_bytes = [0u8; 32];
        a_bytes.copy_from_slice(&h[..32]);
        a_bytes[0] &= 248;
        a_bytes[31] &= 127;
        a_bytes[31] |= 64;

        let a = Scalar::from_bytes_mod_order(a_bytes);
        let pubkey_bytes = (ED25519_BASEPOINT_TABLE * &a).compress().to_bytes();

        let mut r_hasher = Sha512::new();
        r_hasher.update(&h[32..]);
        r_hasher.update(message);

        let r = Scalar::from_bytes_mod_order_wide(&r_hasher.finalize().into());
        let r_bytes = (ED25519_BASEPOINT_TABLE * &r).compress().to_bytes();

        let mut k_hasher = Sha512::new();
        k_hasher.update(r_bytes);
        k_hasher.update(pubkey_bytes);
        k_hasher.update(message);
        let k = Scalar::from_bytes_mod_order_wide(&k_hasher.finalize().into());

        let s = r + k * a;
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r_bytes);
        sig[32..].copy_from_slice(&s.to_bytes());

        (Address::from(pubkey_bytes), sig)
    }

    fn build_batch_ix(
        program_id: Address,
        message: &[u8],
        count: usize,
    ) -> (Instruction, Vec<(Address, Account)>) {
        let mut data = Vec::with_capacity(message.len() + count * 64);
        data.extend_from_slice(message);

        let mut metas = Vec::with_capacity(count);
        let mut accounts = Vec::with_capacity(count);

        for i in 0..count {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            let (pubkey, sig) = ed25519_sign(&seed, message);
            data.extend_from_slice(&sig);
            metas.push(AccountMeta::new_readonly(pubkey, false));
            accounts.push((pubkey, Account::default()));
        }

        let ix = Instruction::new_with_bytes(program_id, &data, metas);
        (ix, accounts)
    }

    #[test]
    fn bench_batch_verify() {
        let program_id = Address::from([0x03; 32]);
        let mollusk = Mollusk::new(&program_id, "target/deploy/brine_ed25519_batch_verify");
        let message = b"hello world";

        for &n in &[1usize, 5, 10, 20, 32, 60] {
            let (ix, accounts) = build_batch_ix(program_id, message, n);
            let result = mollusk.process_and_validate_instruction(
                &ix,
                &accounts,
                &[Check::success()],
            );

            let cu = result.compute_units_consumed;

            println!(
                "n={n:2} | ix_data={:4} B | total={:7} CU | per_sig={:4} CU",
                ix.data.len(),
                cu,
                cu / n as u64
            );
        }
    }

    #[test]
    fn rejects_tampered_signature() {
        let program_id = Address::from([0x03; 32]);
        let mollusk = Mollusk::new(&program_id, "target/deploy/brine_ed25519_batch_verify");
        let (mut ix, accounts) = build_batch_ix(program_id, b"hello world", 4);

        // Flip a bit in the last signature.
        let last = ix.data.len() - 1;
        ix.data[last] ^= 0x01;

        mollusk.process_and_validate_instruction(
            &ix,
            &accounts,
            &[Check::err(super::ProgramError::InvalidArgument)],
        );
    }

    #[test]
    fn rejects_empty_accounts_and_short_data() {
        let program_id = Address::from([0x03; 32]);
        let mollusk = Mollusk::new(&program_id, "target/deploy/brine_ed25519_batch_verify");

        mollusk.process_and_validate_instruction(
            &Instruction::new_with_bytes(program_id, b"hello world", vec![]),
            &[],
            &[Check::err(super::ProgramError::NotEnoughAccountKeys)],
        );

        let pubkey = Address::from([0x11; 32]);
        mollusk.process_and_validate_instruction(
            &Instruction::new_with_bytes(
                program_id,
                &[0u8; 63],
                vec![AccountMeta::new_readonly(pubkey, false)],
            ),
            &[(pubkey, Account::default())],
            &[Check::err(super::ProgramError::InvalidInstructionData)],
        );
    }
}
