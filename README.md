# brine-ed25519

[license-image]: https://img.shields.io/badge/license-MIT-blue.svg?style=flat
![license][license-image]
[![crates.io](https://img.shields.io/crates/v/brine-ed25519.svg?style=flat)](https://crates.io/crates/brine-ed25519)

A fast, minimal Ed25519 signature verification library for the Solana SVM using native `sol_sha512` and `sol_curve_multiscalar_mul` syscalls.

## Performance

| Operation | CU | Notes |
|-----------|---:|-------|
| `verify` | **3,571** | [programs/hello-world](programs/hello-world/) |
| `verify_strict` | **3,582** | adds small-order point rejection (~11 CU) |

The two native syscalls alone cost **3,158 CU** (`sol_curve_multiscalar_mul` + `sol_sha512`); all remaining in-program work takes **~413–454 CU**.

### Batch verify

[programs/batch-verify](programs/batch-verify/) is a small Pinocchio program (9.7 KB `.so`, `no_allocator!`) that verifies `N` signatures over a shared message against `N` read-only transaction accounts for a single 5,000-lamport base fee.

| Signatures (`N`) | Instruction Data | Total CU | Tx Fee | Native Precompile Fee |
|---:|---:|---:|---:|---:|
| 1 | 75 B | 3,652 | 5,000 lamports | 10,000 lamports |
| 10 | 651 B | 36,172 | 5,000 lamports | 55,000 lamports |
| 32 | 2,059 B | 115,642 | 5,000 lamports | 165,000 lamports |
| 60 | 3,851 B | 216,778 | 5,000 lamports | 305,000 lamports |

---

## Features

- Verifies Ed25519 signatures **within the program**, at run-time
- Zero non-Solana dependencies on SBF targets (`no_std`, no allocator, ~272 B stack)
- Fully supports dynamically generated and vectored messages
- No extra 5,000-lamport per-signature precompile fee

Signature verification follows [RFC 8032](https://datatracker.ietf.org/doc/html/rfc8032), and scalar reduction is verified against [1M+ `curve25519-dalek` test cases](src/scalar.rs).

---

## Quick Start

```rust
use brine_ed25519::{verify, verify_prehashed, verify_strict, Address};

let pubkey: Address = [...].into();
let sig: [u8; 64] = [...];

// Single message
verify(&pubkey, &sig, &[b"hello world"])?;

// Vectored message
verify(&pubkey, &sig, &[b"hello", b" ", b"world"])?;

// Strict verification (rejects small-order public keys and R values)
verify_strict(&pubkey, &sig, &[b"hello world"])?;

// Prehashed challenge (precomputed H(R || A || M))
verify_prehashed(&pubkey, &sig, &challenge)?;
```

Each function has a strict counterpart (`verify_strict`, `verify_prehashed_strict`) matching Solana's Ed25519 precompile small-order checks. See [Point validation](#point-validation).

---

## But why?

**Q:** Why not use the native Ed25519 program?

**A:** Solana provides an [Ed25519 precompile](https://github.com/solana-labs/solana/blob/master/sdk/src/ed25519_instruction.rs) program for signature verification, but it comes with several downsides:

- Charges an extra **5,000 lamports per signature**
- Consumes additional transaction data
- Requires the `instruction_sysvar` to be passed into your program
- Only verifies signatures on data hardcoded into the transaction
- Cannot be used with dynamically generated data inside your program
- Has [cumbersome devex](https://github.com/solana-labs/solana/blob/7700cb3128c1f19820de67b81aa45d18f73d2ac0/sdk/src/ed25519_instruction.rs#L23-L29)

**brine-ed25519** solves all of that.

---

## Security

### Point validation

All verification functions enforce RFC 8032 point-encoding rules: the encoded `y` coordinate must be less than `p = 2^255 - 19`, and `x = 0` cannot carry a set sign bit. Point decompression, on-curve validation, and scalar canonicality of `s` are performed by the `sol_curve_multiscalar_mul` syscall.

`verify_strict` additionally matches Solana's Ed25519 precompile by rejecting the eight canonical small-order public keys and `R` values (~11 CU overhead). The non-strict functions use the cofactorless verification equation permitted by RFC 8032.

Note: `verify_strict` hardens downstream code that treats a signature as unique, or checks only that a valid signature exists without binding it to the expected signer. Neither is a safe design — a signer can vary the nonce to produce different valid signatures, and verification must always identify the intended public key. Strict verification only closes the small-order edge case.

### Audits and review

The implementation was pulled from [code-vm](https://github.com/code-payments/code-vm) (MIT-licensed), which was written and maintained by the author of this crate.

- Reviewed as part of the [code-vm](https://github.com/code-payments/code-vm) audit by [OtterSec](https://osec.io)
- Peer reviewed by [@stegaBOB](https://github.com/stegaBOB) and [@deanmlittle](https://github.com/deanmlittle)
- Many CU optimizations by [@deanmlittle](https://github.com/deanmlittle)
- Scalar CU reduction by [@LOSTE](https://github.com/L0STE)
- Small optimizations by [@crypt0miester](https://github.com/crypt0miester)

> [!NOTE]
> This crate has had multiple rounds of optimizations since the audits above. If you prefer to use the audited version, use v0.2.0 or lower (at more than double the CU).

---

## Contributing

Contributions are welcome! Please open issues or PRs on the GitHub repo.
