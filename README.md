<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img alt="kor-block-ciphers: AES, ARIA, LEA, SEED and HIGHT block ciphers" src=".github/assets/banner-light.svg" width="100%">
</picture>

kor-block-ciphers is a pure-Rust library with five block ciphers: AES (FIPS-197) and the Korean
ciphers ARIA, LEA, SEED and HIGHT. Each cipher comes with the SP 800-38A modes (ECB, CBC, CTR,
OFB, CFB), and the four 128-bit-block ciphers also have GCM (SP 800-38D). It is for Rust
projects that need the ciphers used in Korea's KCMVP scheme.

> [!WARNING]
> This code has not been independently audited. AES key expansion, the AES software fallback,
> ARIA and SEED use secret-indexed S-box tables, so they are not safe against cache-timing
> attackers who share the CPU. See [Security](#security) before you depend on it.
>
> All five ciphers pass KCAVP, the algorithm-validation toolkit of Korea's KCMVP scheme. The
> bundle clears the following portions of the KCAVP test suite distributed by Korea's National
> Security Research Institute (NSR):
>
> | Algorithm | NSR categories | Test types |
> |---|---|---|
> | AES | 72 (AESVS) + 6 (GCMVS) | KAT / MMT / MCT + GCM |
> | LEA | 72 (LEAVS) | KAT / MMT / MCT |
> | ARIA | 72 (ARIAVS) | KAT / MMT / MCT |
> | SEED | 24 (SEEDVS) | KAT / MMT / MCT |
> | HIGHT | 24 (HIGHTVS) | KAT / MMT / MCT |
> | Total | 270 | |
>
> The certificate image will be added at `docs/kcavp-certificate.png`.

## Algorithms

| Algorithm | Standard | Key sizes (bits) | Block | Modes |
|---|---|---|---|---|
| AES | FIPS-197 | 128, 192, 256 | 128 bit | GCM, ECB, CBC, CTR, OFB, CFB-1/8/64/128 |
| ARIA | RFC 5794 / KS X 1213 | 128, 192, 256 | 128 bit | GCM, ECB, CBC, CTR, OFB, CFB-1/8/64/128 |
| LEA | TTAK.KO-12.0223 | 128, 192, 256 | 128 bit | GCM, ECB, CBC, CTR, OFB, CFB-1/8/64/128 |
| SEED | RFC 4269 / TTAS.KO-12.0004 | 128 | 128 bit | GCM, ECB, CBC, CTR, OFB, CFB-1/8/64/128 |
| HIGHT | ISO/IEC 18033-3 / TTAS.KO-12.0040 | 128 | 64 bit | ECB, CBC, CTR, OFB, CFB-1/8/32/64 |

- Key types: `AesKey128`, `AesKey192`, `AesKey256`, `AriaKey128`, `AriaKey192`, `AriaKey256`,
  `LeaKey128`, `LeaKey192`, `LeaKey256`, `SeedKey128`, `HightKey128`. Each has `new`,
  `encrypt_block`, `decrypt_block` and one method pair per mode.
- CBC comes with PKCS#7 padding (`cbc_encrypt` / `cbc_decrypt`) and without padding
  (`cbc_encrypt_nopad` / `cbc_decrypt_nopad`, block-aligned input only).
- CFB-1 has its own methods (`cfb1_encrypt` / `cfb1_decrypt`, MSB-first packed bits). The other
  segment sizes go through `cfb_encrypt` / `cfb_decrypt` with `segment_bits`.
- GCM accepts IVs of any non-zero length (use 96 bits) and tag lengths of 32, 64, 96, 104, 112,
  120 and 128 bits (`gcm_encrypt_with_tag_len`). `gcm_encrypt` / `gcm_decrypt` use a 128-bit tag.
  The SP 800-38D length limits are enforced: plaintext at most 2^36 − 32 bytes, AAD below 2^61
  bytes.
- HIGHT has no GCM: SP 800-38D §5.1 requires a 128-bit block.
- AES detects x86_64 AES-NI and ARMv8 AES at runtime in `new`. Other CPUs use a table-based
  software path. `is_hardware_accelerated()` reports which path a key uses.
- AES names its ECB methods `encrypt_ecb` / `decrypt_ecb`. ARIA, LEA, SEED and HIGHT use
  `ecb_encrypt` / `ecb_decrypt`.
- Errors are `&'static str`. Most error strings and source comments are in Korean.

## Install

The crate is not on crates.io. Add it as a git dependency pinned to a commit:

```toml
[dependencies]
kor-block-ciphers = { git = "https://github.com/jimbo111/kor-block-ciphers", rev = "<commit>" }
```

The only runtime dependency is `zeroize`. RustCrypto's `aria` crate is a dev-dependency, used
only to cross-check ARIA in tests.

Minimum Rust version: no `rust-version` is set in Cargo.toml. The crate uses edition 2021 and
calls `usize::div_ceil`, so it needs Rust 1.73 or later. It was last built and tested with
Rust 1.97.1.

## Usage

The keys, nonce and IV below are all-zero placeholders so that the snippet is self-contained.
Never use fixed values: take keys from a CSPRNG or a KDF, and use a fresh nonce or IV for every
message.

```rust
use kor_block_ciphers::{AesKey256, HightKey128, LeaKey128};

fn main() -> Result<(), &'static str> {
    // Placeholders only. Take keys from a CSPRNG or a KDF, and use a
    // unique nonce for every message encrypted under the same key.
    let key = [0u8; 32]; // placeholder key
    let nonce = [0u8; 12]; // placeholder 96-bit nonce
    let aad = b"header";

    // AES-256-GCM: authenticated encryption with a 128-bit tag.
    let aes = AesKey256::new(&key);
    let (ct, tag) = aes.gcm_encrypt(b"hello world", aad, &nonce)?;
    let pt = aes.gcm_decrypt(&ct, aad, &nonce, &tag)?;
    assert_eq!(pt, b"hello world");

    // A modified ciphertext fails authentication and returns no plaintext.
    let mut forged = ct.clone();
    forged[0] ^= 1;
    assert!(aes.gcm_decrypt(&forged, aad, &nonce, &tag).is_err());

    // LEA, ARIA and SEED keys have the same GCM methods.
    let lea = LeaKey128::new(&[0u8; 16]); // placeholder key
    let (ct, tag) = lea.gcm_encrypt(b"hello world", aad, &nonce)?;
    assert_eq!(lea.gcm_decrypt(&ct, aad, &nonce, &tag)?, b"hello world");

    // HIGHT has no GCM (64-bit block). Its modes are unauthenticated:
    // pair them with a MAC (encrypt-then-MAC).
    let hight = HightKey128::new(&[0u8; 16]); // placeholder key
    let iv = [0u8; 8]; // placeholder IV: use a fresh, unpredictable IV per message
    let ct = hight.cbc_encrypt(b"hello world", &iv);
    assert_eq!(hight.cbc_decrypt(&ct, &iv)?, b"hello world");

    Ok(())
}
```

## Security

| Property | Status |
|---|---|
| Constant time | Partly. The AES-NI / ARMv8 AES round function, LEA and HIGHT (add-rotate-xor only) avoid secret-indexed tables. AES key expansion (on every backend, including AES-NI / ARMv8), the AES software fallback, ARIA and SEED use S-box tables indexed by secret bytes and are open to cache-timing attacks from code sharing the CPU. The GHASH multiply, the GCM tag comparison and the PKCS#7 padding check have no secret-dependent branches. No timing measurements have been made. |
| Zeroization | Best effort. Every key type derives `Zeroize` and `ZeroizeOnDrop`, so round keys are wiped on drop. Key-schedule temporaries and the working buffers of the mode functions (keystream, padded plaintext, GCM hash subkey, J0 and tag mask) are wiped. Copies made by the compiler (moves, spills) are not covered. The key bytes passed to `new` and the returned output buffers are the caller's to wipe. |
| Randomness | Caller-supplied. The crate has no RNG and never generates keys, IVs, nonces or counter blocks. Use a CSPRNG or KDF for keys, a unique nonce per GCM message, a unique counter block per CTR message, and an unpredictable IV for CBC. |
| Authentication | GCM for AES, ARIA, LEA and SEED. `gcm_decrypt` checks the tag before decrypting and returns `Err` with no plaintext on mismatch. Tags shorter than 128 bits (`*_with_tag_len`) give weaker authenticity. ECB, CBC, CTR, OFB and CFB are unauthenticated, and HIGHT has no authenticated mode. |
| Unsafe code | No `#![forbid(unsafe_code)]`. `unsafe` appears only in `src/core/aes.rs`, to call the AES-NI (x86_64) and ARMv8 AES intrinsics. Those paths run only after runtime CPU feature detection. |
| no_std | No. The crate uses `std` (`Vec` outputs and `std` CPU feature detection). |
| Audit | Not independently audited. |

Known limitations:

- `new_software_only` (AES) forces the table-based path. It exists for HW/SW parity tests; do
  not use it in applications.
- No nonce management. Reusing a GCM nonce or a CTR counter block under one key breaks
  confidentiality (and, for GCM, authenticity).
- Do not expose the result of `cbc_decrypt` (padding accepted or rejected) to an attacker: that
  is a padding oracle. Prefer GCM, or encrypt-then-MAC.
- ECB leaks plaintext structure. It is provided for test vectors and single-block use.
- HIGHT has a 64-bit block. Collisions become likely after about 2^32 blocks under one key
  (Sweet32), so rekey long before that. The HIGHT 64-bit CTR counter wraps without an error.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Testing

```bash
cargo test
```

The suite ran today with 231 passing tests: AES 127, ARIA 50, HIGHT 23, LEA 16, SEED 15. The
tests live in the `#[cfg(test)]` modules of `src/core/*.rs` and include these vector sets:

- AES: FIPS-197 Appendix C; SP 800-38A Appendix F for ECB, CBC, CFB-1/8/128, OFB and CTR;
  GCM test cases 1-7, 13, 14, 16 and 17 from the McGrew-Viega GCM specification, including
  non-96-bit IVs and truncated tags; AES-NI / ARMv8 AES against the software path.
- ARIA: RFC 5794 known-answer tests, a cross-check against RustCrypto's `aria` crate, and one
  KCAVP MMT record checked against OpenSSL.
- LEA: TTAK.KO-12.0223 Appendix A known-answer tests.
- SEED: RFC 4269 Appendix B known-answer tests and a cross-check against Python `cryptography`
  (ECB, CBC, OFB, CFB-128).
- HIGHT: known-answer vectors in the KCAVP byte-order convention.

The remaining tests are round trips, padding and tag-rejection checks, and input validation.
The KCAVP request and response files themselves are not in the repository.

## Related crates

| Crate | What it is | Builds on |
|---|---|---|
| [sha2-kcmvp](https://github.com/jimbo111/sha2-kcmvp) | SHA-224, SHA-256, SHA-384 and SHA-512 | Standalone |
| [hight-kcmvp](https://github.com/jimbo111/hight-kcmvp) | HIGHT-128 lightweight block cipher | Standalone |
| [aes-kcmvp](https://github.com/jimbo111/aes-kcmvp) | AES with the SP 800-38A modes and GCM | Standalone |
| **kor-block-ciphers** (this repository) | AES, ARIA, LEA, SEED and HIGHT block ciphers | Standalone |
| [ctr-drbg-kcmvp](https://github.com/jimbo111/ctr-drbg-kcmvp) | SP 800-90A CTR_DRBG over five block ciphers | kor-block-ciphers |
| [crypto-module-kcmvp](https://github.com/jimbo111/crypto-module-kcmvp) | Cryptographic module targeting KCMVP | Standalone (uses RustCrypto ml-kem, p224, crypto-bigint) |
| [pqc-he-rust](https://github.com/jimbo111/pqc-he-rust) | SLH-DSA signatures and BFV homomorphic encryption | Standalone |

## License

MIT. See [LICENSE](LICENSE).
