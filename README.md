# kor-block-ciphers

A pure-Rust bundle of five block ciphers — AES, LEA, ARIA, SEED, and HIGHT — all of which pass KCAVP, the algorithm-validation toolkit of Korea's KCMVP scheme.

## Algorithms

| Algorithm | Key sizes | Block | Standard |
|---|---|---|---|
| **AES** | 128 / 192 / 256 | 128 bit | FIPS-197 |
| **LEA** | 128 / 192 / 256 | 128 bit | TTAK.KO-12.0223 |
| **ARIA** | 128 / 192 / 256 | 128 bit | RFC 5794 / KS X 1213 |
| **SEED** | 128 | 128 bit | RFC 4269 / TTAS.KO-12.0004 |
| **HIGHT** | 128 | **64 bit** | ISO/IEC 18033-3 / TTAS.KO-12.0040 |

## Shared features

- **Modes** — ECB, CBC (PKCS#7 and no-pad), CTR, OFB and CFB for every cipher. CFB segment sizes are 1 / 8 / 64 / 128 bits for the 128-bit-block ciphers and 1 / 8 / 32 / 64 bits for HIGHT. AES/LEA/ARIA/SEED also support GCM; HIGHT does not (SP 800-38D §5.1 requires a 128-bit block)
- **GCM** — IVs of any non-zero length (use 96 bits), tag lengths of 32 / 64 / 96 / 104 / 112 / 120 / 128 bits, and the SP 800-38D length limits (plaintext ≤ 2^36 − 32 bytes, AAD < 2^61 bytes) are enforced
- **AES hardware acceleration** — runtime detection of x86_64 AES-NI and ARMv8 AES; other CPUs use a table-based software fallback
- **Side channels** — see [Security status](#security-status). Only part of the bundle avoids secret-dependent table lookups
- **Auto key wipe** — every key type uses `ZeroizeOnDrop`; round keys are zeroized when the key is dropped
- **One runtime dependency** — `zeroize`. RustCrypto's `aria` crate is dev-only, used to cross-check ARIA
- **231 tests** — AES 127, ARIA 50, LEA 16, SEED 15, HIGHT 23. Standard KATs, round-trips, and HW/SW parity where applicable

API note: AES names its ECB methods `encrypt_ecb` / `decrypt_ecb`; LEA, ARIA, SEED and HIGHT use `ecb_encrypt` / `ecb_decrypt`. Error values are `&'static str`, and most error strings and source comments are in Korean.

## KCAVP validation

This bundle clears the following portions of the KCAVP test suite distributed by Korea's National Security Research Institute (NSR):

| Algorithm | NSR categories | Test types |
|---|---|---|
| AES | 72 (AESVS) + 6 (GCMVS) | KAT / MMT / MCT + GCM |
| LEA | 72 (LEAVS) | KAT / MMT / MCT |
| ARIA | 72 (ARIAVS) | KAT / MMT / MCT |
| SEED | 24 (SEEDVS) | KAT / MMT / MCT |
| HIGHT | 24 (HIGHTVS) | KAT / MMT / MCT |
| **Total** | **270** | |

> **The certificate image will be added at `docs/kcavp-certificate.png`.**

<!-- ![KCAVP certificate](docs/kcavp-certificate.png) -->

## Usage

```toml
# Cargo.toml
[dependencies]
kor-block-ciphers = { git = "https://github.com/jimbo111/kor-block-ciphers" }
```

For reproducible builds, pin the dependency to a commit with `rev = "<commit hash>"`.

The keys, IVs and counters below are all-zero **placeholders** so that the snippet is self-contained. Never use fixed values: take keys from a CSPRNG or a KDF, and use a fresh IV / counter block for every message (see [Security status](#security-status)).

```rust
use kor_block_ciphers::{AesKey256, LeaKey128, AriaKey192, SeedKey128, HightKey128};

// AES-256 CBC (PKCS#7). Demo key and IV only.
let aes = AesKey256::new(&[0u8; 32]);
let ct  = aes.cbc_encrypt(b"hello world", &[0u8; 16]);

// LEA-128 CTR
let lea = LeaKey128::new(&[0u8; 16]);
let ct  = lea.ctr_crypt(b"hello world", &[0u8; 16]);

// ARIA-192 ECB (single block)
let aria = AriaKey192::new(&[0u8; 24]);
let ct   = aria.encrypt_block(&[0u8; 16]);

// SEED-128 CBC
let seed = SeedKey128::new(&[0u8; 16]);
let ct   = seed.cbc_encrypt(b"hello world", &[0u8; 16]);

// HIGHT-128 CBC (8-byte IV — 64-bit block)
let hight = HightKey128::new(&[0u8; 16]);
let ct    = hight.cbc_encrypt(b"hello world", &[0u8; 8]);
```

## Build and test

```bash
cargo build --release
cargo test           # 231 tests
```

## Security status

- **Not independently audited.** No third-party security review has been done. Report vulnerabilities as described in [SECURITY.md](SECURITY.md).
- **Table lookups on secret data.** The AES software fallback, AES key expansion (on every backend, including AES-NI / ARMv8), ARIA and SEED use S-box tables indexed by secret bytes. These paths are not safe against cache-timing attackers who share the CPU. Only the AES-NI / ARMv8 round function, LEA and HIGHT (add-rotate-xor only) avoid secret-indexed tables. No timing measurements have been made.
- **`new_software_only` (AES)** forces the table-based path. It exists for HW/SW parity tests; do not use it in applications.
- **No nonce management.** The caller supplies every IV, nonce and counter block. Reusing a GCM nonce or a CTR counter block under one key breaks confidentiality (and, for GCM, authenticity). CBC IVs must be unpredictable.
- **Unauthenticated modes.** ECB, CBC, CTR, OFB and CFB provide no integrity. Prefer GCM, or authenticate the ciphertext (encrypt-then-MAC). Do not expose the result of `cbc_decrypt` (padding accepted / rejected) to an attacker: that is a padding oracle. ECB leaks plaintext structure and is provided for test vectors and single-block use.
- **HIGHT has a 64-bit block.** Collisions become likely after about 2^32 blocks under one key (Sweet32), so rekey long before that. The 64-bit CTR counter wraps without an error.
- **Zeroization is best effort.** Key structs and the working buffers of the mode functions are wiped, but copies made by the compiler (moves, spills) are not covered.

## License

MIT.
