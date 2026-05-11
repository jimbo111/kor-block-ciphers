# kor-block-ciphers

A pure-Rust bundle of five block ciphers — AES, LEA, ARIA, SEED, and HIGHT — all of which pass KCAVP, the algorithm-validation toolkit of Korea's KCMVP scheme.

## Algorithms

| Algorithm | Key sizes | Block | Standard |
|---|---|---|---|
| **AES** | 128 / 192 / 256 | 128 bit | FIPS-197 |
| **LEA** | 128 / 192 / 256 | 128 bit | TTAK.KO-12.0223 |
| **ARIA** | 128 / 192 / 256 | 128 bit | RFC 5794 / KS X 1213 |
| **SEED** | 128 | 128 bit | RFC 4269 / TTAS.KO-12.0004 |
| **HIGHT** | 128 | **64 bit** | ISO/IEC 18033-3 §6.3 / TTAS.KO-12.0040 |

## Shared features

- **Modes** — ECB, CBC (PKCS#7 and no-pad), CTR, OFB, CFB1 / CFB8 / CFB128. AES/LEA/ARIA/SEED also support GCM; HIGHT does not (64-bit block — Sweet32 / SP 800-38D §5.2.1.1)
- **AES hardware acceleration** — runtime detection of x86_64 AES-NI and ARMv8 AES, with a software fallback
- **Constant-time** — branchless GF(2^8) multiplication; the HW path has no data-dependent memory access
- **Auto key wipe** — every key type uses `ZeroizeOnDrop`; round keys disappear when they leave scope
- **One runtime dependency** — `zeroize`. RustCrypto's `aria` crate is dev-only, used to cross-check ARIA
- **223 tests** — AES 122, ARIA 49, LEA 16, SEED 15, HIGHT 21. Standard KATs, round-trips, and HW/SW parity where applicable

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
> Drop the file at that path and it will render in the section below.

<!-- ![KCAVP certificate](docs/kcavp-certificate.png) -->

## Usage

```toml
# Cargo.toml
[dependencies]
kor-block-ciphers = { git = "https://github.com/jimbo111/kor-block-ciphers" }
```

```rust
use kor_block_ciphers::{AesKey256, LeaKey128, AriaKey192, SeedKey128, HightKey128};

// AES-256 CBC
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
cargo test           # 223/223 passing
```

## License

MIT.
