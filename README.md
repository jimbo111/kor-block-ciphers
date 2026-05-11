# kor-block-ciphers

순수 Rust로 작성한 다섯 가지 블록암호 — AES, LEA, ARIA, SEED, HIGHT — 묶음. 모두 한국 KCMVP의 알고리즘 시험 도구인 KCAVP 채점을 통과했습니다.

A pure-Rust bundle of five block ciphers — AES, LEA, ARIA, SEED, and HIGHT — all of which pass KCAVP, the algorithm-validation toolkit of Korea's KCMVP scheme.

---

## 한국어

### 수록 알고리즘

| 알고리즘 | 키 길이 | 블록 | 표준 |
|---|---|---|---|
| **AES** | 128 / 192 / 256 | 128bit | FIPS-197 |
| **LEA** | 128 / 192 / 256 | 128bit | TTAK.KO-12.0223 |
| **ARIA** | 128 / 192 / 256 | 128bit | RFC 5794 / KS X 1213 |
| **SEED** | 128 | 128bit | RFC 4269 / TTAS.KO-12.0004 |
| **HIGHT** | 128 | **64bit** | ISO/IEC 18033-3 §6.3 / TTAS.KO-12.0040 |

### 공통 특징

- **운영 모드** — ECB, CBC(PKCS#7 / no-pad), CTR, OFB, CFB1 / CFB8 / CFB128. AES/LEA/ARIA/SEED 는 추가로 GCM 지원 (HIGHT 는 64bit 블록이라 GCM 제외 — SP 800-38D §5.2.1.1, Sweet32)
- **하드웨어 가속 (AES)** — x86_64 AES-NI, aarch64 ARMv8 AES 런타임 감지 + 소프트웨어 폴백
- **상수시간 경로** — 분기 없는 GF(2^8) 곱셈, HW 경로는 데이터 의존 메모리 접근 없음
- **키 자동 소각** — 모든 키 타입에 `ZeroizeOnDrop` 적용. 스코프 종료 시 라운드 키 즉시 폐기
- **런타임 의존성 1개** — `zeroize`. RustCrypto `aria` 는 ARIA 교차검증용 dev-dependency 라 빌드 산출물엔 포함 안 됨
- **테스트 223개** — AES 122 + ARIA 49 + LEA 16 + SEED 15 + HIGHT 21. 표준 KAT + 라운드트립 + (해당 시) HW/SW 동등성 검증

### KCAVP 인증

국가보안기술연구소(NSR) 배포 KCAVP 시험 도구로 다음 항목 채점을 통과했습니다:

| 알고리즘 | NSR 카테고리 | 시험 종류 |
|---|---|---|
| AES | 72 (AESVS) + 6 (GCMVS) | KAT / MMT / MCT + GCM |
| LEA | 72 (LEAVS) | KAT / MMT / MCT |
| ARIA | 72 (ARIAVS) | KAT / MMT / MCT |
| SEED | 24 (SEEDVS) | KAT / MMT / MCT |
| HIGHT | 24 (HIGHTVS) | KAT / MMT / MCT |
| **합계** | **270** | |

> **인증서 사진은 `docs/kcavp-certificate.png` 경로에 추가할 예정입니다.**
> 해당 경로에 이미지 파일을 두면 아래 섹션에 자동으로 표시됩니다.

<!-- ![KCAVP 인증서](docs/kcavp-certificate.png) -->

### 사용 예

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

// ARIA-192 ECB (단일 블록)
let aria = AriaKey192::new(&[0u8; 24]);
let ct   = aria.encrypt_block(&[0u8; 16]);

// SEED-128 CBC
let seed = SeedKey128::new(&[0u8; 16]);
let ct   = seed.cbc_encrypt(b"hello world", &[0u8; 16]);

// HIGHT-128 CBC (8바이트 IV — 64bit 블록)
let hight = HightKey128::new(&[0u8; 16]);
let ct    = hight.cbc_encrypt(b"hello world", &[0u8; 8]);
```

### 빌드 및 테스트

```bash
cargo build --release
cargo test           # 223/223 통과
```

### 라이선스

MIT 라이선스.

---

## English

### Algorithms

| Algorithm | Key sizes | Block | Standard |
|---|---|---|---|
| **AES** | 128 / 192 / 256 | 128 bit | FIPS-197 |
| **LEA** | 128 / 192 / 256 | 128 bit | TTAK.KO-12.0223 |
| **ARIA** | 128 / 192 / 256 | 128 bit | RFC 5794 / KS X 1213 |
| **SEED** | 128 | 128 bit | RFC 4269 / TTAS.KO-12.0004 |
| **HIGHT** | 128 | **64 bit** | ISO/IEC 18033-3 §6.3 / TTAS.KO-12.0040 |

### Shared features

- **Modes** — ECB, CBC (PKCS#7 and no-pad), CTR, OFB, CFB1 / CFB8 / CFB128. AES/LEA/ARIA/SEED also support GCM; HIGHT does not (64-bit block — Sweet32 / SP 800-38D §5.2.1.1)
- **AES hardware acceleration** — runtime detection of x86_64 AES-NI and ARMv8 AES, with a software fallback
- **Constant-time** — branchless GF(2^8) multiplication; the HW path has no data-dependent memory access
- **Auto key wipe** — every key type uses `ZeroizeOnDrop`; round keys disappear when they leave scope
- **One runtime dependency** — `zeroize`. RustCrypto's `aria` crate is dev-only, used to cross-check ARIA
- **223 tests** — AES 122, ARIA 49, LEA 16, SEED 15, HIGHT 21. Standard KATs, round-trips, and HW/SW parity where applicable

### KCAVP validation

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

### Usage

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

### Build and test

```bash
cargo build --release
cargo test           # 223/223 passing
```

### License

MIT.
