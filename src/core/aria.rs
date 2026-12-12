//! ARIA — RFC 5794 / KS X 1213-1 / TTAS.KO-12.0004/R1.
//!
//! ISPN (Involutional Substitution-Permutation Network) 구조.
//! - 블록: 128 비트 (16바이트)
//! - 키: 128 / 192 / 256 비트
//! - 라운드: 12 / 14 / 16
//! - F_O / F_E 라운드 함수, 마지막 라운드는 SL_2 + RK XOR (확산층 생략)
//! - 키 스케줄: KL || KR → W0..W3 (3 ISPN 라운드, π-derived C1/C2/C3 키) → ek_i (rotation+XOR)

use zeroize::{Zeroize, ZeroizeOnDrop};

// =============================================================================
// 치환층 — RFC 5794 §2.4.1
// =============================================================================
//
// SB1 = AES S-box (FIPS 197 Figure 7).
// SB2 는 RFC 5794 §2.4.1 자체 정의. SB_INV{1,2} 는 각각의 inverse.
// 256 바이트 × 4 = 1024 바이트 const data.
//
// 검증 카나리: `SB_INV1[SB1[x]] == x` for all x (Task 1 Step 2 test).
// 한 바이트라도 transcription 오류시 즉시 fail.

pub(crate) const SB1: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

pub(crate) const SB_INV1: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

pub(crate) const SB2: [u8; 256] = [
    0xe2, 0x4e, 0x54, 0xfc, 0x94, 0xc2, 0x4a, 0xcc, 0x62, 0x0d, 0x6a, 0x46, 0x3c, 0x4d, 0x8b, 0xd1,
    0x5e, 0xfa, 0x64, 0xcb, 0xb4, 0x97, 0xbe, 0x2b, 0xbc, 0x77, 0x2e, 0x03, 0xd3, 0x19, 0x59, 0xc1,
    0x1d, 0x06, 0x41, 0x6b, 0x55, 0xf0, 0x99, 0x69, 0xea, 0x9c, 0x18, 0xae, 0x63, 0xdf, 0xe7, 0xbb,
    0x00, 0x73, 0x66, 0xfb, 0x96, 0x4c, 0x85, 0xe4, 0x3a, 0x09, 0x45, 0xaa, 0x0f, 0xee, 0x10, 0xeb,
    0x2d, 0x7f, 0xf4, 0x29, 0xac, 0xcf, 0xad, 0x91, 0x8d, 0x78, 0xc8, 0x95, 0xf9, 0x2f, 0xce, 0xcd,
    0x08, 0x7a, 0x88, 0x38, 0x5c, 0x83, 0x2a, 0x28, 0x47, 0xdb, 0xb8, 0xc7, 0x93, 0xa4, 0x12, 0x53,
    0xff, 0x87, 0x0e, 0x31, 0x36, 0x21, 0x58, 0x48, 0x01, 0x8e, 0x37, 0x74, 0x32, 0xca, 0xe9, 0xb1,
    0xb7, 0xab, 0x0c, 0xd7, 0xc4, 0x56, 0x42, 0x26, 0x07, 0x98, 0x60, 0xd9, 0xb6, 0xb9, 0x11, 0x40,
    0xec, 0x20, 0x8c, 0xbd, 0xa0, 0xc9, 0x84, 0x04, 0x49, 0x23, 0xf1, 0x4f, 0x50, 0x1f, 0x13, 0xdc,
    0xd8, 0xc0, 0x9e, 0x57, 0xe3, 0xc3, 0x7b, 0x65, 0x3b, 0x02, 0x8f, 0x3e, 0xe8, 0x25, 0x92, 0xe5,
    0x15, 0xdd, 0xfd, 0x17, 0xa9, 0xbf, 0xd4, 0x9a, 0x7e, 0xc5, 0x39, 0x67, 0xfe, 0x76, 0x9d, 0x43,
    0xa7, 0xe1, 0xd0, 0xf5, 0x68, 0xf2, 0x1b, 0x34, 0x70, 0x05, 0xa3, 0x8a, 0xd5, 0x79, 0x86, 0xa8,
    0x30, 0xc6, 0x51, 0x4b, 0x1e, 0xa6, 0x27, 0xf6, 0x35, 0xd2, 0x6e, 0x24, 0x16, 0x82, 0x5f, 0xda,
    0xe6, 0x75, 0xa2, 0xef, 0x2c, 0xb2, 0x1c, 0x9f, 0x5d, 0x6f, 0x80, 0x0a, 0x72, 0x44, 0x9b, 0x6c,
    0x90, 0x0b, 0x5b, 0x33, 0x7d, 0x5a, 0x52, 0xf3, 0x61, 0xa1, 0xf7, 0xb0, 0xd6, 0x3f, 0x7c, 0x6d,
    0xed, 0x14, 0xe0, 0xa5, 0x3d, 0x22, 0xb3, 0xf8, 0x89, 0xde, 0x71, 0x1a, 0xaf, 0xba, 0xb5, 0x81,
];

pub(crate) const SB_INV2: [u8; 256] = [
    0x30, 0x68, 0x99, 0x1b, 0x87, 0xb9, 0x21, 0x78, 0x50, 0x39, 0xdb, 0xe1, 0x72, 0x09, 0x62, 0x3c,
    0x3e, 0x7e, 0x5e, 0x8e, 0xf1, 0xa0, 0xcc, 0xa3, 0x2a, 0x1d, 0xfb, 0xb6, 0xd6, 0x20, 0xc4, 0x8d,
    0x81, 0x65, 0xf5, 0x89, 0xcb, 0x9d, 0x77, 0xc6, 0x57, 0x43, 0x56, 0x17, 0xd4, 0x40, 0x1a, 0x4d,
    0xc0, 0x63, 0x6c, 0xe3, 0xb7, 0xc8, 0x64, 0x6a, 0x53, 0xaa, 0x38, 0x98, 0x0c, 0xf4, 0x9b, 0xed,
    0x7f, 0x22, 0x76, 0xaf, 0xdd, 0x3a, 0x0b, 0x58, 0x67, 0x88, 0x06, 0xc3, 0x35, 0x0d, 0x01, 0x8b,
    0x8c, 0xc2, 0xe6, 0x5f, 0x02, 0x24, 0x75, 0x93, 0x66, 0x1e, 0xe5, 0xe2, 0x54, 0xd8, 0x10, 0xce,
    0x7a, 0xe8, 0x08, 0x2c, 0x12, 0x97, 0x32, 0xab, 0xb4, 0x27, 0x0a, 0x23, 0xdf, 0xef, 0xca, 0xd9,
    0xb8, 0xfa, 0xdc, 0x31, 0x6b, 0xd1, 0xad, 0x19, 0x49, 0xbd, 0x51, 0x96, 0xee, 0xe4, 0xa8, 0x41,
    0xda, 0xff, 0xcd, 0x55, 0x86, 0x36, 0xbe, 0x61, 0x52, 0xf8, 0xbb, 0x0e, 0x82, 0x48, 0x69, 0x9a,
    0xe0, 0x47, 0x9e, 0x5c, 0x04, 0x4b, 0x34, 0x15, 0x79, 0x26, 0xa7, 0xde, 0x29, 0xae, 0x92, 0xd7,
    0x84, 0xe9, 0xd2, 0xba, 0x5d, 0xf3, 0xc5, 0xb0, 0xbf, 0xa4, 0x3b, 0x71, 0x44, 0x46, 0x2b, 0xfc,
    0xeb, 0x6f, 0xd5, 0xf6, 0x14, 0xfe, 0x7c, 0x70, 0x5a, 0x7d, 0xfd, 0x2f, 0x18, 0x83, 0x16, 0xa5,
    0x91, 0x1f, 0x05, 0x95, 0x74, 0xa9, 0xc1, 0x5b, 0x4a, 0x85, 0x6d, 0x13, 0x07, 0x4f, 0x4e, 0x45,
    0xb2, 0x0f, 0xc9, 0x1c, 0xa6, 0xbc, 0xec, 0x73, 0x90, 0x7b, 0xcf, 0x59, 0x8f, 0xa1, 0xf9, 0x2d,
    0xf2, 0xb1, 0x00, 0x94, 0x37, 0x9f, 0xd0, 0x2e, 0x9c, 0x6e, 0x28, 0x3f, 0x80, 0xf0, 0x3d, 0xd3,
    0x25, 0x8a, 0xb5, 0xe7, 0x42, 0xb3, 0xc7, 0xea, 0xf7, 0x4c, 0x11, 0x33, 0x03, 0xa2, 0xac, 0x60,
];

// =============================================================================
// 키 스케줄 상수 — RFC 5794 §2.3.1 (π 유래)
// =============================================================================

pub(crate) const C1: [u8; 16] = [
    0x51, 0x7c, 0xc1, 0xb7, 0x27, 0x22, 0x0a, 0x94,
    0xfe, 0x13, 0xab, 0xe8, 0xfa, 0x9a, 0x6e, 0xe0,
];
pub(crate) const C2: [u8; 16] = [
    0x6d, 0xb1, 0x4a, 0xcc, 0x9e, 0x21, 0xc8, 0x20,
    0xff, 0x28, 0xb1, 0xd5, 0xef, 0x5d, 0xe2, 0xb0,
];
pub(crate) const C3: [u8; 16] = [
    0xdb, 0x92, 0x37, 0x1d, 0x21, 0x26, 0xe9, 0x70,
    0x03, 0x24, 0x97, 0x75, 0x04, 0xe8, 0xc9, 0x0e,
];

// =============================================================================
// 치환층 SL1 / SL2 — RFC 5794 §2.4.1
// =============================================================================
//
// SL1: (SB1, SB2, SB_INV1, SB_INV2) 4바이트 단위 반복.
// SL2: (SB_INV1, SB_INV2, SB1, SB2) 4바이트 단위 반복.
//
// RFC 5794 §2.4 명시: "SL_1 and SL_2 are inverses of each other".
// → SL2(SL1(x)) = x ∀ x. Task 2 카나리.

#[inline]
pub(crate) fn sl1(d: &[u8; 16]) -> [u8; 16] {
    let mut o = [0u8; 16];
    for i in 0..16 {
        o[i] = match i % 4 {
            0 => SB1[d[i] as usize],
            1 => SB2[d[i] as usize],
            2 => SB_INV1[d[i] as usize],
            _ => SB_INV2[d[i] as usize],
        };
    }
    o
}

#[inline]
pub(crate) fn sl2(d: &[u8; 16]) -> [u8; 16] {
    let mut o = [0u8; 16];
    for i in 0..16 {
        o[i] = match i % 4 {
            0 => SB_INV1[d[i] as usize],
            1 => SB_INV2[d[i] as usize],
            2 => SB1[d[i] as usize],
            _ => SB2[d[i] as usize],
        };
    }
    o
}

// =============================================================================
// 확산층 A — RFC 5794 §2.4.3
// =============================================================================
//
// A(x) = M·x mod 2 with M = M^{-1} (binary involution). 16개 GF(2) 선형식.
// 각 행 / 각 열에 정확히 7개 1-비트 (sparse 구조).
//
// 검증 카나리:
//   - 모든 단위벡터 e_i 에 대해 A(A(e_i)) == e_i (16개 케이스)
//   - 무작위 입력 50개에 대해 A(A(v)) == v
//   - All-zero 보존: A(0) == 0

#[inline]
pub(crate) fn diffusion_a(x: &[u8; 16]) -> [u8; 16] {
    let mut y = [0u8; 16];
    y[0]  = x[3] ^ x[4] ^ x[6]  ^ x[8]  ^ x[9]  ^ x[13] ^ x[14];
    y[1]  = x[2] ^ x[5] ^ x[7]  ^ x[8]  ^ x[9]  ^ x[12] ^ x[15];
    y[2]  = x[1] ^ x[4] ^ x[6]  ^ x[10] ^ x[11] ^ x[12] ^ x[15];
    y[3]  = x[0] ^ x[5] ^ x[7]  ^ x[10] ^ x[11] ^ x[13] ^ x[14];
    y[4]  = x[0] ^ x[2] ^ x[5]  ^ x[8]  ^ x[11] ^ x[14] ^ x[15];
    y[5]  = x[1] ^ x[3] ^ x[4]  ^ x[9]  ^ x[10] ^ x[14] ^ x[15];
    y[6]  = x[0] ^ x[2] ^ x[7]  ^ x[9]  ^ x[10] ^ x[12] ^ x[13];
    y[7]  = x[1] ^ x[3] ^ x[6]  ^ x[8]  ^ x[11] ^ x[12] ^ x[13];
    y[8]  = x[0] ^ x[1] ^ x[4]  ^ x[7]  ^ x[10] ^ x[13] ^ x[15];
    y[9]  = x[0] ^ x[1] ^ x[5]  ^ x[6]  ^ x[11] ^ x[12] ^ x[14];
    y[10] = x[2] ^ x[3] ^ x[5]  ^ x[6]  ^ x[8]  ^ x[13] ^ x[15];
    y[11] = x[2] ^ x[3] ^ x[4]  ^ x[7]  ^ x[9]  ^ x[12] ^ x[14];
    y[12] = x[1] ^ x[2] ^ x[6]  ^ x[7]  ^ x[9]  ^ x[11] ^ x[12];
    y[13] = x[0] ^ x[3] ^ x[6]  ^ x[7]  ^ x[8]  ^ x[10] ^ x[13];
    y[14] = x[0] ^ x[3] ^ x[4]  ^ x[5]  ^ x[9]  ^ x[11] ^ x[14];
    y[15] = x[1] ^ x[2] ^ x[4]  ^ x[5]  ^ x[8]  ^ x[10] ^ x[15];
    y
}

// =============================================================================
// 라운드 함수 F_O / F_E — RFC 5794 §2.4.2
// =============================================================================
//
// F_O(D, RK) = A(SL_1(D ⊕ RK))   (odd round)
// F_E(D, RK) = A(SL_2(D ⊕ RK))   (even round)

#[inline]
fn xor16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        r[i] = a[i] ^ b[i];
    }
    r
}

#[inline]
pub(crate) fn f_o(d: &[u8; 16], rk: &[u8; 16]) -> [u8; 16] {
    diffusion_a(&sl1(&xor16(d, rk)))
}

#[inline]
pub(crate) fn f_e(d: &[u8; 16], rk: &[u8; 16]) -> [u8; 16] {
    diffusion_a(&sl2(&xor16(d, rk)))
}

// =============================================================================
// 128-bit 회전 — RFC 5794 §2.3.2
// =============================================================================
//
// 16-byte 배열을 big-endian u128 으로 해석하여 회전.
// `u128::rotate_right` / `rotate_left` 사용 → off-by-one 위험 0.

#[inline]
pub(crate) fn rot_right_128(x: &[u8; 16], n: u32) -> [u8; 16] {
    u128::from_be_bytes(*x).rotate_right(n).to_be_bytes()
}

#[inline]
pub(crate) fn rot_left_128(x: &[u8; 16], n: u32) -> [u8; 16] {
    u128::from_be_bytes(*x).rotate_left(n).to_be_bytes()
}

// =============================================================================
// W 유도 + 라운드 키 — RFC 5794 §2.3
// =============================================================================
//
// W0 = KL, W1 = F_O(W0, CK1) ⊕ KR, W2 = F_E(W1, CK2) ⊕ W0, W3 = F_O(W2, CK3) ⊕ W1.
//
// CK 선택:
//   ARIA-128: (C1, C2, C3)
//   ARIA-192: (C2, C3, C1)
//   ARIA-256: (C3, C1, C2)
//
// KL/KR 구성:
//   ARIA-128: KL = MK[0..16], KR = [0; 16]
//   ARIA-192: KL = MK[0..16], KR = MK[16..24] || [0; 8]
//   ARIA-256: KL = MK[0..16], KR = MK[16..32]

fn derive_w(
    kl: &[u8; 16],
    kr: &[u8; 16],
    ck1: &[u8; 16],
    ck2: &[u8; 16],
    ck3: &[u8; 16],
) -> ([u8; 16], [u8; 16], [u8; 16], [u8; 16]) {
    let w0 = *kl;
    let w1 = xor16(&f_o(&w0, ck1), kr);
    let w2 = xor16(&f_e(&w1, ck2), &w0);
    let w3 = xor16(&f_o(&w2, ck3), &w1);
    (w0, w1, w2, w3)
}

/// RFC 5794 §2.3.2 — 17 라운드 키 생성. 키 사이즈별로 13/15/17 prefix 사용.
///
/// 그룹별 회전:
///   ek1..ek4   : ROR(•, 19)
///   ek5..ek8   : ROR(•, 31)
///   ek9..ek12  : ROL(•, 61)
///   ek13..ek16 : ROL(•, 31)
///   ek17       : ROL(•, 19)
///
/// 각 그룹의 4번째 키는 `ROT(W0/Wa, n) ⊕ W3` 패턴 (앞 3 키와 형태 다름!).
fn round_keys_full(
    kl: &[u8; 16],
    kr: &[u8; 16],
    ck1: &[u8; 16],
    ck2: &[u8; 16],
    ck3: &[u8; 16],
) -> [[u8; 16]; 17] {
    let (mut w0, mut w1, mut w2, mut w3) = derive_w(kl, kr, ck1, ck2, ck3);
    let rks = [
        // 그룹 1 — ROR 19
        xor16(&w0, &rot_right_128(&w1, 19)),  // ek1
        xor16(&w1, &rot_right_128(&w2, 19)),  // ek2
        xor16(&w2, &rot_right_128(&w3, 19)),  // ek3
        xor16(&rot_right_128(&w0, 19), &w3),  // ek4
        // 그룹 2 — ROR 31
        xor16(&w0, &rot_right_128(&w1, 31)),  // ek5
        xor16(&w1, &rot_right_128(&w2, 31)),  // ek6
        xor16(&w2, &rot_right_128(&w3, 31)),  // ek7
        xor16(&rot_right_128(&w0, 31), &w3),  // ek8
        // 그룹 3 — ROL 61
        xor16(&w0, &rot_left_128(&w1, 61)),   // ek9
        xor16(&w1, &rot_left_128(&w2, 61)),   // ek10
        xor16(&w2, &rot_left_128(&w3, 61)),   // ek11
        xor16(&rot_left_128(&w0, 61), &w3),   // ek12
        // 그룹 4 — ROL 31
        xor16(&w0, &rot_left_128(&w1, 31)),   // ek13
        xor16(&w1, &rot_left_128(&w2, 31)),   // ek14
        xor16(&w2, &rot_left_128(&w3, 31)),   // ek15
        xor16(&rot_left_128(&w0, 31), &w3),   // ek16
        // 그룹 5 — ROL 19
        xor16(&w0, &rot_left_128(&w1, 19)),   // ek17
    ];
    // W0 is KL (the master key) and W1..W3 determine every round key.
    w0.zeroize();
    w1.zeroize();
    w2.zeroize();
    w3.zeroize();
    rks
}

pub(crate) fn aria128_round_keys(mk: &[u8; 16]) -> [[u8; 16]; 13] {
    let kr = [0u8; 16];
    let mut full = round_keys_full(mk, &kr, &C1, &C2, &C3);
    let mut out = [[0u8; 16]; 13];
    out[..13].copy_from_slice(&full[..13]);
    full.zeroize();
    out
}

pub(crate) fn aria192_round_keys(mk: &[u8; 24]) -> [[u8; 16]; 15] {
    let mut kl = [0u8; 16];
    kl.copy_from_slice(&mk[0..16]);
    let mut kr = [0u8; 16];
    kr[0..8].copy_from_slice(&mk[16..24]);
    // 나머지 8바이트는 0으로 패딩
    let mut full = round_keys_full(&kl, &kr, &C2, &C3, &C1);
    let mut out = [[0u8; 16]; 15];
    out[..15].copy_from_slice(&full[..15]);
    full.zeroize();
    kl.zeroize();
    kr.zeroize();
    out
}

pub(crate) fn aria256_round_keys(mk: &[u8; 32]) -> [[u8; 16]; 17] {
    let mut kl = [0u8; 16];
    kl.copy_from_slice(&mk[0..16]);
    let mut kr = [0u8; 16];
    kr.copy_from_slice(&mk[16..32]);
    let out = round_keys_full(&kl, &kr, &C3, &C1, &C2);
    kl.zeroize();
    kr.zeroize();
    out
}

// =============================================================================
// 키 타입 + encrypt_block — RFC 5794 §2.4
// =============================================================================
//
// ARIA-N (N=12/14/16):
//   rounds 1..N-1 : 교대 F_O (odd) / F_E (even)
//   round N        : SL_2(P_{N-1} ⊕ ek_N) ⊕ ek_{N+1}
// 라운드 키 개수 = N+1 = 13/15/17.

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AriaKey128 {
    rk: [[u8; 16]; 13],
    /// Decryption schedule, derived once in `new()` and wiped with the key.
    dk: [[u8; 16]; 13],
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AriaKey192 {
    rk: [[u8; 16]; 15],
    /// Decryption schedule, derived once in `new()` and wiped with the key.
    dk: [[u8; 16]; 15],
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AriaKey256 {
    rk: [[u8; 16]; 17],
    /// Decryption schedule, derived once in `new()` and wiped with the key.
    dk: [[u8; 16]; 17],
}

/// ARIA encrypt 알고리즘 — round key 슬라이스 길이로 라운드 수 결정.
/// `rks.len()` = N+1 → N 라운드 (N = 12/14/16).
fn aria_encrypt_generic(pt: &[u8; 16], rks: &[[u8; 16]]) -> [u8; 16] {
    let total_round_keys = rks.len();
    debug_assert!(total_round_keys >= 13, "최소 13 round keys (ARIA-128)");
    let n = total_round_keys - 1; // 라운드 수

    let mut d = *pt;
    // rounds 1..N-1 alternating F_O (odd round) / F_E (even round)
    // i=0 → round 1 (odd) → F_O. i 짝수 ⇒ round 홀수 ⇒ F_O.
    for i in 0..(n - 1) {
        d = if i % 2 == 0 {
            f_o(&d, &rks[i])
        } else {
            f_e(&d, &rks[i])
        };
    }
    // 마지막 라운드: SL_2(d ⊕ rks[N-1]) ⊕ rks[N]
    d = sl2(&xor16(&d, &rks[n - 1]));
    xor16(&d, &rks[n])
}

/// RFC 5794 §2.4 — equivalent inverse cipher의 decrypt 라운드 키 생성.
///
/// 입력: ek[0..N+1] (총 N+1 키, encrypt용)
/// 출력: dk[0..N+1] (decrypt용)
///   dk[0]      = ek[N]      (= ek_{N+1} RFC, 첫번째 → 마지막 자리에서 와짐)
///   dk[i]      = A(ek[N-i]) for i = 1..N  (중간 키들에 diffusion A 적용)
///   dk[N]      = ek[0]      (= ek_1 RFC, 마지막 → 첫번째 자리)
fn invert_round_keys<const M: usize>(rks: &[[u8; 16]; M]) -> [[u8; 16]; M] {
    let mut dk = [[0u8; 16]; M];
    let last = M - 1;
    dk[0] = rks[last];
    for i in 1..last {
        dk[i] = diffusion_a(&rks[last - i]);
    }
    dk[last] = rks[0];
    dk
}

impl AriaKey128 {
    pub fn new(mk: &[u8; 16]) -> Self {
        let mut k = AriaKey128 {
            rk: aria128_round_keys(mk),
            dk: [[0u8; 16]; 13],
        };
        k.dk = invert_round_keys(&k.rk);
        k
    }

    pub fn encrypt_block(&self, pt: &[u8; 16]) -> [u8; 16] {
        aria_encrypt_generic(pt, &self.rk)
    }

    pub fn decrypt_block(&self, ct: &[u8; 16]) -> [u8; 16] {
        aria_encrypt_generic(ct, &self.dk)
    }
}

impl AriaKey192 {
    pub fn new(mk: &[u8; 24]) -> Self {
        let mut k = AriaKey192 {
            rk: aria192_round_keys(mk),
            dk: [[0u8; 16]; 15],
        };
        k.dk = invert_round_keys(&k.rk);
        k
    }

    pub fn encrypt_block(&self, pt: &[u8; 16]) -> [u8; 16] {
        aria_encrypt_generic(pt, &self.rk)
    }

    pub fn decrypt_block(&self, ct: &[u8; 16]) -> [u8; 16] {
        aria_encrypt_generic(ct, &self.dk)
    }
}

impl AriaKey256 {
    pub fn new(mk: &[u8; 32]) -> Self {
        let mut k = AriaKey256 {
            rk: aria256_round_keys(mk),
            dk: [[0u8; 16]; 17],
        };
        k.dk = invert_round_keys(&k.rk);
        k
    }

    pub fn encrypt_block(&self, pt: &[u8; 16]) -> [u8; 16] {
        aria_encrypt_generic(pt, &self.rk)
    }

    pub fn decrypt_block(&self, ct: &[u8; 16]) -> [u8; 16] {
        aria_encrypt_generic(ct, &self.dk)
    }
}

// =============================================================================
// 운용모드 — AES generic mode 함수 재사용 (블록 크기 16-byte 동일)
// =============================================================================
//
// `core::aes` 의 pub(crate) 모드 함수들이 `F: Fn(&[u8;16]) -> [u8;16]` 클로저로
// 추상화 → ARIA 블록 함수를 그대로 주입. ECB/CBC/CTR/OFB/CFB(1,8,64,128)/GCM
// 모두 KCMVP ARIAVS 검증 대상 8 모드.

use crate::core::aes::{
    aes_cbc_decrypt_nopad, aes_cbc_decrypt_pkcs7, aes_cbc_encrypt_nopad,
    aes_cbc_encrypt_pkcs7, aes_cfb1_crypt, aes_cfb_segment_crypt, aes_ctr_crypt,
    aes_gcm_decrypt_var, aes_gcm_encrypt_var, aes_ofb_crypt, ecb_process,
};

macro_rules! impl_aria_modes {
    ($key_ty:ty) => {
        impl $key_ty {
            // ECB
            pub fn ecb_encrypt(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
                ecb_process(data, |b| self.encrypt_block(b))
            }
            pub fn ecb_decrypt(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
                ecb_process(data, |b| self.decrypt_block(b))
            }
            // CBC + PKCS#7
            pub fn cbc_encrypt(&self, pt: &[u8], iv: &[u8; 16]) -> Vec<u8> {
                aes_cbc_encrypt_pkcs7(pt, iv, |b| self.encrypt_block(b))
            }
            pub fn cbc_decrypt(&self, ct: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
                aes_cbc_decrypt_pkcs7(ct, iv, |b| self.decrypt_block(b))
            }
            // CBC nopad — KCAVP nopad 벡터용
            pub fn cbc_encrypt_nopad(&self, pt: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
                aes_cbc_encrypt_nopad(pt, iv, |b| self.encrypt_block(b))
            }
            pub fn cbc_decrypt_nopad(&self, ct: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
                aes_cbc_decrypt_nopad(ct, iv, |b| self.decrypt_block(b))
            }
            // CTR — encrypt/decrypt 동일
            pub fn ctr_crypt(&self, data: &[u8], init_counter: &[u8; 16]) -> Vec<u8> {
                aes_ctr_crypt(data, init_counter, |b| self.encrypt_block(b))
            }
            // OFB — encrypt/decrypt 동일
            pub fn ofb_crypt(&self, data: &[u8], iv: &[u8; 16]) -> Vec<u8> {
                aes_ofb_crypt(data, iv, |b| self.encrypt_block(b))
            }
            // CFB-{8,64,128} segment 모드
            pub fn cfb_encrypt(
                &self, data: &[u8], iv: &[u8; 16], segment_bits: usize,
            ) -> Result<Vec<u8>, &'static str> {
                aes_cfb_segment_crypt(data, iv, segment_bits, true, |b| self.encrypt_block(b))
            }
            pub fn cfb_decrypt(
                &self, data: &[u8], iv: &[u8; 16], segment_bits: usize,
            ) -> Result<Vec<u8>, &'static str> {
                aes_cfb_segment_crypt(data, iv, segment_bits, false, |b| self.encrypt_block(b))
            }
            // CFB1 — 비트 단위
            pub fn cfb1_encrypt(
                &self, input_bits: &[u8], bit_count: usize, iv: &[u8; 16],
            ) -> Result<Vec<u8>, &'static str> {
                aes_cfb1_crypt(input_bits, bit_count, iv, true, |b| self.encrypt_block(b))
            }
            pub fn cfb1_decrypt(
                &self, input_bits: &[u8], bit_count: usize, iv: &[u8; 16],
            ) -> Result<Vec<u8>, &'static str> {
                aes_cfb1_crypt(input_bits, bit_count, iv, false, |b| self.encrypt_block(b))
            }
            // GCM (가변 IV / 가변 태그)
            pub fn gcm_encrypt_with_tag_len(
                &self, pt: &[u8], aad: &[u8], iv: &[u8], tag_bits: usize,
            ) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
                aes_gcm_encrypt_var(pt, aad, iv, tag_bits, |b| self.encrypt_block(b))
            }
            pub fn gcm_decrypt_with_tag_len(
                &self, ct: &[u8], aad: &[u8], iv: &[u8], tag: &[u8],
            ) -> Result<Vec<u8>, &'static str> {
                aes_gcm_decrypt_var(ct, aad, iv, tag, |b| self.encrypt_block(b))
            }
            // 128-bit tag 편의 API
            pub fn gcm_encrypt(
                &self, pt: &[u8], aad: &[u8], iv: &[u8],
            ) -> Result<(Vec<u8>, [u8; 16]), &'static str> {
                let (ct, tv) = self.gcm_encrypt_with_tag_len(pt, aad, iv, 128)?;
                let mut tag = [0u8; 16];
                tag.copy_from_slice(&tv);
                Ok((ct, tag))
            }
            pub fn gcm_decrypt(
                &self, ct: &[u8], aad: &[u8], iv: &[u8], tag: &[u8; 16],
            ) -> Result<Vec<u8>, &'static str> {
                self.gcm_decrypt_with_tag_len(ct, aad, iv, tag)
            }
        }
    };
}

impl_aria_modes!(AriaKey128);
impl_aria_modes!(AriaKey192);
impl_aria_modes!(AriaKey256);

// =============================================================================
// Tests — Task 1 sanity 카나리
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// SB1 / SB_INV1 상호 역원 — 256 입력 모두 검증.
    /// SB1 = AES S-box 이므로 한 바이트 오류라도 즉시 표면화.
    #[test]
    fn sbox1_inverse_roundtrip() {
        for x in 0u32..=255 {
            let x = x as u8;
            assert_eq!(
                SB_INV1[SB1[x as usize] as usize], x,
                "SB_INV1[SB1[{:#x}]] != {:#x}", x, x
            );
        }
    }

    /// SB2 / SB_INV2 상호 역원 — 256 입력 모두 검증.
    /// RFC 5794 §2.4.1 SB2 자체 정의 → transcription 검증의 핵심.
    #[test]
    fn sbox2_inverse_roundtrip() {
        for x in 0u32..=255 {
            let x = x as u8;
            assert_eq!(
                SB_INV2[SB2[x as usize] as usize], x,
                "SB_INV2[SB2[{:#x}]] != {:#x}", x, x
            );
        }
    }

    /// SB1 = AES S-box 첫 바이트 (0x63) 확인.
    #[test]
    fn sbox1_known_aes_first_byte() {
        assert_eq!(SB1[0], 0x63, "SB1 = AES S-box");
        assert_eq!(SB_INV1[0x63], 0x00, "SB_INV1 = AES inverse S-box");
    }

    /// 키 스케줄 상수 길이.
    #[test]
    fn constants_have_correct_byte_count() {
        assert_eq!(C1.len(), 16);
        assert_eq!(C2.len(), 16);
        assert_eq!(C3.len(), 16);
    }

    // ---------- Task 2: SL1 / SL2 ----------

    /// SL1 zero 입력 — (SB1[0], SB2[0], SB_INV1[0], SB_INV2[0]) × 4 = 결정론.
    #[test]
    fn sl1_zero_input_known_pattern() {
        let z = [0u8; 16];
        let out = sl1(&z);
        for i in 0..4 {
            assert_eq!(out[i * 4],     SB1[0],     "SL1[{}*4]", i);
            assert_eq!(out[i * 4 + 1], SB2[0],     "SL1[{}*4+1]", i);
            assert_eq!(out[i * 4 + 2], SB_INV1[0], "SL1[{}*4+2]", i);
            assert_eq!(out[i * 4 + 3], SB_INV2[0], "SL1[{}*4+3]", i);
        }
    }

    /// SL2 zero 입력 — (SB_INV1[0], SB_INV2[0], SB1[0], SB2[0]) × 4.
    #[test]
    fn sl2_zero_input_known_pattern() {
        let z = [0u8; 16];
        let out = sl2(&z);
        for i in 0..4 {
            assert_eq!(out[i * 4],     SB_INV1[0]);
            assert_eq!(out[i * 4 + 1], SB_INV2[0]);
            assert_eq!(out[i * 4 + 2], SB1[0]);
            assert_eq!(out[i * 4 + 3], SB2[0]);
        }
    }

    /// RFC 5794 §2.4 invariant: SL1 / SL2 는 상호 역원.
    /// 16바이트 모든 단일 값에 대해 SL2(SL1(x)) == x 증명.
    #[test]
    fn sl1_sl2_are_mutual_inverses() {
        for v in 0u32..=255 {
            let x = [v as u8; 16];
            assert_eq!(sl2(&sl1(&x)), x, "SL2(SL1([{:#x};16])) != id", v);
            assert_eq!(sl1(&sl2(&x)), x, "SL1(SL2([{:#x};16])) != id", v);
        }
    }

    /// 비균일 입력에서도 SL2(SL1(x)) == x.
    #[test]
    fn sl1_sl2_invariant_arbitrary_input() {
        let x = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        assert_eq!(sl2(&sl1(&x)), x);
        assert_eq!(sl1(&sl2(&x)), x);
    }

    // ---------- Task 3: Diffusion A ----------

    /// All-zero in → all-zero out (선형성).
    #[test]
    fn diffusion_a_zero_preserves() {
        assert_eq!(diffusion_a(&[0u8; 16]), [0u8; 16]);
    }

    /// 단위벡터 16개 모두에 대해 A(A(e_i)) == e_i.
    /// 이건 M^2 == I 의 직접 검증 — 매트릭스 transcription 오류 즉시 노출.
    #[test]
    fn diffusion_a_involution_basis_vectors() {
        for bit_pos in 0..128 {
            let mut e = [0u8; 16];
            e[bit_pos / 8] = 1u8 << (7 - bit_pos % 8);
            assert_eq!(diffusion_a(&diffusion_a(&e)), e, "bit_pos={}", bit_pos);
        }
    }

    /// 일반 입력 50개에 대해 A(A(v)) == v.
    #[test]
    fn diffusion_a_involution_arbitrary() {
        // PRNG-free 결정적 입력 생성: i*0x9E3779B1 (golden ratio split) 패턴
        for seed in 0u32..50 {
            let mut v = [0u8; 16];
            let mut s = seed.wrapping_mul(0x9E37_79B1);
            for byte in v.iter_mut() {
                s = s.wrapping_mul(1664525).wrapping_add(1013904223);
                *byte = (s >> 24) as u8;
            }
            assert_eq!(diffusion_a(&diffusion_a(&v)), v, "seed={}", seed);
        }
    }

    /// 각 row 가 정확히 7 bits 종속성. 매트릭스 sparsity 구조 검증.
    /// (행 i 의 1-비트 수 = e_i 위치에 1 인 항의 수)
    #[test]
    fn diffusion_a_each_row_has_seven_terms() {
        // 각 출력 byte y[i] 가 7개의 입력 byte에 의존함을 확인.
        // 16 입력 byte 각각을 한 번씩 1로 set하고 y[i] 가 toggle 되는 횟수를 셈.
        for out_idx in 0..16 {
            let mut count = 0;
            for in_byte_idx in 0..16 {
                let mut x = [0u8; 16];
                x[in_byte_idx] = 0xff;
                if diffusion_a(&x)[out_idx] != 0 {
                    count += 1;
                }
            }
            assert_eq!(count, 7, "y[{}] depends on {} bytes (expected 7)", out_idx, count);
        }
    }

    // ---------- Task 4: F_O / F_E ----------

    /// xor16 정확성 — 명시적 패턴.
    #[test]
    fn xor16_zero_identity() {
        let a = [0xa5u8; 16];
        let z = [0u8; 16];
        assert_eq!(xor16(&a, &z), a);
        assert_eq!(xor16(&a, &a), z);
    }

    /// F_O = A ∘ SL1 ∘ XOR_RK — composition wiring 검증.
    #[test]
    fn f_o_matches_explicit_composition() {
        let d  = [0x12u8; 16];
        let rk = [0x34u8; 16];
        let expected = diffusion_a(&sl1(&xor16(&d, &rk)));
        assert_eq!(f_o(&d, &rk), expected);
    }

    /// F_E = A ∘ SL2 ∘ XOR_RK — composition wiring 검증.
    #[test]
    fn f_e_matches_explicit_composition() {
        let d  = [0x56u8; 16];
        let rk = [0x78u8; 16];
        let expected = diffusion_a(&sl2(&xor16(&d, &rk)));
        assert_eq!(f_e(&d, &rk), expected);
    }

    /// F_O 와 F_E 는 SL1/SL2 가 다르므로 결과가 달라야 함 (동일 D, RK).
    #[test]
    fn f_o_and_f_e_differ_for_same_inputs() {
        let d  = [0x9au8; 16];
        let rk = [0xbcu8; 16];
        assert_ne!(f_o(&d, &rk), f_e(&d, &rk));
    }

    // ---------- Task 5: 회전 + 키 스케줄 ----------

    /// rot_right_128 / rot_left_128 — 0 비트 회전은 항등.
    #[test]
    fn rotation_zero_is_identity() {
        let v = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
            0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        ];
        assert_eq!(rot_right_128(&v, 0), v);
        assert_eq!(rot_left_128(&v, 0), v);
    }

    /// 128 비트 회전은 항등.
    #[test]
    fn rotation_full_period_is_identity() {
        let v = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
            0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        ];
        assert_eq!(rot_right_128(&v, 128), v);
        assert_eq!(rot_left_128(&v, 128), v);
    }

    /// ROR(x, n) ∘ ROL(x, n) == identity.
    #[test]
    fn rotation_inverse_pairs() {
        let v = [0xa5u8; 16];
        for n in [1u32, 19, 31, 61, 67, 127] {
            assert_eq!(rot_left_128(&rot_right_128(&v, n), n), v, "ROL∘ROR n={}", n);
            assert_eq!(rot_right_128(&rot_left_128(&v, n), n), v, "ROR∘ROL n={}", n);
        }
    }

    /// MSB-set 입력에 대해 1-bit ROR 검증.
    #[test]
    fn rotation_single_bit_known() {
        // 0x80...00 = bit 127 (MSB) set. ROR(.,1) → bit 126 set → 0x40...00.
        let mut x = [0u8; 16];
        x[0] = 0x80;
        let mut expected = [0u8; 16];
        expected[0] = 0x40;
        assert_eq!(rot_right_128(&x, 1), expected);
        // ROL(0x40...00, 1) → 0x80...00
        assert_eq!(rot_left_128(&expected, 1), x);
    }

    /// 라운드 키 결정성 (같은 MK → 같은 ek_i 시퀀스).
    #[test]
    fn aria128_round_keys_deterministic() {
        let mk = [0x42u8; 16];
        assert_eq!(aria128_round_keys(&mk), aria128_round_keys(&mk));
    }

    /// 라운드 키들은 서로 다 달라야 함 (degenerate 스케줄 방지).
    #[test]
    fn aria128_round_keys_all_distinct() {
        let mk = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ];
        let rks = aria128_round_keys(&mk);
        for i in 0..rks.len() {
            for j in (i + 1)..rks.len() {
                assert_ne!(rks[i], rks[j], "ek{} == ek{}", i + 1, j + 1);
            }
        }
    }

    /// 키 스케줄은 panic 없이 모든 키 사이즈에서 작동.
    #[test]
    fn key_schedules_all_sizes_no_panic() {
        let _128 = aria128_round_keys(&[0u8; 16]);
        let _192 = aria192_round_keys(&[0u8; 24]);
        let _256 = aria256_round_keys(&[0u8; 32]);
    }

    // ---------- Task 6: encrypt_block + RFC 5794 §3 KAT ----------
    //
    // RFC 5794 §3 — 공식 KAT (PT 동일, key 사이즈별 CT 다름).

    const RFC_PT: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ];

    /// RFC 5794 §3.1 — ARIA-128 KAT.
    /// MK = 000102030405060708090a0b0c0d0e0f
    /// CT = d718fbd6ab644c739da95f3be6451778
    #[test]
    fn aria128_rfc5794_kat() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ];
        let expected = [
            0xd7, 0x18, 0xfb, 0xd6, 0xab, 0x64, 0x4c, 0x73,
            0x9d, 0xa9, 0x5f, 0x3b, 0xe6, 0x45, 0x17, 0x78,
        ];
        let k = AriaKey128::new(&key);
        let ct = k.encrypt_block(&RFC_PT);
        assert_eq!(ct, expected, "ARIA-128 RFC 5794 §3.1 KAT");
    }

    /// ARIA-192 KCAVP MMT cross-check vs OpenSSL 3.6.1 ARIA-192-ECB.
    /// (KISA 채점 회신 vs OpenSSL ground truth — 회귀 방지용 영구 테스트.)
    #[test]
    fn aria192_kcavp_mmt_record0_byte_exact_with_openssl() {
        let key: [u8; 24] = [0x57,0xF1,0xB0,0x7A,0xF5,0x2A,0x0C,0x98,0x4C,0x57,0x33,0x59,
                              0xA9,0x9C,0x8C,0x18,0x4E,0x47,0xF9,0xBE,0xD0,0xA9,0x5E,0x35];
        let iv:  [u8; 16] = [0xBE,0x25,0x5D,0x20,0x83,0x86,0x64,0xC9,
                              0x8E,0x95,0xEA,0x5A,0xB0,0xEC,0xF5,0x51];
        let openssl_expected: [u8; 16] = [0x53,0x79,0x7B,0xEA,0xC0,0x60,0x8B,0x57,
                                            0x7B,0x6D,0x69,0xBF,0x48,0xA5,0x42,0x33];
        let aria = AriaKey192::new(&key);
        assert_eq!(aria.encrypt_block(&iv), openssl_expected);
    }

    /// RFC 5794 §3.2 — ARIA-192 KAT.
    /// CT = 26449c1805dbe7aa25a468ce263a9e79
    #[test]
    fn aria192_rfc5794_kat() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        ];
        let expected = [
            0x26, 0x44, 0x9c, 0x18, 0x05, 0xdb, 0xe7, 0xaa,
            0x25, 0xa4, 0x68, 0xce, 0x26, 0x3a, 0x9e, 0x79,
        ];
        let k = AriaKey192::new(&key);
        let ct = k.encrypt_block(&RFC_PT);
        assert_eq!(ct, expected, "ARIA-192 RFC 5794 §3.2 KAT");
    }

    /// RFC 5794 §3.3 — ARIA-256 KAT.
    /// CT = f92bd7c79fb72e2f2b8f80c1972d24fc
    #[test]
    fn aria256_rfc5794_kat() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let expected = [
            0xf9, 0x2b, 0xd7, 0xc7, 0x9f, 0xb7, 0x2e, 0x2f,
            0x2b, 0x8f, 0x80, 0xc1, 0x97, 0x2d, 0x24, 0xfc,
        ];
        let k = AriaKey256::new(&key);
        let ct = k.encrypt_block(&RFC_PT);
        assert_eq!(ct, expected, "ARIA-256 RFC 5794 §3.3 KAT");
    }

    /// 같은 키로 같은 PT 는 결정론적.
    #[test]
    fn aria_encrypt_deterministic() {
        let k = AriaKey128::new(&[0x42u8; 16]);
        let pt = [0xa5u8; 16];
        let ct1 = k.encrypt_block(&pt);
        let ct2 = k.encrypt_block(&pt);
        assert_eq!(ct1, ct2);
    }

    // ---------- Task 7: decrypt_block ----------

    /// ARIA-128 RFC §3.1 KAT 의 decrypt 방향 검증.
    #[test]
    fn aria128_decrypt_rfc5794_kat() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ];
        let ct = [
            0xd7, 0x18, 0xfb, 0xd6, 0xab, 0x64, 0x4c, 0x73,
            0x9d, 0xa9, 0x5f, 0x3b, 0xe6, 0x45, 0x17, 0x78,
        ];
        let k = AriaKey128::new(&key);
        assert_eq!(k.decrypt_block(&ct), RFC_PT, "ARIA-128 decrypt RFC §3.1");
    }

    /// ARIA-192 RFC §3.2 decrypt.
    #[test]
    fn aria192_decrypt_rfc5794_kat() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        ];
        let ct = [
            0x26, 0x44, 0x9c, 0x18, 0x05, 0xdb, 0xe7, 0xaa,
            0x25, 0xa4, 0x68, 0xce, 0x26, 0x3a, 0x9e, 0x79,
        ];
        let k = AriaKey192::new(&key);
        assert_eq!(k.decrypt_block(&ct), RFC_PT);
    }

    /// ARIA-256 RFC §3.3 decrypt.
    #[test]
    fn aria256_decrypt_rfc5794_kat() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let ct = [
            0xf9, 0x2b, 0xd7, 0xc7, 0x9f, 0xb7, 0x2e, 0x2f,
            0x2b, 0x8f, 0x80, 0xc1, 0x97, 0x2d, 0x24, 0xfc,
        ];
        let k = AriaKey256::new(&key);
        assert_eq!(k.decrypt_block(&ct), RFC_PT);
    }

    /// 라운드트립 — encrypt 후 decrypt 로 평문 복원 (모든 키 사이즈, 다양한 PT).
    #[test]
    fn aria_encrypt_decrypt_roundtrip_all_sizes() {
        let pts: &[[u8; 16]] = &[
            [0u8; 16],
            [0xffu8; 16],
            [0xa5u8; 16],
            RFC_PT,
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
             0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10],
        ];

        let k128 = AriaKey128::new(&[0x42u8; 16]);
        let k192 = AriaKey192::new(&[0x55u8; 24]);
        let k256 = AriaKey256::new(&[0x77u8; 32]);

        for pt in pts {
            assert_eq!(k128.decrypt_block(&k128.encrypt_block(pt)), *pt, "ARIA-128 RT");
            assert_eq!(k192.decrypt_block(&k192.encrypt_block(pt)), *pt, "ARIA-192 RT");
            assert_eq!(k256.decrypt_block(&k256.encrypt_block(pt)), *pt, "ARIA-256 RT");
        }
    }

    // ---------- Task 8: Modes (ECB/CBC/CTR/OFB/CFB/GCM) ----------

    #[test]
    fn aria128_ecb_roundtrip() {
        let k = AriaKey128::new(&[0x11u8; 16]);
        let pt: Vec<u8> = (0..64u8).collect();
        let ct = k.ecb_encrypt(&pt).unwrap();
        assert_ne!(ct, pt);
        assert_eq!(k.ecb_decrypt(&ct).unwrap(), pt);
    }

    #[test]
    fn aria192_ecb_roundtrip() {
        let k = AriaKey192::new(&[0x22u8; 24]);
        let pt: Vec<u8> = (0..32u8).collect();
        let ct = k.ecb_encrypt(&pt).unwrap();
        assert_eq!(k.ecb_decrypt(&ct).unwrap(), pt);
    }

    #[test]
    fn aria256_ecb_roundtrip() {
        let k = AriaKey256::new(&[0x33u8; 32]);
        let pt: Vec<u8> = (0..48u8).collect();
        let ct = k.ecb_encrypt(&pt).unwrap();
        assert_eq!(k.ecb_decrypt(&ct).unwrap(), pt);
    }

    #[test]
    fn aria128_cbc_pkcs7_various_lengths() {
        let k = AriaKey128::new(&[0x44u8; 16]);
        let iv = [0x55u8; 16];
        for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 100] {
            let pt: Vec<u8> = (0..len as u8).collect();
            let ct = k.cbc_encrypt(&pt, &iv);
            assert_eq!(k.cbc_decrypt(&ct, &iv).unwrap(), pt, "CBC len={}", len);
        }
    }

    #[test]
    fn aria256_cbc_nopad_roundtrip() {
        let k = AriaKey256::new(&[0x66u8; 32]);
        let iv = [0x77u8; 16];
        let pt: Vec<u8> = (0..48u8).collect();
        let ct = k.cbc_encrypt_nopad(&pt, &iv).unwrap();
        assert_eq!(k.cbc_decrypt_nopad(&ct, &iv).unwrap(), pt);
    }

    #[test]
    fn aria_cbc_nopad_rejects_unaligned() {
        let k = AriaKey128::new(&[0u8; 16]);
        let iv = [0u8; 16];
        assert!(k.cbc_encrypt_nopad(&[1, 2, 3], &iv).is_err());
        assert!(k.cbc_decrypt_nopad(&[1, 2, 3], &iv).is_err());
    }

    #[test]
    fn aria192_ctr_roundtrip_partial_block() {
        let k = AriaKey192::new(&[0x88u8; 24]);
        let counter = [0x99u8; 16];
        for len in [1usize, 15, 16, 17, 32, 100] {
            let pt: Vec<u8> = (0..len as u8).collect();
            let ct = k.ctr_crypt(&pt, &counter);
            // CTR 자기-역원
            assert_eq!(k.ctr_crypt(&ct, &counter), pt, "CTR len={}", len);
        }
    }

    #[test]
    fn aria128_ofb_roundtrip() {
        let k = AriaKey128::new(&[0xaau8; 16]);
        let iv = [0xbbu8; 16];
        let pt = b"OFB mode test for ARIA".to_vec();
        let ct = k.ofb_crypt(&pt, &iv);
        assert_eq!(k.ofb_crypt(&ct, &iv), pt);
    }

    #[test]
    fn aria256_cfb_segment_roundtrip_all_segments() {
        let k = AriaKey256::new(&[0xccu8; 32]);
        let iv = [0xddu8; 16];
        for segment_bits in [8usize, 64, 128] {
            let bytes = segment_bits / 8;
            let pt = vec![0xeeu8; bytes * 4]; // 4 segments
            let ct = k.cfb_encrypt(&pt, &iv, segment_bits).unwrap();
            assert_eq!(k.cfb_decrypt(&ct, &iv, segment_bits).unwrap(), pt, "CFB s={}", segment_bits);
        }
    }

    #[test]
    fn aria_cfb_rejects_invalid_segment() {
        let k = AriaKey128::new(&[0u8; 16]);
        let iv = [0u8; 16];
        // segment_bits ∉ {8, 64, 128} → Err
        assert!(k.cfb_encrypt(&[0u8; 16], &iv, 32).is_err());
    }

    #[test]
    fn aria192_cfb1_roundtrip_bit_units() {
        let k = AriaKey192::new(&[0x33u8; 24]);
        let iv = [0x44u8; 16];
        // 13 bits = 2 bytes packed (마지막 부분 byte)
        let pt_bits = vec![0b1011_0100u8, 0b1010_1000u8]; // 13 비트만 의미
        let bit_count = 13;
        let ct = k.cfb1_encrypt(&pt_bits, bit_count, &iv).unwrap();
        let dec = k.cfb1_decrypt(&ct, bit_count, &iv).unwrap();
        // 의미 있는 13 비트만 비교
        for j in 0..bit_count {
            let pt_bit = (pt_bits[j / 8] >> (7 - j % 8)) & 1;
            let dec_bit = (dec[j / 8] >> (7 - j % 8)) & 1;
            assert_eq!(pt_bit, dec_bit, "bit {}", j);
        }
    }

    #[test]
    fn aria128_gcm_96bit_iv_roundtrip() {
        let k = AriaKey128::new(&[0xaau8; 16]);
        let iv = [0xbbu8; 12];
        let aad = b"associated data";
        let pt = b"hello ARIA-GCM!".to_vec();
        let (ct, tag) = k.gcm_encrypt(&pt, aad, &iv).unwrap();
        let dec = k.gcm_decrypt(&ct, aad, &iv, &tag).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn aria256_gcm_non96_iv_truncated_tag() {
        let k = AriaKey256::new(&[0xccu8; 32]);
        let iv = [0xddu8; 8]; // 비-96 IV → GHASH-based J0
        let aad = b"";
        let pt = b"truncated tag test".to_vec();
        for tag_bits in [32usize, 64, 96, 128] {
            let (ct, tag) = k.gcm_encrypt_with_tag_len(&pt, aad, &iv, tag_bits).unwrap();
            assert_eq!(tag.len(), tag_bits / 8);
            let dec = k.gcm_decrypt_with_tag_len(&ct, aad, &iv, &tag).unwrap();
            assert_eq!(dec, pt, "tag_bits={}", tag_bits);
        }
    }

    #[test]
    fn aria192_gcm_rejects_tampered_tag() {
        let k = AriaKey192::new(&[0xeeu8; 24]);
        let iv = [0xffu8; 12];
        let pt = b"auth me".to_vec();
        let (ct, mut tag) = k.gcm_encrypt(&pt, b"", &iv).unwrap();
        tag[0] ^= 1;
        assert!(k.gcm_decrypt(&ct, b"", &iv, &tag).is_err());
    }

    // ---------- Task 9: 독립 cross-check (RustCrypto aria 0.2) ----------
    //
    // 본 모듈 구현이 RFC 5794 §3 KAT 1 vector × 3 keysize 외에도 임의 입력에서
    // 정확함을 입증. RustCrypto aria 는 별도 코드베이스 → 양쪽 모두 RFC 5794
    // 정확 구현일 때만 byte-equal.

    use ::aria::{Aria128, Aria192, Aria256};
    use ::aria::cipher::{BlockCipherEncrypt, BlockCipherDecrypt, KeyInit};
    use ::aria::cipher::array::Array;

    /// 결정적 byte 시퀀스 생성기 (LCG).
    fn lcg_bytes(seed: u32, n: usize) -> Vec<u8> {
        let mut s = seed.wrapping_mul(0x9E37_79B1).wrapping_add(1);
        (0..n).map(|_| {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            (s >> 24) as u8
        }).collect()
    }

    #[test]
    fn aria128_xref_rustcrypto_aria_8_vectors() {
        for trial in 0..8u32 {
            let kbytes = lcg_bytes(trial * 7 + 1, 16);
            let pbytes = lcg_bytes(trial * 7 + 100, 16);
            let mut key = [0u8; 16]; key.copy_from_slice(&kbytes);
            let mut pt  = [0u8; 16]; pt.copy_from_slice(&pbytes);

            // 본 모듈
            let our = AriaKey128::new(&key);
            let our_ct = our.encrypt_block(&pt);
            let our_pt_round = our.decrypt_block(&our_ct);

            // RustCrypto aria 0.2
            let key_arr: Array<u8, _> = key.into();
            let ref_cipher = Aria128::new(&key_arr);
            let mut ref_block: Array<u8, _> = pt.into();
            ref_cipher.encrypt_block(&mut ref_block);
            let ref_ct: [u8; 16] = ref_block.into();
            assert_eq!(our_ct, ref_ct, "ARIA-128 enc xref trial={}", trial);

            let mut ref_back: Array<u8, _> = ref_ct.into();
            ref_cipher.decrypt_block(&mut ref_back);
            let ref_pt: [u8; 16] = ref_back.into();
            assert_eq!(our_pt_round, ref_pt);
            assert_eq!(our_pt_round, pt);
        }
    }

    #[test]
    fn aria192_xref_rustcrypto_aria_8_vectors() {
        for trial in 0..8u32 {
            let kbytes = lcg_bytes(trial * 11 + 7, 24);
            let pbytes = lcg_bytes(trial * 11 + 200, 16);
            let mut key = [0u8; 24]; key.copy_from_slice(&kbytes);
            let mut pt  = [0u8; 16]; pt.copy_from_slice(&pbytes);

            let our = AriaKey192::new(&key);
            let our_ct = our.encrypt_block(&pt);

            let key_arr: Array<u8, _> = key.into();
            let ref_cipher = Aria192::new(&key_arr);
            let mut ref_block: Array<u8, _> = pt.into();
            ref_cipher.encrypt_block(&mut ref_block);
            let ref_ct: [u8; 16] = ref_block.into();
            assert_eq!(our_ct, ref_ct, "ARIA-192 xref trial={}", trial);

            let mut ref_back: Array<u8, _> = ref_ct.into();
            ref_cipher.decrypt_block(&mut ref_back);
            let ref_pt: [u8; 16] = ref_back.into();
            assert_eq!(our.decrypt_block(&our_ct), ref_pt);
        }
    }

    #[test]
    fn aria256_xref_rustcrypto_aria_8_vectors() {
        for trial in 0..8u32 {
            let kbytes = lcg_bytes(trial * 13 + 11, 32);
            let pbytes = lcg_bytes(trial * 13 + 300, 16);
            let mut key = [0u8; 32]; key.copy_from_slice(&kbytes);
            let mut pt  = [0u8; 16]; pt.copy_from_slice(&pbytes);

            let our = AriaKey256::new(&key);
            let our_ct = our.encrypt_block(&pt);

            let key_arr: Array<u8, _> = key.into();
            let ref_cipher = Aria256::new(&key_arr);
            let mut ref_block: Array<u8, _> = pt.into();
            ref_cipher.encrypt_block(&mut ref_block);
            let ref_ct: [u8; 16] = ref_block.into();
            assert_eq!(our_ct, ref_ct, "ARIA-256 xref trial={}", trial);

            let mut ref_back: Array<u8, _> = ref_ct.into();
            ref_cipher.decrypt_block(&mut ref_back);
            let ref_pt: [u8; 16] = ref_back.into();
            assert_eq!(our.decrypt_block(&our_ct), ref_pt);
        }
    }


    // --- 2026-12 review regressions ---

    #[test]
    fn decrypt_schedule_is_built_once_and_matches_inversion() {
        // The decryption schedule lives in the key object (wiped on drop)
        // instead of being rebuilt on the stack for every block.
        let k128 = AriaKey128::new(&[0x11; 16]);
        assert_eq!(k128.dk, invert_round_keys(&k128.rk));
        let k192 = AriaKey192::new(&[0x22; 24]);
        assert_eq!(k192.dk, invert_round_keys(&k192.rk));
        let k256 = AriaKey256::new(&[0x33; 32]);
        assert_eq!(k256.dk, invert_round_keys(&k256.rk));

        let pt = *b"ARIA block 16 by";
        assert_eq!(k128.decrypt_block(&k128.encrypt_block(&pt)), pt);
        assert_eq!(k192.decrypt_block(&k192.encrypt_block(&pt)), pt);
        assert_eq!(k256.decrypt_block(&k256.encrypt_block(&pt)), pt);
    }
}
