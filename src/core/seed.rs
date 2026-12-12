//! 국산 알고리즘 SEED-128 (RFC 4269 / KS X 1213 / TTAS.KO-12.0004)
//!
//! - 블록: 128비트, 키: 128비트, 라운드: 16 (Feistel)
//! - **워드 순서: Big-endian** (LEA 의 LE 와 다름 — 가장 위험한 divergence)
//! - F = `R0' = E + D, R1' = E` where `C = G(A^B), D = G(C+A), E = G(D+C)`
//!   (A = R0^Ki0, B = R1^Ki1)
//! - G = S0/S1 sboxes + 4-byte 선형 결합 (마스크 m0..m3)
//!
//! ## 모드
//! ECB / CBC (PKCS#7 + nopad) / CTR / OFB / CFB{1,8,64,128} / GCM.
//! 블록 16바이트로 AES generic mode helper 그대로 재사용.

use zeroize::{Zeroize, ZeroizeOnDrop};

// RFC 4269 §2.3 — Key schedule constants (1-indexed in RFC, 0-indexed here)
const KC: [u32; 16] = [
    0x9E3779B9, 0x3C6EF373, 0x78DDE6E6, 0xF1BBCDCC,
    0xE3779B99, 0xC6EF3733, 0x8DDE6E67, 0x1BBCDCCF,
    0x3779B99E, 0x6EF3733C, 0xDDE6E678, 0xBBCDCCF1,
    0x779B99E3, 0xEF3733C6, 0xDE6E678D, 0xBCDCCF1B,
];

// RFC 4269 §2.2 — G function masks
const M0: u8 = 0xFC;
const M1: u8 = 0xF3;
const M2: u8 = 0xCF;
const M3: u8 = 0x3F;

// RFC 4269 §A.1 — S-Box S0 (256 bytes)
const S0: [u8; 256] = [
    0xA9, 0x85, 0xD6, 0xD3, 0x54, 0x1D, 0xAC, 0x25, 0x5D, 0x43, 0x18, 0x1E, 0x51, 0xFC, 0xCA, 0x63,
    0x28, 0x44, 0x20, 0x9D, 0xE0, 0xE2, 0xC8, 0x17, 0xA5, 0x8F, 0x03, 0x7B, 0xBB, 0x13, 0xD2, 0xEE,
    0x70, 0x8C, 0x3F, 0xA8, 0x32, 0xDD, 0xF6, 0x74, 0xEC, 0x95, 0x0B, 0x57, 0x5C, 0x5B, 0xBD, 0x01,
    0x24, 0x1C, 0x73, 0x98, 0x10, 0xCC, 0xF2, 0xD9, 0x2C, 0xE7, 0x72, 0x83, 0x9B, 0xD1, 0x86, 0xC9,
    0x60, 0x50, 0xA3, 0xEB, 0x0D, 0xB6, 0x9E, 0x4F, 0xB7, 0x5A, 0xC6, 0x78, 0xA6, 0x12, 0xAF, 0xD5,
    0x61, 0xC3, 0xB4, 0x41, 0x52, 0x7D, 0x8D, 0x08, 0x1F, 0x99, 0x00, 0x19, 0x04, 0x53, 0xF7, 0xE1,
    0xFD, 0x76, 0x2F, 0x27, 0xB0, 0x8B, 0x0E, 0xAB, 0xA2, 0x6E, 0x93, 0x4D, 0x69, 0x7C, 0x09, 0x0A,
    0xBF, 0xEF, 0xF3, 0xC5, 0x87, 0x14, 0xFE, 0x64, 0xDE, 0x2E, 0x4B, 0x1A, 0x06, 0x21, 0x6B, 0x66,
    0x02, 0xF5, 0x92, 0x8A, 0x0C, 0xB3, 0x7E, 0xD0, 0x7A, 0x47, 0x96, 0xE5, 0x26, 0x80, 0xAD, 0xDF,
    0xA1, 0x30, 0x37, 0xAE, 0x36, 0x15, 0x22, 0x38, 0xF4, 0xA7, 0x45, 0x4C, 0x81, 0xE9, 0x84, 0x97,
    0x35, 0xCB, 0xCE, 0x3C, 0x71, 0x11, 0xC7, 0x89, 0x75, 0xFB, 0xDA, 0xF8, 0x94, 0x59, 0x82, 0xC4,
    0xFF, 0x49, 0x39, 0x67, 0xC0, 0xCF, 0xD7, 0xB8, 0x0F, 0x8E, 0x42, 0x23, 0x91, 0x6C, 0xDB, 0xA4,
    0x34, 0xF1, 0x48, 0xC2, 0x6F, 0x3D, 0x2D, 0x40, 0xBE, 0x3E, 0xBC, 0xC1, 0xAA, 0xBA, 0x4E, 0x55,
    0x3B, 0xDC, 0x68, 0x7F, 0x9C, 0xD8, 0x4A, 0x56, 0x77, 0xA0, 0xED, 0x46, 0xB5, 0x2B, 0x65, 0xFA,
    0xE3, 0xB9, 0xB1, 0x9F, 0x5E, 0xF9, 0xE6, 0xB2, 0x31, 0xEA, 0x6D, 0x5F, 0xE4, 0xF0, 0xCD, 0x88,
    0x16, 0x3A, 0x58, 0xD4, 0x62, 0x29, 0x07, 0x33, 0xE8, 0x1B, 0x05, 0x79, 0x90, 0x6A, 0x2A, 0x9A,
];

// RFC 4269 §A.1 — S-Box S1 (256 bytes)
const S1: [u8; 256] = [
    0x38, 0xE8, 0x2D, 0xA6, 0xCF, 0xDE, 0xB3, 0xB8, 0xAF, 0x60, 0x55, 0xC7, 0x44, 0x6F, 0x6B, 0x5B,
    0xC3, 0x62, 0x33, 0xB5, 0x29, 0xA0, 0xE2, 0xA7, 0xD3, 0x91, 0x11, 0x06, 0x1C, 0xBC, 0x36, 0x4B,
    0xEF, 0x88, 0x6C, 0xA8, 0x17, 0xC4, 0x16, 0xF4, 0xC2, 0x45, 0xE1, 0xD6, 0x3F, 0x3D, 0x8E, 0x98,
    0x28, 0x4E, 0xF6, 0x3E, 0xA5, 0xF9, 0x0D, 0xDF, 0xD8, 0x2B, 0x66, 0x7A, 0x27, 0x2F, 0xF1, 0x72,
    0x42, 0xD4, 0x41, 0xC0, 0x73, 0x67, 0xAC, 0x8B, 0xF7, 0xAD, 0x80, 0x1F, 0xCA, 0x2C, 0xAA, 0x34,
    0xD2, 0x0B, 0xEE, 0xE9, 0x5D, 0x94, 0x18, 0xF8, 0x57, 0xAE, 0x08, 0xC5, 0x13, 0xCD, 0x86, 0xB9,
    0xFF, 0x7D, 0xC1, 0x31, 0xF5, 0x8A, 0x6A, 0xB1, 0xD1, 0x20, 0xD7, 0x02, 0x22, 0x04, 0x68, 0x71,
    0x07, 0xDB, 0x9D, 0x99, 0x61, 0xBE, 0xE6, 0x59, 0xDD, 0x51, 0x90, 0xDC, 0x9A, 0xA3, 0xAB, 0xD0,
    0x81, 0x0F, 0x47, 0x1A, 0xE3, 0xEC, 0x8D, 0xBF, 0x96, 0x7B, 0x5C, 0xA2, 0xA1, 0x63, 0x23, 0x4D,
    0xC8, 0x9E, 0x9C, 0x3A, 0x0C, 0x2E, 0xBA, 0x6E, 0x9F, 0x5A, 0xF2, 0x92, 0xF3, 0x49, 0x78, 0xCC,
    0x15, 0xFB, 0x70, 0x75, 0x7F, 0x35, 0x10, 0x03, 0x64, 0x6D, 0xC6, 0x74, 0xD5, 0xB4, 0xEA, 0x09,
    0x76, 0x19, 0xFE, 0x40, 0x12, 0xE0, 0xBD, 0x05, 0xFA, 0x01, 0xF0, 0x2A, 0x5E, 0xA9, 0x56, 0x43,
    0x85, 0x14, 0x89, 0x9B, 0xB0, 0xE5, 0x48, 0x79, 0x97, 0xFC, 0x1E, 0x82, 0x21, 0x8C, 0x1B, 0x5F,
    0x77, 0x54, 0xB2, 0x1D, 0x25, 0x4F, 0x00, 0x46, 0xED, 0x58, 0x52, 0xEB, 0x7E, 0xDA, 0xC9, 0xFD,
    0x30, 0x95, 0x65, 0x3C, 0xB6, 0xE4, 0xBB, 0x7C, 0x0E, 0x50, 0x39, 0x26, 0x32, 0x84, 0x69, 0x93,
    0x37, 0xE7, 0x24, 0xA4, 0xCB, 0x53, 0x0A, 0x87, 0xD9, 0x4C, 0x83, 0x8F, 0xCE, 0x3B, 0x4A, 0xB7,
];

#[inline(always)]
fn load_u32_be(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

#[inline(always)]
fn store_u32_be(out: &mut [u8], x: u32) {
    out[..4].copy_from_slice(&x.to_be_bytes());
}

/// G function (RFC 4269 §2.2).
/// `X = X3 || X2 || X1 || X0` (X3 = MSB byte). 출력도 동일 순서.
#[inline(always)]
fn g(x: u32) -> u32 {
    let x0 = (x & 0xFF) as usize;
    let x1 = ((x >> 8) & 0xFF) as usize;
    let x2 = ((x >> 16) & 0xFF) as usize;
    let x3 = ((x >> 24) & 0xFF) as usize;

    let s0_x0 = S0[x0];
    let s1_x1 = S1[x1];
    let s0_x2 = S0[x2];
    let s1_x3 = S1[x3];

    let z0 = (s0_x0 & M0) ^ (s1_x1 & M1) ^ (s0_x2 & M2) ^ (s1_x3 & M3);
    let z1 = (s0_x0 & M1) ^ (s1_x1 & M2) ^ (s0_x2 & M3) ^ (s1_x3 & M0);
    let z2 = (s0_x0 & M2) ^ (s1_x1 & M3) ^ (s0_x2 & M0) ^ (s1_x3 & M1);
    let z3 = (s0_x0 & M3) ^ (s1_x1 & M0) ^ (s0_x2 & M1) ^ (s1_x3 & M2);

    ((z3 as u32) << 24) | ((z2 as u32) << 16) | ((z1 as u32) << 8) | (z0 as u32)
}

/// F round function (RFC 4269 §2.1).
#[inline(always)]
fn f_round(r0: u32, r1: u32, ki0: u32, ki1: u32) -> (u32, u32) {
    let a = r0 ^ ki0;
    let b = r1 ^ ki1;
    let c = g(a ^ b);
    let d = g(c.wrapping_add(a));
    let e = g(d.wrapping_add(c));
    let r0p = e.wrapping_add(d);
    let r1p = e;
    (r0p, r1p)
}

/// SEED-128 라운드 키 스토어. 32 워드 = 16 라운드 × (Ki0, Ki1).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SeedKey128 {
    rk: [u32; 32],
}

impl SeedKey128 {
    pub fn new(key: &[u8; 16]) -> Self {
        // RFC 4269 §2.3 — 128-bit 키를 4 × 32-bit 워드로 big-endian 분할
        let mut k = [
            load_u32_be(&key[0..4]),
            load_u32_be(&key[4..8]),
            load_u32_be(&key[8..12]),
            load_u32_be(&key[12..16]),
        ];
        let mut rk = [0u32; 32];
        for i in 0..16 {
            // Ki0 = G(Key0 + Key2 - KCi)
            // Ki1 = G(Key1 - Key3 + KCi)
            let ki0 = g(k[0].wrapping_add(k[2]).wrapping_sub(KC[i]));
            let ki1 = g(k[1].wrapping_sub(k[3]).wrapping_add(KC[i]));
            rk[2 * i] = ki0;
            rk[2 * i + 1] = ki1;

            // RFC i 는 1-based 라서 RFC i 가 odd 일 때 우리 i 는 even (0,2,4,...)
            if i % 2 == 0 {
                // Type 1 (RFC odd): (Key0||Key1) >> 8 (right circular)
                let kk = ((k[0] as u64) << 32) | (k[1] as u64);
                let rotated = kk.rotate_right(8);
                k[0] = (rotated >> 32) as u32;
                k[1] = rotated as u32;
            } else {
                // Type 2 (RFC even): (Key2||Key3) << 8 (left circular)
                let kk = ((k[2] as u64) << 32) | (k[3] as u64);
                let rotated = kk.rotate_left(8);
                k[2] = (rotated >> 32) as u32;
                k[3] = rotated as u32;
            }
        }
        k.zeroize();
        let key = SeedKey128 { rk };
        rk.zeroize(); // the struct holds its own copy
        key
    }

    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut l0 = load_u32_be(&block[0..4]);
        let mut l1 = load_u32_be(&block[4..8]);
        let mut r0 = load_u32_be(&block[8..12]);
        let mut r1 = load_u32_be(&block[12..16]);

        // RFC 4269 §2: 라운드 1..15 (zero-indexed 0..14): T = R; R = L ^ F(Ki, R); L = T
        for i in 0..15 {
            let (fr0, fr1) = f_round(r0, r1, self.rk[2 * i], self.rk[2 * i + 1]);
            let new_r0 = l0 ^ fr0;
            let new_r1 = l1 ^ fr1;
            l0 = r0;
            l1 = r1;
            r0 = new_r0;
            r1 = new_r1;
        }
        // 마지막 라운드 (16): L = L ^ F(K16, R), R = R (no swap)
        let (fr0, fr1) = f_round(r0, r1, self.rk[30], self.rk[31]);
        l0 ^= fr0;
        l1 ^= fr1;

        let mut out = [0u8; 16];
        store_u32_be(&mut out[0..4], l0);
        store_u32_be(&mut out[4..8], l1);
        store_u32_be(&mut out[8..12], r0);
        store_u32_be(&mut out[12..16], r1);
        out
    }

    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut l0 = load_u32_be(&block[0..4]);
        let mut l1 = load_u32_be(&block[4..8]);
        let mut r0 = load_u32_be(&block[8..12]);
        let mut r1 = load_u32_be(&block[12..16]);

        // 마지막 라운드 역연산: L = L ^ F(K16, R)
        let (fr0, fr1) = f_round(r0, r1, self.rk[30], self.rk[31]);
        l0 ^= fr0;
        l1 ^= fr1;

        // 라운드 15..1 역연산 (zero-indexed 14..0):
        //   원래: T = R; R = L ^ F(Ki, R); L = T
        //   역: T = L; L = R ^ F(Ki, L); R = T
        for i in (0..15).rev() {
            let t0 = l0;
            let t1 = l1;
            let (fr0, fr1) = f_round(l0, l1, self.rk[2 * i], self.rk[2 * i + 1]);
            l0 = r0 ^ fr0;
            l1 = r1 ^ fr1;
            r0 = t0;
            r1 = t1;
        }

        let mut out = [0u8; 16];
        store_u32_be(&mut out[0..4], l0);
        store_u32_be(&mut out[4..8], l1);
        store_u32_be(&mut out[8..12], r0);
        store_u32_be(&mut out[12..16], r1);
        out
    }
}

// ============================================================================
// Mode wrappers — AES generic helper 재사용 (블록 16-byte)
// ============================================================================

use crate::core::aes::{
    aes_cbc_decrypt_nopad, aes_cbc_decrypt_pkcs7, aes_cbc_encrypt_nopad,
    aes_cbc_encrypt_pkcs7, aes_cfb1_crypt, aes_cfb_segment_crypt, aes_ctr_crypt,
    aes_gcm_decrypt_var, aes_gcm_encrypt_var, aes_ofb_crypt, ecb_process,
};

impl SeedKey128 {
    // ECB
    pub fn ecb_encrypt(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        ecb_process(data, |b| self.encrypt_block(b))
    }
    pub fn ecb_decrypt(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        ecb_process(data, |b| self.decrypt_block(b))
    }
    // CBC (PKCS#7)
    pub fn cbc_encrypt(&self, pt: &[u8], iv: &[u8; 16]) -> Vec<u8> {
        aes_cbc_encrypt_pkcs7(pt, iv, |b| self.encrypt_block(b))
    }
    pub fn cbc_decrypt(&self, ct: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cbc_decrypt_pkcs7(ct, iv, |b| self.decrypt_block(b))
    }
    // CBC (no padding)
    pub fn cbc_encrypt_nopad(&self, pt: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cbc_encrypt_nopad(pt, iv, |b| self.encrypt_block(b))
    }
    pub fn cbc_decrypt_nopad(&self, ct: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>, &'static str> {
        aes_cbc_decrypt_nopad(ct, iv, |b| self.decrypt_block(b))
    }
    // CTR
    pub fn ctr_crypt(&self, data: &[u8], init_counter: &[u8; 16]) -> Vec<u8> {
        aes_ctr_crypt(data, init_counter, |b| self.encrypt_block(b))
    }
    // OFB
    pub fn ofb_crypt(&self, data: &[u8], iv: &[u8; 16]) -> Vec<u8> {
        aes_ofb_crypt(data, iv, |b| self.encrypt_block(b))
    }
    // CFB segment (8/64/128)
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
    // CFB1 (bit-level)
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
    // GCM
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

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4269 §B 4 KAT — Python `cryptography.hazmat.decrepit.SEED` 로 검증된 oracle
    /// (2026-04-27 로컬 검증).
    const RFC_KAT: &[(&str, &str, &str)] = &[
        // KEY                              PT                              CT
        ("00000000000000000000000000000000",
         "00000000000000000000000000000000",
         "90699de47893701e7511196be312af92"),
        ("00000000000000000000000000000000",
         "000102030405060708090a0b0c0d0e0f",
         "5ebac6e0054e166819aff1cc6d346cdb"),
        ("000102030405060708090a0b0c0d0e0f",
         "00000000000000000000000000000000",
         "c11f22f20140505084483597e4370f43"),
        ("4706480851e61be85d74bfb3fd956185",
         "83a2f8a288641fb9a4e9a5cc2f131c7d",
         "ee54d13ebcae706d226bc3142cd40d4a"),
        ("28dbc3bc49ffd87dcfa509b11d422be7",
         "b41e6be2eba84a148e2eed84593c5ec7",
         "9b9b7bfcd1813cb95d0b3618f40f5122"),
    ];

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i+2], 16).unwrap())
            .collect()
    }
    fn to_hex(b: &[u8]) -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for &x in b { s.push_str(&format!("{:02x}", x)); }
        s
    }
    fn arr16(s: &str) -> [u8; 16] {
        let v = hex(s); let mut a = [0u8; 16]; a.copy_from_slice(&v); a
    }

    #[test]
    fn seed_rfc_4269_appendix_b_kat_encrypt() {
        for (key_hex, pt_hex, ct_hex) in RFC_KAT {
            let key = arr16(key_hex);
            let pt  = arr16(pt_hex);
            let expected = arr16(ct_hex);
            let cipher = SeedKey128::new(&key);
            let ct = cipher.encrypt_block(&pt);
            assert_eq!(ct, expected, "encrypt mismatch for KEY={}, PT={}", key_hex, pt_hex);
        }
    }

    #[test]
    fn seed_rfc_4269_appendix_b_kat_decrypt() {
        for (key_hex, pt_hex, ct_hex) in RFC_KAT {
            let key = arr16(key_hex);
            let pt  = arr16(pt_hex);
            let ct  = arr16(ct_hex);
            let cipher = SeedKey128::new(&key);
            let recovered = cipher.decrypt_block(&ct);
            assert_eq!(recovered, pt, "decrypt mismatch for KEY={}, CT={}", key_hex, ct_hex);
        }
    }

    #[test]
    fn seed_round_trip_random() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let cipher = SeedKey128::new(&key);
        for byte in 0..=255u8 {
            let pt = [byte; 16];
            let ct = cipher.encrypt_block(&pt);
            assert_ne!(ct, pt);
            let recovered = cipher.decrypt_block(&ct);
            assert_eq!(recovered, pt);
        }
    }

    #[test]
    fn seed_distinct_round_keys() {
        let key = arr16("00000000000000000000000000000000");
        let cipher = SeedKey128::new(&key);
        // 모든 라운드 키가 동일하면 안 됨 (key schedule sanity)
        let mut distinct = std::collections::HashSet::new();
        for &k in cipher.rk.iter() { distinct.insert(k); }
        assert!(distinct.len() >= 16, "round keys insufficiently diverse: {} unique", distinct.len());
    }

    // --- Mode round-trip smoke tests ---

    #[test]
    fn seed_ecb_round_trip() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let cipher = SeedKey128::new(&key);
        let pt = b"SEED 16-byte!!!_extra padding for 32";
        let ct = cipher.ecb_encrypt(&pt[..32]).unwrap();
        let dec = cipher.ecb_decrypt(&ct).unwrap();
        assert_eq!(dec, &pt[..32]);
    }

    #[test]
    fn seed_cbc_pkcs7_round_trip() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv = arr16("fedcba9876543210fedcba9876543210");
        let cipher = SeedKey128::new(&key);
        let pt = b"hello world from SEED CBC PKCS7";
        let ct = cipher.cbc_encrypt(pt, &iv);
        let dec = cipher.cbc_decrypt(&ct, &iv).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn seed_cbc_nopad_aligned() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv = arr16("00000000000000000000000000000000");
        let cipher = SeedKey128::new(&key);
        let pt = [0xAAu8; 32];
        let ct = cipher.cbc_encrypt_nopad(&pt, &iv).unwrap();
        let dec = cipher.cbc_decrypt_nopad(&ct, &iv).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn seed_cbc_nopad_rejects_unaligned() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv = arr16("00000000000000000000000000000000");
        let cipher = SeedKey128::new(&key);
        assert!(cipher.cbc_encrypt_nopad(&[1, 2, 3], &iv).is_err());
    }

    #[test]
    fn seed_ctr_round_trip_partial_block() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let counter = arr16("00000000000000000000000000000000");
        let cipher = SeedKey128::new(&key);
        for &len in &[0usize, 1, 15, 16, 17, 31, 32, 100] {
            let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let ct = cipher.ctr_crypt(&pt, &counter);
            assert_eq!(ct.len(), len);
            let pt2 = cipher.ctr_crypt(&ct, &counter);
            assert_eq!(pt, pt2);
        }
    }

    #[test]
    fn seed_ofb_round_trip() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv = arr16("0102030405060708090a0b0c0d0e0f10");
        let cipher = SeedKey128::new(&key);
        let pt = b"OFB SEED test message of variable length";
        let ct = cipher.ofb_crypt(pt, &iv);
        let dec = cipher.ofb_crypt(&ct, &iv);
        assert_eq!(dec, pt);
    }

    #[test]
    fn seed_cfb128_round_trip() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv = arr16("0102030405060708090a0b0c0d0e0f10");
        let cipher = SeedKey128::new(&key);
        let pt = b"CFB128 SEED message__exact 32 by";
        let ct = cipher.cfb_encrypt(&pt[..32], &iv, 128).unwrap();
        let dec = cipher.cfb_decrypt(&ct, &iv, 128).unwrap();
        assert_eq!(dec, &pt[..32]);
    }

    #[test]
    fn seed_cfb1_round_trip() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv = arr16("0102030405060708090a0b0c0d0e0f10");
        let cipher = SeedKey128::new(&key);
        let pt_bits = [0b10110100u8, 0b01010101];
        let bit_count = 16;
        let ct = cipher.cfb1_encrypt(&pt_bits, bit_count, &iv).unwrap();
        let dec = cipher.cfb1_decrypt(&ct, bit_count, &iv).unwrap();
        assert_eq!(dec, &pt_bits[..]);
    }

    #[test]
    fn seed_gcm_round_trip_96bit_iv() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv = b"unique-iv-12";  // 12 bytes = 96 bits
        let cipher = SeedKey128::new(&key);
        let pt = b"SEED-GCM 96bit IV test message";
        let aad = b"associated";
        let (ct, tag) = cipher.gcm_encrypt(pt, aad, iv).unwrap();
        let dec = cipher.gcm_decrypt(&ct, aad, iv, &tag).unwrap();
        assert_eq!(dec, pt);
    }

    /// Python `cryptography.hazmat.decrepit.SEED` (OpenSSL legacy provider 백) cross-check.
    /// 2026-04-27 로컬 생성 — 결정적 KEY/IV/PT 로 byte-equal 회귀 보장.
    #[test]
    fn seed_python_cross_check_ecb_cbc_ofb_cfb128() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv  = arr16("fedcba98765432100123456789abcdef");
        let pt_blk: [u8; 32] = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .try_into().unwrap();
        let pt_var = hex("48656c6c6f20534545442063726f73732d636865636b21"); // "Hello SEED cross-check!"
        let cipher = SeedKey128::new(&key);

        // ECB (32-byte input — PKCS#7 라면 16바이트 추가, 여기는 nopad 비교)
        let ct_ecb = cipher.ecb_encrypt(&pt_blk).unwrap();
        assert_eq!(to_hex(&ct_ecb), "ea0aed157325bbab4878fd722c2324fe4a03f06fee49c2b320bad954c196dd24",
            "SEED-ECB Python cross-check");

        // CBC (Python is nopad here — input was 32-byte aligned)
        let ct_cbc = cipher.cbc_encrypt_nopad(&pt_blk, &iv).unwrap();
        assert_eq!(to_hex(&ct_cbc), "05a01470a1eead9aa92febe995b7c28e6e976d3c6369683a952af1605fad3a2f",
            "SEED-CBC Python cross-check");

        // OFB (variable length, 23 bytes — OFB는 partial 지원)
        let ct_ofb_var = cipher.ofb_crypt(&pt_var, &iv);
        assert_eq!(to_hex(&ct_ofb_var), "ea0c1deda6524f1014e55cee278aa0f0dfa795253ae548",
            "SEED-OFB partial Python cross-check");

        // OFB (block-aligned 32 bytes)
        let ct_ofb_blk = cipher.ofb_crypt(&pt_blk, &iv);
        assert_eq!(to_hex(&ct_ofb_blk), "a2687382cd771a5259a8768659e8dd8ce2d5ef534d9b7fcd32340ee8eba5760a",
            "SEED-OFB block-aligned Python cross-check");

        // CFB128 (block-aligned 32 bytes — 우리 impl 은 segment-aligned 만 허용)
        let ct_cfb = cipher.cfb_encrypt(&pt_blk, &iv, 128).unwrap();
        assert_eq!(to_hex(&ct_cfb), "a2687382cd771a5259a8768659e8dd8c166337f6ffab48551dab7808a2f8a146",
            "SEED-CFB128 block-aligned Python cross-check");
    }

    #[test]
    fn seed_gcm_rejects_tag_tampering() {
        let key = arr16("0123456789abcdef0123456789abcdef");
        let iv = b"unique-iv-12";
        let cipher = SeedKey128::new(&key);
        let pt = b"protected";
        let (ct, mut tag) = cipher.gcm_encrypt(pt, b"", iv).unwrap();
        tag[0] ^= 0x01;
        assert!(cipher.gcm_decrypt(&ct, b"", iv, &tag).is_err());
    }
}
