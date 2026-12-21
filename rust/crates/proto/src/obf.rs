//! Compile-time string obfuscation for sensitive literals (API base URLs,
//! internal routes, pipe names) so they do not appear in plaintext inside
//! compiled release binaries (`strings.exe` / static PE inspection).
//!
//! Uses a position-dependent rolling XOR + affine mask evaluated in `const` at
//! compile time, decoded into a stack/heap `String` at runtime.

/// Encrypt a byte slice at compile time with a per-call 64-bit key.
pub const fn encrypt<const N: usize>(plain: &[u8], key: u64) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = plain[i] ^ mask_byte(key, i);
        i += 1;
    }
    out
}

/// Decrypt an obfuscated byte array at runtime.
#[inline(never)]
pub fn decrypt(encoded: &[u8], key: u64) -> String {
    let mut bytes = Vec::with_capacity(encoded.len());
    for (i, &b) in encoded.iter().enumerate() {
        // `black_box` prevents LLVM from constant-folding the decode back into
        // a plaintext `.rdata` literal during LTO.
        let k = std::hint::black_box(key);
        bytes.push(b ^ mask_byte(k, i));
    }
    String::from_utf8(bytes).expect("obfuscated literal is valid UTF-8")
}

#[inline(always)]
const fn mask_byte(key: u64, index: usize) -> u8 {
    let shift = ((index & 7) * 8) as u32;
    let k = (key.wrapping_shr(shift) & 0xff) as u8;
    k.wrapping_add((index as u8).wrapping_mul(0x9d)) ^ ((index as u8).rotate_left(3))
}

/// Obfuscate a UTF-8 string literal at compile time and return `String` at runtime.
#[macro_export]
macro_rules! obf {
    ($lit:literal) => {{
        const _PLAIN: &[u8] = $lit.as_bytes();
        const _KEY: u64 = $crate::obf::fnv1a_key(_PLAIN) ^ 0x5A17_C3E9_292B_4A00u64;
        const _ENC: [u8; _PLAIN.len()] = $crate::obf::encrypt::<{ _PLAIN.len() }>(_PLAIN, _KEY);
        $crate::obf::decrypt(&_ENC, _KEY)
    }};
}

/// Deterministic per-literal key derivation so each string gets a distinct key
/// without breaking reproducible builds.
pub const fn fnv1a_key(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < bytes.len() {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
        i += 1;
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_and_hides_plaintext() {
        const PLAIN: &[u8] = b"https://103-253-23-106.sslip.io";
        const KEY: u64 = fnv1a_key(PLAIN) ^ 0x5A17_C3E9_292B_4A00u64;
        const ENC: [u8; PLAIN.len()] = encrypt::<{ PLAIN.len() }>(PLAIN, KEY);
        assert_ne!(&ENC, PLAIN);
        assert_eq!(decrypt(&ENC, KEY), "https://103-253-23-106.sslip.io");
        assert_eq!(
            crate::obf!("https://103-253-23-106.sslip.io"),
            "https://103-253-23-106.sslip.io"
        );
    }
}
