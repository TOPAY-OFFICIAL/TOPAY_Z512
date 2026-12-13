//! 512-bit cryptographic hash implementation for TOPAY-Z512
//!
//! This module provides an optimized hash implementation for demonstration purposes.
//! In production, this would use SHA3-512 or another quantum-resistant hash function.

#[cfg(not(feature = "std"))]
use alloc::{string::String, vec::Vec};

use crate::{
    error::{Result, TopayzError},
    HASH_SIZE,
};
use sha3::{Digest, Sha3_512};

/// A 512-bit cryptographic hash with optimized operations
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hash {
    bytes: [u8; HASH_SIZE],
}

impl Hash {
    /// Create a new SHA3-512 hash from input data with domain separation.
    #[inline]
    pub fn new(data: &[u8]) -> Self {
        let mut hasher = Sha3_512::new();
        hasher.update(b"TOPAY-Z512-v2:new:");
        hasher.update((data.len() as u64).to_le_bytes());
        hasher.update(data);
        let result = hasher.finalize();
        let mut bytes = [0u8; HASH_SIZE];
        bytes.copy_from_slice(&result);
        Self { bytes }
    }

    /// Create a hash from raw bytes (zero-cost)
    #[inline(always)]
    pub const fn from_bytes(bytes: [u8; HASH_SIZE]) -> Self {
        Hash { bytes }
    }

    /// Create a hash from a hex string with optimized parsing
    pub fn from_hex(hex: &str) -> Result<Self> {
        if hex.len() != HASH_SIZE * 2 {
            return Err(TopayzError::InvalidInput("Invalid hex length".to_string()));
        }

        let mut bytes = [0u8; HASH_SIZE];
        let hex_bytes = hex.as_bytes();

        // Optimized hex parsing
        for (i, byte) in bytes.iter_mut().enumerate().take(HASH_SIZE) {
            let idx = i * 2;
            let high = Self::hex_char_to_byte(hex_bytes[idx])?;
            let low = Self::hex_char_to_byte(hex_bytes[idx + 1])?;
            *byte = (high << 4) | low;
        }

        Ok(Hash { bytes })
    }

    /// Fast hex character to byte conversion
    #[inline]
    fn hex_char_to_byte(c: u8) -> Result<u8> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(TopayzError::InvalidInput(
                "Invalid hex character".to_string(),
            )),
        }
    }

    /// Get the hash as a byte array reference (zero-cost)
    #[inline(always)]
    pub const fn as_bytes(&self) -> &[u8; HASH_SIZE] {
        &self.bytes
    }

    /// Get the hash as a byte array copy
    #[inline(always)]
    pub const fn to_bytes(&self) -> [u8; HASH_SIZE] {
        self.bytes
    }

    /// Convert the hash to a hex string with optimized formatting
    pub fn to_hex(&self) -> String {
        const HEX_CHARS: &[u8] = b"0123456789abcdef";
        let mut result = String::with_capacity(HASH_SIZE * 2);

        unsafe {
            let result_bytes = result.as_mut_vec();
            result_bytes.reserve_exact(HASH_SIZE * 2);

            for &byte in &self.bytes {
                result_bytes.push(HEX_CHARS[(byte >> 4) as usize]);
                result_bytes.push(HEX_CHARS[(byte & 0xf) as usize]);
            }

            result.as_mut_vec().set_len(HASH_SIZE * 2);
        }

        result
    }

    /// Combine two pieces of data into a single SHA3-512 hash with domain separation.
    #[inline]
    pub fn combine(data1: &[u8], data2: &[u8]) -> Self {
        let mut hasher = Sha3_512::new();
        hasher.update(b"TOPAY-Z512-v2:combine:");
        hasher.update((data1.len() as u64).to_le_bytes());
        hasher.update(data1);
        hasher.update((data2.len() as u64).to_le_bytes());
        hasher.update(data2);
        let result = hasher.finalize();
        let mut bytes = [0u8; HASH_SIZE];
        bytes.copy_from_slice(&result);
        Hash { bytes }
    }

    /// Concatenate multiple hashes into a single SHA3-512 hash with domain separation.
    pub fn concat(hashes: &[&Hash]) -> Self {
        if hashes.is_empty() {
            return Hash::new(&[]);
        }

        let mut hasher = Sha3_512::new();
        hasher.update(b"TOPAY-Z512-v2:concat:");
        hasher.update((hashes.len() as u64).to_le_bytes());
        for hash in hashes {
            hasher.update(hash.bytes);
        }
        let result = hasher.finalize();
        let mut bytes = [0u8; HASH_SIZE];
        bytes.copy_from_slice(&result);
        Hash { bytes }
    }

    /// Hash binary data (optimized convenience method)
    #[inline(always)]
    pub fn hash_binary(data: &[u8]) -> Self {
        Self::new(data)
    }

    /// Hash a string (UTF-8 encoded, optimized)
    #[inline(always)]
    pub fn hash_string(s: &str) -> Self {
        Self::new(s.as_bytes())
    }

    /// Fast equality check for first N bytes (useful for quick comparisons)
    #[inline]
    pub fn starts_with_bytes(&self, prefix: &[u8]) -> bool {
        if prefix.len() > HASH_SIZE {
            return false;
        }
        self.bytes[..prefix.len()] == *prefix
    }

    /// XOR two hashes together (useful for combining operations)
    #[inline]
    pub fn xor(&self, other: &Hash) -> Hash {
        let mut result = [0u8; HASH_SIZE];
        for (i, result_byte) in result.iter_mut().enumerate().take(HASH_SIZE) {
            *result_byte = self.bytes[i] ^ other.bytes[i];
        }
        Hash { bytes: result }
    }
}

impl AsRef<[u8]> for Hash {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl From<[u8; HASH_SIZE]> for Hash {
    fn from(bytes: [u8; HASH_SIZE]) -> Self {
        Hash { bytes }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash_creation() {
        let data = b"Hello, TOPAY!";
        let hash = Hash::new(data);
        assert_eq!(hash.as_bytes().len(), HASH_SIZE);
    }

    #[test]
    fn test_hash_hex_conversion() {
        let data = b"test data";
        let hash = Hash::new(data);
        let hex_str = hash.to_hex();
        let hash2 = Hash::from_hex(&hex_str).unwrap();
        assert_eq!(hash, hash2);
    }

    #[test]
    fn test_hash_combine() {
        let data1 = b"first";
        let data2 = b"second";
        let combined = Hash::combine(data1, data2);

        // Should be different from individual hashes
        let hash1 = Hash::new(data1);
        let hash2 = Hash::new(data2);
        assert_ne!(combined, hash1);
        assert_ne!(combined, hash2);
    }

    #[test]
    fn test_hash_concat() {
        let hash1 = Hash::new(b"first");
        let hash2 = Hash::new(b"second");
        let hash3 = Hash::new(b"third");

        let concatenated = Hash::concat(&[&hash1, &hash2, &hash3]);
        assert_eq!(concatenated.as_bytes().len(), HASH_SIZE);
    }

    #[test]
    fn test_invalid_hex() {
        let result = Hash::from_hex("invalid_hex");
        assert!(result.is_err());

        let result = Hash::from_hex("deadbeef"); // Too short
        assert!(result.is_err());
    }
}
