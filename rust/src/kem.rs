//! Post-Quantum Key Encapsulation Mechanism (ML-KEM-1024 / NIST FIPS 203)
//!
//! Provides 256-bit quantum security (NIST Level 5) using `ml-kem` (MlKem1024),
//! OS-backed CSPRNG (`OsRng`), automatic secret zeroization (`ZeroizeOnDrop`),
//! and constant-time equality (`subtle::ConstantTimeEq`).

use crate::error::{Result, TopayzError};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem1024};
use rand_core::OsRng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// ML-KEM-1024 public (encapsulation) key size in bytes (1568 bytes).
pub const PUBLIC_KEY_SIZE: usize = 1568;
/// ML-KEM-1024 secret (decapsulation) key size in bytes (3168 bytes).
pub const SECRET_KEY_SIZE: usize = 3168;
/// ML-KEM-1024 ciphertext size in bytes (1568 bytes).
pub const CIPHERTEXT_SIZE: usize = 1568;
/// ML-KEM-1024 shared secret size in bytes (32 bytes / 256 bits).
pub const SHARED_SECRET_SIZE: usize = 32;

/// ML-KEM-1024 public (encapsulation) key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    bytes: Vec<u8>,
}

/// ML-KEM-1024 secret (decapsulation) key, automatically zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    bytes: Vec<u8>,
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes.ct_eq(&other.bytes).into()
    }
}

impl Eq for SecretKey {}

/// ML-KEM-1024 ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ciphertext {
    bytes: Vec<u8>,
}

/// ML-KEM-1024 shared secret, automatically zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret {
    bytes: [u8; SHARED_SECRET_SIZE],
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedSecret([REDACTED])")
    }
}

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        self.bytes.ct_eq(&other.bytes).into()
    }
}

impl Eq for SharedSecret {}

/// Post-Quantum Key Encapsulation Mechanism (ML-KEM-1024).
pub struct Kem;

impl Kem {
    /// Generate a new ML-KEM-1024 key pair using OS CSPRNG.
    pub fn keygen() -> (PublicKey, SecretKey) {
        let (dk, ek) = MlKem1024::generate(&mut OsRng);
        (
            PublicKey {
                bytes: ek.as_bytes().as_slice().to_vec(),
            },
            SecretKey {
                bytes: dk.as_bytes().as_slice().to_vec(),
            },
        )
    }

    /// Encapsulate a shared secret using the recipient's public key.
    pub fn encapsulate(public_key: &PublicKey) -> Result<(Ciphertext, SharedSecret)> {
        let ek_bytes: Encoded<<MlKem1024 as KemCore>::EncapsulationKey> = public_key
            .bytes
            .as_slice()
            .try_into()
            .map_err(|_| TopayzError::InvalidKey("invalid ML-KEM-1024 public key length".into()))?;
        let ek = <MlKem1024 as KemCore>::EncapsulationKey::from_bytes(&ek_bytes);
        let (ct, ss) = ek
            .encapsulate(&mut OsRng)
            .map_err(|_| TopayzError::CryptoError("ML-KEM encapsulation failed".into()))?;

        let mut shared = [0u8; SHARED_SECRET_SIZE];
        shared.copy_from_slice(ss.as_slice());

        Ok((
            Ciphertext {
                bytes: ct.as_slice().to_vec(),
            },
            SharedSecret { bytes: shared },
        ))
    }

    /// Decapsulate the shared secret using the secret key and ciphertext.
    pub fn decapsulate(secret_key: &SecretKey, ciphertext: &Ciphertext) -> Result<SharedSecret> {
        let dk_bytes: Encoded<<MlKem1024 as KemCore>::DecapsulationKey> = secret_key
            .bytes
            .as_slice()
            .try_into()
            .map_err(|_| TopayzError::InvalidKey("invalid ML-KEM-1024 public key length".into()))?;
        let dk = <MlKem1024 as KemCore>::DecapsulationKey::from_bytes(&dk_bytes);

        let ct: ml_kem::Ciphertext<MlKem1024> = ciphertext
            .bytes
            .as_slice()
            .try_into()
            .map_err(|_| TopayzError::CryptoError("invalid ML-KEM-1024 ciphertext".into()))?;

        let ss = dk
            .decapsulate(&ct)
            .map_err(|_| TopayzError::CryptoError("ML-KEM decapsulation failed".into()))?;

        let mut shared = [0u8; SHARED_SECRET_SIZE];
        shared.copy_from_slice(ss.as_slice());

        Ok(SharedSecret { bytes: shared })
    }

    /// Batch key generation.
    pub fn batch_keygen(count: usize) -> Vec<(PublicKey, SecretKey)> {
        (0..count).map(|_| Self::keygen()).collect()
    }
}

impl PublicKey {
    /// View public key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Return public key bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Construct from raw bytes, validating ML-KEM-1024 public key length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PUBLIC_KEY_SIZE {
            return Err(TopayzError::InvalidKey("invalid ML-KEM-1024 key length".into()));
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// Encode public key as hex.
    pub fn to_hex(&self) -> String {
        hex::encode(&self.bytes)
    }

    /// Decode public key from hex.
    pub fn from_hex(s: &str) -> Result<Self> {
        let bytes = hex::decode(s).map_err(|_| TopayzError::InvalidKey("invalid hex".into()))?;
        Self::from_bytes(&bytes)
    }
}

impl SecretKey {
    /// View secret key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Return secret key bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Construct from raw bytes, validating ML-KEM-1024 secret key length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SECRET_KEY_SIZE {
            return Err(TopayzError::InvalidKey("invalid ML-KEM-1024 key length".into()));
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }
}

impl Ciphertext {
    /// View ciphertext bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Return ciphertext bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Construct from raw bytes, validating ML-KEM-1024 ciphertext length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != CIPHERTEXT_SIZE {
            return Err(TopayzError::CryptoError("invalid ML-KEM-1024 ciphertext length".into()));
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// Encode ciphertext as hex.
    pub fn to_hex(&self) -> String {
        hex::encode(&self.bytes)
    }

    /// Decode ciphertext from hex.
    pub fn from_hex(s: &str) -> Result<Self> {
        let bytes = hex::decode(s).map_err(|_| TopayzError::InvalidKey("invalid hex".into()))?;
        Self::from_bytes(&bytes)
    }
}

impl SharedSecret {
    /// View shared secret bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Return shared secret bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.to_vec()
    }

    /// Encode shared secret as hex.
    pub fn to_hex(&self) -> String {
        hex::encode(&self.bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ml_kem_1024_roundtrip() {
        let (pk, sk) = Kem::keygen();
        assert_eq!(pk.as_bytes().len(), PUBLIC_KEY_SIZE);
        assert_eq!(sk.as_bytes().len(), SECRET_KEY_SIZE);

        let (ct, ss1) = Kem::encapsulate(&pk).expect("encapsulate");
        assert_eq!(ct.as_bytes().len(), CIPHERTEXT_SIZE);
        assert_eq!(ss1.as_bytes().len(), SHARED_SECRET_SIZE);

        let ss2 = Kem::decapsulate(&sk, &ct).expect("decapsulate");
        assert_eq!(ss1, ss2);
    }

    #[test]
    fn test_invalid_key_length_rejected() {
        assert!(PublicKey::from_bytes(&[0u8; 64]).is_err());
        assert!(SecretKey::from_bytes(&[0u8; 64]).is_err());
        assert!(Ciphertext::from_bytes(&[0u8; 64]).is_err());
    }
}
