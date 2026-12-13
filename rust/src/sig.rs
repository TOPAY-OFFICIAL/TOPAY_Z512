//! Post-Quantum Digital Signatures (ML-DSA-87 / NIST FIPS 204)
//!
//! Provides 256-bit quantum security (NIST Level 5) using `ml-dsa` (`MlDsa87`),
//! OS-backed CSPRNG (`OsRng`), and automatic secret zeroization (`ZeroizeOnDrop`).

use crate::error::{Result, TopayzError};
use ml_dsa::signature::{Keypair, Signer, Verifier};
use ml_dsa::MlDsa87;
use rand_core::OsRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// ML-DSA-87 public (verifying) key.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifyingKey {
    inner: ml_dsa::VerifyingKey<MlDsa87>,
}

/// ML-DSA-87 secret (signing) key, automatically zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SigningKey {
    #[zeroize(skip)]
    inner: ml_dsa::SigningKey<MlDsa87>,
    seed: [u8; 32],
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SigningKey([REDACTED])")
    }
}

/// ML-DSA-87 signature.
#[derive(Debug, Clone, PartialEq)]
pub struct Signature {
    inner: ml_dsa::Signature<MlDsa87>,
}

/// Post-Quantum Digital Signature scheme (ML-DSA-87).
pub struct Sig;

impl Sig {
    /// Generate a new ML-DSA-87 key pair using OS CSPRNG.
    pub fn keygen() -> (VerifyingKey, SigningKey) {
        let mut seed = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut seed);
        let sk = ml_dsa::SigningKey::<MlDsa87>::from_seed(&seed.into());
        let vk = sk.verifying_key().clone();
        (
            VerifyingKey { inner: vk },
            SigningKey { inner: sk, seed },
        )
    }

    /// Sign a message with the signing key.
    pub fn sign(sk: &SigningKey, message: &[u8]) -> Signature {
        Signature {
            inner: sk.inner.sign(message),
        }
    }

    /// Verify a signature against a message and verifying key.
    pub fn verify(vk: &VerifyingKey, message: &[u8], sig: &Signature) -> Result<()> {
        vk.inner
            .verify(message, &sig.inner)
            .map_err(|_| TopayzError::CryptoError("ML-DSA-87 signature verification failed".into()))
    }
}

impl VerifyingKey {
    /// Encode verifying key to bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.encode().as_slice().to_vec()
    }

    /// Decode verifying key from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let encoded = bytes
            .try_into()
            .map_err(|_| TopayzError::InvalidKey("invalid ML-DSA-87 verifying key length".into()))?;
        Ok(Self {
            inner: ml_dsa::VerifyingKey::<MlDsa87>::decode(&encoded),
        })
    }
}

impl Signature {
    /// Encode signature to bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.encode().as_slice().to_vec()
    }

    /// Decode signature from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let encoded = bytes
            .try_into()
            .map_err(|_| TopayzError::CryptoError("invalid ML-DSA-87 signature length".into()))?;
        let inner = ml_dsa::Signature::<MlDsa87>::decode(&encoded)
            .ok_or_else(|| TopayzError::CryptoError("malformed ML-DSA-87 signature".into()))?;
        Ok(Self { inner })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ml_dsa_87_sign_verify() {
        let (vk, sk) = Sig::keygen();
        let msg = b"TOPAY-Z512 quantum-safe transaction";
        let sig = Sig::sign(&sk, msg);

        assert!(Sig::verify(&vk, msg, &sig).is_ok());
        assert!(Sig::verify(&vk, b"tampered", &sig).is_err());
    }

    #[test]
    fn test_ml_dsa_87_serialization_roundtrip() {
        let (vk, sk) = Sig::keygen();
        let msg = b"roundtrip";
        let sig = Sig::sign(&sk, msg);

        let vk2 = VerifyingKey::from_bytes(&vk.to_bytes()).expect("decode vk");
        let sig2 = Signature::from_bytes(&sig.to_bytes()).expect("decode sig");
        assert!(Sig::verify(&vk2, msg, &sig2).is_ok());
    }
}
