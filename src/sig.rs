//! Signature schemes behind one interface: ECDSA P-256 and ML-DSA (FIPS 204).

use fips204::traits::{SerDes, Signer as _, Verifier as _};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use rand_chacha::ChaCha20Rng;
use sha3::{Digest, Sha3_256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    EcdsaP256,
    MlDsa44,
    MlDsa65,
    MlDsa87,
    #[cfg(feature = "openssl")]
    EcdsaOpenssl,
    #[cfg(feature = "bls")]
    Bls12381,
}

impl Scheme {
    pub const ALL: &'static [Scheme] = &[
        Scheme::EcdsaP256,
        Scheme::MlDsa44,
        Scheme::MlDsa65,
        Scheme::MlDsa87,
        #[cfg(feature = "openssl")]
        Scheme::EcdsaOpenssl,
        #[cfg(feature = "bls")]
        Scheme::Bls12381,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Scheme::EcdsaP256 => "ECDSA-P256",
            Scheme::MlDsa44 => "ML-DSA-44",
            Scheme::MlDsa65 => "ML-DSA-65",
            Scheme::MlDsa87 => "ML-DSA-87",
            #[cfg(feature = "openssl")]
            Scheme::EcdsaOpenssl => "ECDSA-OpenSSL",
            #[cfg(feature = "bls")]
            Scheme::Bls12381 => "BLS12-381",
        }
    }

    pub fn sig_len(self) -> usize {
        match self {
            Scheme::EcdsaP256 => 64,
            Scheme::MlDsa44 => ml_dsa_44::SIG_LEN,
            Scheme::MlDsa65 => ml_dsa_65::SIG_LEN,
            Scheme::MlDsa87 => ml_dsa_87::SIG_LEN,
            #[cfg(feature = "openssl")]
            Scheme::EcdsaOpenssl => 64,
            #[cfg(feature = "bls")]
            Scheme::Bls12381 => 48,
        }
    }
}

enum Sk {
    Ecdsa(p256::ecdsa::SigningKey),
    M44(Box<ml_dsa_44::PrivateKey>),
    M65(Box<ml_dsa_65::PrivateKey>),
    M87(Box<ml_dsa_87::PrivateKey>),
    #[cfg(feature = "openssl")]
    Openssl(std::rc::Rc<crate::openssl::Key>),
    #[cfg(feature = "bls")]
    Bls(crate::bls::Secret),
}

enum Pk {
    Ecdsa(p256::ecdsa::VerifyingKey),
    M44(Box<ml_dsa_44::PublicKey>),
    M65(Box<ml_dsa_65::PublicKey>),
    M87(Box<ml_dsa_87::PublicKey>),
    #[cfg(feature = "openssl")]
    Openssl(std::rc::Rc<crate::openssl::Key>),
    #[cfg(feature = "bls")]
    Bls(Box<crate::bls::Public>),
}

pub struct SigningKey {
    sk: Sk,
}

pub struct VerifyingKey {
    pk: Pk,
    pub scheme: Scheme,
    /// First 8 bytes of SHA3-256 of the encoded public key.
    pub signer_id: [u8; 8],
}

pub fn keygen(scheme: Scheme, rng: &mut ChaCha20Rng) -> (SigningKey, VerifyingKey) {
    let (sk, pk, enc) = match scheme {
        Scheme::EcdsaP256 => {
            let sk = p256::ecdsa::SigningKey::random(rng);
            let pk = *sk.verifying_key();
            let enc = pk.to_encoded_point(true).as_bytes().to_vec();
            (Sk::Ecdsa(sk), Pk::Ecdsa(pk), enc)
        }
        Scheme::MlDsa44 => {
            let (pk, sk) = ml_dsa_44::try_keygen_with_rng(rng).expect("keygen");
            let enc = pk.clone().into_bytes().to_vec();
            (Sk::M44(Box::new(sk)), Pk::M44(Box::new(pk)), enc)
        }
        Scheme::MlDsa65 => {
            let (pk, sk) = ml_dsa_65::try_keygen_with_rng(rng).expect("keygen");
            let enc = pk.clone().into_bytes().to_vec();
            (Sk::M65(Box::new(sk)), Pk::M65(Box::new(pk)), enc)
        }
        Scheme::MlDsa87 => {
            let (pk, sk) = ml_dsa_87::try_keygen_with_rng(rng).expect("keygen");
            let enc = pk.clone().into_bytes().to_vec();
            (Sk::M87(Box::new(sk)), Pk::M87(Box::new(pk)), enc)
        }
        #[cfg(feature = "openssl")]
        Scheme::EcdsaOpenssl => {
            let (key, enc) = crate::openssl::Key::new();
            let key = std::rc::Rc::new(key);
            (Sk::Openssl(key.clone()), Pk::Openssl(key), enc)
        }
        #[cfg(feature = "bls")]
        Scheme::Bls12381 => {
            let (sk, pk, enc) = crate::bls::keygen(rng);
            (Sk::Bls(sk), Pk::Bls(Box::new(pk)), enc)
        }
    };
    let digest = Sha3_256::digest(&enc);
    let mut signer_id = [0u8; 8];
    signer_id.copy_from_slice(&digest[..8]);
    (SigningKey { sk }, VerifyingKey { pk, scheme, signer_id })
}

impl SigningKey {
    pub fn sign(&self, msg: &[u8], rng: &mut ChaCha20Rng) -> Vec<u8> {
        match &self.sk {
            Sk::Ecdsa(sk) => {
                let s: p256::ecdsa::Signature = sk.sign(msg);
                s.to_bytes().to_vec()
            }
            Sk::M44(sk) => sk.try_sign_with_rng(rng, msg, b"").expect("sign").to_vec(),
            Sk::M65(sk) => sk.try_sign_with_rng(rng, msg, b"").expect("sign").to_vec(),
            Sk::M87(sk) => sk.try_sign_with_rng(rng, msg, b"").expect("sign").to_vec(),
            #[cfg(feature = "openssl")]
            Sk::Openssl(k) => k.sign(msg),
            #[cfg(feature = "bls")]
            Sk::Bls(k) => k.sign(msg),
        }
    }
}

impl VerifyingKey {
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        match &self.pk {
            Pk::Ecdsa(pk) => match p256::ecdsa::Signature::from_slice(sig) {
                Ok(s) => pk.verify(msg, &s).is_ok(),
                Err(_) => false,
            },
            Pk::M44(pk) => sig.try_into().map_or(false, |s| pk.verify(msg, s, b"")),
            Pk::M65(pk) => sig.try_into().map_or(false, |s| pk.verify(msg, s, b"")),
            Pk::M87(pk) => sig.try_into().map_or(false, |s| pk.verify(msg, s, b"")),
            #[cfg(feature = "openssl")]
            Pk::Openssl(k) => k.verify(msg, sig),
            #[cfg(feature = "bls")]
            Pk::Bls(k) => k.verify(msg, sig),
        }
    }
}
