//! BLS signatures over BLS12-381 with 48-byte signatures in G1, as used by
//! schemes that sign one Merkle root. Only built with `--features bls`.

use bls12_381::hash_to_curve::{ExpandMsgXmd, HashToCurve};
use bls12_381::{multi_miller_loop, G1Affine, G1Projective, G2Affine, G2Prepared, Gt, Scalar};
use rand::Rng;
use rand_chacha::ChaCha20Rng;
use sha2_09::Sha256;

const DST: &[u8] = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

pub struct Secret(Scalar);

pub struct Public {
    key: G2Prepared,
    minus_g2: G2Prepared,
}

fn hash(msg: &[u8]) -> G1Projective {
    <G1Projective as HashToCurve<ExpandMsgXmd<Sha256>>>::hash_to_curve(msg, DST)
}

/// Returns the key pair and the encoded public key.
pub fn keygen(rng: &mut ChaCha20Rng) -> (Secret, Public, Vec<u8>) {
    let mut wide = [0u8; 64];
    rng.fill(&mut wide[..]);
    let sk = Scalar::from_bytes_wide(&wide);
    let pk = G2Affine::from(G2Affine::generator() * sk);
    let public =
        Public { key: G2Prepared::from(pk), minus_g2: G2Prepared::from(-G2Affine::generator()) };
    (Secret(sk), public, pk.to_compressed().to_vec())
}

impl Secret {
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        G1Affine::from(hash(msg) * self.0).to_compressed().to_vec()
    }
}

impl Public {
    /// Checks e(sig, -g2) * e(H(msg), pk) = 1. Decoding includes the subgroup check.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        let Ok(bytes) = <&[u8; 48]>::try_from(sig) else {
            return false;
        };
        let Some(s) = Option::<G1Affine>::from(G1Affine::from_compressed(bytes)) else {
            return false;
        };
        if bool::from(s.is_identity()) {
            return false;
        }
        let h = G1Affine::from(hash(msg));
        multi_miller_loop(&[(&s, &self.minus_g2), (&h, &self.key)]).final_exponentiation()
            == Gt::identity()
    }
}
