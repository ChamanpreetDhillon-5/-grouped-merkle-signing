//! Range proofs: a thin layer over the `bulletproofs` crate, plus batch
//! verification of several separate proofs, which the crate does not provide.
//!
//! The batch verifier replays the same transcript as `RangeProof::verify_multiple`
//! and adds the verification equations of all proofs, each multiplied by a random
//! weight, into one multi-scalar multiplication (Bulletproofs paper, Section 6.2).

use std::time::{Duration, Instant};

use bulletproofs::range_proof_mpc::{dealer::Dealer, party::Party};
use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{IsIdentity, VartimeMultiscalarMul};
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

pub(crate) const LABEL: &[u8] = b"confidential-record-v1";

pub struct Gens {
    pub(crate) bp: BulletproofGens,
    pub(crate) pc: PedersenGens,
    g: Vec<Vec<RistrettoPoint>>,
    h: Vec<Vec<RistrettoPoint>>,
}

/// Same derivation as the private `GeneratorsChain` of the crate. The tests
/// check that the batch verifier accepts proofs made by the crate.
fn chain(tag: u8, party: u32, count: usize) -> Vec<RistrettoPoint> {
    let mut shake = Shake256::default();
    shake.update(b"GeneratorsChain");
    shake.update(&[tag]);
    shake.update(&party.to_le_bytes());
    let mut reader = shake.finalize_xof();
    (0..count)
        .map(|_| {
            let mut b = [0u8; 64];
            reader.read(&mut b);
            RistrettoPoint::from_uniform_bytes(&b)
        })
        .collect()
}

impl Gens {
    pub fn new(max_parties: usize) -> Gens {
        Gens {
            bp: BulletproofGens::new(64, max_parties),
            pc: PedersenGens::default(),
            g: (0..max_parties).map(|j| chain(b'G', j as u32, 64)).collect(),
            h: (0..max_parties).map(|j| chain(b'H', j as u32, 64)).collect(),
        }
    }
}

/// Size in bytes of a proof that covers `k` values of `n` bits.
pub fn proof_len(n: usize, k: usize) -> usize {
    32 * (2 * (n * k).trailing_zeros() as usize + 9)
}

/// Commits to `values` and proves that all of them are below 2^n.
pub fn prove(
    gens: &Gens,
    values: &[u64],
    blindings: &[Scalar],
    n: usize,
    rng: &mut ChaCha20Rng,
) -> (Vec<u8>, Vec<u8>) {
    let mut t = Transcript::new(LABEL);
    let (proof, commitments) = RangeProof::prove_multiple_with_rng(
        &gens.bp, &gens.pc, &mut t, values, blindings, n, rng,
    )
    .expect("prove");
    let v = commitments.iter().flat_map(|c| c.to_bytes()).collect();
    (v, proof.to_bytes())
}

/// Bytes that one party sends and receives in `prove_jointly`: V, A, S, T1, T2,
/// three scalars and two vectors of `n` scalars; the challenges y, z and x.
pub fn joint_bytes(n: usize) -> (usize, usize) {
    (32 * (5 + 3 + 2 * n), 32 * 3)
}

/// Like `prove`, but every value stays with its own party. A dealer combines the
/// messages and checks the finished proof, so that a wrong share is noticed.
/// Also returns the time of all parties together and the time of the dealer.
pub fn prove_jointly(
    gens: &Gens,
    values: &[u64],
    blindings: &[Scalar],
    n: usize,
    rng: &mut ChaCha20Rng,
) -> (Vec<u8>, Vec<u8>, [Duration; 2]) {
    let mut time = [Duration::ZERO; 2];
    let mut last = Instant::now();
    let mut lap = |who: usize| {
        let now = Instant::now();
        time[who] += now - last;
        last = now;
    };
    let (parties, dealer) = (0, 1);
    let mut t = Transcript::new(LABEL);
    let d = Dealer::new(&gens.bp, &gens.pc, &mut t, n, values.len()).expect("dealer");
    lap(dealer);
    let (p, bits): (Vec<_>, Vec<_>) = values
        .iter()
        .zip(blindings)
        .enumerate()
        .map(|(j, (v, r))| {
            let p = Party::new(&gens.bp, &gens.pc, *v, *r, n).expect("party");
            p.assign_position_with_rng(j, rng).expect("position")
        })
        .unzip();
    lap(parties);
    let (d, yz) = d.receive_bit_commitments(bits).expect("bits");
    lap(dealer);
    let (p, polys): (Vec<_>, Vec<_>) =
        p.into_iter().map(|p| p.apply_challenge_with_rng(&yz, rng)).unzip();
    lap(parties);
    let (d, x) = d.receive_poly_commitments(polys).expect("polynomials");
    lap(dealer);
    let shares: Vec<_> = p.into_iter().map(|p| p.apply_challenge(&x).expect("share")).collect();
    lap(parties);
    let proof = d.receive_shares_with_rng(&shares, rng).expect("valid shares").to_bytes();
    lap(dealer);
    let v = values
        .iter()
        .zip(blindings)
        .flat_map(|(v, r)| gens.pc.commit(Scalar::from(*v), *r).compress().to_bytes())
        .collect();
    (v, proof, time)
}

fn points(bytes: &[u8]) -> Vec<CompressedRistretto> {
    bytes
        .chunks_exact(32)
        .map(|c| CompressedRistretto(c.try_into().unwrap()))
        .collect()
}

pub fn verify_one(
    gens: &Gens,
    commitments: &[u8],
    proof: &[u8],
    n: usize,
    rng: &mut ChaCha20Rng,
) -> bool {
    let Ok(proof) = RangeProof::from_bytes(proof) else {
        return false;
    };
    let mut t = Transcript::new(LABEL);
    proof
        .verify_multiple_with_rng(&gens.bp, &gens.pc, &mut t, &points(commitments), n, rng)
        .is_ok()
}

fn append_point(t: &mut Transcript, label: &'static [u8], p: &CompressedRistretto) -> Option<()> {
    if p.is_identity() {
        return None;
    }
    t.append_message(label, p.as_bytes());
    Some(())
}

fn challenge(t: &mut Transcript, label: &'static [u8]) -> Scalar {
    let mut b = [0u8; 64];
    t.challenge_bytes(label, &mut b);
    Scalar::from_bytes_mod_order_wide(&b)
}

fn scalar(b: &[u8]) -> Option<Scalar> {
    Scalar::from_canonical_bytes(b.try_into().ok()?).into()
}

/// Verifies many separate proofs together. Every item holds the commitments and
/// the proof of one group; all groups have `k` values of `n` bits.
pub fn verify_batch(
    gens: &Gens,
    items: &[(&[u8], &[u8])],
    n: usize,
    k: usize,
    rng: &mut ChaCha20Rng,
) -> bool {
    verify_batch_inner(gens, items, n, k, rng).unwrap_or(false)
}

fn verify_batch_inner(
    gens: &Gens,
    items: &[(&[u8], &[u8])],
    n: usize,
    k: usize,
    rng: &mut ChaCha20Rng,
) -> Option<bool> {
    let nk = n * k;
    if items.is_empty()
        || !matches!(n, 8 | 16 | 32 | 64)
        || !k.is_power_of_two()
        || k > gens.g.len()
    {
        return None;
    }
    let lg = nk.trailing_zeros() as usize;

    let mut g_coeff = vec![Scalar::ZERO; nk];
    let mut h_coeff = vec![Scalar::ZERO; nk];
    let (mut b_coeff, mut bb_coeff) = (Scalar::ZERO, Scalar::ZERO);
    let mut scalars: Vec<Scalar> = Vec::new();
    let mut pts: Vec<Option<RistrettoPoint>> = Vec::new();

    let mut pow2 = Vec::with_capacity(n);
    let mut p = Scalar::ONE;
    for _ in 0..n {
        pow2.push(p);
        p += p;
    }
    let sum_2: Scalar = pow2.iter().sum();

    for (vs, proof) in items {
        if vs.len() != 32 * k || proof.len() != proof_len(n, k) {
            return None;
        }
        let vs = points(vs);
        let pt = |i: usize| CompressedRistretto(proof[32 * i..32 * (i + 1)].try_into().unwrap());
        let sc = |i: usize| scalar(&proof[32 * i..32 * (i + 1)]);
        let (a_pt, s_pt, t1, t2) = (pt(0), pt(1), pt(2), pt(3));
        let (t_x, t_xb, e_b) = (sc(4)?, sc(5)?, sc(6)?);
        let (a, b) = (sc(7 + 2 * lg)?, sc(8 + 2 * lg)?);

        let mut t = Transcript::new(LABEL);
        t.append_message(b"dom-sep", b"rangeproof v1");
        t.append_u64(b"n", n as u64);
        t.append_u64(b"m", k as u64);
        for v in &vs {
            t.append_message(b"V", v.as_bytes());
        }
        append_point(&mut t, b"A", &a_pt)?;
        append_point(&mut t, b"S", &s_pt)?;
        let y = challenge(&mut t, b"y");
        let z = challenge(&mut t, b"z");
        append_point(&mut t, b"T_1", &t1)?;
        append_point(&mut t, b"T_2", &t2)?;
        let x = challenge(&mut t, b"x");
        t.append_message(b"t_x", t_x.as_bytes());
        t.append_message(b"t_x_blinding", t_xb.as_bytes());
        t.append_message(b"e_blinding", e_b.as_bytes());
        let w = challenge(&mut t, b"w");

        t.append_message(b"dom-sep", b"ipp v1");
        t.append_u64(b"n", nk as u64);
        let mut u = Vec::with_capacity(lg);
        for i in 0..lg {
            append_point(&mut t, b"L", &pt(7 + 2 * i))?;
            append_point(&mut t, b"R", &pt(8 + 2 * i))?;
            u.push(challenge(&mut t, b"u"));
        }

        // One inversion for y and all u_i.
        let mut inv = u.clone();
        inv.push(y);
        Scalar::batch_invert(&mut inv);
        let y_inv = inv.pop().unwrap();
        let all_inv: Scalar = inv.iter().product();
        let u_sq: Vec<Scalar> = u.iter().map(|v| v * v).collect();
        let mut s = Vec::with_capacity(nk);
        s.push(all_inv);
        for i in 1..nk {
            let lg_i = (usize::BITS - 1 - i.leading_zeros()) as usize;
            s.push(s[i - (1 << lg_i)] * u_sq[lg - 1 - lg_i]);
        }

        // rho joins the proofs; c joins the two equations inside one proof.
        let rho = Scalar::random(rng);
        let c = Scalar::random(rng);
        let zz = z * z;

        // Constant factors are multiplied once, outside the inner loop.
        let (rho_a, rho_b, rho_z) = (rho * a, rho * b, rho * z);
        let mut y_inv_pow = Scalar::ONE;
        let mut z_pow = Scalar::ONE;
        let mut sum_z = Scalar::ZERO;
        for j in 0..k {
            let rho_zz = rho * zz * z_pow;
            for i in 0..n {
                let idx = j * n + i;
                g_coeff[idx] -= rho_z + rho_a * s[idx];
                h_coeff[idx] +=
                    rho_z + y_inv_pow * (rho_zz * pow2[i] - rho_b * s[nk - 1 - idx]);
                y_inv_pow *= y_inv;
            }
            scalars.push(c * rho_zz);
            pts.push(vs[j].decompress());
            sum_z += z_pow;
            z_pow *= z;
        }
        // 1 + y + ... + y^(nk-1), where nk is a power of two.
        let (mut sum_y, mut y_sq) = (Scalar::ONE, y);
        for _ in 0..lg {
            sum_y += sum_y * y_sq;
            y_sq *= y_sq;
        }
        let delta = (z - zz) * sum_y - z * zz * sum_2 * sum_z;
        b_coeff += rho * (w * (t_x - a * b) + c * (delta - t_x));
        bb_coeff += rho * (-e_b - c * t_xb);

        scalars.extend([rho, rho * x, rho * c * x, rho * c * x * x]);
        pts.extend([a_pt, s_pt, t1, t2].map(|p| p.decompress()));
        for i in 0..lg {
            scalars.extend([rho * u_sq[i], rho * inv[i] * inv[i]]);
            pts.extend([pt(7 + 2 * i).decompress(), pt(8 + 2 * i).decompress()]);
        }
    }

    scalars.extend([b_coeff, bb_coeff]);
    pts.extend([Some(gens.pc.B), Some(gens.pc.B_blinding)]);
    // Collected first: the multiplication needs iterators of known length.
    scalars.extend(g_coeff);
    scalars.extend(h_coeff);
    for side in [&gens.g, &gens.h] {
        pts.extend(side[..k].iter().flat_map(|v| v[..n].iter().map(|p| Some(*p))));
    }
    let check = RistrettoPoint::optional_multiscalar_mul(scalars, pts)?;
    Some(check.is_identity())
}
