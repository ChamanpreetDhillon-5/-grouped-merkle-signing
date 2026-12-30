use curve25519_dalek::scalar::Scalar;
use grouped_merkle_bench::range::{self, Gens};
use grouped_merkle_bench::sig::{keygen, Scheme, SigningKey, VerifyingKey};
use grouped_merkle_bench::strategy::Strategy::*;
use grouped_merkle_bench::strategy::*;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

struct Ctx {
    gens: Gens,
    sk: SigningKey,
    vk: VerifyingKey,
    rng: ChaCha20Rng,
}

fn ctx(scheme: Scheme) -> Ctx {
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let (sk, vk) = keygen(scheme, &mut rng);
    Ctx { gens: Gens::new(16), sk, vk, rng }
}

fn make(c: &mut Ctx, strategy: Strategy, m: usize, k: usize, n: usize, id: u8) -> Batch {
    let max = if n == 64 { u64::MAX } else { (1 << n) - 1 };
    let values: Vec<u64> = (0..m).map(|_| c.rng.gen_range(0..=max)).collect();
    let blindings: Vec<Scalar> = (0..m).map(|_| Scalar::random(&mut c.rng)).collect();
    let req =
        Request { strategy, values: &values, blindings: &blindings, n, k, id: [id; 16], time: 1 };
    create(&c.gens, &req, &c.sk, &c.vk, &mut c.rng)
}

const SHAPES: [(Strategy, usize); 5] = [(S1, 1), (S2, 16), (S3, 1), (S4, 4), (S4, 16)];

#[test]
fn honest_records_are_accepted_and_sizes_match_the_model() {
    for &scheme in Scheme::ALL {
        let mut c = ctx(scheme);
        for (s, k) in SHAPES {
            for n in [8, 64] {
                let b = make(&mut c, s, 16, k, n, 1);
                let whole = b.encode_batch();
                for mode in [RangeCheck::OneByOne, RangeCheck::Batched] {
                    let v = verify_whole(&c.gens, &whole, &c.vk, mode, &mut c.rng).unwrap();
                    assert_eq!(v.records, 0..16);
                }
                let (mw, mo) = model_size(s, n, 16, k, scheme.sig_len());
                assert_eq!(whole.len(), mw + if s == S1 { 16 * 40 } else { 38 });
                assert_eq!(b.encode_audit(9).len(), mo + if s == S2 { 38 } else { 40 });
                for i in 0..16 {
                    let one = b.encode_audit(i);
                    let v = verify_audit(&c.gens, &one, &b.hdr.id, i, &c.vk, &mut c.rng).unwrap();
                    assert!(v.records.contains(&i));
                }
            }
        }
    }
}

#[test]
fn published_sizes_of_the_plan() {
    let ml = Scheme::MlDsa44.sig_len();
    assert_eq!(model_size(S1, 64, 512, 1, ml), (1_599_488, 3_124));
    assert_eq!(model_size(S2, 64, 512, 512, ml), (20_052, 20_052));
    assert_eq!(model_size(S3, 64, 512, 1, ml), (362_868, 3_412));
    assert_eq!(model_size(S4, 64, 512, 8, ml), (74_100, 3_732));
}

#[test]
fn altered_bytes_are_rejected() {
    let mut c = ctx(Scheme::MlDsa44);
    let sl = Scheme::MlDsa44.sig_len();
    for (s, k) in SHAPES {
        let b = make(&mut c, s, 16, k, 8, 2);
        let (whole, one) = (b.encode_batch(), b.encode_audit(5));
        // Every byte outside the signature, and a sample of the signature.
        for pos in (0..one.len()).filter(|p| *p < one.len() - sl || p % 97 == 0) {
            let mut bad = one.clone();
            bad[pos] ^= 1;
            let r = verify_audit(&c.gens, &bad, &b.hdr.id, 5, &c.vk, &mut c.rng);
            assert!(r.is_err(), "{s:?} audit {pos}");
        }
        for pos in (0..whole.len()).step_by(whole.len() / 150 + 1) {
            let mut bad = whole.clone();
            bad[pos] ^= 1;
            for mode in [RangeCheck::OneByOne, RangeCheck::Batched] {
                let r = verify_whole(&c.gens, &bad, &c.vk, mode, &mut c.rng);
                assert!(r.is_err(), "{s:?} whole {pos}");
            }
        }
        assert!(verify_audit(&c.gens, &one[..one.len() - 1], &b.hdr.id, 5, &c.vk, &mut c.rng).is_err());
        assert!(verify_whole(&c.gens, &[], &c.vk, RangeCheck::Batched, &mut c.rng).is_err());
    }
}

#[test]
fn wrong_index_and_wrong_signer_are_rejected() {
    let mut c = ctx(Scheme::MlDsa44);
    let (_, other) = keygen(Scheme::MlDsa44, &mut c.rng);
    for (s, k) in [(S1, 1), (S3, 1), (S4, 4)] {
        let b = make(&mut c, s, 16, k, 8, 3);
        let one = b.encode_audit(5);
        // The verifier asked for another record.
        let r = verify_audit(&c.gens, &one, &b.hdr.id, 5 + k, &c.vk, &mut c.rng);
        assert_eq!(r.unwrap_err(), Reject::Format);
        // The sender claims another position for the same record.
        let mut moved = one.clone();
        moved[HDR_LEN] ^= 2;
        let j = moved[HDR_LEN] as usize;
        let r = verify_audit(&c.gens, &moved, &b.hdr.id, j * k, &c.vk, &mut c.rng);
        assert_eq!(r.unwrap_err(), Reject::Signature);
        let r = verify_audit(&c.gens, &one, &b.hdr.id, 5, &other, &mut c.rng);
        assert_eq!(r.unwrap_err(), Reject::Signer);
        // The attacker also replaces the signer name.
        let mut renamed = one.clone();
        renamed[1..9].copy_from_slice(&other.signer_id);
        let r = verify_audit(&c.gens, &renamed, &b.hdr.id, 5, &other, &mut c.rng);
        assert_eq!(r.unwrap_err(), Reject::Signature);
    }
    let b = make(&mut c, S4, 16, 4, 8, 3);
    assert!(verify_audit(&c.gens, &b.encode_audit(3), &b.hdr.id, 16, &c.vk, &mut c.rng).is_err());
}

/// The auditor asks for a record of one batch and gets the record at the same
/// place in another batch that the signer really signed.
#[test]
fn record_of_another_genuine_batch_is_rejected() {
    let mut c = ctx(Scheme::MlDsa44);
    for (s, k) in SHAPES {
        let (old, new) = (make(&mut c, s, 16, k, 8, 1), make(&mut c, s, 16, k, 8, 2));
        let mut one = old.encode_audit(5);
        assert!(verify_audit(&c.gens, &one, &old.hdr.id, 5, &c.vk, &mut c.rng).is_ok());
        let r = verify_audit(&c.gens, &one, &new.hdr.id, 5, &c.vk, &mut c.rng);
        assert_eq!(r.unwrap_err(), Reject::WrongBatch);
        // The attacker also writes the requested identifier into the header.
        one[9..25].copy_from_slice(&new.hdr.id);
        let r = verify_audit(&c.gens, &one, &new.hdr.id, 5, &c.vk, &mut c.rng);
        assert_eq!(r.unwrap_err(), Reject::Signature);
    }
}

/// A dishonest signer signs a commitment to a value outside the claimed range.
#[test]
fn out_of_range_value_is_rejected_even_with_a_valid_signature() {
    let mut c = ctx(Scheme::MlDsa44);
    let blind: Vec<Scalar> = (0..4).map(|_| Scalar::random(&mut c.rng)).collect();
    // 300 does not fit in 8 bits. The proof is made for 16 bits.
    let (v16, p16) = range::prove(&c.gens, &[1, 2, 300, 4], &blind, 16, &mut c.rng);
    assert!(range::verify_one(&c.gens, &v16, &p16, 16, &mut c.rng));
    assert!(!range::verify_one(&c.gens, &v16, &p16, 8, &mut c.rng));
    // The commitment to 300 is placed beside an honest 8-bit proof.
    let (_, p8) = range::prove(&c.gens, &[1, 2, 3, 4], &blind, 8, &mut c.rng);
    assert!(!range::verify_one(&c.gens, &v16, &p8, 8, &mut c.rng));
    assert!(!range::verify_batch(&c.gens, &[(&v16, &p8)], 8, 4, &mut c.rng));

    // The same attempt inside a correctly signed S1 record.
    let hdr =
        Header { strategy: S1, signer: c.vk.signer_id, id: [9; 16], time: 1, n: 8, m: 0, k: 0 };
    let (v, _) = range::prove(&c.gens, &[300], &blind[..1], 16, &mut c.rng);
    let (_, p) = range::prove(&c.gens, &[44], &blind[..1], 8, &mut c.rng);
    let mut msg = [&hdr.to_bytes()[..], &[0, 0], &v, &p].concat();
    let sig = c.sk.sign(&msg, &mut c.rng);
    msg.extend(sig);
    let r = verify_audit(&c.gens, &msg, &hdr.id, 0, &c.vk, &mut c.rng);
    assert_eq!(r.unwrap_err(), Reject::RangeProof);
}

#[test]
fn batch_verifier_finds_one_bad_proof_among_many() {
    let mut c = ctx(Scheme::MlDsa44);
    let mut items = Vec::new();
    for v in 0..16u64 {
        let r = [Scalar::random(&mut c.rng), Scalar::random(&mut c.rng)];
        items.push(range::prove(&c.gens, &[v, v + 1], &r, 32, &mut c.rng));
    }
    let check = |it: &[(Vec<u8>, Vec<u8>)], c: &mut Ctx| {
        let refs: Vec<_> = it.iter().map(|(a, b)| (&a[..], &b[..])).collect();
        range::verify_batch(&c.gens, &refs, 32, 2, &mut c.rng)
    };
    assert!(check(&items, &mut c));
    assert!(!check(&[], &mut c));
    for bad in 0..16 {
        let mut it = items.clone();
        it[bad].0 = items[(bad + 1) % 16].0.clone();
        assert!(!check(&it, &mut c));
        for field in 0..items[bad].1.len() / 32 {
            let mut it = items.clone();
            it[bad].1[32 * field] ^= 1;
            assert!(!check(&it, &mut c), "proof {bad} field {field}");
        }
    }
}

#[test]
fn replay_rule() {
    let mut c = ctx(Scheme::MlDsa44);
    for (s, k) in [(S1, 1), (S3, 1), (S4, 4)] {
        let mut guard = ReplayGuard::default();
        let b = make(&mut c, s, 16, k, 8, 4);
        let mut check = |c: &mut Ctx, b: &Batch, i: usize| {
            let v = verify_audit(&c.gens, &b.encode_audit(i), &b.hdr.id, i, &c.vk, &mut c.rng).unwrap();
            guard.accept(&v, i..i + 1)
        };
        assert_eq!(check(&mut c, &b, 0), Ok(()));
        // A second honest record of the same batch must pass.
        assert_eq!(check(&mut c, &b, 1), Ok(()));
        assert_eq!(check(&mut c, &b, 0), Err(Reject::Replay));
        if s != S1 {
            // Another batch signed under the same identifier.
            let twin = make(&mut c, s, 16, k, 8, 4);
            assert_eq!(check(&mut c, &twin, 9), Err(Reject::Conflict));
        }
        let next = make(&mut c, s, 16, k, 8, 5);
        assert_eq!(check(&mut c, &next, 0), Ok(()));
    }
}

#[test]
fn several_threads_give_valid_batches_and_find_altered_ones() {
    let mut c = ctx(Scheme::MlDsa44);
    let values: Vec<u64> = (0..16).map(|_| c.rng.gen()).collect();
    let blindings: Vec<Scalar> = (0..16).map(|_| Scalar::random(&mut c.rng)).collect();
    for (k, threads) in [(1, 2), (1, 8), (2, 4), (4, 4)] {
        let req =
            Request { strategy: S4, values: &values, blindings: &blindings, n: 64, k, id: [9; 16], time: 1 };
        let b = create_on(threads, &c.gens, &req, &c.sk, &c.vk, &mut c.rng);
        let whole = b.encode_batch();
        for mode in [RangeCheck::OneByOne, RangeCheck::Batched, RangeCheck::BatchedOn(threads)] {
            verify_whole(&c.gens, &whole, &c.vk, mode, &mut c.rng).unwrap();
        }
        for i in 0..16 {
            verify_audit(&c.gens, &b.encode_audit(i), &b.hdr.id, i, &c.vk, &mut c.rng).unwrap();
        }
        // The commitments must be those of the single-threaded program.
        let one = create(&c.gens, &req, &c.sk, &c.vk, &mut c.rng).encode_batch();
        let len = 32 * k + range::proof_len(64, k);
        for j in 0..16 / k {
            let at = HDR_LEN + j * len;
            assert_eq!(whole[at..at + 32 * k], one[at..at + 32 * k]);
        }
    }
    // A false proof in any share must be found.
    let (mut sets, k) = (vec![], 2);
    for _ in 0..8 {
        let v: Vec<u64> = (0..k).map(|_| c.rng.gen()).collect();
        let r: Vec<Scalar> = (0..k).map(|_| Scalar::random(&mut c.rng)).collect();
        sets.push(range::prove(&c.gens, &v, &r, 64, &mut c.rng));
    }
    let good: Vec<_> = sets.iter().map(|(a, b)| (&a[..], &b[..])).collect();
    assert!(range_check_on(4, &c.gens, &good, 64, k, &mut c.rng));
    for bad in 0..8 {
        let mut g = good.clone();
        g[bad].1 = good[(bad + 1) % 8].1;
        assert!(!range_check_on(4, &c.gens, &g, 64, k, &mut c.rng));
    }
}

/// The OpenSSL reference follows the same standard as the `p256` crate.
#[cfg(feature = "openssl")]
#[test]
fn openssl_signatures_have_the_right_form() {
    let mut c = ctx(Scheme::EcdsaOpenssl);
    let other = keygen(Scheme::EcdsaOpenssl, &mut c.rng).1;
    for i in 0..2000u32 {
        let msg = i.to_le_bytes();
        let mut s = c.sk.sign(&msg, &mut c.rng);
        assert_eq!(s.len(), 64);
        assert!(c.vk.verify(&msg, &s) && !other.verify(&msg, &s));
        s[i as usize % 64] ^= 1;
        assert!(!c.vk.verify(&msg, &s));
    }
}

/// Every value belongs to another party; the result is an ordinary batch.
#[test]
fn joint_proofs_give_ordinary_batches() {
    let mut c = ctx(Scheme::MlDsa44);
    let values: Vec<u64> = (0..16).map(|_| c.rng.gen()).collect();
    let blindings: Vec<Scalar> = (0..16).map(|_| Scalar::random(&mut c.rng)).collect();
    let (mut com, mut proofs) = (vec![], vec![]);
    for (v, r) in values.chunks(4).zip(blindings.chunks(4)) {
        let (x, p, _) = range::prove_jointly(&c.gens, v, r, 64, &mut c.rng);
        assert_eq!(p.len(), range::proof_len(64, 4));
        // The commitments are those that the parties made.
        assert_eq!(x, range::prove(&c.gens, v, r, 64, &mut c.rng).0);
        com.push(x);
        proofs.push(p);
    }
    let hdr =
        Header { strategy: S4, signer: c.vk.signer_id, id: [5; 16], time: 1, n: 64, m: 16, k: 4 };
    let b = seal(hdr, com, proofs, &c.sk, &mut c.rng);
    for mode in [RangeCheck::OneByOne, RangeCheck::Batched] {
        assert!(verify_whole(&c.gens, &b.encode_batch(), &c.vk, mode, &mut c.rng).is_ok());
    }
    for i in 0..16 {
        let one = b.encode_audit(i);
        assert!(verify_audit(&c.gens, &one, &[5; 16], i, &c.vk, &mut c.rng).is_ok());
    }
}

/// The dealer notices a wrong share and names the party that sent it.
#[test]
fn dealer_names_the_party_with_a_wrong_share() {
    use bulletproofs::range_proof_mpc::{dealer::Dealer, party::Party};
    use bulletproofs::{range_proof_mpc::MPCError, BulletproofGens, PedersenGens};
    let (bp, pc) = (BulletproofGens::new(64, 4), PedersenGens::default());
    let mut rng = ChaCha20Rng::seed_from_u64(3);
    let mut run = |swap: Option<usize>| {
        let mut t = merlin::Transcript::new(b"test");
        let d = Dealer::new(&bp, &pc, &mut t, 64, 4).unwrap();
        let mut start = |v: u64, j: usize| {
            let p = Party::new(&bp, &pc, v, Scalar::random(&mut rng), 64).unwrap();
            p.assign_position_with_rng(j, &mut rng).unwrap()
        };
        let (mut p, bits): (Vec<_>, Vec<_>) = (0..4).map(|j| start(j as u64, j)).unzip();
        if let Some(j) = swap {
            p[j] = start(99, j).0; // continues with another value than the committed one
        }
        let (d, yz) = d.receive_bit_commitments(bits).unwrap();
        let (p, polys): (Vec<_>, Vec<_>) =
            p.into_iter().map(|p| p.apply_challenge_with_rng(&yz, &mut rng)).unzip();
        let (d, x) = d.receive_poly_commitments(polys).unwrap();
        let shares: Vec<_> = p.into_iter().map(|p| p.apply_challenge(&x).unwrap()).collect();
        d.receive_shares_with_rng(&shares, &mut rng).map(|_| ())
    };
    assert!(run(None).is_ok());
    for j in 0..4 {
        match run(Some(j)) {
            Err(MPCError::MalformedProofShares { bad_shares }) => assert_eq!(bad_shares, vec![j]),
            _ => panic!("not noticed"),
        }
    }
}

#[cfg(feature = "bls")]
#[test]
fn bls_signatures_are_checked() {
    let mut c = ctx(Scheme::Bls12381);
    let other = keygen(Scheme::Bls12381, &mut c.rng).1;
    for i in 0..20u32 {
        let msg = i.to_le_bytes();
        let mut s = c.sk.sign(&msg, &mut c.rng);
        assert_eq!(s.len(), 48);
        assert!(c.vk.verify(&msg, &s) && !other.verify(&msg, &s));
        assert!(!c.vk.verify(b"another message", &s));
        s[i as usize + 1] ^= 1;
        assert!(!c.vk.verify(&msg, &s));
    }
}

/// The meters run in another process and send their messages over TCP.
#[test]
fn joint_proofs_over_tcp_give_ordinary_batches() {
    use grouped_merkle_bench::net::Gateway;
    use std::time::Duration;
    let mut c = ctx(Scheme::MlDsa44);
    let exe = std::path::Path::new(env!("CARGO_BIN_EXE_grouped-merkle-bench"));
    let (mut gw, mut child) = Gateway::start(exe, 16, 1);
    for (k, rtt) in [(8, 0), (1, 0), (4, 20)] {
        let wait = Duration::from_millis(rtt);
        let t = std::time::Instant::now();
        let (com, proofs) = match k {
            1 => gw.alone(&c.gens, wait, &mut c.rng),
            k => gw.joint(&c.gens, k, wait, &mut c.rng),
        };
        assert!(t.elapsed() >= 3 * wait || k == 1); // three round trips
        assert_eq!(gw.received, 16 * if k == 1 { 704 } else { range::joint_bytes(64).0 });
        let hdr = Header {
            strategy: S4, signer: c.vk.signer_id, id: [6; 16], time: 1, n: 64, m: 16, k: k as u16,
        };
        let b = seal(hdr, com, proofs, &c.sk, &mut c.rng);
        assert!(verify_whole(&c.gens, &b.encode_batch(), &c.vk, RangeCheck::Batched, &mut c.rng).is_ok());
        assert!(verify_audit(&c.gens, &b.encode_audit(9), &[6; 16], 9, &c.vk, &mut c.rng).is_ok());
    }
    gw.stop();
    assert!(child.wait().unwrap().success());
}
