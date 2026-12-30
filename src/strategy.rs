//! Record format, creation and verification for the strategies S1 to S4.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::time::{Duration, Instant};

use curve25519_dalek::scalar::Scalar;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha3::{Digest, Sha3_256};

use crate::merkle::{leaf_hash, root_from_path, Hash, Tree};
use crate::range::{proof_len, prove, verify_batch, verify_one, Gens};
use crate::sig::{SigningKey, VerifyingKey};
use crate::stack::{nested, SLOTS};

pub const HDR_LEN: usize = 38;
pub const IDX_LEN: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Strategy {
    S1 = 1,
    S2 = 2,
    S3 = 3,
    S4 = 4,
}

#[derive(Clone, Debug)]
pub struct Header {
    pub strategy: Strategy,
    pub signer: [u8; 8],
    pub id: [u8; 16],
    pub time: u64,
    pub n: u8,
    pub m: u16,
    pub k: u16,
}

impl Header {
    pub fn to_bytes(&self) -> [u8; HDR_LEN] {
        let mut b = [0u8; HDR_LEN];
        b[0] = self.strategy as u8;
        b[1..9].copy_from_slice(&self.signer);
        b[9..25].copy_from_slice(&self.id);
        b[25..33].copy_from_slice(&self.time.to_le_bytes());
        b[33] = self.n;
        b[34..36].copy_from_slice(&self.m.to_le_bytes());
        b[36..38].copy_from_slice(&self.k.to_le_bytes());
        b
    }

    fn parse(b: &[u8]) -> Option<Header> {
        if b.len() < HDR_LEN {
            return None;
        }
        let strategy = match b[0] {
            1 => Strategy::S1,
            2 => Strategy::S2,
            3 => Strategy::S3,
            4 => Strategy::S4,
            _ => return None,
        };
        let h = Header {
            strategy,
            signer: b[1..9].try_into().ok()?,
            id: b[9..25].try_into().ok()?,
            time: u64::from_le_bytes(b[25..33].try_into().ok()?),
            n: b[33],
            m: u16::from_le_bytes(b[34..36].try_into().ok()?),
            k: u16::from_le_bytes(b[36..38].try_into().ok()?),
        };
        let (m, k) = (h.m, h.k);
        let shape_ok = match strategy {
            // S1 signs records on their own, so there is no batch shape.
            Strategy::S1 => m == 0 && k == 0,
            Strategy::S2 => m.is_power_of_two() && k == m,
            Strategy::S3 => m.is_power_of_two() && k == 1,
            Strategy::S4 => m.is_power_of_two() && k.is_power_of_two() && k <= m,
        };
        (shape_ok && matches!(h.n, 8 | 16 | 32 | 64)).then_some(h)
    }
}

/// Time per part. In S2 `hash` is only the copy of the signed bytes.
#[derive(Clone, Copy, Default, Debug)]
pub struct Times {
    pub range: Duration,
    pub hash: Duration,
    pub sig: Duration,
    pub total: Duration,
}

/// Everything the prover keeps after creating a batch.
pub struct Batch {
    pub hdr: Header,
    commitments: Vec<Vec<u8>>, // one entry per group
    proofs: Vec<Vec<u8>>,
    tree: Option<Tree>,
    sigs: Vec<Vec<u8>>, // one per record in S1, otherwise one
    pub times: Times,
}

pub struct Request<'a> {
    pub strategy: Strategy,
    pub values: &'a [u64],
    pub blindings: &'a [Scalar],
    pub n: usize,
    /// Group size; used by S4 only.
    pub k: usize,
    pub id: [u8; 16],
    pub time: u64,
}

pub fn create(
    gens: &Gens,
    req: &Request,
    sk: &SigningKey,
    vk: &VerifyingKey,
    rng: &mut ChaCha20Rng,
) -> Batch {
    create_on(1, gens, req, sk, vk, rng)
}

/// Applies `f` to every item on `threads` threads and keeps the order. Every
/// thread gets an equal share, its own random numbers and a random stack position.
fn spread<I: Sync, O: Send>(
    threads: usize,
    items: &[I],
    rng: &mut ChaCha20Rng,
    f: impl Fn(&[I], &mut ChaCha20Rng) -> O + Sync,
) -> Vec<O> {
    std::thread::scope(|s| {
        let jobs: Vec<_> = items
            .chunks(items.len().div_ceil(threads))
            .map(|part| {
                let mut rng = ChaCha20Rng::from_seed(rng.gen());
                let f = &f;
                s.spawn(move || {
                    let mut out = None;
                    let depth = rng.gen_range(0..SLOTS);
                    nested(depth, &mut || out = Some(f(part, &mut rng)));
                    out.unwrap()
                })
            })
            .collect();
        jobs.into_iter().map(|j| j.join().expect("thread")).collect()
    })
}

/// Same as `create`, but the range proofs of the groups are made on `threads` threads.
pub fn create_on(
    threads: usize,
    gens: &Gens,
    req: &Request,
    sk: &SigningKey,
    vk: &VerifyingKey,
    rng: &mut ChaCha20Rng,
) -> Batch {
    let m = req.values.len();
    let k = match req.strategy {
        Strategy::S1 | Strategy::S3 => 1,
        Strategy::S2 => m,
        Strategy::S4 => req.k,
    };
    assert!(m.is_power_of_two() && k.is_power_of_two() && k <= m && m <= u16::MAX as usize);
    let (hm, hk) = if req.strategy == Strategy::S1 { (0, 0) } else { (m, k) };
    let hdr = Header {
        strategy: req.strategy,
        signer: vk.signer_id,
        id: req.id,
        time: req.time,
        n: req.n as u8,
        m: hm as u16,
        k: hk as u16,
    };
    let mut times = Times::default();
    let start = Instant::now();

    let mut commitments = Vec::with_capacity(m / k);
    let mut proofs = Vec::with_capacity(m / k);
    let groups = req.values.chunks_exact(k).zip(req.blindings.chunks_exact(k));
    if threads == 1 {
        for (v, r) in groups {
            let (c, p) = prove(gens, v, r, req.n, rng);
            commitments.push(c);
            proofs.push(p);
        }
    } else {
        let groups: Vec<_> = groups.collect();
        let parts = spread(threads, &groups, rng, |part, rng| {
            part.iter().map(|(v, r)| prove(gens, v, r, req.n, rng)).collect::<Vec<_>>()
        });
        for (c, p) in parts.into_iter().flatten() {
            commitments.push(c);
            proofs.push(p);
        }
    }
    times.range = start.elapsed();
    let mut b = seal(hdr, commitments, proofs, sk, rng);
    b.times.range = times.range;
    b.times.total = start.elapsed();
    b
}

/// Grouped Merkle signing of proofs that already exist, for example joint proofs.
pub fn seal(
    hdr: Header,
    commitments: Vec<Vec<u8>>,
    proofs: Vec<Vec<u8>>,
    sk: &SigningKey,
    rng: &mut ChaCha20Rng,
) -> Batch {
    let (start, mut times) = (Instant::now(), Times::default());
    let hb = hdr.to_bytes();
    let mut tree = None;
    let mut sigs = Vec::new();
    match hdr.strategy {
        Strategy::S1 => {
            let t = Instant::now();
            for (i, (c, p)) in commitments.iter().zip(&proofs).enumerate() {
                let msg = [&hb[..], &(i as u16).to_le_bytes(), c, p].concat();
                sigs.push(sk.sign(&msg, rng));
            }
            times.sig = t.elapsed();
        }
        Strategy::S2 => {
            let t = Instant::now();
            sigs.push(sk.sign(&[&hb[..], &commitments[0], &proofs[0]].concat(), rng));
            times.sig = t.elapsed();
        }
        Strategy::S3 | Strategy::S4 => {
            let t = Instant::now();
            let leaves = commitments
                .iter()
                .zip(&proofs)
                .enumerate()
                .map(|(j, (c, p))| leaf_hash(&hdr.id, j as u16, c, p))
                .collect();
            let tr = Tree::build(&hdr.id, leaves);
            times.hash = t.elapsed();
            let t = Instant::now();
            sigs.push(sk.sign(&[&hb[..], &tr.root()].concat(), rng));
            times.sig = t.elapsed();
            tree = Some(tr);
        }
    }
    times.total = start.elapsed();
    Batch { hdr, commitments, proofs, tree, sigs, times }
}

impl Batch {
    /// The bytes sent when the whole batch is transferred.
    pub fn encode_batch(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.hdr.strategy == Strategy::S1 {
            for i in 0..self.proofs.len() {
                out.extend(self.encode_audit(i));
            }
            return out;
        }
        out.extend(self.hdr.to_bytes());
        for (c, p) in self.commitments.iter().zip(&self.proofs) {
            out.extend(c);
            out.extend(p);
        }
        out.extend(&self.sigs[0]);
        out
    }

    /// The bytes sent when record `i` (counted from 0) is audited.
    pub fn encode_audit(&self, i: usize) -> Vec<u8> {
        let hb = self.hdr.to_bytes();
        match self.hdr.strategy {
            Strategy::S1 => [
                &hb[..],
                &(i as u16).to_le_bytes(),
                &self.commitments[i],
                &self.proofs[i],
                &self.sigs[i],
            ]
            .concat(),
            Strategy::S2 => self.encode_batch(),
            Strategy::S3 | Strategy::S4 => {
                let j = i / self.hdr.k as usize;
                let path = self.tree.as_ref().unwrap().path(j);
                [
                    &hb[..],
                    &(j as u16).to_le_bytes(),
                    &self.commitments[j],
                    &self.proofs[j],
                    &path.concat(),
                    &self.sigs[0],
                ]
                .concat()
            }
        }
    }
}

/// Size model: cryptographic data only, without header and index.
/// Returns (whole batch, one record).
pub fn model_size(s: Strategy, n: usize, m: usize, k: usize, sig: usize) -> (usize, usize) {
    match s {
        Strategy::S1 => {
            let one = 32 + proof_len(n, 1) + sig;
            (m * one, one)
        }
        Strategy::S2 => {
            let all = 32 * m + proof_len(n, m) + sig;
            (all, all)
        }
        Strategy::S3 | Strategy::S4 => {
            let k = if s == Strategy::S3 { 1 } else { k };
            let path = 32 * (m / k).trailing_zeros() as usize;
            (
                32 * m + (m / k) * proof_len(n, k) + sig,
                32 * k + proof_len(n, k) + path + sig,
            )
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Reject {
    Format,
    Signer,
    /// The record belongs to another batch than the requested one.
    WrongBatch,
    Signature,
    RangeProof,
    Replay,
    Conflict,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RangeCheck {
    OneByOne,
    Batched,
    /// Batched on several threads; every thread checks an equal share of the proofs.
    BatchedOn(usize),
}

/// A message that passed all cryptographic checks.
#[derive(Debug)]
pub struct Verified {
    pub signer: [u8; 8],
    pub id: [u8; 16],
    /// Record positions covered by the message.
    pub records: Range<usize>,
    /// Digest of the signed bytes that identify the batch. None in S1.
    pub anchor: Option<Hash>,
    pub times: Times,
}

fn check_groups(
    gens: &Gens,
    groups: &[(&[u8], &[u8])],
    n: usize,
    k: usize,
    mode: RangeCheck,
    rng: &mut ChaCha20Rng,
) -> bool {
    if groups.is_empty() {
        return false;
    }
    match mode {
        RangeCheck::OneByOne => groups.iter().all(|(c, p)| verify_one(gens, c, p, n, rng)),
        RangeCheck::Batched => verify_batch(gens, groups, n, k, rng),
        RangeCheck::BatchedOn(threads) => {
            let ok = spread(threads, groups, rng, |part, rng| verify_batch(gens, part, n, k, rng));
            ok.into_iter().all(|x| x)
        }
    }
}

/// Batch verification on several threads without header and signature.
pub fn range_check_on(
    threads: usize,
    gens: &Gens,
    groups: &[(&[u8], &[u8])],
    n: usize,
    k: usize,
    rng: &mut ChaCha20Rng,
) -> bool {
    check_groups(gens, groups, n, k, RangeCheck::BatchedOn(threads), rng)
}

/// Verifies a whole batch.
pub fn verify_whole(
    gens: &Gens,
    msg: &[u8],
    vk: &VerifyingKey,
    mode: RangeCheck,
    rng: &mut ChaCha20Rng,
) -> Result<Verified, Reject> {
    let start = Instant::now();
    let mut times = Times::default();
    let hdr = Header::parse(msg).ok_or(Reject::Format)?;
    if hdr.signer != vk.signer_id {
        return Err(Reject::Signer);
    }
    let n = hdr.n as usize;
    let sl = vk.scheme.sig_len();

    if hdr.strategy == Strategy::S1 {
        let rec = HDR_LEN + IDX_LEN + 32 + proof_len(n, 1) + sl;
        if msg.len() % rec != 0 {
            return Err(Reject::Format);
        }
        let m = msg.len() / rec;
        let t = Instant::now();
        for (i, r) in msg.chunks_exact(rec).enumerate() {
            let idx = u16::from_le_bytes([r[HDR_LEN], r[HDR_LEN + 1]]);
            if r[..HDR_LEN] != msg[..HDR_LEN] || idx as usize != i {
                return Err(Reject::Format);
            }
            if !vk.verify(&r[..rec - sl], &r[rec - sl..]) {
                return Err(Reject::Signature);
            }
        }
        times.sig = t.elapsed();
        let t = Instant::now();
        let groups: Vec<_> = msg
            .chunks_exact(rec)
            .map(|r| r[HDR_LEN + IDX_LEN..rec - sl].split_at(32))
            .collect();
        if !check_groups(gens, &groups, n, 1, mode, rng) {
            return Err(Reject::RangeProof);
        }
        times.range = t.elapsed();
        times.total = start.elapsed();
        return Ok(Verified { signer: hdr.signer, id: hdr.id, records: 0..m, anchor: None, times });
    }

    let (m, k) = (hdr.m as usize, hdr.k as usize);
    let g_len = 32 * k + proof_len(n, k);
    if msg.len() != HDR_LEN + (m / k) * g_len + sl {
        return Err(Reject::Format);
    }
    let (signed, sig) = msg.split_at(msg.len() - sl);
    let groups: Vec<_> =
        signed[HDR_LEN..].chunks_exact(g_len).map(|g| g.split_at(32 * k)).collect();

    let t = Instant::now();
    let anchor_input = if hdr.strategy == Strategy::S2 {
        signed.to_vec()
    } else {
        let leaves = groups
            .iter()
            .enumerate()
            .map(|(j, (c, p))| leaf_hash(&hdr.id, j as u16, c, p))
            .collect();
        [&msg[..HDR_LEN], &Tree::build(&hdr.id, leaves).root()].concat()
    };
    times.hash = t.elapsed();
    let t = Instant::now();
    if !vk.verify(&anchor_input, sig) {
        return Err(Reject::Signature);
    }
    times.sig = t.elapsed();
    let t = Instant::now();
    if !check_groups(gens, &groups, n, k, mode, rng) {
        return Err(Reject::RangeProof);
    }
    times.range = t.elapsed();
    times.total = start.elapsed();
    Ok(Verified {
        signer: hdr.signer,
        id: hdr.id,
        records: 0..m,
        anchor: Some(Sha3_256::digest(&anchor_input).into()),
        times,
    })
}

/// Verifies the message sent for the audit of record `i` (counted from 0) of batch `id`.
pub fn verify_audit(
    gens: &Gens,
    msg: &[u8],
    id: &[u8; 16],
    i: usize,
    vk: &VerifyingKey,
    rng: &mut ChaCha20Rng,
) -> Result<Verified, Reject> {
    let start = Instant::now();
    let mut times = Times::default();
    let hdr = Header::parse(msg).ok_or(Reject::Format)?;
    if hdr.id != *id {
        return Err(Reject::WrongBatch);
    }
    if hdr.strategy == Strategy::S2 {
        let v = verify_whole(gens, msg, vk, RangeCheck::OneByOne, rng)?;
        return if v.records.contains(&i) { Ok(v) } else { Err(Reject::Format) };
    }
    if hdr.signer != vk.signer_id {
        return Err(Reject::Signer);
    }
    let n = hdr.n as usize;
    let sl = vk.scheme.sig_len();
    let s1 = hdr.strategy == Strategy::S1;
    let (k, depth) = if s1 {
        (1, 0)
    } else {
        (hdr.k as usize, (hdr.m / hdr.k).trailing_zeros() as usize)
    };
    let g_len = 32 * k + proof_len(n, k);
    let body = HDR_LEN + IDX_LEN;
    if msg.len() != body + g_len + 32 * depth + sl {
        return Err(Reject::Format);
    }
    let j = u16::from_le_bytes([msg[HDR_LEN], msg[HDR_LEN + 1]]) as usize;
    if j != i / k || (!s1 && i >= hdr.m as usize) {
        return Err(Reject::Format);
    }
    let (c, p) = msg[body..body + g_len].split_at(32 * k);
    let sig = &msg[msg.len() - sl..];

    let mut anchor = None;
    if s1 {
        let t = Instant::now();
        if !vk.verify(&msg[..body + g_len], sig) {
            return Err(Reject::Signature);
        }
        times.sig = t.elapsed();
    } else {
        let t = Instant::now();
        let path: Vec<Hash> = msg[body + g_len..msg.len() - sl]
            .chunks_exact(32)
            .map(|h| h.try_into().unwrap())
            .collect();
        let root = root_from_path(&hdr.id, leaf_hash(&hdr.id, j as u16, c, p), j, &path);
        let signed = [&msg[..HDR_LEN], &root].concat();
        times.hash = t.elapsed();
        let t = Instant::now();
        if !vk.verify(&signed, sig) {
            return Err(Reject::Signature);
        }
        times.sig = t.elapsed();
        anchor = Some(Sha3_256::digest(&signed).into());
    }
    let t = Instant::now();
    if !verify_one(gens, c, p, n, rng) {
        return Err(Reject::RangeProof);
    }
    times.range = t.elapsed();
    times.total = start.elapsed();
    Ok(Verified { signer: hdr.signer, id: hdr.id, records: j * k..(j + 1) * k, anchor, times })
}

/// Replay rule: a record is refused only if the same (signer, id, index) was
/// accepted before, or if the signer signed two different batches under one id.
#[derive(Default)]
pub struct ReplayGuard {
    seen: HashSet<([u8; 8], [u8; 16], usize)>,
    anchors: HashMap<([u8; 8], [u8; 16]), Option<Hash>>,
}

impl ReplayGuard {
    /// `records` holds the positions that the verifier wants to accept now.
    pub fn accept(&mut self, v: &Verified, records: Range<usize>) -> Result<(), Reject> {
        if records.is_empty() || records.start < v.records.start || records.end > v.records.end {
            return Err(Reject::Format);
        }
        if self.anchors.get(&(v.signer, v.id)).is_some_and(|a| *a != v.anchor) {
            return Err(Reject::Conflict);
        }
        if records.clone().any(|i| self.seen.contains(&(v.signer, v.id, i))) {
            return Err(Reject::Replay);
        }
        self.anchors.insert((v.signer, v.id), v.anchor);
        self.seen.extend(records.map(|i| (v.signer, v.id, i)));
        Ok(())
    }
}
