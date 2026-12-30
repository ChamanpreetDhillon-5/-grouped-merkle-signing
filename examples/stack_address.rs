//! Shows that the stack address alone changes the verification time.
//! Prints: depth, address modulo 4096, ms for one proof of 8 values, ms for a batch of 64 proofs.

use std::time::Instant;
use curve25519_dalek::scalar::Scalar;
use grouped_merkle_bench::range::{self, Gens};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
/// Uses about `left`*64 bytes of stack, then calls f.
#[inline(never)]
fn deep(left: usize, f: &mut dyn FnMut()) {
    let pad = std::hint::black_box([0u8; 16]);
    if left == 0 { f() } else { deep(left - 1, f) }
    std::hint::black_box(&pad);
}
fn main() {
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let g = Gens::new(64);
    let mk = |k: usize, rng: &mut ChaCha20Rng| {
        let v: Vec<u64> = (0..k).map(|_| rng.gen()).collect();
        let r: Vec<Scalar> = (0..k).map(|_| Scalar::random(rng)).collect();
        range::prove(&g, &v, &r, 64, rng)
    };
    let one = mk(8, &mut rng);
    let singles: Vec<_> = (0..64).map(|_| mk(1, &mut rng)).collect();
    let refs: Vec<_> = singles.iter().map(|(a, b)| (&a[..], &b[..])).collect();
    for d in 0..100 {
        let (mut a, mut b, mut sp) = (vec![], vec![], 0usize);
        for _ in 0..9 {
            deep(d, &mut || {
                let x = 0u8; sp = &x as *const u8 as usize;
                let t = Instant::now(); assert!(range::verify_one(&g, &one.0, &one.1, 64, &mut rng)); a.push(t.elapsed().as_secs_f64()*1e3);
                let t = Instant::now(); assert!(range::verify_batch(&g, &refs, 64, 1, &mut rng)); b.push(t.elapsed().as_secs_f64()*1e3);
            });
        }
        a.sort_by(f64::total_cmp); b.sort_by(f64::total_cmp);
        println!("{d},{},{:.3},{:.3}", sp % 4096, a[4], b[4]);
    }
}
