//! Benchmark program. Prints one CSV row per measured quantity.
//!
//! Usage: grouped-merkle-bench <e1|e2|e4|e6|e7|prim> <repetitions> <seed>

use std::time::{Duration, Instant};

use curve25519_dalek::scalar::Scalar;
use grouped_merkle_bench::net;
use grouped_merkle_bench::range::{self, Gens};
use grouped_merkle_bench::sig::{keygen, Scheme, SigningKey, VerifyingKey};
use grouped_merkle_bench::stack::{Stack, SLOTS};
use grouped_merkle_bench::strategy::*;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

const MAX_M: usize = 512;

struct Bench {
    stack: Stack,
    gens: Gens,
    rng: ChaCha20Rng,
    reps: usize,
    exp: String,
}

/// Mean, median, 25th and 75th percentile in microseconds.
fn stats(mut v: Vec<Duration>) -> [f64; 4] {
    v.sort();
    let us = |q: f64| {
        let pos = q * (v.len() - 1) as f64;
        let (lo, hi) = (v[pos.floor() as usize], v[pos.ceil() as usize]);
        (lo.as_secs_f64() + (hi.as_secs_f64() - lo.as_secs_f64()) * pos.fract()) * 1e6
    };
    let mean = v.iter().sum::<Duration>().as_secs_f64() * 1e6 / v.len() as f64;
    [mean, us(0.5), us(0.25), us(0.75)]
}

struct Case {
    scheme: Scheme,
    strategy: Strategy,
    n: usize,
    m: usize,
    k: usize,
}

struct Sample {
    times: [Times; 4],
    bytes: [usize; 2],
}

/// The four strategies at one (scheme, n, m); S4 uses group size 8.
fn four(scheme: Scheme, n: usize, m: usize) -> [Case; 4] {
    use Strategy::*;
    [(S1, 1), (S2, m), (S3, 1), (S4, m.min(8))]
        .map(|(strategy, k)| Case { scheme, strategy, n, m, k })
}

impl Bench {
    fn row(&self, c: &Case, op: &str, part: &str, bytes: usize, t: Vec<Duration>) {
        let reps = t.len();
        let [mean, med, q1, q3] = stats(t);
        println!(
            "{},{},{:?},{},{},{},{op},{part},{bytes},{reps},{med:.3},{q1:.3},{q3:.3},{mean:.3}",
            self.exp, c.scheme.name(), c.strategy, c.n, c.m, c.k
        );
    }

    fn rows(&self, c: &Case, op: &str, bytes: usize, t: &[Times]) {
        let parts: [(&str, fn(&Times) -> Duration); 4] = [
            ("range", |t| t.range),
            ("hash", |t| t.hash),
            ("sig", |t| t.sig),
            ("total", |t| t.total),
        ];
        for (name, f) in parts {
            self.row(c, op, name, bytes, t.iter().map(f).collect());
        }
    }

    /// One repetition of one case with fresh random values.
    fn once(&mut self, c: &Case, at: usize, sk: &SigningKey, vk: &VerifyingKey) -> Sample {
        let max = if c.n == 64 { u64::MAX } else { (1 << c.n) - 1 };
        let values: Vec<u64> = (0..c.m).map(|_| self.rng.gen_range(0..=max)).collect();
        let blindings: Vec<Scalar> = (0..c.m).map(|_| Scalar::random(&mut self.rng)).collect();
        let req = Request {
            strategy: c.strategy,
            values: &values,
            blindings: &blindings,
            n: c.n,
            k: c.k,
            id: self.rng.gen(),
            time: 1_800_000_000,
        };
        let (st, g, rng) = (&self.stack, &self.gens, &mut self.rng);
        let b = st.at(at, || create(g, &req, sk, vk, rng));
        let whole = b.encode_batch();
        let i = self.rng.gen_range(0..c.m);
        let one = b.encode_audit(i);
        let (g, rng) = (&self.gens, &mut self.rng);
        let v1 = st.at(at, || verify_whole(g, &whole, vk, RangeCheck::OneByOne, rng));
        let v2 = st.at(at, || verify_whole(g, &whole, vk, RangeCheck::Batched, rng));
        let v3 = st.at(at, || verify_audit(g, &one, &b.hdr.id, i, vk, rng));
        let (v1, v2, v3) = (v1.expect("whole"), v2.expect("batched"), v3.expect("audit"));
        Sample { times: [b.times, v1.times, v2.times, v3.times], bytes: [whole.len(), one.len()] }
    }

    /// Runs all cases in turn, once per round, so that a disturbance of the
    /// computer affects every case and not only one of them.
    fn run(&mut self, cases: &[Case]) {
        let keys: Vec<_> = Scheme::ALL.iter().map(|s| (*s, keygen(*s, &mut self.rng))).collect();
        let mut samples: Vec<Vec<Sample>> = cases.iter().map(|_| vec![]).collect();
        let start = self.rng.gen_range(0..SLOTS);
        // The first two rounds warm up the caches and are not recorded.
        for r in 0..self.reps + 2 {
            for (c, out) in cases.iter().zip(&mut samples) {
                // The slowest cases run in every fifth round only.
                if r >= 2 && c.n * c.m >= 64 * 128 && r % 5 != 2 {
                    continue;
                }
                let (sk, vk) = &keys.iter().find(|(s, _)| *s == c.scheme).unwrap().1;
                let s = self.once(c, start + out.len(), sk, vk);
                if r >= 2 {
                    out.push(s);
                }
            }
            eprintln!("{} round {} of {}", self.exp, r + 1, self.reps + 2);
        }
        for (c, s) in cases.iter().zip(&samples) {
            let ops = ["create", "verify_whole", "verify_whole_batched", "verify_audit"];
            for (i, op) in ops.iter().enumerate() {
                let t: Vec<Times> = s.iter().map(|x| x.times[i]).collect();
                self.rows(c, op, s[0].bytes[usize::from(i == 3)], &t);
            }
        }
    }

    /// Signing and verification alone, on a 70-byte message (header and root).
    fn primitives(&mut self) {
        for &scheme in Scheme::ALL {
            let (sk, vk) = keygen(scheme, &mut self.rng);
            let c = Case { scheme, strategy: Strategy::S1, n: 0, m: 0, k: 0 };
            let (mut ts, mut tv) = (vec![], vec![]);
            for r in 0..self.reps + 10 {
                let msg: Vec<u8> = (0..70).map(|_| self.rng.gen()).collect();
                let rng = &mut self.rng;
                let (s, a) = self.stack.at(r, || {
                    let t = Instant::now();
                    let s = sk.sign(&msg, rng);
                    (s, t.elapsed())
                });
                let (ok, b) = self.stack.at(r, || {
                    let t = Instant::now();
                    (vk.verify(&msg, &s), t.elapsed())
                });
                assert!(ok);
                if r >= 10 {
                    ts.push(a);
                    tv.push(b);
                }
            }
            self.row(&c, "sign", "sig", scheme.sig_len(), ts);
            self.row(&c, "verify", "sig", scheme.sig_len(), tv);
        }
    }

    /// Grouped Merkle signing of 512 records on several threads. The caller must
    /// restrict the process to different cores. BENCH_CORES changes the list 1,2,4,8.
    fn multi_core(&mut self) {
        let (scheme, m, n) = (Scheme::MlDsa44, 512, 64);
        let (sk, vk) = keygen(scheme, &mut self.rng);
        let list = std::env::var("BENCH_CORES").unwrap_or("1,2,4,8".into());
        let cores: Vec<usize> = list.split(',').map(|t| t.parse().expect("cores")).collect();
        let mut cases = vec![];
        for k in [1, 8, 64, 512] {
            for threads in cores.iter().copied().filter(|t| *t <= m / k) {
                cases.push((k, threads, vec![], vec![]));
            }
        }
        let start = self.rng.gen_range(0..SLOTS);
        for r in 0..self.reps + 2 {
            for (k, threads, made, checked) in &mut cases {
                let values: Vec<u64> = (0..m).map(|_| self.rng.gen()).collect();
                let blindings: Vec<Scalar> =
                    (0..m).map(|_| Scalar::random(&mut self.rng)).collect();
                let req = Request {
                    strategy: Strategy::S4,
                    values: &values,
                    blindings: &blindings,
                    n,
                    k: *k,
                    id: self.rng.gen(),
                    time: 1_800_000_000,
                };
                let (st, g, rng) = (&self.stack, &self.gens, &mut self.rng);
                let b = st.at(start + r, || create_on(*threads, g, &req, &sk, &vk, rng));
                let whole = b.encode_batch();
                let mode = match (*k, *threads) {
                    (512, _) => RangeCheck::OneByOne, // a single proof
                    (_, 1) => RangeCheck::Batched,
                    (_, t) => RangeCheck::BatchedOn(t),
                };
                let v = st.at(start + r, || verify_whole(g, &whole, &vk, mode, rng));
                if r >= 2 {
                    made.push(b.times.total);
                    checked.push(v.expect("whole").times.total);
                }
            }
            eprintln!("e7 round {} of {}", r + 1, self.reps + 2);
        }
        for (k, threads, made, checked) in cases {
            let c = Case { scheme, strategy: Strategy::S4, n, m, k };
            let bytes = model_size(c.strategy, n, m, k, scheme.sig_len()).0 + HDR_LEN;
            self.row(&c, &format!("create@{threads}"), "total", bytes, made);
            self.row(&c, &format!("verify@{threads}"), "total", bytes, checked);
        }
    }

    /// Joint proofs: every value belongs to its own party and the signer is the dealer.
    fn joint(&mut self) {
        let (scheme, n) = (Scheme::MlDsa44, 64);
        let (sk, vk) = keygen(scheme, &mut self.rng);
        // One group of k records, and a whole batch of 512 records with k = 8.
        let mut sets: Vec<(usize, usize, [Vec<Duration>; 4])> =
            (0..7).map(|e| (1 << e, 1 << e, Default::default())).collect();
        sets.push((512, 8, Default::default()));
        let start = self.rng.gen_range(0..SLOTS);
        for r in 0..self.reps + 2 {
            for (m, k, out) in &mut sets {
                if *m == 512 && r >= 2 && r % 5 != 2 {
                    continue;
                }
                let values: Vec<u64> = (0..*m).map(|_| self.rng.gen()).collect();
                let blindings: Vec<Scalar> =
                    (0..*m).map(|_| Scalar::random(&mut self.rng)).collect();
                let hdr = Header {
                    strategy: Strategy::S4,
                    signer: vk.signer_id,
                    id: self.rng.gen(),
                    time: 1_800_000_000,
                    n: n as u8,
                    m: *m as u16,
                    k: *k as u16,
                };
                let (st, g, rng) = (&self.stack, &self.gens, &mut self.rng);
                let (b, party, dealer, all) = st.at(start + r, || {
                    let (mut party, mut dealer) = (Duration::ZERO, Duration::ZERO);
                    let (mut c, mut p) = (vec![], vec![]);
                    for (v, x) in values.chunks_exact(*k).zip(blindings.chunks_exact(*k)) {
                        let (vb, pb, [a, d]) = range::prove_jointly(g, v, x, n, rng);
                        party += a;
                        dealer += d;
                        c.push(vb);
                        p.push(pb);
                    }
                    let b = seal(hdr, c, p, &sk, rng);
                    let all = dealer + b.times.total;
                    (b, party / *m as u32, dealer, all)
                });
                let v = verify_whole(g, &b.encode_batch(), &vk, RangeCheck::Batched, rng);
                assert!(v.is_ok());
                if r >= 2 {
                    for (o, x) in out.iter_mut().zip([party, dealer, all, b.times.total]) {
                        o.push(x);
                    }
                }
            }
            eprintln!("e9 round {} of {}", r + 1, self.reps + 2);
        }
        for (m, k, out) in sets {
            let c = Case { scheme, strategy: Strategy::S4, n, m, k };
            let sent = range::joint_bytes(n).0;
            for (op, t) in ["party", "dealer", "gateway", "seal"].iter().zip(out) {
                self.row(&c, op, "total", sent, t);
            }
        }
    }

    /// The same as `joint`, but the meters are a separate process and every meter has
    /// its own TCP connection with an additional round-trip time in ms (op `...@ms`).
    /// Each time runs from the request of the gateway to the signed batch.
    fn network(&mut self, seed: u64) {
        let (scheme, n, m) = (Scheme::MlDsa44, 64, 512);
        let (sk, vk) = keygen(scheme, &mut self.rng);
        let exe = std::env::current_exe().expect("path");
        let (mut gw, mut child) = net::Gateway::start(&exe, m, seed ^ 0x6d65746572);
        let mut cases = vec![];
        for rtt in [0, 20, 100] {
            for k in [8, 1] {
                cases.push((rtt, k, 0, vec![]));
            }
        }
        let start = self.rng.gen_range(0..SLOTS);
        for r in 0..self.reps + 2 {
            for (rtt, k, bytes, out) in &mut cases {
                let hdr = Header {
                    strategy: Strategy::S4,
                    signer: vk.signer_id,
                    id: self.rng.gen(),
                    time: 1_800_000_000,
                    n: n as u8,
                    m: m as u16,
                    k: *k as u16,
                };
                let wait = Duration::from_millis(*rtt);
                let (st, g, rng) = (&self.stack, &self.gens, &mut self.rng);
                let (b, t) = st.at(start + r, || {
                    let t = Instant::now();
                    let (c, p) = match *k {
                        1 => gw.alone(g, wait, rng),
                        k => gw.joint(g, k, wait, rng),
                    };
                    (seal(hdr, c, p, &sk, rng), t.elapsed())
                });
                let v = verify_whole(g, &b.encode_batch(), &vk, RangeCheck::Batched, rng);
                assert!(v.is_ok());
                *bytes = gw.received / m;
                if r >= 2 {
                    out.push(t);
                }
            }
            eprintln!("e11 round {} of {}", r + 1, self.reps + 2);
        }
        gw.stop();
        assert!(child.wait().expect("meters").success());
        for (rtt, k, bytes, out) in cases {
            let c = Case { scheme, strategy: Strategy::S4, n, m, k };
            self.row(&c, &format!("network@{rtt}"), "total", bytes, out);
        }
    }

    /// One aggregated proof against k single proofs, checked in two ways.
    fn batch_check(&mut self) {
        struct Set {
            singles: Vec<(Vec<u8>, Vec<u8>)>,
            joint: (Vec<u8>, Vec<u8>),
            t: [Vec<Duration>; 3],
        }
        let (st, g, rng) = (&self.stack, &self.gens, &mut self.rng);
        let mut sets: Vec<Set> = (0..10)
            .map(|e| {
                let values: Vec<u64> = (0..1 << e).map(|_| rng.gen()).collect();
                let r: Vec<Scalar> = values.iter().map(|_| Scalar::random(rng)).collect();
                let singles = (0..values.len())
                    .map(|i| range::prove(g, &values[i..=i], &r[i..=i], 64, rng))
                    .collect();
                Set { singles, joint: range::prove(g, &values, &r, 64, rng), t: Default::default() }
            })
            .collect();
        for round in 0..self.reps + 2 {
            for set in &mut sets {
                let refs: Vec<_> = set.singles.iter().map(|(a, b)| (&a[..], &b[..])).collect();
                let timed = |f: &mut dyn FnMut() -> bool| {
                    st.at(round, || {
                        let t = Instant::now();
                        assert!(f());
                        t.elapsed()
                    })
                };
                let a = timed(&mut || refs.iter().all(|(v, p)| range::verify_one(g, v, p, 64, rng)));
                let b = timed(&mut || range::verify_batch(g, &refs, 64, 1, rng));
                let c = timed(&mut || range::verify_one(g, &set.joint.0, &set.joint.1, 64, rng));
                if round >= 2 {
                    for (v, x) in set.t.iter_mut().zip([a, b, c]) {
                        v.push(x);
                    }
                }
            }
        }
        for set in sets {
            let m = set.singles.len();
            let c = Case { scheme: Scheme::MlDsa44, strategy: Strategy::S3, n: 64, m, k: 1 };
            let single = m * set.singles[0].1.len();
            let [t1, t2, t3] = set.t;
            self.row(&c, "separate_one_by_one", "range", single, t1);
            self.row(&c, "separate_batched", "range", single, t2);
            self.row(&c, "aggregated", "range", set.joint.1.len(), t3);
        }
    }
}

/// The meters use the other performance cores, so that they do not slow down the gateway.
#[cfg(windows)]
fn leave_gateway_core() -> usize {
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn SetProcessAffinityMask(process: isize, mask: usize) -> i32;
    }
    let cores = [0, 2, 6, 8, 10, 12, 14]; // logical CPUs; the gateway runs on number 4
    let mask = cores.iter().map(|c| 1usize << c).sum();
    assert!(unsafe { SetProcessAffinityMask(GetCurrentProcess(), mask) } != 0);
    cores.len()
}

#[cfg(not(windows))]
fn leave_gateway_core() -> usize {
    7
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 5 && args[1] == "meters" {
        let num = |i: usize| args[i].parse::<u64>().expect("number");
        let threads = leave_gateway_core();
        return net::meters(num(2) as u16, num(3) as usize, num(4), threads);
    }
    if args.len() != 4 {
        eprintln!("usage: {} <e1|e2|e4|e6|e7|prim> <repetitions> <seed>", args[0]);
        std::process::exit(2);
    }
    let reps = args[2].parse().expect("repetitions");
    let seed = args[3].parse().expect("seed");
    let mut b = Bench {
        stack: Stack::new(),
        gens: Gens::new(MAX_M),
        rng: ChaCha20Rng::seed_from_u64(seed),
        reps,
        exp: args[1].clone(),
    };
    println!("exp,scheme,strategy,n,m,k,op,part,bytes,reps,median_us,q1_us,q3_us,mean_us");
    match args[1].as_str() {
        "e1" => b.run(&Scheme::ALL.iter().flat_map(|s| four(*s, 64, 64)).collect::<Vec<_>>()),
        #[cfg(feature = "openssl")]
        "e8" => {
            let schemes = [Scheme::EcdsaOpenssl, Scheme::MlDsa44];
            b.run(&schemes.iter().flat_map(|s| four(*s, 64, 64)).collect::<Vec<_>>())
        }
        "e2" => {
            let mut cases = vec![];
            for n in [8, 16, 32, 64] {
                for e in 0..10 {
                    cases.extend(four(Scheme::MlDsa44, n, 1 << e));
                }
            }
            b.run(&cases);
        }
        "e4" => {
            let mut cases = vec![];
            for lg_m in [6, 9] {
                cases.extend((0..=lg_m).map(|e| Case {
                    scheme: Scheme::MlDsa44,
                    strategy: Strategy::S4,
                    n: 64,
                    m: 1 << lg_m,
                    k: 1 << e,
                }));
            }
            b.run(&cases);
        }
        "e6" => b.batch_check(),
        "e7" => b.multi_core(),
        "e9" => b.joint(),
        "e11" => b.network(seed),
        #[cfg(feature = "bls")]
        "e10" => {
            let case = |scheme, strategy, k| Case { scheme, strategy, n: 64, m: 512, k };
            b.run(&[
                case(Scheme::Bls12381, Strategy::S3, 1),
                case(Scheme::MlDsa44, Strategy::S3, 1),
                case(Scheme::MlDsa44, Strategy::S4, 8),
            ])
        }
        "prim" => b.primitives(),
        other => {
            eprintln!("unknown experiment {other}");
            std::process::exit(2);
        }
    }
}
