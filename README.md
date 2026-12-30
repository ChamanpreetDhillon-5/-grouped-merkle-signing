# Grouped Merkle Signing: code and raw data

Rust implementation, benchmark scripts and all raw measurements for the paper
"Grouped Merkle Signing: Combining Bulletproofs and ML-DSA for Quantum-Aware Confidential
Records" (anonymous version for review).

Grouped Merkle signing puts every group of `k` records under one aggregated Bulletproof, makes
each group a leaf of a SHA3-256 Merkle tree and signs the root once with ML-DSA. The code also
implements the baselines per-record signing, aggregated signing and Merkle-root signing; the
fourth baseline of the paper, signed groups, appears only in the size model (Table 2).

## Contents

| Path | Content |
|---|---|
| `src/range.rs` | Range proofs and the batch verifier for separate proofs |
| `src/merkle.rs` | Merkle tree with SHA3-256 and domain-separated leaves and inner nodes |
| `src/sig.rs`, `src/openssl.rs` | ECDSA and ML-DSA behind one interface |
| `src/bls.rs` | BLS signatures on BLS12-381 for the comparison with BLS-MT-ZKP |
| `src/net.rs` | Joint proofs over TCP, with the meters in their own process |
| `src/strategy.rs` | Record format, signing strategies, size model, replay rule |
| `src/stack.rs` | Spreads the timed code over all stack positions within a page |
| `src/main.rs` | Benchmark program (prints CSV) |
| `tests/strategies.rs` | Honest, altered, misplaced, out-of-range and replayed records |
| `examples/stack_address.rs` | Shows that the stack address alone changes the verification time |
| `python/run.py` | Runs the benchmark (pins the process to one core at high priority) |
| `python/run_fixed_clock.ps1` | Runs `run.py` under a temporary power plan that fixes the clock |
| `python/analyze.py` | Checks the sizes against the model, writes `summary.json` and the figures |
| `python/select_k.py` | Selects the group size from a few timings and compares it with the optimum |

Strategies in the code: `S1` per-record, `S2` aggregated, `S3` Merkle-root, `S4` grouped Merkle
signing.

## Raw data and where it appears in the paper

| Folder or file | Experiment | Paper |
|---|---|---|
| `results/e1_run*.csv` | Strategies and signature schemes, 64 records | Sect. 4.2, Table 3; size check in Sect. 4.1 |
| `results/e2_run*.csv` | Batch sizes from 1 to 512 records | Table 3 (512 records), Fig. 2a |
| `results/e4_run*.csv` | Group sizes for 512 records | Sect. 4.3, Fig. 2b, Table 4 |
| `results/e6_run*.csv` | One aggregated proof against `k` single proofs, checked in two ways | Not reported in the paper |
| `results/e7_run*.csv` | Up to eight cores | Sect. 4.4 |
| `results/prim_run*.csv` | Signing and verification with each signature scheme | Sect. 4.2 |
| `results/stack_address_test/` | Same proof at different stack addresses | Sect. 4.1 |
| `results/negative_tests.txt` | Output of `cargo test --release` at the time of these runs (the current code has 12 tests, all passing) | Sect. 4.1 |
| `results/openssl_ecdsa.txt` | `openssl speed` reference for ECDSA | Sect. 4.1 |
| `results_openssl/` | `e8`: strategies with ECDSA from OpenSSL | Sect. 4.2 |
| `results_joint/` | `e9`: joint proofs; `e10`: Merkle root signed with BLS | Sects. 4.5 and 4.7, Table 5 |
| `results_network/` | `e11`: joint proofs over TCP (`network@20` = round-trip time of 20 ms; `k = 1` = every meter proves alone) | Sect. 4.5 |
| `results_system2/` | `e1`, `e4`, `e7` on System 2 | Sect. 4.6 |
| `results_openssl_disturbed/`, `results_joint_disturbed/` | First attempts of `e8` and `e9`/`e10`, each with one disturbed run; both experiments were repeated once as a whole | Sect. 4.1 |
| `*/clock*.csv` | Processor performance counter during the runs (machine names removed) | Sect. 4.1 |
| `*/machine.json` | Processor, operating system, compiler and repetitions | Sect. 4.1 |
| `results/summary.json`, `results_system2/summary.json` | Medians written by `analyze.py` | Tables 3 and 4 |

Every CSV row summarises one configuration in one run: experiment, signature scheme, strategy,
bit length `n`, batch size `m`, group size `k`, operation, timed part, message size in bytes,
repetitions, and the median, quartiles and mean in microseconds. The tables in the paper give
the median of the three per-run medians.

## Build and test

Requirements: the Rust GNU toolchain set in `rust-toolchain.toml` (the paper used rustc 1.100.1),
and Python 3 with `psutil`, `numpy`, `pandas` and `matplotlib`.

    cargo test --release
    cargo build --release

`e10` needs `--features bls`. `e8` needs Windows, `cargo build --release --features openssl`
and `libcrypto-4-x64.dll` (OpenSSL 4.1) on the `PATH`.

## Reproduce the measurements

    python python/run.py --reps 100 --runs 3 --out my_results
    python python/run.py --reps 100 --runs 3 --only e8 e9 e10 e11 --out my_results_2
    python python/analyze.py                     # results/, results_openssl/, results_joint/
    python python/analyze.py results_system2
    python python/select_k.py results/summary.json     # 83 of 88 cases, k = 8 up to 3.8 times

On Windows, `python/run_fixed_clock.ps1` (administrator rights) runs the same benchmark with a
temporary power plan that keeps the clock fixed, and restores the Balanced plan afterwards. The
paper's System 1 runs used one performance core of an Intel Core i9-12900 at 3.7 GHz; System 2
was an AMD Ryzen 5 5500U at about 2.0 GHz without boost. Every configuration discards two
warm-up rounds and interleaves the configurations within each round. Absolute times depend on
the processor; the ratios between strategies are what the paper compares.

## Notes

- The audit in `src/strategy.rs` compares the requested batch identifier (16 bytes); this check
  was added after the runs in `results/` and `results_system2/`.
- In the published `e10` data, one of the three runs is up to 22% slower than the others; the
  paper reports medians and states this spread (Sect. 4.7).
- Research code: not audited, not for production use.

## License

MIT, see `LICENSE`.
