//! Argon2id latency benchmark for pairing-key derivation (Q2, issue #19).
//!
//! Run on the slowest shipped hardware, in release mode:
//! `cargo run --release -p tuna-remote-protocol --example argon2_bench`

use std::time::Duration;
use tuna_remote_protocol::pairing::{benchmark_argon2id, Argon2Params};

const RUNS: usize = 5;
const HARD_LIMIT_MS: f64 = 400.0;
const TARGET_MIN_MS: f64 = 150.0;
const TARGET_MAX_MS: f64 = 300.0;

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn bench(name: &str, params: Argon2Params) -> f64 {
    let mut t: Vec<f64> = (0..RUNS)
        .map(|_| ms(benchmark_argon2id(params).expect("argon2id derivation failed")))
        .collect();
    t.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let (min, median, max) = (t[0], t[RUNS / 2], t[RUNS - 1]);
    println!("{name}: {params:?}");
    println!("  min {min:.1} ms, median {median:.1} ms, max {max:.1} ms ({RUNS} runs)");
    let verdict = if median > HARD_LIMIT_MS {
        "FAIL (median > 400 ms)"
    } else if (TARGET_MIN_MS..=TARGET_MAX_MS).contains(&median) {
        "PASS (within 150-300 ms target)"
    } else {
        "PASS (<= 400 ms, outside 150-300 ms target)"
    };
    println!("  {verdict}");
    median
}

fn main() {
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    println!("build profile: {profile}");
    if profile == "debug" {
        println!("WARNING: debug timings are not meaningful; use --release");
    }
    bench("DEFAULT_MVP", Argon2Params::DEFAULT_MVP);
    bench("LOW_SPEC_FALLBACK", Argon2Params::LOW_SPEC_FALLBACK);
}
