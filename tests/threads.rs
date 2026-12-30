//! The crate must be usable from several threads without external locking.
//!
//! What the C library initialises on first use can only be raced once per
//! process, so `first_key_generation_race` re-runs this test binary many times,
//! selecting the `child` test through an environment variable.

use std::process::Command;
use std::sync::Barrier;
use std::thread;

use multiversx_bls::{G1, G2, SecretKey};

const THREADS: usize = 8;
const ITERATIONS: usize = 40;

const CHILD_VAR: &str = "MULTIVERSX_BLS_THREADS_CHILD";
const CHILD_RUNS: usize = 50;

/// Generates keys, then signs, aggregates, serializes and verifies.
fn round_trip(num_signers: usize, msg: &[u8]) {
    let mut public_keys = Vec::new();
    let mut signatures = Vec::new();
    for _ in 0..num_signers {
        let mut sk = SecretKey::default();
        sk.set_by_csprng();
        let pk = sk.get_public_key();
        public_keys.push(G2::from_serialized(&pk.serialize().unwrap()).unwrap());
        signatures.push(sk.sign_checked(msg).unwrap());
    }

    assert!(signatures[0].verify_checked(&public_keys[0], msg));
    assert!(!signatures[0].verify_checked(&public_keys[0], b"other message"));

    let aggregated = G1::aggregate_checked(&signatures).unwrap();
    let aggregated = G1::from_serialized(&aggregated.serialize().unwrap()).unwrap();
    assert!(aggregated.fast_aggregate_verify_checked(&public_keys, msg));
    assert!(!aggregated.fast_aggregate_verify_checked(&public_keys, b"other message"));
}

#[test]
fn concurrent_use() {
    let barrier = Barrier::new(THREADS);

    // `scope` panics if any of the threads does.
    thread::scope(|s| {
        for t in 0..THREADS {
            let barrier = &barrier;
            s.spawn(move || {
                barrier.wait();
                for i in 0..ITERATIONS {
                    // More than 16 signers, to go past the C library's
                    // small-batch code paths.
                    round_trip(1 + i % 20, format!("thread {t}, message {i}").as_bytes());
                }
            });
        }
    });
}

/// Every thread generates a key as its first call.
#[test]
fn child() {
    if std::env::var_os(CHILD_VAR).is_none() {
        return;
    }

    let barrier = Barrier::new(THREADS);
    thread::scope(|s| {
        for _ in 0..THREADS {
            s.spawn(|| {
                barrier.wait();
                SecretKey::default().set_by_csprng();
            });
        }
    });
}

/// Without `CSPRNG_LOCK`, some of these processes abort at exit on Linux with
/// "free(): double free detected", after the test itself has passed.
#[test]
fn first_key_generation_race() {
    let exe = std::env::current_exe().unwrap();
    for run in 0..CHILD_RUNS {
        let out = Command::new(&exe)
            .args(["--exact", "child", "--test-threads=1"])
            .env(CHILD_VAR, "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "run {run}: {}\n{}{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
