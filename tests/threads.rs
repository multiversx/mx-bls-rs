//! The crate must be usable from several threads without external locking.
//!
//! This file has a single test, so that in its process the threads also race
//! to initialise the C library.

use std::sync::Barrier;
use std::thread;

use multiversx_bls::{G1, G2, SecretKey};

const THREADS: usize = 8;
const ITERATIONS: usize = 40;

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
