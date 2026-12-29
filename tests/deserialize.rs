//! A failed deserialization must not leave an invalid point behind
//! (AUDIT.md, finding 9).

use multiversx_bls::{G1, G2, SecretKey};

/// Corruptions of a valid encoding: truncated, extended, empty, and with
/// changed data bits that no longer decode to a valid point.
fn corrupted(valid: &[u8]) -> Vec<Vec<u8>> {
    let mut extended = valid.to_vec();
    extended.push(0);

    let mut cases = vec![vec![], valid[..valid.len() - 1].to_vec(), extended];
    for mask in 1..=12 {
        let mut changed = valid.to_vec();
        changed[0] ^= mask;
        cases.push(changed);
    }
    cases
}

#[test]
fn failed_g1_deserialize_leaves_value_unchanged() {
    let original = SecretKey::from_hex_str("2").unwrap().sign(b"original");
    let other = SecretKey::from_hex_str("3").unwrap().sign(b"other");

    for bad in corrupted(&other.serialize().unwrap()) {
        let mut sig = original;
        assert!(!sig.deserialize(&bad), "accepted {bad:02x?}");
        assert_eq!(sig, original);
        assert!(G1::from_serialized(&bad).is_err());
    }
}

#[test]
fn failed_g2_deserialize_leaves_value_unchanged() {
    let original = SecretKey::from_hex_str("2").unwrap().get_public_key();
    let other = SecretKey::from_hex_str("3").unwrap().get_public_key();

    for bad in corrupted(&other.serialize().unwrap()) {
        let mut pk = original;
        assert!(!pk.deserialize(&bad), "accepted {bad:02x?}");
        assert_eq!(pk, original);
        assert!(!pk.deserialize_g2(&bad), "accepted {bad:02x?}");
        assert_eq!(pk, original);
        assert!(G2::from_serialized(&bad).is_err());
    }
}
