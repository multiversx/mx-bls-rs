//! Replays the vectors in `go_vectors.txt`, which record what the MultiversX
//! node's Go code does. See `tools/go-vectors` for the generator, and the
//! header of the vector file for its format.

use std::collections::BTreeMap;

use multiversx_bls::{BlsError, G1, G2, SecretKey};

const VECTORS: &str = include_str!("go_vectors.txt");

/// Number of cases of each kind, so that a truncated file is noticed.
const EXPECTED_COUNTS: [(&str, usize); 8] = [
    ("aggregate", 11),
    ("keypair", 96),
    ("pk_decode", 37),
    ("sig_decode", 32),
    ("sign", 16),
    ("sk_decode", 9),
    ("verify", 14),
    ("verify_agg", 19),
];

fn bytes(field: &str) -> Vec<u8> {
    if field == "-" {
        return Vec::new();
    }
    hex::decode(field).unwrap()
}

fn list(field: &str) -> Vec<Vec<u8>> {
    if field == "-" {
        return Vec::new();
    }
    field.split(',').map(bytes).collect()
}

fn secret_key(field: &str) -> SecretKey {
    SecretKey::from_serialized(&bytes(field)).unwrap()
}

fn status(ok: bool) -> String {
    if ok { "ok" } else { "err" }.to_string()
}

fn output(point: Result<G1, BlsError>) -> String {
    match point {
        Ok(point) => hex::encode(point.serialize().unwrap()),
        Err(_) => "err".to_string(),
    }
}

fn verify(pk: &str, msg: &str, sig: &str) -> Result<bool, BlsError> {
    let pk = G2::from_serialized(&bytes(pk))?;
    let sig = G1::from_serialized(&bytes(sig))?;
    Ok(sig.verify_checked(&pk, &bytes(msg)))
}

fn aggregate(sigs: &str) -> Result<G1, BlsError> {
    let sigs = list(sigs)
        .iter()
        .map(|sig| G1::from_serialized(sig))
        .collect::<Result<Vec<_>, _>>()?;
    G1::aggregate_checked(&sigs)
}

fn verify_aggregate(pks: &str, msg: &str, agg: &str) -> Result<bool, BlsError> {
    let pks = list(pks)
        .iter()
        .map(|pk| G2::from_serialized(pk))
        .collect::<Result<Vec<_>, _>>()?;
    let agg = G1::from_serialized(&bytes(agg))?;
    Ok(agg.fast_aggregate_verify_checked(&pks, &bytes(msg)))
}

/// Runs one case and returns this crate's results and the ones Go recorded.
fn replay(fields: &[&str]) -> (Vec<String>, Vec<String>) {
    let (actual, expected): (Vec<String>, &[&str]) = match fields {
        ["keypair", sk, expected @ ..] => {
            let pk = secret_key(sk).get_public_key();
            (vec![hex::encode(pk.serialize().unwrap())], expected)
        }
        ["sign", sk, msg, expected @ ..] => {
            let sig = secret_key(sk).sign_checked(&bytes(msg));
            (vec![output(sig)], expected)
        }
        ["sk_decode", buf, expected @ ..] => {
            let sk = SecretKey::from_serialized(&bytes(buf));
            (vec![status(sk.is_ok())], expected)
        }
        ["pk_decode", buf, expected @ ..] => {
            let pk = G2::from_serialized(&bytes(buf));
            let valid = pk.as_ref().is_ok_and(G2::is_valid_point);
            (vec![status(pk.is_ok()), status(valid)], expected)
        }
        ["sig_decode", buf, expected @ ..] => {
            let sig = G1::from_serialized(&bytes(buf));
            let valid = sig.as_ref().is_ok_and(G1::is_valid_point);
            (vec![status(sig.is_ok()), status(valid)], expected)
        }
        ["verify", pk, msg, sig, expected @ ..] => {
            (vec![status(verify(pk, msg, sig) == Ok(true))], expected)
        }
        ["aggregate", sigs, expected @ ..] => (vec![output(aggregate(sigs))], expected),
        ["verify_agg", pks, msg, agg, expected @ ..] => {
            let ok = verify_aggregate(pks, msg, agg) == Ok(true);
            (vec![status(ok)], expected)
        }
        _ => panic!("malformed test vector"),
    };
    (actual, expected.iter().map(|s| s.to_string()).collect())
}

#[test]
fn matches_go() {
    let mut counts = BTreeMap::new();
    let mut mismatches = Vec::new();

    for (index, line) in VECTORS.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        *counts.entry(fields[0]).or_insert(0) += 1;

        let (actual, expected) = replay(&fields);
        if actual != expected {
            mismatches.push(format!(
                "line {} ({}): got {actual:?}, Go gives {expected:?}",
                index + 1,
                fields[0]
            ));
        }
    }

    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    assert_eq!(counts, BTreeMap::from(EXPECTED_COUNTS));
}
