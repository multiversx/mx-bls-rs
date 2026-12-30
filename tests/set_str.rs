use multiversx_bls::{BlsError, G2, SecretKey};

/// The standard BLS12-381 G2 generator in base 10 (initial `g2str` in
/// mx-chain-crypto-go). Not the generator herumi uses for public keys, so it is
/// not the public key of secret key 1.
const G2_GENERATOR: &str = "1 352701069587466618187139116011060144890029952792775240219908644239793785735715026873347600343865175952761926303160 3059144344244213709971259814753781636986470325476647558659373206291635324768958432433509563104347017837885763365758 1985150602287291935568054521177171638300868978215655730859378665066344726373823718423869104263333984641494340347905 927553665492332455747201965776037880757740193453592970025027978793976877002675564980949289727957565575433344219582";

#[test]
fn set_str_parses_generator() {
    let mut g = G2::default();
    assert_eq!(g.set_str(G2_GENERATOR), Ok(()));
    assert!(g.is_valid_point());

    let bytes = g.serialize().unwrap();
    assert_eq!(G2::from_serialized(&bytes), Ok(g));
}

#[test]
fn set_str_rejects_invalid_and_leaves_value_unchanged() {
    let original = SecretKey::from_hex_str("2").unwrap().get_public_key();

    let not_on_curve = G2_GENERATOR.replacen("1 3527", "1 3528", 1);
    for bad in ["", "not a point", "1 2 3 4 5", not_on_curve.as_str()] {
        let mut g = original;
        assert_eq!(g.set_str(bad), Err(BlsError::InvalidData), "input {bad:?}");
        assert_eq!(g, original, "input {bad:?} changed the value");
        assert!(g.is_valid_point());
    }
}
