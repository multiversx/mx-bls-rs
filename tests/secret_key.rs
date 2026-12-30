//! Secret-key hygiene (AUDIT.md, finding 8).

use std::mem::{MaybeUninit, size_of};

use multiversx_bls::SecretKey;

const LIMBS: usize = size_of::<SecretKey>() / size_of::<u64>();

#[test]
fn debug_does_not_print_the_key() {
    let a = SecretKey::from_hex_str("1234").unwrap();
    let b = SecretKey::from_hex_str("5678").unwrap();

    assert_eq!(format!("{a:?}"), "SecretKey(<redacted>)");
    assert_eq!(format!("{a:#?}"), format!("{b:#?}"));
}

#[test]
fn drop_zeroes_the_key() {
    let mut slot = MaybeUninit::new(SecretKey::from_hex_str("1234").unwrap());
    let limbs = slot.as_ptr().cast::<[u64; LIMBS]>();

    // The storage belongs to `slot`, so it stays readable after the key in it
    // is dropped.
    unsafe {
        assert_ne!(limbs.read_volatile(), [0; LIMBS]);
        slot.assume_init_drop();
        assert_eq!(limbs.read_volatile(), [0; LIMBS]);
    }
}

#[test]
fn clone_survives_drop_of_the_original() {
    let original = SecretKey::from_hex_str("1234").unwrap();
    let copy = original.clone();
    drop(original);

    assert_eq!(copy, SecretKey::from_hex_str("1234").unwrap());
}
