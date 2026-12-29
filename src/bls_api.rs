//! Declarations of the herumi bls/mcl C functions used by this crate.
//!
//! The types follow `include/bls/bls.h` and `include/mcl/bn.h` of
//! bls-go-binary exactly: C `int` is `c_int`, `char *` is `c_char`, and
//! `mclSize` is `size_t`, i.e. `usize`.

use std::ffi::{c_char, c_int};

use crate::g1::G1;
use crate::g2::G2;
use crate::gt::GT;
use crate::secret_key::SecretKey;

/// Converts a byte size returned by the C library as `int` to `usize`.
pub fn byte_size(size: c_int) -> usize {
    usize::try_from(size).expect("the C library returned a negative byte size")
}

unsafe extern "C" {
    pub unsafe fn blsInit(curve: c_int, compiledTimeVar: c_int) -> c_int;

    pub unsafe fn mclBnFr_isZero(secret_key: *const SecretKey) -> c_int;
    pub unsafe fn mclBnFr_isValid(secret_key: *const SecretKey) -> c_int;
    pub unsafe fn mclBn_getFrByteSize() -> c_int;
    pub unsafe fn mclBn_getFpByteSize() -> c_int;
    pub unsafe fn mclBnG2_setStr(
        x: *mut G2,
        buf: *const c_char,
        buf_size: usize,
        io_mode: c_int,
    ) -> c_int;
    pub unsafe fn mclBnG2_deserialize(x: *mut G2, buf: *const u8, buf_size: usize) -> usize;
    pub unsafe fn mclBnG2_isZero(x: *const G2) -> c_int;
    pub unsafe fn mclBnG2_isValid(x: *const G2) -> c_int;

    pub unsafe fn mclBnG1_isZero(x: *const G1) -> c_int;
    pub unsafe fn mclBnG1_isValid(x: *const G1) -> c_int;

    pub unsafe fn blsSecretKeySetByCSPRNG(x: *mut SecretKey) -> c_int;
    pub unsafe fn blsSecretKeySetHexStr(
        x: *mut SecretKey,
        buf: *const c_char,
        buf_size: usize,
    ) -> c_int;
    pub unsafe fn blsGetPublicKey(y: *mut G2, x: *const SecretKey);
    pub unsafe fn blsSignatureVerifyOrder(do_verify: c_int);
    pub unsafe fn blsSignatureIsValidOrder(sig: *const G1) -> c_int;
    pub unsafe fn blsPublicKeyVerifyOrder(do_verify: c_int);
    pub unsafe fn blsPublicKeyIsValidOrder(public_key: *const G2) -> c_int;

    pub unsafe fn blsSign(
        sig: *mut G1,
        secret_key: *const SecretKey,
        msg: *const u8,
        msg_len: usize,
    );
    pub unsafe fn blsVerify(
        sig: *const G1,
        public_key: *const G2,
        msg: *const u8,
        msg_len: usize,
    ) -> c_int;
    pub unsafe fn blsFastAggregateVerify(
        sig: *const G1,
        public_key: *const G2,
        public_keys_len: usize,
        msg: *const u8,
        msg_len: usize,
    ) -> c_int;

    pub unsafe fn blsAggregateSignature(
        aggregate_sig: *mut G1,
        signature: *const G1,
        signatures_len: usize,
    );

    pub unsafe fn blsSecretKeyIsEqual(lhs: *const SecretKey, rhs: *const SecretKey) -> c_int;
    pub unsafe fn blsPublicKeyIsEqual(lhs: *const G2, rhs: *const G2) -> c_int;
    pub unsafe fn blsSignatureIsEqual(lhs: *const G1, rhs: *const G1) -> c_int;

    pub unsafe fn blsSecretKeySerialize(
        buf: *mut u8,
        max_buf_len: usize,
        x: *const SecretKey,
    ) -> usize;
    pub unsafe fn blsPublicKeySerialize(buf: *mut u8, max_buf_len: usize, x: *const G2) -> usize;
    pub unsafe fn blsSignatureSerialize(buf: *mut u8, max_buf_len: usize, x: *const G1) -> usize;

    pub unsafe fn blsSecretKeyDeserialize(
        x: *mut SecretKey,
        buf: *const u8,
        buf_len: usize,
    ) -> usize;
    pub unsafe fn blsPublicKeyDeserialize(x: *mut G2, buf: *const u8, buf_len: usize) -> usize;
    pub unsafe fn blsSignatureDeserialize(x: *mut G1, buf: *const u8, buf_len: usize) -> usize;

    pub unsafe fn blsPublicKeyAdd(public_key_1: *mut G2, public_key_2: *const G2);
    pub unsafe fn blsSignatureAdd(signature_1: *mut G1, signature_2: *const G1);

    pub unsafe fn mclBnGT_isEqual(lhs: *const GT, rhs: *const GT) -> c_int;
}
