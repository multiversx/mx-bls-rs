use crate::constants::MCLBN_FP_UNIT_SIZE;
use crate::init::{INIT, init_library};
use std::ffi::c_int;

use crate::{BlsError, bls_api::*};

/// public key type
///
/// The coordinates are private: they are in the C library's internal
/// representation, and setting them directly would bypass validation. Use
/// `serialize` and `from_serialized` to convert to and from bytes.
#[derive(Default, Debug, Clone, Copy, Eq)]
#[repr(C)]
pub struct G2 {
    x: [[u64; MCLBN_FP_UNIT_SIZE]; 2],
    y: [[u64; MCLBN_FP_UNIT_SIZE]; 2],
    z: [[u64; MCLBN_FP_UNIT_SIZE]; 2],
}

impl PartialEq for G2 {
    /// return true if `self` is equal to `rhs`
    fn eq(&self, rhs: &Self) -> bool {
        INIT.call_once(init_library);
        unsafe { blsPublicKeyIsEqual(self, rhs) == 1 }
    }
}

impl G2 {
    /// Returns true if `self` is usable as a public key: not the identity,
    /// in the prime-order subgroup, and on the curve.
    ///
    /// Same as `IsPubKeyPointValid` in mx-chain-crypto-go.
    pub fn is_valid_point(&self) -> bool {
        !self.is_zero() && self.is_valid_order() && self.is_valid()
    }

    /// Adds the given `public_key` to `self`.
    ///
    /// This function performs an addition operation on the `G2` element represented by `self`
    /// and the provided `public_key`.
    ///
    /// # Arguments
    /// * `public_key` - A `G2` element to be added to `self`.
    pub fn add_assign(&mut self, public_key: G2) {
        INIT.call_once(init_library);
        unsafe {
            blsPublicKeyAdd(self, &public_key);
        }
    }

    /// Checks if the `G2` element has a valid order.
    ///
    /// This function verifies whether the `G2` element represented by `self`
    /// is of a valid order as per the cryptographic library's requirements.
    ///
    /// # Returns
    /// * `true` if the `G2` element has a valid order.
    /// * `false` otherwise.
    pub fn is_valid_order(&self) -> bool {
        INIT.call_once(init_library);
        unsafe { blsPublicKeyIsValidOrder(self) == 1 }
    }

    /// Sets the `G2` element from a string representation.
    ///
    /// # Arguments
    /// * `s` - A string slice containing the `G2` element in base 10.
    ///
    /// # Errors
    /// Returns `BlsError::InvalidData` if `s` is not a valid point. `self` is
    /// left unchanged in that case.
    pub fn set_str(&mut self, s: &str) -> Result<(), BlsError> {
        INIT.call_once(init_library);
        // Parse into a temporary: on failure the C library may leave its
        // output partially written.
        let mut parsed = G2::default();
        if unsafe { mclBnG2_setStr(&mut parsed, s.as_ptr().cast(), s.len(), 10) } != 0 {
            return Err(BlsError::InvalidData);
        }

        *self = parsed;
        Ok(())
    }

    /// Deserializes a `G2` element from a byte slice.
    ///
    /// # Arguments
    /// * `buf` - A byte slice containing the serialized `G2` element.
    ///
    /// # Returns
    /// `true` if deserialization is successful and the buffer length matches, otherwise `false`.
    /// `self` is left unchanged in that case.
    pub fn deserialize_g2(&mut self, buf: &[u8]) -> bool {
        INIT.call_once(init_library);
        // Parse into a temporary: on failure the C library may leave its
        // output partially written.
        let mut parsed = G2::default();
        let n = unsafe { mclBnG2_deserialize(&mut parsed, buf.as_ptr(), buf.len()) };
        if n == 0 || n != buf.len() {
            return false;
        }

        *self = parsed;
        true
    }

    /// Checks if the `G2` element is the point at infinity (zero element).
    ///
    /// This function determines whether the `G2` element represented by `self`
    /// is the zero element, which is the identity element in the group.
    ///
    /// # Returns
    /// `true` if the `G2` element is the zero element, otherwise `false`.
    pub fn is_zero(&self) -> bool {
        INIT.call_once(init_library);
        unsafe { mclBnG2_isZero(self) == 1 }
    }

    /// Checks if the `G2` element is valid.
    ///
    /// This function determines whether the `G2` element represented by `self`
    /// is valid according to the cryptographic library's requirements.
    ///
    /// # Returns
    /// `true` if the `G2` element is valid, otherwise `false`.
    pub fn is_valid(&self) -> bool {
        INIT.call_once(init_library);
        unsafe { mclBnG2_isValid(self) == 1 }
    }

    /// Enables or disables the subgroup (order) check that public key
    /// deserialization performs. Enabled by default.
    ///
    /// The setting is process-wide: it changes how every `G2` is deserialized,
    /// in every thread, including by other crates using this one. With the
    /// check disabled, `deserialize`, `deserialize_g2` and `from_serialized`
    /// accept points outside the prime-order subgroup; check them with
    /// `is_valid_order`.
    ///
    /// # Safety
    /// The setting is a global variable in the C library, written without
    /// synchronisation. The caller must ensure no other thread is calling
    /// into this crate while it runs.
    pub unsafe fn verify_public_key_order(verify: bool) {
        INIT.call_once(init_library);
        unsafe { blsPublicKeyVerifyOrder(c_int::from(verify)) }
    }

    /// return serialized byte array
    pub fn serialize(&self) -> Result<Vec<u8>, BlsError> {
        INIT.call_once(init_library);

        let size = byte_size(unsafe { mclBn_getFpByteSize() }) * 2;
        let mut buf = vec![0u8; size];

        let n = unsafe { blsPublicKeySerialize(buf.as_mut_ptr(), size, self) };
        if n == 0 {
            return Err(BlsError::SerializeError);
        }

        buf.truncate(n);

        Ok(buf)
    }

    /// return true if `buf` is deserialized successfully; otherwise `self` is
    /// left unchanged
    /// * `buf` - serialized data by `serialize`
    pub fn deserialize(&mut self, buf: &[u8]) -> bool {
        INIT.call_once(init_library);
        // Parse into a temporary: on failure the C library may leave its
        // output partially written.
        let mut parsed = G2::default();
        let n = unsafe { blsPublicKeyDeserialize(&mut parsed, buf.as_ptr(), buf.len()) };
        if n == 0 || n != buf.len() {
            return false;
        }

        *self = parsed;
        true
    }

    /// return deserialized `buf`
    pub fn from_serialized(buf: &[u8]) -> Result<Self, BlsError> {
        let mut v = Self::default();
        if v.deserialize(buf) {
            return Ok(v);
        }

        Err(crate::BlsError::InvalidData)
    }
}
