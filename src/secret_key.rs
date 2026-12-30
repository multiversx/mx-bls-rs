use std::fmt;
use std::mem;
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{Ordering, compiler_fence};

use crate::BlsError;
use crate::bls_api::*;
use crate::constants::MCLBN_FR_UNIT_SIZE;
use crate::g1::G1;
use crate::g2::G2;
use crate::init::{INIT, init_library};

/// Held while the C library generates random numbers.
///
/// The C library creates its random generator on first use, without
/// synchronisation. Two threads doing so at once register its destructor
/// twice, which aborts the process at exit with a double free.
static CSPRNG_LOCK: Mutex<()> = Mutex::new(());

/// secret key type
///
/// The key is overwritten with zeros when dropped. It is not `Copy`, so
/// duplicating it takes an explicit `clone`, and `Debug` does not print it.
///
/// Zeroing covers only the value being dropped: moving a key may leave a stale
/// copy of its bytes in memory, and the buffer returned by
/// [`SecretKey::serialize`] is the caller's to erase.
#[derive(Default, Clone, Eq)]
#[repr(C)]
pub struct SecretKey {
    d: [u64; MCLBN_FR_UNIT_SIZE],
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        // A volatile write is not removed by the optimiser, unlike a plain
        // write to a value that is never read again.
        unsafe { ptr::write_volatile(&mut self.d, [0; MCLBN_FR_UNIT_SIZE]) };
        compiler_fence(Ordering::SeqCst);
    }
}

impl fmt::Debug for SecretKey {
    /// Never prints the key itself.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

impl PartialEq for SecretKey {
    /// return true if `self` is equal to `rhs`
    fn eq(&self, rhs: &Self) -> bool {
        INIT.call_once(init_library);
        unsafe { blsSecretKeyIsEqual(self, rhs) == 1 }
    }
}

impl SecretKey {
    /// init secret key by CSPRNG
    pub fn set_by_csprng(&mut self) {
        INIT.call_once(init_library);
        let result = {
            // The lock guards no data, so a poisoned one is still usable.
            let _guard = CSPRNG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            unsafe { blsSecretKeySetByCSPRNG(self) }
        };
        if result != 0 {
            panic!("CSPRNG failed: no system random source available")
        }
        if unsafe { mclBnFr_isZero(self) } == 1 {
            panic!("zero secretkey")
        }
    }

    /// set hexadecimal string `s` to `self`; return false and leave `self`
    /// unchanged if `s` is not a valid key
    pub fn set_hex_str(&mut self, s: &str) -> bool {
        INIT.call_once(init_library);
        // Same approach as `deserialize`: parse into a temporary, then swap.
        let mut parsed = SecretKey::default();
        if unsafe { blsSecretKeySetHexStr(&mut parsed, s.as_ptr().cast(), s.len()) } != 0 {
            return false;
        }

        mem::swap(self, &mut parsed);
        true
    }

    /// return the secret key set by hexadecimal string `s`
    pub fn from_hex_str(s: &str) -> Result<SecretKey, BlsError> {
        let mut v = SecretKey::default();
        if v.set_hex_str(s) {
            return Ok(v);
        }
        Err(BlsError::InvalidData)
    }

    /// return the public key corresponding to `self`
    pub fn get_public_key(&self) -> G2 {
        INIT.call_once(init_library);
        let mut v = G2::default();
        unsafe {
            blsGetPublicKey(&mut v, self);
        }
        v
    }

    /// Signs `msg`, with the same checks as `BlsSingleSigner.Sign` in
    /// mx-chain-crypto-go.
    ///
    /// Returns `BlsError::InvalidData` if `msg` is empty or the key is zero
    /// or not a valid scalar.
    pub fn sign_checked(&self, msg: &[u8]) -> Result<G1, BlsError> {
        if msg.is_empty() || self.is_zero() || !self.is_valid() {
            return Err(BlsError::InvalidData);
        }

        Ok(self.sign(msg))
    }

    /// return the signature of `msg`
    /// * `msg` - message
    ///
    /// No input checks: a zero key returns the identity signature. Prefer
    /// [`SecretKey::sign_checked`], which matches the node.
    pub fn sign(&self, msg: &[u8]) -> G1 {
        INIT.call_once(init_library);
        let mut v = G1::default();
        unsafe { blsSign(&mut v, self, msg.as_ptr(), msg.len()) }
        v
    }

    /// return true if `buf` is deserialized successfully; otherwise `self` is
    /// left unchanged
    /// * `buf` - serialized data by `serialize`
    pub fn deserialize(&mut self, buf: &[u8]) -> bool {
        INIT.call_once(init_library);

        // Parse into a temporary: on failure the C library may leave its
        // output partially written.
        let mut parsed = SecretKey::default();
        let n = unsafe { blsSecretKeyDeserialize(&mut parsed, buf.as_ptr(), buf.len()) };
        if n == 0 || n != buf.len() {
            return false;
        }

        // Swap rather than move, so that no copy of the new key stays behind:
        // `parsed` now holds the old key, which is zeroed on drop.
        mem::swap(self, &mut parsed);
        true
    }

    /// return deserialized `buf`
    pub fn from_serialized(buf: &[u8]) -> Result<Self, crate::BlsError> {
        let mut v = Self::default();
        if v.deserialize(buf) {
            return Ok(v);
        }

        Err(crate::BlsError::InvalidData)
    }

    /// return serialized byte array
    pub fn serialize(&self) -> Result<Vec<u8>, BlsError> {
        INIT.call_once(init_library);

        let size = byte_size(unsafe { mclBn_getFrByteSize() });
        let mut buf = vec![0u8; size];

        let n = unsafe { blsSecretKeySerialize(buf.as_mut_ptr(), size, self) };
        if n == 0 {
            return Err(BlsError::SerializeError);
        }

        buf.truncate(n);

        Ok(buf)
    }

    pub fn is_zero(&self) -> bool {
        INIT.call_once(init_library);
        unsafe { mclBnFr_isZero(self) == 1 }
    }

    pub fn is_valid(&self) -> bool {
        INIT.call_once(init_library);
        unsafe { mclBnFr_isValid(self) == 1 }
    }
}
