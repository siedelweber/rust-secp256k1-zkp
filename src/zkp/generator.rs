use crate::ffi::{self, CPtr};
#[cfg(feature = "rand")]
use crate::rand::Rng;
use crate::{constants, Tag, XOnlyPublicKey};
use core::{fmt, str};

/// Represents a blinding factor/Tweak on secp256k1 curve
///
/// Contrary to a [`crate::SecretKey`], the value 0 is also a valid tweak.
/// Values outside secp curve order are invalid tweaks.
#[derive(Default, Copy, Clone, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub struct Tweak([u8; constants::SECRET_KEY_SIZE]);
secp256k1_zkp_sys::impl_array_newtype!(Tweak, u8, constants::SECRET_KEY_SIZE);

/// An owned blinding factor. Zero is valid, but values above the curve order are not.
#[derive(Clone)]
pub struct SecretTweak([u8; constants::SECRET_KEY_SIZE]);

/// Compares two byte arrays in constant time to help prevent side channel attacks.
pub(crate) fn compare_array_eq_const<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    let accum = a
        .iter()
        .zip(b.iter())
        .fold(0, |accum, (a, b)| accum | a ^ b);
    unsafe { core::ptr::read_volatile(&accum) == 0 }
}

impl SecretTweak {
    pub(crate) fn zero() -> Self {
        Self([0u8; constants::SECRET_KEY_SIZE])
    }

    /// Generates a random blinding factor.
    #[cfg(feature = "rand")]
    pub fn new<R: Rng + ?Sized>(rng: &mut R) -> Self {
        let mut bytes = [0u8; constants::SECRET_KEY_SIZE];
        loop {
            rng.fill_bytes(&mut bytes);
            let result = Self::from_secret_bytes(bytes);
            secp256k1_zkp_sys::non_secure_erase_impl(&mut bytes, [0u8; constants::SECRET_KEY_SIZE]);
            if let Ok(tweak) = result {
                return tweak;
            }
        }
    }

    /// Constructs an owned blinding factor from secret bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes exceed the curve order. Zero is valid.
    pub fn from_secret_bytes(mut bytes: [u8; 32]) -> Result<Self, TweakOutOfBoundsError> {
        let valid = unsafe {
            ffi::secp256k1_ec_seckey_verify(ffi::secp256k1_context_static, bytes.as_ptr()) != 0
        } || bytes.iter().all(|byte| *byte == 0);
        let result = if valid {
            Ok(Self(bytes))
        } else {
            Err(TweakOutOfBoundsError)
        };
        secp256k1_zkp_sys::non_secure_erase_impl(&mut bytes, [0u8; 32]);
        result
    }

    /// Explicitly exports the blinding factor as secret bytes.
    pub fn to_secret_bytes(&self) -> [u8; 32] {
        self.0
    }

    pub(crate) fn as_secret_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn non_secure_erase(&mut self) {
        secp256k1_zkp_sys::non_secure_erase_impl(&mut self.0, [0u8; 32]);
    }
}

impl Drop for SecretTweak {
    fn drop(&mut self) {
        self.non_secure_erase();
    }
}

impl fmt::Debug for SecretTweak {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("SecretTweak(<redacted>)")
    }
}

impl PartialEq for SecretTweak {
    /// This implementation is designed to be constant time to help prevent side channel attacks.
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        compare_array_eq_const(self.as_secret_bytes(), other.as_secret_bytes())
    }
}

impl Eq for SecretTweak {}

impl ffi::CPtr for SecretTweak {
    type Target = u8;

    fn as_c_ptr(&self) -> *const u8 {
        self.0.as_ptr()
    }

    fn as_mut_c_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr()
    }
}

impl str::FromStr for SecretTweak {
    type Err = TweakError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut bytes = hex::decode_to_array(s).map_err(TweakError::Hex)?;
        let result = Self::from_secret_bytes(bytes).map_err(TweakError::OutOfBounds);
        secp256k1_zkp_sys::non_secure_erase_impl(&mut bytes, [0u8; 32]);
        result
    }
}

/// Attempted to construct a tweak but the underlying byte array represented an out-of-range
/// value.
#[derive(PartialEq, Eq, Clone, Debug)]
#[non_exhaustive]
pub struct TweakOutOfBoundsError;

impl fmt::Display for TweakOutOfBoundsError {
    fn fmt(&self, f: &mut fmt::Formatter) -> Result<(), fmt::Error> {
        f.write_str("tweak exceeded the secp256k1 group order")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for TweakOutOfBoundsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        let TweakOutOfBoundsError {} = *self; // guard against changes in representation
        None
    }
}

/// An error with parsing a [`Tweak`].
#[derive(PartialEq, Eq, Clone, Debug)]
pub enum TweakError {
    /// Decoding a hex string failed.
    Hex(hex::DecodeFixedLengthBytesError),
    /// Bad generator
    OutOfBounds(TweakOutOfBoundsError),
}

impl fmt::Display for TweakError {
    fn fmt(&self, f: &mut fmt::Formatter) -> Result<(), fmt::Error> {
        match *self {
            Self::Hex(_) => f.write_str("failed to decode hex string"),
            Self::OutOfBounds(_) => f.write_str("tweak exceeded the group order"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for TweakError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match *self {
            Self::Hex(ref e) => Some(e),
            Self::OutOfBounds(ref e) => Some(e),
        }
    }
}

/// The zero Tweak
pub const ZERO_TWEAK: Tweak = Tweak([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
]);

impl fmt::Debug for Tweak {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Tweak(")?;
        for i in &self[..] {
            write!(f, "{:02x}", i)?;
        }
        write!(f, ")")
    }
}

impl fmt::LowerHex for Tweak {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        hex::fmt_hex_exact!(f, constants::SECRET_KEY_SIZE, self.0, hex::Case::Lower)
    }
}

impl fmt::UpperHex for Tweak {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        hex::fmt_hex_exact!(f, constants::SECRET_KEY_SIZE, self.0, hex::Case::Upper)
    }
}

impl fmt::Display for Tweak {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::LowerHex::fmt(self, f)
    }
}

impl str::FromStr for Tweak {
    type Err = TweakError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let arr = hex::decode_to_array(s).map_err(TweakError::Hex)?;
        Self::from_byte_array(arr).map_err(TweakError::OutOfBounds)
    }
}

impl Tweak {
    /// Generate a new random Tweak
    #[cfg(feature = "rand")]
    pub fn new<R: Rng + ?Sized>(rng: &mut R) -> Self {
        let mut ret = [0u8; constants::SECRET_KEY_SIZE];
        rng.fill_bytes(&mut ret);
        Tweak(ret)
    }

    /// Converts a [`Tweak`] to a byte array.
    #[inline]
    pub fn to_byte_array(&self) -> [u8; 32] {
        self.0
    }

    /// Converts a [`Tweak`] to a byte array.
    #[inline]
    pub fn as_byte_array(&self) -> &[u8; 32] {
        &self.0
    }

    /// Decodes a 32-byte array to a [`Tweak`].
    ///
    /// # Errors
    ///
    /// Errors if the tweak, when interpreted as a big-endian integer, is out of bounds for
    /// the secp256k1 group.
    #[inline]
    pub fn from_byte_array(data: [u8; 32]) -> Result<Self, TweakOutOfBoundsError> {
        unsafe {
            if ffi::secp256k1_ec_seckey_verify(
                ffi::secp256k1_context_static,
                data.as_ref().as_c_ptr(),
            ) == 0
            {
                if data.iter().all(|x| *x == 0) {
                    return Ok(Tweak(data));
                }
                return Err(TweakOutOfBoundsError);
            }
        }
        Ok(Tweak(data))
    }
}

/// An error related to [`Generator`].
#[derive(PartialEq, Eq, Clone, Debug)]
pub enum Error {
    /// Decoding a hex string failed.
    Hex(hex::DecodeFixedLengthBytesError),
    /// Bad generator
    InvalidGenerator,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> Result<(), fmt::Error> {
        match *self {
            Self::Hex(_) => f.write_str("failed to decode hex string"),
            Self::InvalidGenerator => f.write_str("invalid generator"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match *self {
            Self::Hex(ref e) => Some(e),
            Self::InvalidGenerator => None,
        }
    }
}

/// Represents a generator on the secp256k1 curve.
///
/// A generator is a public key internally but has a slightly different serialization with the first byte being tweaked.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[repr(transparent)]
pub struct Generator(ffi::PublicKey);

impl Generator {
    /// Number of bytes that a [`Generator`] serializes to.
    pub const SERIALIZED_SIZE: usize = 33;

    /// Returns the x-only public key of the fixed alternative generator H.
    ///
    /// H is the even-y lift of the SHA-256 digest of the 65-byte uncompressed
    /// encoding of secp256k1's standard generator G. Its x coordinate is
    /// `50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`.
    pub fn h_xonly() -> XOnlyPublicKey {
        let mut key = core::mem::MaybeUninit::<ffi::XOnlyPublicKey>::uninit();
        // SAFETY: the C function always initializes the output with the fixed H.
        // The transmute relies on secp256k1-sys storing an x-only key exactly as
        // secp256k1-zkp does: both vendored libraries save it through
        // `pubkey_save` as the 64-byte `ge_storage` of the point, the layout the
        // full-key conversions in `ffi_convert` already rely on. `transmute`
        // checks only that the two FFI types have the same size.
        unsafe {
            ffi::secp256k1_generator_h_xonly(key.as_mut_ptr());
            let key = core::mem::transmute::<ffi::XOnlyPublicKey, secp256k1::ffi::XOnlyPublicKey>(
                key.assume_init(),
            );
            XOnlyPublicKey::from(key)
        }
    }

    /// Converts a [`Generator`] to a byte array.
    pub fn to_byte_array(&self) -> [u8; Self::SERIALIZED_SIZE] {
        let mut output = [0u8; Self::SERIALIZED_SIZE];

        let ret = unsafe {
            ffi::secp256k1_generator_serialize(
                ffi::secp256k1_context_static,
                output.as_mut_ptr(),
                &self.0,
            )
        };
        assert_eq!(ret, 1);

        output
    }

    /// Decodes a 33-byte array to a [`Generator`].
    ///
    /// # Errors
    ///
    /// Errors if the provided array does not represent a generator. (It has an invalid prefix
    /// byte or it is off the curve.)
    pub fn from_byte_array(bytes: [u8; Self::SERIALIZED_SIZE]) -> Result<Self, Error> {
        let mut public_key = unsafe { ffi::PublicKey::new() };

        let ret = unsafe {
            ffi::secp256k1_generator_parse(
                ffi::secp256k1_context_static,
                &mut public_key,
                bytes.as_ptr(),
            )
        };

        if ret == 0 {
            return Err(Error::InvalidGenerator);
        }

        Ok(Generator(public_key))
    }

    /// Creates a new [`Generator`] by blinding a [`Tag`] using the given blinding factor.
    /// Use [`Generator::new_unblinded`] for creating a [`Generator`] with zero blinding factor
    pub fn new_blinded(tag: Tag, blinding_factor: &SecretTweak) -> Self {
        let mut generator = unsafe { ffi::PublicKey::new() };

        let ret = crate::context::with_raw_global_context(
            |ctx| unsafe {
                ffi::secp256k1_generator_generate_blinded(
                    ctx.as_ptr(),
                    &mut generator,
                    tag.as_inner().as_c_ptr(),
                    blinding_factor.as_c_ptr(),
                )
            },
            Some(blinding_factor.as_secret_bytes()),
        );
        assert_eq!(ret, 1);

        Generator(generator)
    }

    /// Creates a new unblinded [`Generator`] by from [`Tag`]
    /// Same as using a zero blinding factor with [`Generator::new_blinded`]
    pub fn new_unblinded(tag: Tag) -> Self {
        Generator::new_blinded(tag, &SecretTweak::zero())
    }

    /// Extracts the internal representation of this generator.
    ///
    /// This is `pub(crate)` because generators have a different serialization from regular public keys.
    /// As such, certain invariants need to be upheld which is easier if we don't allow users to access the internal representation of generators.
    pub(crate) fn as_inner(&self) -> &ffi::PublicKey {
        &self.0
    }
}

impl fmt::LowerHex for Generator {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let ser = self.to_byte_array();
        hex::fmt_hex_exact!(f, 33, ser, hex::Case::Lower)
    }
}

impl fmt::Display for Generator {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::LowerHex::fmt(self, f)
    }
}

impl str::FromStr for Generator {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let arr = hex::decode_to_array(s).map_err(Error::Hex)?;
        Self::from_byte_array(arr)
    }
}

#[cfg(feature = "serde")]
impl ::serde::Serialize for Generator {
    fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.collect_str(self)
        } else {
            s.serialize_bytes(&self.to_byte_array())
        }
    }
}

#[cfg(feature = "serde")]
impl<'de> ::serde::Deserialize<'de> for Generator {
    fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use crate::serde_util;

        if d.is_human_readable() {
            d.deserialize_str(serde_util::FromStrVisitor::new("an ASCII hex string"))
        } else {
            d.deserialize_bytes(serde_util::ArrayVisitor::new(
                "a length-33 bytestring",
                Generator::from_byte_array,
            ))
        }
    }
}

#[cfg(feature = "serde")]
impl ::serde::Serialize for Tweak {
    fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.collect_str(self)
        } else {
            s.serialize_bytes(self.as_ref())
        }
    }
}

#[cfg(feature = "serde")]
impl<'de> ::serde::Deserialize<'de> for Tweak {
    fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use crate::serde_util;

        if d.is_human_readable() {
            d.deserialize_str(serde_util::FromStrVisitor::new("an ASCII hex string"))
        } else {
            d.deserialize_bytes(serde_util::ArrayVisitor::new(
                "a length-32 bytestring",
                Tweak::from_byte_array,
            ))
        }
    }
}

#[cfg(feature = "serde")]
impl ::serde::Serialize for SecretTweak {
    fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use ::serde::ser::SerializeTuple;

        if s.is_human_readable() {
            crate::serde_util::serialize_hex_32(self.as_secret_bytes(), s)
        } else {
            let mut tuple = s.serialize_tuple(32)?;
            for byte in self.as_secret_bytes() {
                tuple.serialize_element(byte)?;
            }
            tuple.end()
        }
    }
}

#[cfg(feature = "serde")]
impl<'de> ::serde::Deserialize<'de> for SecretTweak {
    fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            d.deserialize_str(crate::serde_util::FromStrVisitor::new(
                "a hex string representing a 32-byte secret tweak",
            ))
        } else {
            d.deserialize_tuple(
                32,
                crate::serde_util::Tuple32Visitor::new(
                    "a 32-byte secret tweak",
                    SecretTweak::from_secret_bytes,
                ),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::ffi::CPtr as _;

    #[allow(drop_bounds)]
    fn requires_drop<T: Drop>() {
        // A type with Drop cannot implement Copy (E0184).
    }

    #[test]
    fn secret_tweak_owns_and_erases_its_bytes() {
        requires_drop::<SecretTweak>();

        let mut tweak = SecretTweak::from_secret_bytes([7u8; 32]).unwrap();
        tweak.non_secure_erase();
        assert_eq!(tweak.to_secret_bytes(), [0u8; 32]);
    }

    #[test]
    fn secret_tweak_boundaries_and_diagnostics() {
        let zero = SecretTweak::from_secret_bytes([0u8; 32]).unwrap();
        let one = SecretTweak::from_secret_bytes([1u8; 32]).unwrap();
        assert_eq!(zero.to_secret_bytes(), [0u8; 32]);
        assert!(SecretTweak::from_secret_bytes([0xffu8; 32]).is_err());
        assert_eq!(format!("{:?}", zero), format!("{:?}", one));
        assert_eq!(format!("{:?}", zero), "SecretTweak(<redacted>)");
        assert_eq!(zero, zero.clone());
        assert_ne!(zero, one);

        let parsed: SecretTweak =
            "0101010101010101010101010101010101010101010101010101010101010101"
                .parse()
                .unwrap();
        assert_eq!(parsed.to_secret_bytes(), [1u8; 32]);
        assert!(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                .parse::<SecretTweak>()
                .is_err()
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn secret_tweak_serde_explicit_exports() {
        use serde_test::{assert_ser_tokens, Configure, Token};

        let tweak = SecretTweak::from_secret_bytes([1u8; 32]).unwrap();
        assert_ser_tokens(
            &tweak.clone().readable(),
            &[Token::Str(
                "0101010101010101010101010101010101010101010101010101010101010101",
            )],
        );

        let mut tokens = Vec::with_capacity(34);
        tokens.push(Token::Tuple { len: 32 });
        tokens.extend((0..32).map(|_| Token::U8(1)));
        tokens.push(Token::TupleEnd);
        assert_ser_tokens(&tweak.compact(), &tokens);
    }

    #[test]
    #[cfg(not(secp256k1_fuzz))]
    fn fixed_h_xonly_matches_generator_table() {
        const X: [u8; 32] = [
            0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9,
            0x7a, 0x5e, 0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a,
            0xce, 0x80, 0x3a, 0xc0,
        ];
        const Y: [u8; 32] = [
            0x31, 0xd3, 0xc6, 0x86, 0x39, 0x73, 0x92, 0x6e, 0x04, 0x9e, 0x63, 0x7c, 0xb1, 0xb5,
            0xf4, 0x0a, 0x36, 0xda, 0xc2, 0x8a, 0xf1, 0x76, 0x69, 0x68, 0xc3, 0x0c, 0x23, 0x13,
            0xf3, 0xa3, 0x89, 0x04,
        ];

        let h = Generator::h_xonly();
        assert_eq!(h.to_byte_array(), X);
        assert_eq!(h, XOnlyPublicKey::from_byte_array(X).unwrap());

        // Inspect the full point stored in the returned key with secp256k1's FFI.
        // SAFETY: the returned x-only key is a valid point stored in the same
        // 64-byte layout as a full key in secp256k1's C library.
        let mut full = [0u8; 65];
        let mut len = full.len();
        let serialized = unsafe {
            secp256k1::ffi::secp256k1_ec_pubkey_serialize(
                secp256k1::ffi::secp256k1_context_static,
                full.as_mut_ptr(),
                &mut len,
                h.as_c_ptr() as *const secp256k1::ffi::PublicKey,
                secp256k1::ffi::SECP256K1_SER_UNCOMPRESSED,
            )
        };
        assert_eq!(serialized, 1);
        assert_eq!(len, 65);
        assert_eq!(full[0], 4);
        assert_eq!(&full[1..33], &X);
        assert_eq!(&full[33..], &Y);
        assert_eq!(full[64] & 1, 0);
    }
}
