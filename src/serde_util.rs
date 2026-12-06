// SPDX-License-Identifier: CC0-1.0

use core::fmt;
use core::marker::PhantomData;
use core::str::{self, FromStr};

use hex::buf_encoder::BufEncoder;
use serde::de;

/// Serializes a secret byte array as lowercase hex and erases the encoder afterward.
pub fn serialize_hex_32<S: serde::Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
    let mut buf = BufEncoder::<64>::new(hex::Case::Lower);
    buf.put_bytes(bytes);
    let result = s.serialize_str(buf.as_str());
    // An empty encoder has uninitialized storage, so erase with a filled one.
    let mut cleared = BufEncoder::<64>::new(hex::Case::Lower);
    cleared.put_bytes([0u8; 32]);
    secp256k1_zkp_sys::non_secure_erase_impl(&mut buf, cleared);
    result
}

/// A serde visitor that works for `T`s implementing `FromStr`.
pub struct FromStrVisitor<T> {
    expectation: &'static str,
    _pd: PhantomData<T>,
}

impl<T> FromStrVisitor<T> {
    pub fn new(expectation: &'static str) -> Self {
        FromStrVisitor {
            expectation,
            _pd: PhantomData,
        }
    }
}

impl<T> de::Visitor<'_> for FromStrVisitor<T>
where
    T: FromStr,
    <T as FromStr>::Err: fmt::Display,
{
    type Value = T;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str(self.expectation)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        FromStr::from_str(v).map_err(E::custom)
    }
}

pub struct ArrayVisitor<const N: usize, F> {
    expectation: &'static str,
    parse_fn: F,
}

/// Deserializes an exact 32-byte tuple and erases its local array on every exit.
pub struct Tuple32Visitor<F> {
    expectation: &'static str,
    parse_fn: F,
}

impl<F, T, Err> Tuple32Visitor<F>
where
    F: FnOnce([u8; 32]) -> Result<T, Err>,
    Err: fmt::Display,
{
    pub fn new(expectation: &'static str, parse_fn: F) -> Self {
        Self {
            expectation,
            parse_fn,
        }
    }
}

impl<'de, F, T, Err> de::Visitor<'de> for Tuple32Visitor<F>
where
    F: FnOnce([u8; 32]) -> Result<T, Err>,
    Err: fmt::Display,
{
    type Value = T;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str(self.expectation)
    }

    fn visit_seq<V>(self, mut seq: V) -> Result<Self::Value, V::Error>
    where
        V: de::SeqAccess<'de>,
    {
        let mut bytes = [0u8; 32];
        let result = (|| {
            for (i, byte) in bytes.iter_mut().enumerate() {
                if let Some(value) = seq.next_element()? {
                    *byte = value;
                } else {
                    return Err(de::Error::invalid_length(i, &self));
                }
            }
            if seq.next_element::<de::IgnoredAny>()?.is_some() {
                return Err(de::Error::invalid_length(33, &self));
            }
            (self.parse_fn)(bytes).map_err(de::Error::custom)
        })();
        secp256k1_zkp_sys::non_secure_erase_impl(&mut bytes, [0u8; 32]);
        result
    }
}

impl<const N: usize, F, T, Err> ArrayVisitor<N, F>
where
    F: FnOnce([u8; N]) -> Result<T, Err>,
    Err: fmt::Display,
{
    pub fn new(expectation: &'static str, parse_fn: F) -> Self {
        ArrayVisitor {
            expectation,
            parse_fn,
        }
    }
}

impl<const N: usize, F, T, Err> de::Visitor<'_> for ArrayVisitor<N, F>
where
    F: FnOnce([u8; N]) -> Result<T, Err>,
    Err: fmt::Display,
{
    type Value = T;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str(self.expectation)
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        let arr = <[u8; N]>::try_from(v).map_err(|_| E::invalid_length(N, &self))?;
        (self.parse_fn)(arr).map_err(E::custom)
    }
}

pub struct BytesVisitor<F> {
    expectation: &'static str,
    parse_fn: F,
}

impl<F, T, Err> BytesVisitor<F>
where
    F: FnOnce(&[u8]) -> Result<T, Err>,
    Err: fmt::Display,
{
    pub fn new(expectation: &'static str, parse_fn: F) -> Self {
        BytesVisitor {
            expectation,
            parse_fn,
        }
    }
}

impl<F, T, Err> de::Visitor<'_> for BytesVisitor<F>
where
    F: FnOnce(&[u8]) -> Result<T, Err>,
    Err: fmt::Display,
{
    type Value = T;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str(self.expectation)
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        (self.parse_fn)(v).map_err(E::custom)
    }
}
