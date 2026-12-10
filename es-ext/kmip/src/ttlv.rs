// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * Copyright (C) 2026, Markus Theil <theil.markus@gmail.com>
 *
 * License: see LICENSE file in root directory
 */

//! TTLV, the encoding of KMIP: a 3 byte tag, a 1 byte type, a 4 byte length
//! and the value, padded to a multiple of 8 bytes. Only what RNG Retrieve and
//! its answer take; a type not known here is skipped by its length.

use std::fmt;
use zeroize::Zeroizing;

/// Bytes of tag, type and length
pub const HEADER_LEN: usize = 8;

/// Nesting taken from a server: a response to RNG Retrieve has three levels
const MAX_DEPTH: usize = 8;

const TYPE_STRUCTURE: u8 = 0x01;
const TYPE_INTEGER: u8 = 0x02;
const TYPE_LONG_INTEGER: u8 = 0x03;
const TYPE_ENUMERATION: u8 = 0x05;
const TYPE_TEXT_STRING: u8 = 0x07;
const TYPE_BYTE_STRING: u8 = 0x08;
const TYPE_DATE_TIME: u8 = 0x09;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The input ends within an item
    Truncated,
    /// A length that does not fit its type, or padding that is missing
    Malformed,
    /// More levels than `MAX_DEPTH`
    TooDeep,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Truncated => "truncated TTLV item",
            Error::Malformed => "malformed TTLV item",
            Error::TooDeep => "TTLV nested too deep",
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Value {
    Structure(Vec<Item>),
    Integer(i32),
    LongInteger(i64),
    Enumeration(u32),
    TextString(String),
    /// Wiped when dropped: the random bytes of a response are one
    ByteString(Zeroizing<Vec<u8>>),
    DateTime(i64),
    /// A type this client has no use for
    Other(u8),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Item {
    pub tag: u32,
    pub value: Value,
}

impl Item {
    #[must_use]
    pub fn new(tag: u32, value: Value) -> Self {
        Item { tag, value }
    }

    /// The first member with @tag of a structure
    #[must_use]
    pub fn member(&self, tag: u32) -> Option<&Item> {
        match &self.value {
            Value::Structure(items) => items.iter().find(|i| i.tag == tag),
            _ => None,
        }
    }

    /// Append the encoding to @out
    ///
    /// # Errors
    ///
    /// `Error::Malformed` for a value longer than a length field holds.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        // Wiped when dropped, as a copy of every value it encodes
        let (ty, body): (u8, Zeroizing<Vec<u8>>) = match &self.value {
            Value::Structure(items) => {
                let mut body = Zeroizing::new(Vec::new());
                for item in items {
                    item.encode(&mut body)?;
                }
                (TYPE_STRUCTURE, body)
            }
            Value::Integer(v) => (TYPE_INTEGER, v.to_be_bytes().to_vec().into()),
            Value::LongInteger(v) => (TYPE_LONG_INTEGER, v.to_be_bytes().to_vec().into()),
            Value::Enumeration(v) => (TYPE_ENUMERATION, v.to_be_bytes().to_vec().into()),
            Value::TextString(v) => (TYPE_TEXT_STRING, v.as_bytes().to_vec().into()),
            Value::ByteString(v) => (TYPE_BYTE_STRING, v.clone()),
            Value::DateTime(v) => (TYPE_DATE_TIME, v.to_be_bytes().to_vec().into()),
            // Never built by this client
            Value::Other(ty) => (*ty, Zeroizing::new(Vec::new())),
        };
        let len = u32::try_from(body.len()).map_err(|_| Error::Malformed)?;
        let [_, tag @ ..] = self.tag.to_be_bytes();

        out.extend_from_slice(&tag);
        out.push(ty);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&body);
        out.extend(std::iter::repeat_n(0, padding(body.len())));
        Ok(())
    }

    /// Decode the one item @buf holds, all of it
    ///
    /// # Errors
    ///
    /// The input is no single, complete item.
    pub fn decode(buf: &[u8]) -> Result<Item, Error> {
        let (item, rest) = decode_at(buf, 0)?;
        if !rest.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(item)
    }
}

/// Bytes that pad a value of @len bytes to a multiple of 8
fn padding(len: usize) -> usize {
    len.wrapping_neg() & 7
}

/// The length of the value an item header announces, without its padding
#[must_use]
pub fn value_len(header: &[u8; HEADER_LEN]) -> usize {
    let [_, _, _, _, len @ ..] = *header;
    // Malformed where a usize does not hold it: no such buffer exists
    usize::try_from(u32::from_be_bytes(len)).unwrap_or(usize::MAX)
}

/// Decode the item at the start of @buf: it, and what follows it
fn decode_at(buf: &[u8], depth: usize) -> Result<(Item, &[u8]), Error> {
    if depth > MAX_DEPTH {
        return Err(Error::TooDeep);
    }
    let (header, rest) = buf
        .split_first_chunk::<HEADER_LEN>()
        .ok_or(Error::Truncated)?;
    let [t0, t1, t2, ty, ..] = *header;
    let tag = u32::from_be_bytes([0, t0, t1, t2]);
    let len = value_len(header);

    let padded = len.checked_add(padding(len)).ok_or(Error::Malformed)?;
    let (padded, rest) = rest.split_at_checked(padded).ok_or(Error::Truncated)?;
    let body = padded.get(..len).ok_or(Error::Truncated)?;

    let value = match ty {
        TYPE_STRUCTURE => {
            // The members fill the structure exactly: no padding of its own
            if padding(len) != 0 {
                return Err(Error::Malformed);
            }
            let mut items = Vec::new();
            let mut members = body;
            while !members.is_empty() {
                let (item, rest) = decode_at(members, depth.saturating_add(1))?;
                items.push(item);
                members = rest;
            }
            Value::Structure(items)
        }
        TYPE_INTEGER => Value::Integer(i32::from_be_bytes(fixed(body)?)),
        TYPE_ENUMERATION => Value::Enumeration(u32::from_be_bytes(fixed(body)?)),
        TYPE_LONG_INTEGER => Value::LongInteger(i64::from_be_bytes(fixed(body)?)),
        TYPE_DATE_TIME => Value::DateTime(i64::from_be_bytes(fixed(body)?)),
        TYPE_TEXT_STRING => {
            Value::TextString(String::from_utf8(body.to_vec()).map_err(|_| Error::Malformed)?)
        }
        TYPE_BYTE_STRING => Value::ByteString(Zeroizing::new(body.to_vec())),
        other => Value::Other(other),
    };

    Ok((Item { tag, value }, rest))
}

/// The value of a type of exactly N bytes
fn fixed<const N: usize>(body: &[u8]) -> Result<[u8; N], Error> {
    body.try_into().map_err(|_| Error::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The examples of the KMIP specification, section "TTLV Encoding"
    #[test]
    fn integer_of_the_specification() {
        let mut out = Vec::new();
        Item::new(0x420020, Value::Integer(8))
            .encode(&mut out)
            .unwrap();
        assert_eq!(
            out,
            [0x42, 0x00, 0x20, 0x02, 0, 0, 0, 4, 0, 0, 0, 8, 0, 0, 0, 0]
        );
        assert_eq!(Item::decode(&out).unwrap().value, Value::Integer(8));
    }

    #[test]
    fn text_string_of_the_specification() {
        let mut out = Vec::new();
        Item::new(0x420020, Value::TextString("Hello World".into()))
            .encode(&mut out)
            .unwrap();
        assert_eq!(&out[..8], [0x42, 0x00, 0x20, 0x07, 0, 0, 0, 0x0b]);
        assert_eq!(&out[8..19], b"Hello World");
        assert_eq!(&out[19..], [0u8; 5]);
    }

    #[test]
    fn structure_of_the_specification() {
        let item = Item::new(
            0x420020,
            Value::Structure(vec![
                Item::new(0x420004, Value::Enumeration(254)),
                Item::new(0x420005, Value::Integer(255)),
            ]),
        );
        let mut out = Vec::new();
        item.encode(&mut out).unwrap();
        assert_eq!(&out[..8], [0x42, 0x00, 0x20, 0x01, 0, 0, 0, 0x20]);
        assert_eq!(out.len(), 8 + 0x20);
        assert_eq!(Item::decode(&out).unwrap(), item);
    }

    #[test]
    fn truncated_and_malformed() {
        let mut out = Vec::new();
        Item::new(0x4200c2, Value::ByteString(Zeroizing::new(vec![1, 2, 3])))
            .encode(&mut out)
            .unwrap();
        assert_eq!(out.len(), 16);
        assert_eq!(Item::decode(&out[..15]), Err(Error::Truncated));
        assert_eq!(Item::decode(&out[..7]), Err(Error::Truncated));

        // An integer of 5 bytes
        let bad = [0x42, 0, 0x20, 0x02, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(Item::decode(&bad), Err(Error::Malformed));

        // Bytes behind the item
        out.extend_from_slice(&[0; 8]);
        assert_eq!(Item::decode(&out), Err(Error::Malformed));
    }

    #[test]
    fn nesting_is_bounded() {
        let mut item = Item::new(0x420020, Value::Integer(1));
        for _ in 0..=MAX_DEPTH {
            item = Item::new(0x420020, Value::Structure(vec![item]));
        }
        let mut out = Vec::new();
        item.encode(&mut out).unwrap();
        assert_eq!(Item::decode(&out), Err(Error::TooDeep));
    }

    #[test]
    fn unknown_type_is_skipped() {
        // An interval (0x0a) between two members
        let mut body = Vec::new();
        Item::new(0x420004, Value::Integer(1))
            .encode(&mut body)
            .unwrap();
        body.extend_from_slice(&[0x42, 0, 0x05, 0x0a, 0, 0, 0, 4, 0, 0, 0, 9, 0, 0, 0, 0]);
        Item::new(0x420006, Value::Integer(2))
            .encode(&mut body)
            .unwrap();
        let mut out = vec![0x42, 0, 0x20, 0x01];
        out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&body);

        let item = Item::decode(&out).unwrap();
        assert_eq!(item.member(0x420006).unwrap().value, Value::Integer(2));
        assert_eq!(item.member(0x420005).unwrap().value, Value::Other(0x0a));
    }
}
