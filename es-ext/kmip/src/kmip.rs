// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * Copyright (C) 2026, Markus Theil <theil.markus@gmail.com>
 *
 * License: see LICENSE file in root directory
 */

//! The KMIP operation RNG Retrieve (KMIP 1.2 and later): its request, and
//! what is taken of the response.

use crate::ttlv::{self, Item, Value};
use std::fmt;
use zeroize::Zeroizing;

// Tags of the KMIP specification
const TAG_BATCH_COUNT: u32 = 0x42000d;
const TAG_BATCH_ITEM: u32 = 0x42000f;
const TAG_OPERATION: u32 = 0x42005c;
const TAG_PROTOCOL_VERSION: u32 = 0x420069;
const TAG_PROTOCOL_VERSION_MAJOR: u32 = 0x42006a;
const TAG_PROTOCOL_VERSION_MINOR: u32 = 0x42006b;
const TAG_REQUEST_HEADER: u32 = 0x420077;
const TAG_REQUEST_MESSAGE: u32 = 0x420078;
const TAG_REQUEST_PAYLOAD: u32 = 0x420079;
const TAG_RESPONSE_MESSAGE: u32 = 0x42007b;
const TAG_RESPONSE_PAYLOAD: u32 = 0x42007c;
const TAG_RESULT_MESSAGE: u32 = 0x42007d;
const TAG_RESULT_REASON: u32 = 0x42007e;
const TAG_RESULT_STATUS: u32 = 0x42007f;
const TAG_DATA: u32 = 0x4200c2;
const TAG_DATA_LENGTH: u32 = 0x4200c4;

const OPERATION_RNG_RETRIEVE: u32 = 0x25;
const RESULT_STATUS_SUCCESS: u32 = 0;

/// Bytes of one RNG Retrieve: what the ESDM asks an external source for at
/// most (`ESDM_ES_EXT_PROTO_MAX_DATA`)
pub const MAX_DATA: usize = 512;

/// The largest response read: the data, the headers and a result message
pub const MAX_RESPONSE: usize = 8192;

/// The protocol version announced in the request header
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    pub major: u8,
    pub minor: u8,
}

impl Version {
    /// RNG Retrieve came with KMIP 1.2
    pub const DEFAULT: Version = Version { major: 1, minor: 2 };

    pub fn parse(s: &str) -> Option<Version> {
        let (major, minor) = s.split_once('.')?;
        let v = Version {
            major: major.parse().ok()?,
            minor: minor.parse().ok()?,
        };
        // RNG Retrieve came with 1.2; 1.2 to 1.4, 2.0 and 2.1 share the
        // message format used here. Later versions are not known to.
        match (v.major, v.minor) {
            (1, 2..=4) | (2, 0..=1) => Some(v),
            _ => None,
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Ttlv(ttlv::Error),
    /// Not the response to one RNG Retrieve
    Unexpected(&'static str),
    /// The server refused: its result status, reason and message
    Refused {
        status: u32,
        reason: Option<u32>,
        message: Option<String>,
    },
    /// Not the number of bytes asked for
    WrongLength {
        asked: usize,
        got: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Ttlv(e) => write!(f, "{e}"),
            Error::Unexpected(what) => write!(f, "unexpected KMIP response: {what}"),
            Error::Refused {
                status,
                reason,
                message,
            } => {
                write!(f, "KMIP server refused RNG Retrieve: status {status}")?;
                if let Some(reason) = reason {
                    write!(f, ", reason {reason}")?;
                }
                if let Some(message) = message {
                    // Of the server: bounded and without control characters
                    let shown: String = message
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(120)
                        .collect();
                    write!(f, " ({shown})")?;
                }
                Ok(())
            }
            Error::WrongLength { asked, got } => {
                write!(f, "KMIP server returned {got} bytes, {asked} asked for")
            }
        }
    }
}

impl From<ttlv::Error> for Error {
    fn from(e: ttlv::Error) -> Self {
        Error::Ttlv(e)
    }
}

/// The request message of one RNG Retrieve for @len bytes
///
/// # Errors
///
/// `Error::WrongLength` for a @len outside of 1 to `MAX_DATA`.
pub fn rng_retrieve_request(version: Version, len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let data_length = i32::try_from(len)
        .ok()
        .filter(|_| (1..=MAX_DATA).contains(&len))
        .ok_or(Error::WrongLength { asked: len, got: 0 })?;

    let message = Item::new(
        TAG_REQUEST_MESSAGE,
        Value::Structure(vec![
            Item::new(
                TAG_REQUEST_HEADER,
                Value::Structure(vec![
                    Item::new(
                        TAG_PROTOCOL_VERSION,
                        Value::Structure(vec![
                            Item::new(
                                TAG_PROTOCOL_VERSION_MAJOR,
                                Value::Integer(version.major.into()),
                            ),
                            Item::new(
                                TAG_PROTOCOL_VERSION_MINOR,
                                Value::Integer(version.minor.into()),
                            ),
                        ]),
                    ),
                    Item::new(TAG_BATCH_COUNT, Value::Integer(1)),
                ]),
            ),
            Item::new(
                TAG_BATCH_ITEM,
                Value::Structure(vec![
                    Item::new(TAG_OPERATION, Value::Enumeration(OPERATION_RNG_RETRIEVE)),
                    Item::new(
                        TAG_REQUEST_PAYLOAD,
                        Value::Structure(vec![Item::new(
                            TAG_DATA_LENGTH,
                            Value::Integer(data_length),
                        )]),
                    ),
                ]),
            ),
        ]),
    );

    // Wiped when dropped, as every buffer that is sent or received
    let mut out = Zeroizing::new(Vec::new());
    message.encode(&mut out)?;
    Ok(out)
}

/// The data of the response message @buf to an RNG Retrieve for @len bytes
///
/// # Errors
///
/// The message is no response to one RNG Retrieve, the server refused, or it
/// returned another number of bytes.
pub fn rng_retrieve_response(buf: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let message = Item::decode(buf)?;
    if message.tag != TAG_RESPONSE_MESSAGE {
        return Err(Error::Unexpected("no response message"));
    }

    let batch = message
        .member(TAG_BATCH_ITEM)
        .ok_or(Error::Unexpected("no batch item"))?;

    let status = match batch.member(TAG_RESULT_STATUS).map(|i| &i.value) {
        Some(Value::Enumeration(status)) => *status,
        _ => return Err(Error::Unexpected("no result status")),
    };
    if status != RESULT_STATUS_SUCCESS {
        let reason = match batch.member(TAG_RESULT_REASON).map(|i| &i.value) {
            Some(Value::Enumeration(reason)) => Some(*reason),
            _ => None,
        };
        let message = match batch.member(TAG_RESULT_MESSAGE).map(|i| &i.value) {
            Some(Value::TextString(message)) => Some(message.clone()),
            _ => None,
        };
        return Err(Error::Refused {
            status,
            reason,
            message,
        });
    }

    // A success of another operation is no answer to this request
    match batch.member(TAG_OPERATION).map(|i| &i.value) {
        Some(Value::Enumeration(OPERATION_RNG_RETRIEVE)) => (),
        _ => return Err(Error::Unexpected("not the operation RNG Retrieve")),
    }

    let data = batch
        .member(TAG_RESPONSE_PAYLOAD)
        .and_then(|payload| payload.member(TAG_DATA));
    match data.map(|i| &i.value) {
        Some(Value::ByteString(data)) if data.len() == len => Ok(data.clone()),
        Some(Value::ByteString(data)) => Err(Error::WrongLength {
            asked: len,
            got: data.len(),
        }),
        _ => Err(Error::Unexpected("no data")),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A response of a server: @status, and @data for a success
    pub(crate) fn response(status: u32, operation: u32, data: Option<&[u8]>) -> Vec<u8> {
        let mut batch = vec![
            Item::new(TAG_OPERATION, Value::Enumeration(operation)),
            Item::new(TAG_RESULT_STATUS, Value::Enumeration(status)),
        ];
        if status != RESULT_STATUS_SUCCESS {
            batch.push(Item::new(TAG_RESULT_REASON, Value::Enumeration(0x0b)));
            batch.push(Item::new(
                TAG_RESULT_MESSAGE,
                Value::TextString("not supported\n".into()),
            ));
        }
        if let Some(data) = data {
            batch.push(Item::new(
                TAG_RESPONSE_PAYLOAD,
                Value::Structure(vec![Item::new(
                    TAG_DATA,
                    Value::ByteString(Zeroizing::new(data.to_vec())),
                )]),
            ));
        }
        let message = Item::new(
            TAG_RESPONSE_MESSAGE,
            Value::Structure(vec![
                Item::new(
                    0x42007a, // response header
                    Value::Structure(vec![
                        Item::new(
                            TAG_PROTOCOL_VERSION,
                            Value::Structure(vec![
                                Item::new(TAG_PROTOCOL_VERSION_MAJOR, Value::Integer(1)),
                                Item::new(TAG_PROTOCOL_VERSION_MINOR, Value::Integer(2)),
                            ]),
                        ),
                        Item::new(0x420092, Value::DateTime(0x4f9a_54e5)), // time stamp
                        Item::new(TAG_BATCH_COUNT, Value::Integer(1)),
                    ]),
                ),
                Item::new(TAG_BATCH_ITEM, Value::Structure(batch)),
            ]),
        );
        let mut out = Vec::new();
        message.encode(&mut out).unwrap();
        out
    }

    #[test]
    fn request_bytes() {
        let req = rng_retrieve_request(Version::DEFAULT, 32).unwrap();
        #[rustfmt::skip]
        let want: &[u8] = &[
            0x42, 0x00, 0x78, 0x01, 0x00, 0x00, 0x00, 0x70, // request message
            0x42, 0x00, 0x77, 0x01, 0x00, 0x00, 0x00, 0x38, // request header
            0x42, 0x00, 0x69, 0x01, 0x00, 0x00, 0x00, 0x20, // protocol version
            0x42, 0x00, 0x6a, 0x02, 0x00, 0x00, 0x00, 0x04, 0, 0, 0, 1, 0, 0, 0, 0,
            0x42, 0x00, 0x6b, 0x02, 0x00, 0x00, 0x00, 0x04, 0, 0, 0, 2, 0, 0, 0, 0,
            0x42, 0x00, 0x0d, 0x02, 0x00, 0x00, 0x00, 0x04, 0, 0, 0, 1, 0, 0, 0, 0,
            0x42, 0x00, 0x0f, 0x01, 0x00, 0x00, 0x00, 0x28, // batch item
            0x42, 0x00, 0x5c, 0x05, 0x00, 0x00, 0x00, 0x04, 0, 0, 0, 0x25, 0, 0, 0, 0,
            0x42, 0x00, 0x79, 0x01, 0x00, 0x00, 0x00, 0x10, // request payload
            0x42, 0x00, 0xc4, 0x02, 0x00, 0x00, 0x00, 0x04, 0, 0, 0, 32, 0, 0, 0, 0,
        ];
        assert_eq!(*req, want);
    }

    #[test]
    fn response_data() {
        let data = [0xa5u8; 32];
        let rsp = response(0, OPERATION_RNG_RETRIEVE, Some(&data));
        assert_eq!(*rng_retrieve_response(&rsp, 32).unwrap(), data);
    }

    #[test]
    fn response_of_wrong_length() {
        let rsp = response(0, OPERATION_RNG_RETRIEVE, Some(&[1u8; 16]));
        assert_eq!(
            rng_retrieve_response(&rsp, 32),
            Err(Error::WrongLength { asked: 32, got: 16 })
        );
    }

    #[test]
    fn response_refused() {
        let rsp = response(1, OPERATION_RNG_RETRIEVE, None);
        let err = rng_retrieve_response(&rsp, 32).unwrap_err();
        assert!(matches!(
            err,
            Error::Refused {
                status: 1,
                reason: Some(0x0b),
                ..
            }
        ));
        // The message of the server is shown without its control characters
        assert!(!err.to_string().contains('\n'));
    }

    #[test]
    fn response_of_another_operation() {
        // Operation Query
        let rsp = response(0, 0x18, Some(&[1u8; 32]));
        assert!(matches!(
            rng_retrieve_response(&rsp, 32),
            Err(Error::Unexpected(_))
        ));
    }

    #[test]
    fn response_without_data() {
        let rsp = response(0, OPERATION_RNG_RETRIEVE, None);
        assert!(matches!(
            rng_retrieve_response(&rsp, 32),
            Err(Error::Unexpected(_))
        ));
    }

    #[test]
    fn versions() {
        assert_eq!(Version::parse("1.2"), Some(Version::DEFAULT));
        assert_eq!(Version::parse("2.1"), Some(Version { major: 2, minor: 1 }));
        assert_eq!(Version::parse("1.1"), None);
        assert_eq!(Version::parse("1"), None);
        assert_eq!(Version::parse("1.x"), None);
    }
}
