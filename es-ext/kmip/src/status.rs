// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * Copyright (C) 2026, Markus Theil <theil.markus@gmail.com>
 *
 * License: see LICENSE file in root directory
 */

//! The status of the source, the "plugin" object of the status of the ESDM.

use serde::Serialize;

/// The characters of the last error shown: the status has
/// ESDM_ES_EXT_STATUS_MAX bytes
const LAST_ERROR_MAX: usize = 100;

#[derive(Serialize, Debug)]
pub struct Status<'a> {
    pub server: String,
    pub protocol: String,
    pub connected: bool,
    pub requests: u64,
    pub bytes: u64,
    pub failures: u64,
    pub connects: u64,
    pub repetition_test: &'a str,
    pub last_error: String,
}

impl Status<'_> {
    /// One JSON object. No control characters in the error, which JSON
    /// escapes to six bytes each.
    pub fn json(mut self) -> String {
        self.last_error = self
            .last_error
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(LAST_ERROR_MAX)
            .collect();
        // Strings, integers and a boolean: nothing the serializer refuses
        serde_json::to_string(&self).unwrap_or_else(|_| "{}".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json() {
        let status = Status {
            server: "kms\"x:5696".into(),
            protocol: "1.2".into(),
            connected: false,
            requests: 3,
            bytes: 0,
            failures: 3,
            connects: 0,
            repetition_test: "passed",
            last_error: format!("a\\b\n\"c\"{}", "x".repeat(200)),
        };
        let json = status.json();
        let back: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(back["server"], "kms\"x:5696");
        assert_eq!(back["failures"], 3);
        let error = back["last_error"].as_str().unwrap();
        assert!(error.starts_with("a\\b \"c\"x"));
        assert_eq!(error.chars().count(), LAST_ERROR_MAX);
    }
}
