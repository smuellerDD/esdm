// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * Copyright (C) 2026, Markus Theil <theil.markus@gmail.com>
 *
 * License: see LICENSE file in root directory
 */

//! The command line: the options --kmip_* are parsed here, every other
//! argument belongs to the provider program of libesdm_es_ext.

use crate::client::{self, Config};
use crate::kmip::Version;
use clap::{CommandFactory, Parser};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "esdm-es-kmip",
    no_binary_name = true,
    disable_help_flag = true,
    disable_version_flag = true,
    help_template = "KMIP options:\n{options}\n\n\
                     The source declares no entropy rate without --entropy_rate."
)]
pub struct Options {
    /// KMIP server (port default: 5696)
    #[arg(long = "kmip_server", value_name = "HOST[:PORT]", value_parser = parse_server)]
    server: (String, u16),
    /// CA certificates the server is checked against, PEM (default: the
    /// trust store of the system)
    #[arg(long = "kmip_ca", value_name = "FILE")]
    ca: Option<PathBuf>,
    /// Certificate chain of the client, PEM
    #[arg(long = "kmip_cert", value_name = "FILE", requires = "key")]
    cert: Option<PathBuf>,
    /// Private key of the client, PEM
    #[arg(long = "kmip_key", value_name = "FILE", requires = "cert")]
    key: Option<PathBuf>,
    /// Protocol version announced: 1.2, 1.3, 1.4, 2.0 or 2.1
    #[arg(long = "kmip_version", value_name = "M.N", default_value = "1.2",
          value_parser = parse_version)]
    version: Version,
    /// Time a connect, a write and a read may each take, in ms
    #[arg(long = "kmip_timeout", value_name = "MS", default_value_t = 1000,
          value_parser = clap::value_parser!(u64).range(100..=10000))]
    timeout: u64,
}

/// "host", "host:port", "[v6]" or "[v6]:port"
fn server(s: &str) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (host, rest) = rest.split_once(']')?;
        match rest.strip_prefix(':') {
            Some(port) => (host, Some(port)),
            None if rest.is_empty() => (host, None),
            None => return None,
        }
    } else {
        match s.rsplit_once(':') {
            // More than one colon without brackets: an IPv6 address
            Some((host, _)) if host.contains(':') => (s, None),
            Some((host, port)) => (host, Some(port)),
            None => (s, None),
        }
    };

    let port = match port {
        Some(port) => port.parse().ok().filter(|p| *p != 0)?,
        None => client::DEFAULT_PORT,
    };
    let valid = !host.is_empty()
        && host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'));
    valid.then(|| (host.to_string(), port))
}

fn parse_server(s: &str) -> Result<(String, u16), String> {
    server(s).ok_or_else(|| "HOST[:PORT] expected".into())
}

fn parse_version(s: &str) -> Result<Version, String> {
    Version::parse(s).ok_or_else(|| "1.2, 1.3, 1.4, 2.0 or 2.1 expected".into())
}

impl From<Options> for Config {
    fn from(opts: Options) -> Config {
        Config {
            host: opts.server.0,
            port: opts.server.1,
            ca_file: opts.ca,
            cert_file: opts.cert,
            key_file: opts.key,
            version: opts.version,
            timeout: Duration::from_millis(opts.timeout),
        }
    }
}

/// The usage of the options --kmip_*
pub fn usage() -> String {
    Options::command().render_help().to_string()
}

/// Take the options --kmip_* out of @args: them, and the rest for the
/// provider program, whose options clap does not know
pub fn split(args: Vec<String>) -> (Vec<String>, Vec<String>) {
    let mut kmip = Vec::new();
    let mut rest = Vec::new();
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        if !arg.starts_with("--kmip_") {
            rest.push(arg);
            continue;
        }
        let value = !arg.contains('=');
        kmip.push(arg);
        if value {
            // A missing value is reported by clap
            kmip.extend(args.next());
        }
    }
    (kmip, rest)
}

/// The configuration of the arguments @kmip of split()
pub fn config(kmip: Vec<String>) -> Result<Config, clap::Error> {
    Options::try_parse_from(kmip).map(Config::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn servers() {
        assert_eq!(server("kms.example"), Some(("kms.example".into(), 5696)));
        assert_eq!(
            server("kms.example:1234"),
            Some(("kms.example".into(), 1234))
        );
        assert_eq!(server("[::1]:1234"), Some(("::1".into(), 1234)));
        assert_eq!(server("[::1]"), Some(("::1".into(), 5696)));
        assert_eq!(server("::1"), Some(("::1".into(), 5696)));
        assert_eq!(server("host:0"), None);
        assert_eq!(server("host:port"), None);
        assert_eq!(server("ho\"st"), None);
        assert_eq!(server(""), None);
    }

    #[test]
    fn arguments() {
        let (kmip, rest) = split(strings(&[
            "--kmip_server",
            "h:1",
            "-v",
            "--kmip_ca=/ca.pem",
            "--socket",
            "/s",
        ]));
        assert_eq!(kmip, ["--kmip_server", "h:1", "--kmip_ca=/ca.pem"]);
        assert_eq!(rest, ["-v", "--socket", "/s"]);

        let config = config(kmip).unwrap();
        assert_eq!((config.host.as_str(), config.port), ("h", 1));
        assert_eq!(config.ca_file.as_deref().unwrap().to_str(), Some("/ca.pem"));
        assert_eq!(config.version, Version::DEFAULT);
        assert_eq!(config.timeout, client::DEFAULT_TIMEOUT);
    }

    #[test]
    fn rejected() {
        let bad = |args: &[&str]| config(split(strings(args)).0).is_err();
        assert!(bad(&[]));
        assert!(bad(&["--kmip_server"]));
        assert!(bad(&["--kmip_server=h", "--kmip_nope=1"]));
        assert!(bad(&["--kmip_server=h", "--kmip_cert=c"]));
        assert!(bad(&["--kmip_server=h", "--kmip_key=k"]));
        assert!(bad(&["--kmip_server=h", "--kmip_timeout=50"]));
        assert!(bad(&["--kmip_server=h", "--kmip_version=1.1"]));
        assert!(bad(&["--kmip_server=h", "--kmip_version=3.0"]));
        assert!(!bad(&["--kmip_server=h", "--kmip_version=2.1"]));
        assert!(!bad(&["--kmip_server=h", "--kmip_cert=c", "--kmip_key=k"]));
    }

    #[test]
    fn usage_names_the_options() {
        let usage = usage();
        assert!(usage.contains("--kmip_server <HOST[:PORT]>"));
        assert!(usage.contains("--kmip_timeout <MS>"));
    }
}
