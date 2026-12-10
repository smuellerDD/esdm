// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * Copyright (C) 2026, Markus Theil <theil.markus@gmail.com>
 *
 * License: see LICENSE file in root directory
 */

//! esdm-es-kmip: the RNG of a KMIP server (operation RNG Retrieve, e.g. of an
//! HSM behind a key management server) served to the ESDM as an external
//! entropy source, by the provider program of libesdm_es_ext:
//!
//!     esdm-es-kmip --kmip_server kms.example:5696 --kmip_ca ca.pem \
//!         --kmip_cert client.pem --kmip_key client.key \
//!         --socket /run/esdm-es-kmip.socket
//!     esdm-server --es_ext /run/esdm-es-kmip.socket
//!
//! The options --kmip_* are taken here; every other one is of
//! esdm_es_ext_provider_main(), see libesdm_es_ext(3).

use esdm_es_kmip::cli;
use esdm_es_kmip::client::{self, Client, Config};
use esdm_es_kmip::kmip;
use esdm_es_kmip::status::Status;
use std::ffi::{CString, c_char, c_int, c_void};
use std::sync::OnceLock;
use zeroize::{Zeroize, Zeroizing};

/// esdm_es_ext.h as bindgen reads it, see build.rs
// Generated: the lints of this crate are not its measure
#[allow(non_camel_case_types, non_upper_case_globals, dead_code)]
#[allow(clippy::all, clippy::pedantic, clippy::restriction)]
mod ffi {
    include!(concat!(env!("OUT_DIR"), "/esdm_es_ext.rs"));
}

struct Plugin(ffi::esdm_es_ext_plugin);

// SAFETY: the name points to a string literal, the rest is plain data
unsafe impl Sync for Plugin {}

/// Bytes of each of the two reads of the self test
const SELFTEST_LEN: usize = 32;

/// Set before the provider runs, read by init()
static CONFIG: OnceLock<Config> = OnceLock::new();

struct Source {
    client: Client,
    requests: u64,
    bytes: u64,
    failures: u64,
    last_error: Option<String>,
    /// The last self test found the server repeating itself
    repeating: bool,
}

impl Source {
    fn retrieve(&mut self, len: usize) -> Result<Zeroizing<Vec<u8>>, client::Error> {
        self.requests = self.requests.saturating_add(1);
        match self.client.rng_retrieve(len) {
            Ok(data) => {
                self.bytes = self
                    .bytes
                    .saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
                Ok(data)
            }
            Err(e) => {
                self.failures = self.failures.saturating_add(1);
                self.last_error = Some(e.to_string());
                Err(e)
            }
        }
    }
}

unsafe extern "C" fn kmip_init(ctx: *mut *mut c_void) -> c_int {
    let Some(config) = CONFIG.get() else {
        return -libc::EINVAL;
    };

    // A server that cannot be reached yet is no reason not to serve: it is
    // connected to on every request. Certificates that cannot be used are.
    match Client::new(config.clone()) {
        Ok(client) => {
            let source = Box::new(Source {
                client,
                requests: 0,
                bytes: 0,
                failures: 0,
                last_error: None,
                repeating: false,
            });
            // SAFETY: the library passes a valid pointer for the context
            unsafe { *ctx = Box::into_raw(source).cast() };
            0
        }
        Err(e) => {
            eprintln!("esdm-es-kmip: {e}");
            e.errno()
        }
    }
}

unsafe extern "C" fn kmip_fini(ctx: *mut c_void) {
    if !ctx.is_null() {
        // SAFETY: the context of kmip_init(), handed back once
        drop(unsafe { Box::from_raw(ctx.cast::<Source>()) });
    }
}

unsafe extern "C" fn kmip_get_entropy(
    ctx: *mut c_void,
    buf: *mut u8,
    buflen: usize,
    entropy_bits: *mut u32,
) -> c_int {
    // SAFETY: the context of kmip_init(); callbacks never run concurrently
    let source = unsafe { &mut *ctx.cast::<Source>() };
    // SAFETY: the library passes @buflen writable bytes and a valid pointer
    let out = unsafe { std::slice::from_raw_parts_mut(buf, buflen) };
    // SAFETY: the library passes a valid pointer for the claim
    unsafe { *entropy_bits = 0 };

    // One operation for at most kmip::MAX_DATA bytes
    for chunk in out.chunks_mut(kmip::MAX_DATA) {
        match source.retrieve(chunk.len()) {
            // The bytes of the server are wiped when @data is dropped
            Ok(data) => chunk.copy_from_slice(&data),
            Err(e) => {
                out.zeroize();
                return e.errno();
            }
        }
    }

    // The claim: what the RNG of the server is worth is for --entropy_rate.
    // Nothing while the server repeats itself.
    if !source.repeating {
        // More than a u32 holds is more than the ESDM asks for
        let bits = u32::try_from(buflen.saturating_mul(8)).unwrap_or(u32::MAX);
        // SAFETY: as above
        unsafe { *entropy_bits = bits };
    }
    0
}

/// Two reads that differ, or a third one that does: a server repeating
/// itself is credited nothing
unsafe extern "C" fn kmip_selftest(ctx: *mut c_void) -> c_int {
    // SAFETY: as in kmip_get_entropy()
    let source = unsafe { &mut *ctx.cast::<Source>() };

    // Equal reads can happen by chance: they call for a third one, and only
    // three equal reads are a repetition
    let first = match source.retrieve(SELFTEST_LEN) {
        Ok(data) => data,
        Err(e) => return e.errno(),
    };
    let mut repeating = true;
    let mut ret = 0;
    for _ in 0..2 {
        match source.retrieve(SELFTEST_LEN) {
            Ok(next) => repeating = first == next,
            Err(e) => return e.errno(),
        }
        if !repeating {
            break;
        }
    }
    drop(first);

    source.repeating = repeating;
    if repeating {
        source.failures = source.failures.saturating_add(1);
        source.last_error = Some("KMIP server repeats its random bytes".into());
        ret = -libc::EIO;
    }
    ret
}

fn status(source: &Source) -> String {
    let config = source.client.config();
    Status {
        server: format!("{}:{}", config.host, config.port),
        protocol: config.version.to_string(),
        connected: source.client.connected(),
        requests: source.requests,
        bytes: source.bytes,
        failures: source.failures,
        connects: source.client.connects,
        repetition_test: if source.repeating { "failed" } else { "passed" },
        last_error: source.last_error.clone().unwrap_or_default(),
    }
    .json()
}

unsafe extern "C" fn kmip_status_json(ctx: *mut c_void, buf: *mut c_char, buflen: usize) -> c_int {
    // SAFETY: as in kmip_get_entropy()
    let source = unsafe { &*ctx.cast::<Source>() };
    let json = status(source);

    // SAFETY: the library passes @buflen writable bytes
    let out = unsafe { std::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
    // The JSON and its NUL
    let Some((text, [nul, ..])) = out.split_at_mut_checked(json.len()) else {
        return -libc::EMSGSIZE;
    };
    text.copy_from_slice(json.as_bytes());
    *nul = 0;
    0
}

static PLUGIN: Plugin = Plugin(ffi::esdm_es_ext_plugin {
    version: ffi::ESDM_ES_EXT_PLUGIN_VERSION,
    name: c"KMIP".as_ptr(),
    init: Some(kmip_init),
    fini: Some(kmip_fini),
    get_entropy: Some(kmip_get_entropy),
    selftest: Some(kmip_selftest),
    status_json: Some(kmip_status_json),
    // No rate declared: credited with nothing without --entropy_rate
    entropy_rate: None,
});

/// Run the provider program of libesdm_es_ext with @args: its exit status
fn provider_main(args: &[String]) -> i32 {
    let Ok(strings) = args
        .iter()
        .map(|a| CString::new(a.as_str()))
        .collect::<Result<Vec<_>, _>>()
    else {
        eprintln!("esdm-es-kmip: an argument holds a NUL byte");
        return 1;
    };
    // getopt_long() reorders the pointers, not the strings
    let mut argv: Vec<*mut c_char> = strings.iter().map(|a| a.as_ptr().cast_mut()).collect();
    let Ok(argc) = c_int::try_from(argv.len()) else {
        eprintln!("esdm-es-kmip: too many arguments");
        return 1;
    };
    argv.push(std::ptr::null_mut());

    // SAFETY: PLUGIN lives for the program, argv is NULL-terminated and
    // outlives the call
    unsafe { ffi::esdm_es_ext_provider_main(&raw const PLUGIN.0, argc, argv.as_mut_ptr()) }
}

fn main() {
    let mut args = std::env::args();
    let program = args.next().unwrap_or_else(|| "esdm-es-kmip".into());

    let (kmip, rest) = cli::split(args.collect());
    // The usage and the version are of the provider program
    let help = rest.iter().any(|a| a == "-h" || a == "--help");
    let version = rest.iter().any(|a| a == "--version");
    let mut argv = vec![program];
    argv.extend(rest);

    if help || version {
        let status = provider_main(&argv);
        if help {
            eprintln!("{}", cli::usage());
        }
        std::process::exit(status);
    }

    match cli::config(kmip) {
        Ok(config) => {
            let _ = CONFIG.set(config);
        }
        Err(e) => {
            let _ = e.print();
            std::process::exit(1);
        }
    }

    std::process::exit(provider_main(&argv));
}
