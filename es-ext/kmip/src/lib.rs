// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * Copyright (C) 2026, Markus Theil <theil.markus@gmail.com>
 *
 * License: see LICENSE file in root directory
 */

//! esdm-es-kmip without the ESDM: TTLV, the operation RNG Retrieve, the TLS
//! connection, the command line and the status. Nothing here links the ESDM.

pub mod cli;
pub mod client;
pub mod kmip;
pub mod status;
pub mod ttlv;
