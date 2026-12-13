#import "../template.typ": *

= Change Log <sec:changelog>

The following table lists all released versions of the #ac("ESDM") with the main
changes of the #ac("ESDM") in each release – the file CHANGES.md of the source
code holds the complete list – and the changes of the documentation.

#{
  set par(justify: false, first-line-indent: 0pt, leading: 0.5em)
  set text(size: 9.5pt)
  set list(indent: 0pt, body-indent: 0.5em, spacing: 0.4em,
    marker: text(fill: accent)[•])
  show list: set block(above: 0.35em, below: 0.6em)
  // A version is not split across pages.
  set table.cell(breakable: false)
  // The kind of the changes that follow, in small capitals.
  let kind(name) = text(font: sans-font, size: 8pt, weight: "semibold",
    fill: muted, tracking: 0.08em, upper(name))
  // A single change stands without a bullet.
  let changes(items) = if items.len() == 1 {
    block(above: 0.35em, below: 0.6em, items.first())
  } else { list(..items) }
  // One row: version, changes of the ESDM and of this document.
  let entry(version, esdm, doc: ()) = (
    text(font: sans-font, weight: "semibold", fill: accent, version),
    {
      if esdm.len() > 0 {
        kind[#ac("ESDM", cap: true)]
        changes(esdm)
      }
      if doc.len() > 0 {
        kind[Document]
        changes(doc)
      }
    },
  )
  table(
    columns: (auto, 1fr),
    inset: (x: 7pt, y: 6pt),
    align: left + top,
    // The release this document describes on a light tint.
    fill: (x, y) => if y == 0 { accent-light } else if y == 15 {
      surface-code },
    table.header([Version], [Changes]),
    ..entry([0.2.0], ([Initial public version],),
      doc: ([Initial public release],)),
    ..entry([0.3.0], (
      [Built-in #ac("RPC") mechanism replacing protobuf-c-rpc],
      [ChaCha20 #ac("DRNG") and SHA-3 conditioning hash],
      [`/proc/sys/kernel/random` files with SELinux policy],
    )),
    ..entry([0.4.0], (
      [Interrupt entropy source],
      [#ac("DRNG", cap: true) with prediction resistance for `/dev/random`
      opened with O\_SYNC], [Per-#acs("CPU") entropy pool of the scheduler
      entropy source], [#ac("CUSE", cap: true) daemons started independently of
      the #ac("ESDM") server],
    ), doc: (
      [Addition of new /proc interfaces],
      [Initial seeding is limited to availability of 256 bits],
      [Addition of interrupt #ac("ES") – addition of chapter 3],
      [NTG.1 compliance using `/dev/random` with O\_SYNC],
      [Per-#acs("CPU") scheduler entropy pool],
      [Correct various leftover statements from #ac("LRNG")],
    )),
    ..entry([0.5.0], (
      [Linux `/dev/hwrng` entropy source],
      [Access to the entropy sources with getrandom(2) and GRND\_SEED],
      [Separate #ac("DRNG") instance operated with prediction resistance],
    ), doc: (
      [Addition of #ac("HWRAND") entropy source],
      [Addition of GRND\_RANDOM to getrandom(2)],
      [Addition of GRND\_SEED to getrandom(2)],
    )),
    ..entry([0.6.0], (
      [#ac("AIS", cap: true) 20/31 (draft 2022) NTG.1 support],
      [#ac("ESDM", cap: true) applications confined to their own namespaces],
      [Emergency seeding pulling repeatedly from the entropy sources],
      [`/dev/esdm_es` character device for the interrupt and scheduler
        entropy sources],
    ), doc: (
      [Addition of #ac("AIS") 20/31 (2022) support],
      [Add forced seeding operation discussion],
    )),
    ..entry([1.0.0], (
      [leancrypto, OpenSSL and Botan crypto backends],
      [Kernel Jitter #acs("RNG") entropy source],
      [Separate status of #ac("FIPS") 140 and #ac("SP") 800-90C compliance],
      [Build option oversample\_es renamed to sp80090c],
    ), doc: (
      [Rename oversample\_es],
      [Document #ac("FIPS") 140 mode],
    )),
    ..entry([1.0.1], (
      [Repeated initialization of #ac("RPC") client connections],
      [Fixes of the #ac("CUSE") daemons for poll and shutdown],
    )),
    ..entry([1.0.2], (
      [Hardening with -fzero-call-used-regs=used-gpr],
      [Faster #ac("RPC") communication],
      [Fixed shutdown sequence of the #ac("ESDM") daemons],
    ), doc: ([Update #ac("URL", pl: true) due to revamp of
    https://chronox.de],)), ..entry([1.1.0], (
      [#ac("ESDM", cap: true) auxiliary client library],
      [Connection to the server only established once and when needed],
    )),
    ..entry([1.1.1], (
      [Fixes of the timed mutex handling of the #ac("RPC") client library],
      [Fix of a race condition of the worker threads],
    )),
    ..entry([1.2.0], (
      [Only one prediction resistance or seed request in flight against
        denial of service over the #ac("RPC") channel],
      [CLOCK\_MONOTONIC for wait operations],
      [RPM spec file],
    )),
    ..entry([1.2.1], (
      [Kernel entropy sources with #ac("SP") 800-90A #ac("DRBG")
      post-processing,
        high-resolution timestamps only and an explicit oversampling rate],
      [#ac("AIS", cap: true) 20/31 DRG.4 compliance, NTG.1 updated to #ac("AIS")
      20/31 3.0], [Seeding of the kernel #ac("RNG") as a separate application],
      [Command line tool esdm-tool],
      [systemd notification and socket activation],
    )),
    ..entry([1.2.2], (
      [#ac("TPM", cap: true) 2.0 entropy source],
      [Multi-connection #ac("RPC") worker threads],
      [Backtracking resistance of the auxiliary pool],
      [Personalization string from the #ac("DMI") product #ac("UUID")],
      [64-bit timestamps and time deltas in the kernel entropy sources],
      [NTG.1 compliant jitterentropy library 3.7.0],
      [Minimally seeded stage removed],
    )),
    ..entry([1.2.3], (
      [#ac("DRNG", cap: true) with prediction resistance usable as RBG3(RS) in
      #ac("SP") 800-90C mode], [Prediction resistance requests over #ac("RPC")
      in chunks of 32 bytes], [Fixes of the #ac("CPU") entropy source fallback
      from RDSEED to RDRAND and of
        the #ac("SP") 800-90C instantiation with the OpenSSL backend],
    )),
    ..entry([1.2.4], (
      [Public queries for entropy source oversampling, DRG.3 and DRG.4.
        The command line tool checks the seeding state after a successful
        final read and reports errors writing hexadecimal output],
      [Fixes for reads of 4 GiB or more and for programs that include
        both `esdm.h` and `esdm_rpc_client.h`],
      [The delay tests count complete reads and handle worker failures.
        The tool, kernel seeder and signal helper reject malformed commands
        before acting on them],
      [Kernel module esdm\_es in `kernel/esdm_es`, for Linux 6.1 and later:
        conditioning with the XDRBG-256 where the kernel has its SHA-3
        library, state as #ac("JSON") only, a permanent health test failure
        is sticky, system events are reported to the #ac("ESDM"). Fix: the
        #ac("RCT") and the #ac("APT") fail at their cutoffs, one sample
        earlier],
      [#acs("eBPF")-based scheduler and interrupt entropy sources,
        conditioned with an XDRBG-256],
      [External entropy sources served by provider processes:
        esdm-es-pkcs11, esdm-es-pcsc and esdm-es-kmip],
      [#ac("EGD", cap: true) interface with a second socket for prediction
      resistance, #ac("EGD")
        client library, OpenSSL providers and the kernel module esdm\_cdev],
      [Auxiliary pool with an input hash, blocks with full entropy that
        expire and an XDRBG-256 as output function, in place of the pools of
        the conditioning hash; build option num-aux-blocks in place of
        num-aux-pools],
      [Build option ais2031, the NTG.1 seeding with two entropy sources,
        replaced by ais2031\_drg4, the reseeding limits of DRG.4.10; new
        ais2031\_drg3, the oversampling of the entropy sources without these
        limits],
      [NTG.1 only through the Jitter #acs("RNG") in its NTG.1 mode, credited
        with 256 bits of entropy per 256 bits of data, which delivers 240
        bits of entropy to the initial seeding of a #ac("DRNG")],
      [sp80090c, fips140 and ais2031\_drg4 cap the output of a #ac("DRNG")
        without a full reseed at $2^17$ bits; a node #ac("DRNG") completes
        a request started below the limit],
      [Jitter #acs("RNG"): collectors side by side (es\_jent\_instances) in
        place of the block buffer, es\_jent\_osr limited to 3 to 20],
      [Self tests of the crypto implementations and of every entropy source
        repeated every 600 seconds and on demand. No output after a failed
        crypto self test],
      [#ac("FIPS", cap: true) 140 integrity test of the library in addition
        to the executable. A missing reference value fails the test],
      [No output after a prediction resistance reseed with less than 256
        bits of entropy; entropy sources credited with no entropy inserted
        as additional input (#ac("SP") 800-90C section 2.6)],
      [Proactive reseeding of the #ac("DRNG", pl: true), #ac("DRNG") instances
      per #ac("RPC") worker, connections distributed over the #ac("RPC")
      workers, one connection per client thread; no output in a process
      forked from one that runs the #ac("ESDM")],
      [Status as #ac("JSON") document; status segment version 2],
      [64-bit targets only: the build and the kernel modules refuse a 32-bit
        one],
      [#ac("TPM", cap: true) 2.0 and `/dev/hwrng`
      credited with no entropy by default],
    ), doc: (
      [User guidance in a separate manual, model checking in a separate
        formal verification report],
      [Update to the code of #ac("ESDM") 1.2.4: design (chapter 2), interrupt
      and
        scheduler entropy sources of the kernel module esdm\_es assessed
        together, with #ac("DRBG") conditioning, oversampling, health test
        cutoffs and measurements in a #ac("KVM") guest (chapter 3)],
      [#ac("SP", cap: true) 800-90B assessment of the #acs("eBPF")-based
      scheduler and interrupt
        entropy sources with measurements in a #ac("KVM") guest: distribution,
        min-entropy and restart tests (chapter 4)],
      [Configurations of the new entropy sources, of #ac("AIS") 20/31 3.0 NTG.1,
        DRG.3 and DRG.4, and of the #ac("SP") 800-90C reseeding limits (chapter
        5)],
      [#ac("SP", cap: true) 800-90C analysis updated from the draft of 2021 to
      the final
        version of September 2025],
      [#ac("FIPS", cap: true) 140-2 #ac("IG") 7.18 analysis mapped to
      #ac("FIPS") 140-3 #ac("IG") D.J and D.K;
        bibliography with #ac("SP") 800-90A/C, #ac("AIS") 20/31, the #ac("FIPS")
        #ac("IG", pl: true) and the #ac("XDRBG")],
      [Hardening, interface specification and testing as chapters 6 to 8;
        glossary and appendix of the #ac("AIS") 20/31 requirements],
    )),
  )
}
