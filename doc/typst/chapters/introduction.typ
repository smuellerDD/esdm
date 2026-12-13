#import "../template.typ": *

= Introduction <sec:introduction>

The documentation of the #ac("ESDM") addresses the three audiences that #ac("SP") 800-90C
@sp80090c names in its section 1.1 – developers, testing labs and users:

- developers who design and implement random bit generators that are to be
  validated, by the #ac("CMVP") and the #ac("CAVP") of #ac("NIST") or in an
  evaluation according to #ac("AIS") 20/31 of the German #ac("BSI"), and who
  integrate the #ac("ESDM") or extend it, e.g. with their own entropy
  source;

- testing labs and auditors who perform the validation tests and evaluate
  the constructions and who need to know how the #ac("ESDM") works and which
  configuration and which interface meets which requirement of #ac("FIPS")
  140-3, #ac("SP") 800-90 and #ac("AIS") 20/31;

- users who install the #ac("ESDM") in their systems alongside or instead of
  the random number generator of the Linux kernel and who need to know what
  it provides and how to operate it.

#par(first-line-indent: 0pt)[Section @sec:document-structure states where
each audience should start.]

The #ac("ESDM") has three purposes. It is a random number generator for
Linux that manages its entropy sources and #ac("DRNG", pl: true) in user
space. It is a toolkit for random number generation in regulated
environments. Its components, entropy sources, entropy rates, seeding
strategy and output paths are selected and configured. An integrator thus
tailors a random number generator to the requirements of #ac("FIPS") 140-3
and #ac("SP") 800-90 of #ac("NIST") or of #ac("AIS") 20/31 of the #ac("BSI")
and to the system it runs on. Finally, its upstream source tree provides
the integration for the following consumers of random numbers. They
require no integration code: the OpenSSL providers, the devices for a
hypervisor that passes random numbers to its guests, the replacements of
`/dev/random` and `getrandom()` for unmodified software, and the #ac("EGD")
interface for libgcrypt and sandboxed services. With these, the generation
of all keys of a system can be moved out of the kernel: the consumers in
user space – a TLS library, an SSH daemon, the key exchange daemon of a
VPN – obtain their key material from the #ac("ESDM"). Only the values that
the kernel generates itself remain with the random number generator of the
kernel; they need not be secret, such as the #ac("IV", pl: true) of AES-CBC
that the XFRM stack generates for IPsec. As the kernel thus continues to
use its own generator, the #ac("ESDM") also seeds it, with
`esdm-kernel-seeder` (section @sec:usage-kernel-rng). Chapter
@sec:configurations states which configuration meets which requirement, section
@sec:if-deployment which components a system needs, and chapter
@sec:integrations how each consumer is connected.

The #ac("ESDM") originated from the
#link("https://www.chronox.de/lrng")[#ac("LRNG")] patch series. Managing
entropy sources requires the privileges of kernel code only where it
observes the kernel, in the interrupt and scheduler hooks. The #ac("ESDM") is
therefore the #ac("LRNG") patch series converted into user space; section
@sec:rationale compares the alternatives and states the cost of the
decision. After its initialization, the #ac("ESDM") executes without
privileges (section @sec:isolation).

The design of the #ac("ESDM") has the goals G-1 to G-11. Each goal carries
its identifier throughout this document:

/ G-1: The #ac("ESDM") manages the proper seeding and reseeding of
  #ac("DRNG", pl: true). It also provides internal entropy sources, which it
  fully controls, and interfaces to obtain data from external entropy sources.

/ G-2: The #ac("ESDM") provides an #ac("API") and #ac("ABI") compatible
  replacement for the Linux device files `/dev/random` and `/dev/urandom` and
  for the `getrandom(2)` and `getentropy(3)` calls of the C library. All code
  of these interfaces runs in user space with limited or no privileges.

/ G-3: The #ac("ESDM") is modular. Separate processes and libraries implement
  the Linux interfaces above, and the core library has few dependencies.

/ G-4: The #ac("ESDM") provides all user-visible behavior of the kernel
  `/dev/random` as well, such as one #ac("DRNG") instance per #ac("CPU"),
  limited to the number of worker threads (section @sec:numa).

/ G-5: To limit the impact on massively parallel systems, the #ac("ESDM")
  takes no lock that all requests share exclusively: a request locks only the
  #ac("DRNG") instance that serves it (G-4). The prediction resistance path
  is the exception, as it has one instance.

/ G-6: The #ac("ESDM") handles modern computing environments without a
  degradation of entropy, e.g. virtualized environments, systems with
  #ac("SSD", pl: true) and systems without #ac("HID", pl: true) or block
  devices.

/ G-7: The design of the #ac("ESDM") allows quantitative testing of the
  entropy behavior.

/ G-8: The #ac("ESDM") uses testable and widely accepted cryptography for
  conditioning.

/ G-9: The #ac("ESDM") allows cipher implementations backed by
  architecture-specific optimized assembler code or by hardware accelerators.
  They can lower the #ac("CPU") cost of generating random numbers, which
  saves power and battery time.

/ G-10: The #ac("ESDM") separates the cryptographic processing from the
  entropy source maintenance, so that either can be replaced.

/ G-11: The #ac("ESDM") offers configurations that let vendors apply the
  settings their environment needs, among them the configurations for
  #ac("FIPS") 140-3, #ac("SP") 800-90C and #ac("AIS") 20/31 of chapter
  @sec:configurations.

#par(first-line-indent: 0pt)[The design does not pursue the following
objectives. The non-goals NG-1 to NG-6 bound the goals and the claims of
this document:]

/ NG-1: Random numbers for consumers that use no interface of the
  #ac("ESDM"). The kernel keeps its own generator for the values it generates
  itself. A statically linked program, a program that invokes the system call
  directly, process 1 and a process that embeds `libesdm.so` obtain their
  random numbers from the kernel (sections @sec:using-c and @sec:limits).

/ NG-2: Service before the server runs. The #ac("ESDM") offers nothing in
  early boot (section @sec:rationale).

/ NG-3: An entropy assessment of the entropy sources that the #ac("ESDM")
  does not implement itself. It treats them as black boxes; the entropy rate
  credited to each is a decision of the integrator (chapter
  @sec:configurations).

/ NG-4: A validation. This document states which configuration meets which
  requirement; it shows no validation by the #ac("CMVP") or the #ac("CAVP")
  and no evaluation according to #ac("AIS") 20/31, and it claims nothing for
  the default build (section @sec:limits).

/ NG-5: A network service. All interfaces of the #ac("ESDM") are local.

/ NG-6: Protection against the attackers that the assumptions of the
  attacker model exclude, among them root, the kernel, the hypervisor and
  physical attackers (section @sec:attacker-model).

#par(first-line-indent: 0pt)[The document traces one chain from these goals
to the evidence. The goals lead to the design decisions DD-1 to DD-15
(section @sec:rationale), each of which names the goal, the requirement or
the threat it serves and the code that implements it. The regulatory
requirements are answered by the cryptographic and algorithmic mechanisms of
the design, and each threat of the attacker model has one treatment:
cryptography, hardening, acceptance with its reason, or exclusion with the
assumption it rests on. Section @sec:traceability holds two trace tables:
table @tab:goal-trace from the goals to the design decisions and the
implementation and table @tab:req-trace from the regulatory requirements to
the mechanisms. Table @tab:threats of section @sec:attacker-model leads from
the threats to their treatment.
Section @sec:validation states for each of these elements which verification
is necessary, which exists and what is not verified.]

== Properties Offered by the ESDM <sec:properties>

The #ac("ESDM") relieves users of managing the #ac("DRNG") and its seeding
status. It also has the following properties:

- A random number generator in user space

  - The generator runs as the daemon `esdm-server` or as the library
    `libesdm` linked into a program. The entropy sources that the default
    build credits – the Jitter #acs("RNG"), the #ac("CPU") and the kernel
    #ac("RNG") – are read from user space, so that no kernel module and no
    kernel patch is required (table @tab:es-overview).

  - Kernel code is optional and confined to the places where the kernel has
    to be observed or served: the kernel module `esdm_es` with the interrupt
    and the scheduler entropy source, #ac("eBPF") programs as their
    alternative on a stock Linux kernel, and the kernel module `esdm_cdev`
    for device files (section @sec:if-deployment).

  - The #ac("ESDM") server uses its root privileges only for its
    initialization and then drops them permanently to an unprivileged user
    (section @sec:isolation). The Linux interfaces providing `/dev/random`,
    `/dev/urandom` and the associated proc files execute with limited
    privileges.

  - The #ac("ESDM") maintains one #ac("DRNG") instance per #ac("CPU"),
    limited to the number of worker threads, and no lock that all requests
    share exclusively (section @sec:numa).

- A toolkit for regulated environments, not a fixed system

  - The #ac("ESDM") is built and configured for the applicable requirements:
    build options select the configurations for #ac("SP") 800-90C,
    #ac("FIPS") 140-3 and the classes NTG.1, DRG.3 and DRG.4 of #ac("AIS")
    20/31; each entropy source is enabled and credited individually; the
    output path determines what a caller receives (chapter
    @sec:configurations).

  - The #ac("ESDM") consists of a generator and of optional components
    around it: frontends, entropy sources, kernel modules, client libraries
    and tools. An integrator chooses the subset a system needs. Only the
    generator is mandatory; an installation may consist of the server and
    one client library, or replace every random number interface of Linux.
    Section @sec:if-deployment shows which component creates each
    interface, minimal configurations and when the kernel module `esdm_es`
    is required.

  - The build-time configuration adapts the #ac("ESDM") to different use
    cases (chapter @sec:build-options). Optional code that is not compiled
    in is reduced to no-ops. The seeding rule is selected at build time: the
    default rule or the NTG.1 rule of #ac("AIS") 20/31 for the Jitter
    #acs("RNG") in its NTG.1 mode (section @sec:seed-levels).

- Interfaces for unmodified software

  - The #ac("ESDM") replaces `/dev/random` and `/dev/urandom` with device
    files of its own, and `getrandom(2)` and `getentropy(3)` with a client
    library, and it offers an #ac("RPC") interface, an #ac("EGD") socket and
    providers for cryptographic libraries (section @sec:interfaces, chapter
    @sec:integrations). Optionally, the kernel module `esdm_cdev` serves the
    device files `/dev/esdm_random`, `/dev/esdm_urandom`, `/dev/esdm_pr` and
    `/proc/esdm` from the #ac("ESDM") via its #ac("EGD") socket. The device
    files of the kernel remain unchanged.

  - The #ac("ESDM") provides an interface for random numbers with prediction
    resistance, i.e. with an immediate reseed, which returns only as many
    bits of data as entropy was available. This supports chaining
    #ac("DRBG", pl: true) compliant with #ac("SP") 800-90C (section
    @sec:rbgc).

- Entropy sources

  - The #ac("ESDM") manages several entropy sources side by side and
    concatenates their data for a seed: the Jitter #acs("RNG"), the
    #ac("CPU"), the kernel #ac("RNG"), `/dev/hwrng`, a #ac("TPM") 2.0, the
    interrupt and scheduler timing, and one external entropy source. Table
    @tab:es-overview states for each its default rate, its health tests,
    the evidence for the rate and the sources it shares its noise with.

  - The external entropy source is a separate process, the provider, which
    connects a device without code of its vendor in the #ac("ESDM"). The
    source tree contains providers for PKCS\#11 tokens, for smart cards
    over PC/SC and for #ac("KMIP") servers, and a library to write others
    (section @sec:ext-es).

  - The interrupt and scheduler entropy sources of the #ac("ESDM") kernel
    module ship with all required test tools and share one full #ac("SP")
    800-90B assessment (chapter @sec:kernel-es-assessment, section
    @sec:90b-3151). Where the kernel module is present, the #ac("ESDM")
    credits the interrupt entropy source by default, and it credits at most
    one of the two.

  - The #acs("eBPF")-based scheduler and interrupt entropy sources run
    their health tests inside their #ac("eBPF") programs, in the modes that
    section @sec:health-tests names. By default, the #ac("ESDM") credits them with no
    entropy until their entropy rate has been measured with the provided
    tools in the environment they are deployed in (chapter
    @sec:ebpf-assessment).

- Sole use of cryptography for data processing

  - The #ac("ESDM") conditions entropy data only with cryptographic operations
    that have a mathematical description (section @sec:data-processing): a
    hash, the XDRBG-256 of the entropy pools and the #ac("DRBG") of the kernel
    module `esdm_es`. The number of steps is small, so that the entropy can
    be traced through every step (section @sec:90b-3151).

  - The #ac("ESDM") builds on standardized cryptographic primitives – the
    hash, the #ac("XOF") and, in the default configuration, the #ac("SP")
    800-90A #ac("DRBG") of its crypto backend – and tests them with
    known-answer tests (section @sec:self-tests). The XDRBG-256 over
    SHAKE256 is a published construction @xdrbg that is not yet in the list
    of vetted conditioning components of #ac("SP") 800-90B section 3.1.5.1.1;
    section @sec:90b-3151 states the grounds on which the #ac("ESDM") treats
    it as one.

  - The cryptographic processing is separated from the management of the
    entropy sources, and the crypto backend is selected at build time
    (sections @sec:flexible-design and @sec:backends).

- Hardening and reaction to system events

  - An attacker model names the assets, the attackers and the assumptions;
    every threat has one treatment (section @sec:attacker-model), and
    chapter @sec:hardening describes the measures: secrets in memory,
    privileges and isolation, the systemd sandbox, bounded input.

  - The #ac("ESDM") reseeds its #ac("DRNG") instances when the system
    resumes from a suspend and when a virtual machine is cloned or restored
    from a snapshot, where it is notified of the event (section
    @sec:vm-clone).

- Performance

  - Section @sec:usage-performance gives the latency and the throughput of
    the #ac("RPC") interface on one system.

  - The interrupt and the scheduler entropy source of the kernel module
    perform little work per event: they read a timestamp, divide it, run
    the health tests and store 64 bits in a ring; the conditioning happens
    later, in process context (section @sec:irq-processing). This document
    reports no measurement of the cost per event.

- Verification

  - Self tests cover the deterministic components (#ac("DRNG"), hash and
    XDRBG-256 implementation) and every entropy source, at start-up in every
    mode, periodically and on demand. In #ac("FIPS") mode, a power-on self
    test also verifies the integrity of the #ac("ESDM") (section
    @sec:self-tests).

  - Run-time health tests of the raw, unconditioned data of the scheduler
    and the interrupt entropy sources identify a degradation of the
    available entropy, e.g. by a timer of reduced resolution in a virtual
    machine (section @sec:vm-entropy). In the default configuration, none
    of the health tests of #ac("SP") 800-90B runs on these entropy sources;
    section @sec:health-tests states which test runs in which mode.

  - The concurrent parts of the design – seeding, the frontends, the
    servers and the kernel modules – are modeled in TLA+ and model checked
    (section @sec:design-fv); the models are documented in the formal
    verification report.

  - Fully automated regression tests cover #ac("ESDM") functions in different
    configurations and allow an unattended functional verification
    (chapter @sec:testing). The test suite validates the software hash,
    #ac("XOF") and #ac("DRNG") implementations in use with known-answer
    tests (section @sec:test-suite).

  - Stress tests cover the code paths for data and mechanism (de)allocations
    and the code paths covered by locks. Fuzz harnesses cover the #ac("RPC") and
    #ac("EGD") interfaces and the protocol of the external entropy source
    (section @sec:fuzzing).

  - Test interfaces cover all operational stages of the #ac("ESDM"). The
    kernel module also samples its raw entropy event data at boot time
    (section @sec:test-interfaces).

- Configurations for #ac("SP") 800-90C and #ac("AIS") 20/31

  - The #ac("ESDM") provides a configuration compliant with #ac("SP") 800-90C
    @sp80090c following the RBG2(NP) and the RBG2(P) construction methods. The
    #ac("DRNG") instance of the prediction resistance path meets the
    requirements of the RBG3(RS) construction when only physical entropy
    sources are credited with entropy, subject to the reservations stated in
    section @sec:90c-constructions.

  - The #ac("ESDM") provides configurations for the classes NTG.1, DRG.3 and
    DRG.4 of the German #ac("AIS") 20/31 version 3.0
    @ais2031 (section @sec:ais2031).

== Document Structure <sec:document-structure>

#include "document-set.typ"

#par(first-line-indent: 0pt)[This design document states what the
#ac("ESDM") is and why its claims hold:]

- Chapter @sec:design gives the design of the #ac("ESDM"), with references
  to its source code.

- Chapters @sec:kernel-es-assessment and @sec:ebpf-assessment provide the
  statistical testing and the #ac("SP") 800-90B assessment of the interrupt, the
  scheduler and the #acs("eBPF")-based entropy sources.

- Chapter @sec:configurations gives the configurations meeting #ac("SP")
  800-90B, #ac("SP") 800-90C, #ac("FIPS") 140-3 and #ac("AIS") 20/31.

- Chapter @sec:hardening describes the secure implementation and the
  hardening.

- Chapter @sec:interface-spec specifies the external interfaces and their
  protocols.

- Chapter @sec:testing describes how the #ac("ESDM") is tested and how to run
  and write the tests, and relates the verification to the goals, the
  requirements, the threats and the design decisions.

- The appendices cover the thanks, the entropy measurements, the glossary with the terms
  of #ac("NIST") and the #ac("BSI"), the acronyms, the symbols, the
  references, the license, the change log and the requirements of #ac("AIS")
  20/31. The lists of figures and tables close the document.

#par(first-line-indent: 0pt)[The model checking of the concurrent parts is
part of the design (section @sec:design-fv); its models are documented in
the formal verification report.]

#paragraph[Referencing the documents][The documents are not the
documentation of an evaluation. Their parts are arranged and labeled
so that such documentation can refer to them. Interfaces, subsystems,
modules and security domains carry identifiers (IF-…, SS-…, M-…, D-…). So do
the goals and non-goals (G-…, NG-…), the design decisions (DD-…), the
regulatory requirement groups (R-…) and the assets, attackers, assumptions
and threats of the attacker model (A-…, AT-…, AS-…, T-…).
Table @tab:cc-map names the parts that the assurance families of the Common
Criteria address. The table serves as orientation; it makes no claim of
conformance.]

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (auto, 1.3fr, 1.8fr),
    table.header([Assurance family], [Subject], [Parts of the documents]),
    [ADV_ARC], [Security architecture: domains, self-protection,
      non-bypassability, secure start-up], [Attacker model and security
      domains (sections @sec:attacker-model, @sec:security-domains),
      start-up and privilege drop (section @sec:isolation), protection of
      secrets (section @sec:secrets), output only after self tests and
      seeding (section @sec:output-gate), fallback of the drop-in
      interfaces (section @sec:attacker-model)],
    [ADV_FSP], [External interfaces], [Interface specification (chapter
      @sec:interface-spec), protocols in detail (sections
      @sec:if-rpc-framing, @sec:if-egd, @sec:ext-es), command lines (chapter @sec:tools)],
    [ADV_TDS], [Subsystems, modules and their interactions], [Subsystems
      and modules (section @sec:decomposition), processes (section
      @sec:processes), data processing and seeding (sections
      @sec:data-processing, @sec:seeding), state machines (section
      @sec:state-machines), data structures (section @sec:data-structures)],
    [ADV_IMP], [Implementation], [Source code (section @sec:source-code),
      code structure (section @sec:code-structure)],
    [AGD], [Guidance for installation and operation], [Chapters
      @sec:building-installing, @sec:build-options, @sec:usage, @sec:tools;
      compliant configurations and their limits (chapter
      @sec:configurations)],
    [ALC], [Life cycle: build, updates, flaw reporting], [Sections
      @sec:usage-updating, @sec:protocol-compat, @sec:vuln-reporting,
      @sec:ci],
    [ATE], [Tests], [Chapter @sec:testing, with what is not tested
      automatically (section @sec:test-gaps) and what is not verified (section
      @sec:validation); model checking (chapter @sec:formal-verification)],
    [AVA], [Vulnerability analysis], [Attacker model with the treatment of
      every threat (section @sec:attacker-model, table @tab:threats), limits (section @sec:limits), security
      tests and fuzzing (sections @sec:security-tests, @sec:fuzzing),
      findings of the model checking (section @sec:fv-findings)],
  )
}
, caption: [Parts of the documents by the assurance families of the Common
  Criteria]) <tab:cc-map>

#par(first-line-indent: 0pt)[Recommended starting points:]

/ Testing labs and auditors: chapter @sec:design for the architecture, the
  data processing and the seeding on which the claims rest, chapter
  @sec:configurations for the compliant configurations and appendix
  @sec:ais2031-requirements for the requirements of #ac("AIS") 20/31, then the
  assessments of chapters @sec:kernel-es-assessment and @sec:ebpf-assessment,
  the measurements of appendix @sec:measurements, and chapters @sec:hardening
  and @sec:testing on how the #ac("ESDM") is built and tested.

/ Administrators and users: this introduction, chapters
  @sec:building-installing, @sec:usage, @sec:tools and @sec:integrations, and
  the interfaces of section @sec:interfaces.

/ Developers: chapter @sec:development, then the architecture and the
  data processing of chapter @sec:design, chapter @sec:testing and the test
  interfaces of section @sec:test-interfaces.

== Source Code Availability <sec:source-code>

The source code, the documentation and the test code for all tests described
here are available at
#link("https://www.chronox.de/esdm")[`https://www.chronox.de/esdm`] and
#link("https://github.com/smuellerDD/esdm")[
`https://github.com/smuellerDD/esdm`.]
