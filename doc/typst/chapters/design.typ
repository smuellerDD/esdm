#import "../template.typ": *
#import "../packet.typ": exchange, exchanges, field, command
#import "../auxpool.typ": aux-accounting, aux-retirement

= ESDM Design <sec:design>

Figure @fig:big-picture gives an overview of the #ac("ESDM") processing and
its components.

#figure(
  image("../figures/big-picture.svg", width: 100%),
  caption: [#ac("ESDM", cap: true) Overview],
) <fig:big-picture>

The shades classify the entropy sources that the #ac("ESDM") manages: darker
shades mark the internal entropy sources of the kernel module, lighter shades
the internal #acs("eBPF")-based ones and gray the external ones. The auxiliary
pool and the timestamp follow.

The #ac("ESDM") distinguishes fast entropy sources, which provide entropy at
the time of request, from slow ones, which collect data over time into an
entropy pool.

The entropy sources under full control of the #ac("ESDM") are called the
internal entropy sources. All of them measure the timing of related events, so
at most one of them is credited with entropy (section @sec:es-overview). The
internal entropy sources are:

- The column Sched refers to the scheduler entropy source of the kernel
  module `esdm_es` (`kernel/esdm_es`) that feeds per-#acs("CPU") rings with the
  timestamps of task wakeups. When the #ac("ESDM") seeds the #ac("DRNG"), a
  #ac("DRBG") of the kernel module conditions the timestamps of these
  rings.

- The column #ac("IRQ") refers to the interrupt entropy source of the same
  kernel module, with the same architecture: per-#acs("CPU") rings of
  interrupt timestamps, conditioned with a #ac("DRBG").

- The lighter columns #ac("IRQ") #ac("eBPF") and Sched #ac("eBPF") refer to the
  #acs("eBPF")-based interrupt and scheduler entropy sources that collect the
  same event timing on a Linux kernel without patches: #ac("eBPF") programs
  record the time between successive context switches or interrupts, which the
  #ac("ESDM") conditions with a dedicated XDRBG-256 pool.

#par(first-line-indent: 0pt)[The #ac("ESDM") expects its external entropy
sources to be fully self-contained. It only requests data from them and expects
the entropy estimate provided with the data to be correct. The external entropy
sources are:]

- The auxiliary pool collects data from external entropy sources that deliver
  data at times the #ac("ESDM") cannot control.

- The #ac("CPU") entropy source obtains data from a source in the #ac("CPU"), if
  present, such as RDSEED on Intel #ac("CPU", pl: true).

- The Jitter #acs("RNG") entropy source is provided by the Jitter #acs("RNG")
  library in user space and by the Jitter #acs("RNG") of the Linux kernel
  crypto #ac("API").

- The meson option `es_kernel` (enabled by default) turns the random number
  generator behind the `getrandom` system call into an entropy source.

- The Linux hardware random number generator (`/dev/hwrng`) may obtain data
  from various hardware sources, including a #ac("TPM") 2.0.

- The random number generator of a #ac("TPM") 2.0 is accessed via its resource
  manager device.

- An external entropy source is developed outside of the #ac("ESDM") and served
  by a separate process over a Unix domain socket. An example is
  `esdm-es-pkcs11`, which serves the random number generator of a
  #acs("PKCS")\#11 token.

#par(first-line-indent: 0pt)[The #ac("ESDM") requests data from all external and
internal entropy sources in the same way and concatenates it; sections
@sec:dp-seed-buffer and @sec:seed-levels name the exceptions. It handles
situations in which one or more entropy sources return little or no entropy.]

Chapter @sec:kernel-es-assessment provides the complete entropy assessment of
the interrupt and the scheduler entropy sources of the kernel module, chapter
@sec:ebpf-assessment that of the #ac("eBPF") entropy sources. All other
entropy sources are black boxes to the #ac("ESDM"): each provides its own
entropy assessment, which supports the entropy the #ac("ESDM") credits for
it. The #ac("ESDM") processes the data of all entropy sources as
specified in section @sec:data-processing, which follows #ac("SP") 800-90C
@sp80090c section 3.1 item 3 for the concatenation and section 3.2 for the
conditioning; section @sec:90c-constructions maps the stages to the
constructions of #ac("SP") 800-90C.

Figure @fig:interfaces shows the interfaces to obtain random numbers: the
Linux #ac("RNG") interfaces on the left, the additional ones on the right.

#figure(
  image("../figures/interfaces.svg", width: 95%),
  caption: [#ac("ESDM", cap: true) Interfaces To Obtain Random Numbers],
) <fig:interfaces>

Compile-time options enable or disable each type of interface selectively.
The #ac("EGD") interface (meson option `esdm-server-egd`) is in addition
requested at runtime: the server serves it on a socket it is given (section
@sec:usage-egd). A server built without the #ac("RPC") interface serves it
in any case. The types of interfaces are:

- Linux #ac("RNG") interfaces: `/dev/random`, `/dev/urandom`, the `getrandom`
  system call and the `getentropy` C-library wrapper. These interfaces behave
  identically to those of the kernel #ac("RNG"), which allows the #ac("ESDM")
  to act as a drop-in replacement: the #ac("CUSE") daemons bind-mount their
  device files over `/dev/random` and `/dev/urandom`, and
  `libesdm-getrandom.so` replaces `getrandom` and `getentropy` in the
  processes that load it. The #ac("ESDM") thus serves unmodified software.
  When these components are not compiled (meson options `linux-devfiles` and
  `linux-getrandom`), the #ac("ESDM") operates in parallel with the kernel
  #ac("RNG"): it serves only software that uses the interfaces below, and all
  other software continues to use the kernel #ac("RNG").

- The #ac("ESDM") exports the Unix domain sockets of the #ac("RPC") interface,
  `esdm-rpc-unpriv.socket` and `esdm-rpc-priv.socket`, to `/run`; the meson
  options `esdm-server-rpc-path-unprivileged` and
  `esdm-server-rpc-path-privileged` configure their directories. Applications
  can use them directly, but this is not recommended: their protocol is not
  stable and can change from one version to another.

- The #ac("ESDM") #ac("RPC") library wraps these Unix domain sockets and offers
  a stable #ac("API").

- The #ac("ESDM") server optionally serves the protocol of the #ac("EGD") on the
  sockets `esdm-egd.socket` and `esdm-egd-pr.socket` (section @sec:egd). The
  protocol is minimal, with a one-byte command and a one-byte length (section
  @sec:if-egd), so its parser in the server is small. The client library
  `libesdm_egd_client`, the OpenSSL RAND providers based on it and the kernel
  module `esdm_cdev` use this interface.

- OpenSSL 3 RAND providers route the random number requests of OpenSSL to the
  #ac("ESDM"), either over the #ac("RPC") interface or over the #ac("EGD")
  interface.

- The #ac("ESDM") library holds the core of the #ac("ESDM"). An application
  can use it directly; the #ac("RPC") interface is the recommended choice,
  because a daemon that already uses the library provides it.

#par(first-line-indent: 0pt)[The #ac("ESDM") consists of these components:]

- `libesdm.so`: This library holds the core of the #ac("ESDM"). It implements
  the #ac("DRNG") and entropy source managers together with all entropy sources
  and cryptographic algorithms. The `esdm-server` listed below wraps this
  library. `esdm.h` exports and documents its #ac("API").

  An application that embeds the library instead of using the `esdm-server`
  configures the #ac("ESDM") with the options specified in `esdm_config.h`.

- `esdm-server`: The #ac("ESDM") server provides the #ac("RPC") server that
  encapsulates the #ac("ESDM") with its random number generator and the entropy
  source management. On start-up, it creates the Unix domain sockets named
  above, through which clients request its services.

  The server must be started as root. It performs its set-up with these
  privileges and then permanently drops them to an unprivileged user (option
  `--username`, `nobody` by default); section @sec:isolation gives the steps,
  and the attacker model of section @sec:attacker-model requires a user that
  nothing else uses. Section @sec:usage-systemd describes the start with the
  systemd units.

  The wrapper library `libesdm_rpc_client.so` accesses the #ac("RPC") interface
  of the #ac("ESDM") server. `esdm_rpc_client.h` specifies and documents its
  #ac("API").

  The `esdm-server` is the backend of all #ac("ESDM") components listed below.

  The Unix domain sockets of the `esdm-server` are only visible in their
  mount namespace. Where its services are required in several mount
  namespaces, the daemon is started in each of them or the files are made
  available by other means.

- `esdm-cuse-random`: The #ac("ESDM") #ac("CUSE") daemon creates a device file
  that behaves identically to `/dev/random`. It must be started as root. It
  implements reading, writing and #ac("IOCTL", pl: true) in an
  #acs("ABI")-compatible way.

  The creation and the destruction of the device file are each one atomic
  operation, a bind mount, so the daemon can be started and stopped at any
  time while the Linux #ac("OS") runs (section @sec:usage-systemd). Like the sockets
  of the `esdm-server`, the bind mount is only visible in its mount namespace.

- `esdm-cuse-urandom`: This daemon corresponds to `esdm-cuse-random`, but its
  device file behaves like `/dev/urandom`.

- `esdm-proc`: This #ac("FUSE") file system implements all files found on a
  Linux system under `/proc/sys/kernel/random` but points them to the
  #ac("ESDM") server: `boot_id`, `uuid`, `entropy_avail`, `poolsize`,
  `write_wakeup_threshold`, `urandom_min_reseed_secs` and, in addition,
  `esdm_type`, which provides the status of the #ac("ESDM"). The #ac("ESDM")
  needs this process to provide all interfaces. The `random(4)` man page
  describes the files. The kernel also exports the
  `/proc/sys/kernel/random` information as `sysctl(8)`; `esdm-proc` does not
  cover this interface.

- `libesdm-getrandom.so`: The library provides a wrapper for the `getrandom`
  and `getentropy` Linux C-library calls. The library is applied to other
  consumers in one of these ways:

  - Use `LD_PRELOAD="/path/to/libesdm-getrandom.so"` with the intended
    application.

  - Add the library to `/etc/ld.so.preload` for a system-wide replacement.

  - Compile the application or library with these options:

    - `LDFLAGS += -Wl,--wrap=getrandom,--wrap=getentropy`
    - `LDFLAGS += -lesdm-getrandom`

  Process 1 and processes embedding `libesdm.so`, such as the `esdm-server`,
  use the `getrandom` system call of the kernel.

- `esdm-kernel-seeder`: The daemon draws random data from the #ac("ESDM") server
  and inserts it into the Linux kernel #ac("RNG") periodically. This is
  required when the interrupt entropy source of the kernel module deprives the
  kernel #ac("RNG") of its interrupt entropy.

- `esdm-tool`: The tool interacts with the #ac("ESDM") server: it shows the
  status of the #ac("ESDM"), obtains random numbers, triggers the self tests,
  runs performance and stress tests and creates the reference values of the
  #ac("FIPS") integrity test. The systemd unit
  `esdm-wait-until-fully-seeded.service` is based on it.

- `esdm-server-signal-helper`: The tool notifies the #ac("ESDM") server about
  the suspend and the resume of the system.

- `libesdm_aux_client.so`: The library allows an external entropy provider to
  wait until the #ac("ESDM") server needs entropy for its auxiliary pool
  (`esdm_aux_client.h`).

- `libesdm_egd_client.so`: The library is the client of the #ac("EGD")
  interface of the #ac("ESDM") server (`esdm_egd_client.h`).

- OpenSSL providers: `libesdm-rng-provider.so`, `libesdm-rng-provider-pr.so`
  and `libesdm-seed-src-provider.so` use the #ac("RPC") interface,
  `libesdm-egd-provider.so` and `libesdm-egd-provider-pr.so` the #ac("EGD")
  interface.

- `libesdm_es_ext.so`: External entropy sources are developed against this
  library (`esdm_es_ext.h`), see section @sec:ext-es. `esdm-es-pkcs11`,
  `esdm-es-pcsc` and `esdm-es-kmip` are providers based on it.

- `esdm-getrawentropy`, `esdm-ebpf-collect` and `esdm-extractlsb`: These tools
  obtain and process the raw noise data of the entropy sources of the kernel
  module and of the #acs("eBPF")-based entropy sources for their entropy
  assessment, see section @sec:test-interfaces.

- `esdm_es` (`kernel/esdm_es`): The kernel module provides the interrupt and
  the scheduler entropy sources, see sections @sec:irq-processing and
  @sec:sched-events.

- `esdm_cdev` (`kernel/esdm_cdev`): The kernel module serves the random
  numbers of the #ac("ESDM") through the character devices `/dev/esdm_random`,
  `/dev/esdm_urandom` and `/dev/esdm_pr` and the directory `/proc/esdm`. It is
  the counterpart of the #ac("CUSE") daemons in the kernel and leaves the
  devices of the kernel untouched. It obtains its data from the #ac("ESDM")
  over the #ac("EGD") interface, see section @sec:egd.

== Attacker Model and Non-Goals <sec:attacker-model>

The attacker model names the assets, the attackers with their capabilities,
the assumptions and, for each pair of attacker and asset, the threat with its
treatment. Assets, attackers, assumptions and threats carry identifiers, so
that chapter @sec:hardening and the tests can assign a measure to the threat
it counters. The #ac("ESDM") protects three assets:

/ A-STATE: the internal states of the #ac("DRNG") instances, of the auxiliary
  and conditioning pools and of the entropy sources, including the seed
  buffers, with their confidentiality and integrity. They exist in the
  security domains D-KERNEL and D-SERVER only. The noise source of an
  external entropy source lies in the domain of its provider (section
  @sec:security-domains).
/ A-OUTPUT: the random numbers delivered to a consumer, with their
  unpredictability to everyone except that consumer, before and after the
  delivery of other random numbers, and their origin in the #ac("ESDM").
/ A-AVAIL: the availability of random numbers to the consumers that wait for
  them and the absence of output before the #ac("ESDM") is operational.

#par(first-line-indent: 0pt)[The model rests on these assumptions. A threat
that an assumption excludes is out of scope, and the protection against it
is a non-goal of the design (NG-6 of chapter @sec:introduction):]

/ AS-PLATFORM: The kernel, the hardware and the hypervisor are trusted. An
  attacker with their privileges reads the state or replaces the code. The
  assumption includes that the platform separates the processes. One
  violation of this assumption is nevertheless treated, as defense in depth:
  a microarchitectural defect of the #ac("CPU") through which a process reads
  memory of another process (T-24).
/ AS-USER: Root and every process of the user the daemons drop to are
  trusted: they likewise read the state or replace the code. With the default
  user `nobody`, these include processes the operator does not associate with
  the #ac("ESDM"), because other software also runs as `nobody`. Such a
  process can signal the daemons and, where the kernel permits it, trace
  them. It cannot write the semaphores and the shared memory segment the
  daemons synchronize with: the server creates them as root with the
  mode 0644. The daemons open both at their start, before they drop their
  privileges. They use an existing semaphore only if root or the user they
  start as owns it and an existing segment only if one of the two created it.
  The assumption therefore holds only for an installation that runs the
  daemons as a user that nothing else uses (option `--username`, section
  @sec:usage-hardening). `esdm-proc` has no such option and always drops to
  `nobody`. Choosing the user is the responsibility of the operator, and
  the default configuration does not meet the assumption.
/ AS-PHYSICAL: No physical attack takes place, such as fault injection or
  power and electromagnetic analysis, and no timing side channel exists beyond
  the properties of the crypto backend.
/ AS-BACKEND: The crypto backend is trusted to implement its primitives as
  specified. The self tests detect the deviations that a known answer reveals
  (section @sec:self-tests) and no others.
/ AS-ES: An entropy source delivers the entropy it is credited with, and the
  credited entropy sources are independent beyond the rules the #ac("ESDM")
  enforces (section @sec:es-overview). The #ac("ESDM") cannot verify the
  claim of a vendor or the quality of a noise source beyond its assessment;
  the entropy rate credited is a decision of the integrator (chapter
  @sec:configurations).
/ AS-PROVIDER: The provider of an external entropy source is trusted once it
  is accepted (section @sec:ext-es).
/ AS-UNITS: The systemd configuration is trusted: the units start the
  daemons with the options and the sandbox they state.
/ AS-LOCAL: Attackers reach the #ac("ESDM") through local interfaces only.
  The #ac("ESDM") offers no network interface, and all its sockets are local.

#par(first-line-indent: 0pt)[Table @tab:attackers lists the attackers within
the scope of the design, their capabilities and the assets they threaten.]

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (auto, 1fr, 2.2fr, auto),
    table.header([Attacker], [Who], [Capabilities], [Assets]),
    [AT-LOCAL], [Unprivileged local user], [Connects to the unprivileged
      #ac("RPC") and #ac("EGD") sockets, requests random numbers at any rate
      it chooses,
      writes data, reads the status, runs code on the same
      #ac("CPU", pl: true)], [A-STATE, A-OUTPUT, A-AVAIL],
    [AT-STATE], [Attacker who has learned the state of a #ac("DRNG")], [Knows
      the state at one point in time, e.g. through a memory disclosure, a core
      dump, swap space, a forked process or a copy of the virtual machine],
      [A-STATE, A-OUTPUT],
    [AT-ES], [Attacker who influences entropy sources], [Predicts or controls
      some noise sources, e.g. interrupts through network traffic, or
      degrades a timer], [A-STATE],
    [AT-CLIENT], [Malicious client], [Sends malformed or oversized requests to
      a socket or a device of the #ac("ESDM")], [A-STATE, A-AVAIL],
    [AT-PROVIDER], [False provider], [Creates the socket of the external
      entropy source, or answers on it, to feed data credited with entropy],
      [A-STATE],
    [AT-DEVICE], [Stalling device], [A #ac("TPM"), `/dev/hwrng` or a provider
      that blocks], [A-AVAIL],
    [AT-FALLBACK], [Local user forcing the fallback], [Opens connections to
      the unprivileged #ac("RPC") socket, which every user may use, until the
      requests of other clients time out], [A-OUTPUT (origin)],
    [AT-DEFECT], [Attacker who exploits an unknown defect], [Reads memory or
      executes code with the rights of a process of the #ac("ESDM") through
      an unknown defect, e.g. a memory-safety defect in the parser of
      an interface or in the crypto backend], [A-STATE, A-OUTPUT, A-AVAIL],
  )
}
, caption: [Attackers within the scope of the design],
) <tab:attackers>

#paragraph[Threats and their treatment][Table @tab:threats lists the threats:
one for each pair of an attacker and an asset, or several where the attacker
threatens the asset in different ways, and the threats of the attackers that
the assumptions exclude. Each threat has exactly one treatment:]

/ Cryptography: a cryptographic or algorithmic mechanism of the design – the
  #ac("DRNG"), the conditioning, the health tests, the rules of seeding and
  reseeding, the self tests.
/ Hardening: a measure of the implementation, which chapter @sec:hardening
  describes with its availability, its cost and its verification (table
  @tab:hardening-threats).
/ Accepted: the threat remains, for the reason given.
/ Out of scope: an assumption excludes the threat.

#par(first-line-indent: 0pt)[The last column names the mechanism and, after
“Behind it”, the defense in depth that backs the treatment without being
part of it. Section @sec:validation states how each treatment is
verified.]

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (8.3em, 1fr, auto, 2.3fr),
    table.header([Threat, \ attacker, asset], [What the attacker does],
      [Treatment], [Mechanism]),
    [T-1 \ AT-LOCAL, A-STATE], [Learns the state from an interface or
      weakens it with the data it writes], [Cryptography], [The interfaces
      deliver output of a #ac("DRNG") or conditioned seed data and never
      state; data written by a user other than root is conditioned into the
      auxiliary pool and credited with no entropy (sections @sec:crypto and
      @sec:aux). Behind it: the process boundary of D-SERVER (DD-1)],
    [T-2 \ AT-LOCAL, A-STATE], [Calls a privileged operation: credits
      entropy, clears the pool, forces a reseed, changes a threshold],
      [Hardening], [Access control of the privileged operations: the mode
      0600 of the privileged #ac("RPC") socket, the check that the peer is
      root (`SO_PEERCRED`) for the privileged commands of the #ac("EGD")
      socket, `CAP_SYS_ADMIN` for the privileged #ac("IOCTL", pl: true) of
      the devices (section @sec:isolation). A #ac("CUSE") daemon that cannot
      look up its caller, as with `--pid_namespace`, accepts the user root
      without the capability. Behind it: the same peer check
      on every call of the privileged #ac("RPC") socket],
    [T-3 \ AT-LOCAL, A-OUTPUT], [Predicts the random numbers of another
      consumer from its own output of the same #ac("DRNG") instance],
      [Cryptography], [The #ac("DRNG") with a security strength of 256 bits,
      which updates its state in every generate operation (DD-3; sections
      @sec:crypto and @sec:architecture)],
    [T-4 \ AT-LOCAL, A-AVAIL], [Requests random numbers at any rate it chooses
      to exhaust the entropy or to delay other consumers], [Cryptography],
      [The output of the ordinary paths does not depend on the entropy
      available at the time of the request (DD-3); a request locks only the
      #ac("DRNG") instance that serves it (DD-4); one prediction resistance
      request at a time, the server never waiting within a request (section
      @sec:rpc). Behind it: the bounds on connections (section
      @sec:bounded-input)],
    [T-5 \ AT-LOCAL, A-AVAIL], [Obtains output before the #ac("ESDM") is
      operational], [Cryptography], [No output before the initial
      #ac("DRNG") is fully seeded and the self tests have passed (DD-7, DD-10;
      sections @sec:seed-levels and @sec:output-gate)],
    [T-6 \ AT-LOCAL, A-AVAIL], [Empties the entropy sources through the
      seed and prediction resistance paths or occupies the connections of
      the unprivileged #ac("RPC") socket or of the #ac("EGD") sockets],
      [Accepted], [The #ac("ESDM") has no quota
      per user. The #ac("EGD") server serves at most 2048 connections and
      closes none that is idle: a user who holds them all denies the
      interfaces that rest on #ac("EGD"), which have no fallback. The
      ordinary paths are served from instances that were
      fully seeded before, up to their limit without a full reseed
      (paragraph “Entropy consumption by unprivileged users” below)],
    [T-7 \ AT-FALLBACK, A-OUTPUT], [Moves the consumers of the drop-in
      interfaces to the kernel #ac("RNG")], [Accepted], [The fallback keeps a
      system running whose #ac("ESDM") has stopped (DD-12). The #ac("RPC") and
      #ac("EGD") client libraries, the OpenSSL providers and `esdm_cdev`
      report an error instead (paragraph “Fallback to the kernel” below)],
    [T-8 \ AT-STATE, A-STATE], [Obtains the state from memory that outlives
      its use: swap space, a core dump, a forked process], [Hardening],
      [Secrets wiped after use, locked in memory and kept out of core dumps
      (section @sec:secrets). A forked child receives `-EOPNOTSUPP` instead
      of output. Its fork handler clears only the states of the built-in
      #ac("DRNG", pl: true) (Hash #ac("DRBG"), ChaCha20): the state of a
      #ac("DRNG") of another crypto library, the pools and the seed buffers
      stay in the memory of the child (DD-15, section @sec:vm-clone). The
      server locks its memory and prevents core
      dumps only with `--memlock`, which the unit passes.
      Behind it: cleared call-used registers (section @sec:compiler-flags)],
    [T-9 \ AT-STATE, A-OUTPUT], [Computes the output delivered before the
      state was learned], [Cryptography], [Backtracking resistance of the
      #ac("DRNG", pl: true) and of the pools (sections @sec:crypto and
      @sec:components)],
    [T-10 \ AT-STATE, A-OUTPUT], [Computes the output delivered after the
      state was learned], [Cryptography], [Reseeds after $2^20$ requests,
      600 seconds or a bit threshold (DD-7, section @sec:seeding-triggers)
      and a reseed before every output block on the prediction resistance
      path (DD-8). Behind it: the loss of the fully seeded level after
      $2^30$ generate operations without a full reseed],
    [T-11 \ AT-STATE, A-OUTPUT], [Receives, from a clone or a restored
      snapshot of the virtual machine, the output of the original],
      [Cryptography], [Every #ac("DRNG") instance is seeded anew on a change
      of the #ac("VM") generation that the kernel module `esdm_es` reports
      (DD-15, section @sec:vm-clone). Without the module or the #ac("VM")
      generation device the clone diverges only with its next reseed
      (section @sec:limits)],
    [T-12 \ AT-ES, A-STATE], [Predicts or controls a noise source, so that
      a seed holds less entropy than it is credited with], [Cryptography],
      [Health tests on the raw data of the internal entropy sources, in the
      modes section @sec:health-tests names; an entropy rate per entropy
      source, e.g. 8 bits per 256 bits of data for the #ac("CPU") (DD-9).
      Behind it: the
      data of all entropy sources concatenated and conditioned together, so
      that the data of one cannot cancel the entropy of another (DD-5).
      Beyond the assessment of a source: AS-ES],
    [T-13 \ AT-CLIENT, A-STATE], [Corrupts the memory of the server with a
      malformed request], [Hardening], [Bounded input: lengths and indices
      are checked before anything is unpacked; a malformed request closes
      its connection (sections @sec:rpc and @sec:bounded-input). Behind it:
      the measures of T-17],
    [T-14 \ AT-CLIENT, A-AVAIL], [Exhausts the memory, the descriptors or
      the workers of the server with oversized or stalled requests],
      [Hardening], [Fixed bounds on message size, connections and time
      (section @sec:bounded-input). The #ac("EGD") server has no idle
      timeout: connections that are held open without a request stay within
      its bound of 2048 and occupy it (T-6)],
    [T-15 \ AT-PROVIDER, A-STATE], [Feeds data credited with entropy],
      [Hardening], [A provider is accepted only as root or as the configured
      user (`SO_PEERCRED`, `es_ext_peer_uid`; section @sec:ext-es). Behind
      it: the credit capped by the configured entropy rate, the joint
      conditioning (DD-5). A provider that is accepted and delivers less
      entropy than it claims: AS-PROVIDER],
    [T-16 \ AT-DEVICE, A-AVAIL], [Delays a seeding by not answering],
      [Hardening], [A deadline of 2 seconds per read; the entropy source is
      skipped until a probe succeeds (section @sec:seeding-slow)],
    [T-17 \ AT-DEFECT, A-STATE, A-OUTPUT], [Reads memory or executes code
      in a process of the #ac("ESDM")], [Hardening], [No measure excludes
      the defect; the treatment is defense in depth throughout. The compiler
      and linker hardening limits what the defect permits the attacker to do
      (section @sec:compiler-flags); the privilege drop, the namespaces and
      the sandbox of the units limit what code execution reaches beyond
      D-SERVER (sections @sec:isolation and @sec:systemd-sandbox); the
      processes of the frontends and of the providers keep their defects
      out of D-SERVER (DD-12). Within D-SERVER, A-STATE is not protected],
    [T-18 \ AT-DEFECT, A-OUTPUT], [Receives wrong output of a defective
      crypto backend], [Cryptography], [Known-answer self tests gate the
      output, and their failure is final (DD-10, sections @sec:self-tests
      and @sec:output-gate). A defect that no known answer reveals:
      AS-BACKEND],
    [T-19 \ AT-DEFECT, A-AVAIL], [Terminates the server], [Accepted], [The
      server is a single point of failure, the cost of DD-1. The drop-in
      interfaces fall back to the kernel #ac("RNG"), the others report an
      error, and the unit restarts the server after 5 seconds, at most 5 times
      in 500 seconds (`Restart=on-failure`, `RestartSec`, `StartLimitBurst`,
      `StartLimitIntervalSec` in `frontends/server/esdm-server.service.in`).
      An attacker who terminates the server more often stops the service
      until the operator starts it; without the unit, nothing restarts the
      server],
    [T-20 \ Root, the user of the daemons, kernel, hypervisor; all assets],
      [Reads the state or replaces the code], [Out of scope], [AS-PLATFORM,
      AS-USER; AS-UNITS for the units, which root maintains],
    [T-21 \ Physical or side-channel attacker; all assets], [Injects
      faults, measures power, emission or timing], [Out of scope],
      [AS-PHYSICAL. The leak between the processes of one system through a
      microarchitectural defect is T-24],
    [T-22 \ Network attacker; all assets], [Reaches an interface from
      another system], [Out of scope], [AS-LOCAL, NG-5. Behind it: the network
      namespace of the server and `PrivateNetwork` of its unit (sections
      @sec:isolation and @sec:systemd-sandbox)],
    [T-23 \ Any; A-OUTPUT], [Reads the random numbers after their
      delivery or attacks the output of the kernel #ac("RNG") that the
      drop-in interfaces serve while the #ac("ESDM") cannot be reached],
      [Out of scope], [The random numbers delivered are held in D-CLIENT,
      which the #ac("ESDM") does not control; the kernel #ac("RNG") falls
      under AS-PLATFORM (table @tab:interfaces)],
    [T-24 \ AT-LOCAL, A-STATE], [Reads memory of the server from another
      process through a microarchitectural defect of the #ac("CPU"), e.g. a
      transient-execution attack or an attack on shared caches],
      [Hardening], [No measure of the #ac("ESDM") excludes the leak; the
      mitigations of the kernel and of the #ac("CPU") belong to the platform
      (AS-PLATFORM). Defense in depth behind them bounds the time for which
      secret data exists in the memory of the server, and with it the time
      such an attacker has to read it: seed data is wiped after its use
      (section @sec:secrets), and credited entropy that waits in the
      auxiliary pool is wiped at its maximum age (section @sec:aux-pool).
      An attacker who reads the data within these bounds knows the state: the
      threats of AT-STATE apply],
  )
}
, caption: [Threats and their treatment],
) <tab:threats>

#paragraph[Defense in depth][Every treatment of table @tab:threats removes a
capability of an attacker, accepts the threat or excludes it, except those of
T-17 and T-18, the threats of an unknown defect, and of T-24, the threat of a
defect of the #ac("CPU"). Defense in depth is a further principle of the
design: a measure may be a second barrier behind another measure or limit
the damage of an unknown defect (AT-DEFECT), without countering an attacker
on its own. Such a measure states the measure it stands behind or the class
of defect whose effect it limits, and its cost. Measures of this kind in this
chapter are:]

- The check of the peer on every privileged call (`SO_PEERCRED`) stands
  behind the mode 0600 of the privileged socket (table @tab:domains). Its cost
  is one `getsockopt` per privileged call.

- The permanent privilege drop, the namespaces and the sandbox of the units
  limit what a memory-safety defect in a parser or in the crypto backend can
  reach beyond the address space of D-SERVER (sections @sec:isolation and
  @sec:systemd-sandbox). They do not protect A-STATE, which lies in that
  address space.

- The separate processes of the frontends and of the providers (D-FRONTEND,
  D-PROVIDER) keep a defect in a device interface or in the code of a vendor
  out of the address space that holds A-STATE, at the cost of a round trip
  between processes (section @sec:rationale).

- The joint conditioning of the data of all entropy sources, with the data of
  uncredited ones as additional input, stands behind the health tests and the
  entropy rates: an entropy source that delivers less than it is credited
  with is compensated by the entropy of the others to the extent that this
  entropy suffices (section @sec:es-overview).

- The self tests that gate the output limit a defect of the crypto backend
  that the known-answer tests detect (section @sec:self-tests), at the cost
  of the test time at the start and every 600 seconds.

- The bounded lifetime of secrets in memory, achieved by wiping after use and
  by the retirement of the auxiliary pool, stands behind the mitigations of the
  platform against a leak between processes (T-24). Its cost is the entropy
  that expires unused (section @sec:aux-pool).

- The loss of the fully seeded level after $2^30$ generate operations without
  a full reseed stands behind the reseed triggers (section
  @sec:architecture).

#paragraph[Fallback to the kernel][The drop-in interfaces fail open. The
#ac("CUSE") daemons serve the kernel device on every error of a request
except `EAGAIN`: an unreachable server, a timeout, a failed self test and,
for `/dev/urandom`, an #ac("ESDM") that is not operational.
`libesdm-getrandom.so` calls the kernel on every error except `EAGAIN` with
`GRND_NONBLOCK`; a seed request (`GRND_SEED`) never reaches the kernel. This
keeps a system running whose #ac("ESDM") has stopped, which is the purpose of
a replacement of `/dev/random`. The cost is twofold. A consumer of these
interfaces cannot distinguish the generators. The downgrade can also be
provoked. The unprivileged socket is open to every user (mode 0666). The
server limits the connections per worker (1024) but not per user and closes
only idle connections. A client whose connection attempts time out falls
back. A local user who keeps enough connections busy can therefore move the
consumers of the drop-in interfaces to the kernel #ac("RNG"). The fallback is
not visible by default: the #ac("CUSE") daemons log it at a verbosity above
the level set in their units, and the shim logs nothing (section
@sec:usage-monitoring). No option of a production build disables it;
`--disable_fallback` of the #ac("CUSE") daemons exists in test mode builds
only. A consumer that must not receive output of the kernel
#ac("RNG") uses an interface without fallback: the #ac("RPC") or the
#ac("EGD") client library, an OpenSSL provider or `esdm_cdev` (section
@sec:limits).]

#paragraph[Entropy consumption by unprivileged users][Two calls that every
local user may make consume entropy of the entropy sources instead of
#ac("DRNG") output: the seed call (`RpcGetSeed`, `GRND_SEED`) and the
prediction resistance path, which reseeds before every output block. The
#ac("ESDM") limits neither per user. A user who calls them in a loop empties
the slow entropy sources (the rings of the kernel module, the auxiliary pool,
the #ac("eBPF") pools) as fast as they fill and occupies the collectors of
the fast ones. The effects are bounded: other callers of the same two paths
receive less than they request or wait; the reseeds of the #ac("DRNG")
instances that become due find insufficient entropy and are repeated with the
current time only, until entropy is available again or the limits of section
@sec:architecture stop the instance. Requests on the ordinary paths are
served from #ac("DRNG") instances that were fully seeded before, as long as
these limits permit: $2^30$ generate operations without a full reseed in
the default build, but $2^17$ bits in a build with the meson option
`sp80090c`, `fips140` or `ais2031_drg4`, in which an instance that is
prevented from reseeding starts no further generate operation. On the #ac("RPC")
interface, a caller that is root and was refused on the prediction
resistance path has the next turn reserved for 3 seconds
(`esdm_rpc_get_random_bytes_pr`).
An on-demand entropy source such as the Jitter #acs("RNG") limits the
starvation to the time its collectors are busy. The design contains no
analysis of how long an attacker can prevent every instance from reseeding,
and no quota;
where untrusted local users exist, this is a residual risk for the
prediction resistance and seed paths (threat T-6, accepted).]

== Security Domains <sec:security-domains>

The #ac("ESDM") consists of several programs, which run with different
rights and hold different data. Table @tab:domains lists the security
domains, the units with their own address space and set of privileges,
with the data each holds and its separation from the others;
figure @fig:server-startup of section @sec:isolation shows how the server
enters its domain.

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (auto, 1.3fr, 1.05fr, 1.35fr),
    table.header([Domain], [Runs as], [Holds], [Separated by]),
    [D-KERNEL], [The kernel: the modules `esdm_es` and `esdm_cdev`, the
      #ac("eBPF") programs], [The timestamps in the per-#acs("CPU") rings,
      the #ac("DRBG") of the kernel module; `esdm_cdev` holds connections
      and random numbers in transit, no generator state. The buffers of the
      sockets and of #ac("CUSE") hold data in transit], [The user and kernel boundary. `/dev/esdm_es` is
      opened with `CAP_SYS_ADMIN` only; the #ac("eBPF") programs pass the
      verifier of the kernel and are loaded by the server before it drops
      its privileges],
    [D-SERVER], [`esdm-server` after its start-up: an unprivileged user, in
      its own mount, cgroup and network namespaces, optionally in a
      #ac("PID") namespace, under the systemd sandbox], [Every #ac("DRNG")
      state, the auxiliary and conditioning pools, the seed buffers: all
      secrets of the #ac("ESDM") in user space], [Its address space, locked
      in memory and kept out of core dumps (section @sec:secrets). The
      permanent privilege drop, the namespaces and the sandbox of the unit
      (sections @sec:isolation and @sec:systemd-sandbox). Only the
      interfaces below lead into it],
    [D-SUPERVISOR], [The parent of the server with `--pid_namespace`:
      root, outside the #ac("PID") namespace], [Nothing of the generator. It
      forwards signals and removes the #ac("IPC") objects at the end], [A
      separate process; its only channels to the server are signals, the
      exit status and a pipe that carries no data and signals the
      termination of the supervisor, upon which the server shuts down],
    [D-FRONTEND], [The #ac("CUSE") daemons and `esdm-proc`: started as
      root, running with dropped privileges that they regain for individual
      device operations. `esdm-kernel-seeder`: root with the one capability
      it needs to credit the kernel #ac("RNG")], [Random numbers in transit
      to their caller; no generator state], [Separate processes, each under
      a unit with a capability
      bounding set. They reach the server over the #ac("RPC") sockets like
      any client and over the status segment],
    [D-PROVIDER], [A provider of an external entropy source, e.g.
      `esdm-es-pkcs11` as a dedicated system user], [Its noise source or
      token session and the seed data it generates or passes on, until they
      are sent], [A separate process. The server
      connects to its socket and accepts it only as root or as the
      configured user (`SO_PEERCRED`, `es_ext_peer_uid`). It sends data and
      an entropy claim to the server and receives only its requests],
    [D-CLIENT], [A consumer: any local process, with the client libraries,
      the OpenSSL providers or `libesdm-getrandom.so` in its address
      space], [The random numbers delivered to it], [The process boundary.
      The unprivileged socket (mode 0666) offers output, status and
      uncredited writes; whatever a client sends, it receives no state],
    [D-ADMIN], [A process of root], [Nothing of the generator], [The
      privileged socket (mode 0600) and, on every privileged call, the check
      that the peer is root (`SO_PEERCRED`). Section @sec:if-rpc-p lists the
      privileged calls],
  )
}
, caption: [Security domains of the #ac("ESDM")]) <tab:domains>

#paragraph[Secrets in the domains][Secrets are not confined to D-KERNEL
and D-SERVER. Three kinds exist.]

- Generator state (A-STATE): the states of the #ac("DRNG", pl: true), of the
  pools and of the internal entropy sources and the seed buffers. It is
  stored in D-KERNEL and D-SERVER only, and no interface delivers it to
  another domain.
- Seed data before its use: a provider of an external entropy source
  creates secrets or passes them on. It generates the seed data from a noise
  source of its own or obtains them from a token, a smart card or a
  #ac("KMIP") server. An administrator who credits entropy does the same.
  Either knows what it contributed, and a seed made of this contribution
  alone is known to it. The provider is therefore trusted (assumption
  AS-PROVIDER). It receives requests from the server and no data of the
  generator.
- Output (A-OUTPUT): random numbers and the seed blocks of `esdm_get_seed`
  are secrets of their consumer and leave D-SERVER by design. The
  #ac("RPC") server, the #ac("EGD") server, the kernel and the frontends
  pass them on and do not store them.

#par(first-line-indent: 0pt)[Table @tab:secret-holders lists for every
component the secrets it stores and those it passes on. A component stores
a secret when it keeps it beyond the request that carries it. What is passed
on lies in a buffer for the time of one request, and the components of the
#ac("ESDM") wipe these buffers after use (section @sec:secrets). The
protection of a delivered random number is the task of its consumer.]

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (1.25fr, auto, 1.2fr, 1.5fr),
    table.header([Component], [Domain], [Stores], [Passes on]),
    [`esdm_es`], [D-KERNEL], [The timestamps in the per-#acs("CPU") rings,
      the state of the #ac("DRBG") of the module], [Conditioned seed blocks
      to the server],
    [#ac("eBPF") programs], [D-KERNEL], [Nothing beyond the events of one
      batch], [Time deltas of the events through a ring buffer to the
      server, which conditions them],
    [`esdm_cdev`], [D-KERNEL], [Nothing], [Random numbers from the
      #ac("EGD") socket to the readers of its devices. Written data, and for
      a caller with `CAP_SYS_ADMIN` credited entropy and administrative
      commands, to the server],
    [The kernel itself], [D-KERNEL], [The state of the kernel #ac("RNG"),
      which `esdm-kernel-seeder` seeds and from which the kernel entropy
      source of the server reads], [Every request and answer in the buffers of
      the sockets and of #ac("CUSE"). The data of the kernel #ac("RNG"), of
      `/dev/hwrng` and of the #ac("TPM") device to the entropy sources of
      the server],
    [Entropy source and #ac("DRNG") managers of the server], [D-SERVER],
      [Every #ac("DRNG") state, the auxiliary and conditioning pools, the
      seed buffers], [Seed data from the entropy sources to the
      #ac("DRNG", pl: true)],
    [#ac("RPC") server], [D-SERVER], [Nothing], [Random numbers, seed
      blocks and the status to the clients; written data and credited
      entropy to the auxiliary pool],
    [#ac("EGD") server], [D-SERVER], [Nothing], [Random numbers to the
      clients, among them `esdm_cdev`. Written data, and for a peer with the
      user ID 0 credited entropy, to the auxiliary pool],
    [Supervisor], [D-SUPERVISOR], [Nothing], [Nothing],
    [#ac("CUSE") daemons], [D-FRONTEND], [Nothing], [Random numbers to the
      readers of their devices; written data and the entropy that root
      credits to the server],
    [`esdm-proc`], [D-FRONTEND], [No secret. It keeps the boot identifier,
      which is public], [The #acs("UUID", pl: true) made from random
      numbers],
    [`esdm-kernel-seeder`], [D-FRONTEND], [Nothing], [Random numbers from
      the server into the kernel #ac("RNG")],
    [Provider of an external entropy source], [D-PROVIDER], [The
      authenticated session with its device or the client key for its
      server, and the state of a noise source of its own. A #ac("PIN") is
      wiped after the login], [Seed data that it generates or obtains from its
      device or server],
    [The #ac("CPU"), a hardware #ac("RNG"), the #ac("TPM")], [Hardware],
      [Their noise sources], [Random numbers to the entropy sources of the
      server, the last two through the kernel],
    [Client libraries, OpenSSL providers, `libesdm-getrandom.so`],
      [D-CLIENT], [Nothing], [Random numbers and seed blocks to the
      application],
    [Consumer], [D-CLIENT], [The random numbers delivered to it and what it
      derives from them], [What it chooses to],
    [Administrator], [D-ADMIN], [The entropy it credits], [This entropy to
      the server],
  )
}
, caption: [Components of the #ac("ESDM") and its environment: the secrets
    they store and pass on]) <tab:secret-holders>

#paragraph[Data flows between the domains][The following flows cross the
boundaries of the domains.]

- D-KERNEL to D-SERVER: conditioned seed blocks of `esdm_es` with their
  entropy and the event counts of section @sec:vm-clone, over
  #ac("IOCTL", pl: true) on a descriptor the server opened as root. The
  #ac("eBPF") programs deliver time deltas through a ring buffer. The server
  reads the data of its other entropy sources from the kernel #ac("RNG"),
  `/dev/hwrng` and the #ac("TPM") device. The module `esdm_cdev` forwards
  written data, and for a caller with `CAP_SYS_ADMIN` credited entropy and
  administrative commands, over the #ac("EGD") socket.
- D-PROVIDER to D-SERVER: seed data with an entropy claim, capped by the
  configured rate. They are secret and become part of the seed.
- D-SERVER to D-CLIENT, D-FRONTEND and D-KERNEL: output of the
  #ac("DRNG", pl: true) or seed data, never state, over the #ac("RPC") and
  #ac("EGD") sockets. The module `esdm_cdev` in D-KERNEL is a client of the
  #ac("EGD") socket. The status flows through the
  status shared memory segment, which the server owns and others can read
  but not write (mode 0644). It carries the operational state and the need
  for entropy, but no secret.
- D-FRONTEND to D-CLIENT and D-KERNEL: the #ac("CUSE") daemons pass the
  random numbers on to their callers through the kernel, `esdm-proc` serves
  the #acs("UUID", pl: true) made from them and `esdm-kernel-seeder` writes
  them into the kernel #ac("RNG").
- D-CLIENT and D-ADMIN to D-SERVER: requests and data that is mixed in
  without credit flow from D-CLIENT, the privileged calls with credited
  entropy from D-ADMIN.

#par(first-line-indent: 0pt)[The domains D-FRONTEND and D-CLIENT need not be
trusted for the confidentiality of the state: a compromised frontend or
client learns no state of the server. D-FRONTEND is trusted in two other
respects.]

- Output: a compromised frontend reads and can replace the random numbers
  of its own callers, which for a #ac("CUSE") daemon are all processes that
  use its device.
- Entropy accounting: the #ac("CUSE") daemons keep the right to become root
  for the privileged calls of their callers, and `esdm_cdev` is root towards
  the server. A compromised one can credit data it knows, clear the pool and
  change the thresholds, as the attacker of threat T-2 could.

#paragraph[Limits of the separation][Within D-SERVER there is one address
space: the entropy source manager, the #ac("DRNG") manager, the #ac("RPC")
and the #ac("EGD") server and the crypto backend are not isolated from each
other, so a memory error in a parser reaches the #ac("DRNG") states. The
defenses against it are those of chapter @sec:hardening: defense in depth
against the attacker AT-DEFECT of section @sec:attacker-model, not a
boundary. A boundary inside the server, with one process per interface, was
not chosen: every interface needs the #ac("DRNG") output, so each such
process would hold or reach A-STATE as well.
Processes of the user the server drops to belong to its domain for the
purposes of section @sec:attacker-model. A process that embeds
`libesdm.so` instead of using the server has no domain D-SERVER: the
generator shares the domain of the application.]

== Design Rationale and Alternatives <sec:rationale>

Table @tab:alternatives names the alternatives to the #ac("ESDM") for
well-seeded random numbers on Linux and the criteria that decide between them.

#figure(
{
  show: small-table
  table(columns: (1fr, 1.5fr, 1.5fr),
    table.header([Alternative], [What it offers], [What the #ac("ESDM") adds,
      and at what cost]),
    [The kernel #ac("RNG") alone, with `getrandom(2)` and its #ac("vDSO")
      implementation], [Present on every system, fast (the #ac("vDSO")
      variant generates in the process without a system call), well
      reviewed], [Selectable entropy sources with an entropy rate each, a
      status that names them, #ac("DRNG", pl: true) and conditioning from
      approved algorithms, #ac("SP") 800-90C and #ac("AIS") 20/31
      configurations, a prediction resistance path. Cost: a request is a
      round trip to another process (section @sec:usage-performance)],
    [An in-kernel replacement, the #ac("LRNG")], [The same concepts as the
      #ac("ESDM"), which descends from it, at the speed of the kernel
      interfaces and for every consumer, including static binaries and early
      boot], [No patched kernel for the core: the #ac("LRNG") is not part
      of the mainline kernel. The #ac("ESDM") runs unprivileged after its
      start-up, uses the crypto backend of the system and is updated like
      any daemon. Cost: the drop-in interfaces need separate daemons and
      do not reach consumers that bypass them],
    [The kernel #ac("RNG") plus a Jitter #acs("RNG") in each application],
      [No daemon; each application seeds its own #ac("DRBG")], [One place
      where entropy is accounted, configured, health-tested and reported,
      instead of one per application; entropy sources an application cannot
      reach (kernel module, #ac("TPM"), smart card). Cost: a dependency on a
      running service],
  )
},
  caption: [Alternatives to the #ac("ESDM")],
) <tab:alternatives>

The architecture rests on the design decisions DD-1 to DD-15. Each of the
following paragraphs states one decision, its reason and its cost, the goal
(G-…, chapter @sec:introduction), the regulatory requirement group (R-…,
table @tab:req-trace) or the threat (T-…, table @tab:threats) it serves, and
the code that implements it. The reason for a decision on a mechanism, such
as a constant, a limit or an order, is given in the section on the mechanism.

#paragraph[DD-1: Server process][The generator runs in a server process and
is reached through a socket. The boundary keeps the #ac("DRNG") states and
the seed material out of the address space of every consumer: a memory
disclosure in a consumer does not reveal them, and one implementation,
configured and audited once, serves all consumers. The boundary costs a round
trip per request, which section @sec:usage-performance quantifies, and it
makes the server a single point of failure (T-19), which the drop-in
interfaces address with the fallback of section @sec:attacker-model. The
decision serves G-1 and stands behind the treatment of T-1. Code:
`frontends/server`, `service-rpc` and `service-egd` (SS-SERVER, SS-RPC,
SS-EGD); meson options `esdm-server`, `esdm-server-rpc` and
`esdm-server-egd`.]

#paragraph[DD-2: User space instead of the kernel][Entropy management needs
kernel privileges only where it observes the kernel: the interrupt and scheduler
hooks. All other functions (conditioning, the #ac("DRNG", pl: true), the seeding
strategy, the interfaces) run without privileges, can use a validated crypto
library and can be replaced without a reboot. The cost is that no service exists
before the server runs, i.e. in early boot (NG-2), and none for programs that
call the kernel directly (NG-1). The decision serves G-2 and G-3. Code: the
kernel module `kernel/esdm_es` (SS-KMOD-ES) and the #ac("eBPF") programs in
`esdm/es_ebpf` for the hooks, meson options `es_irq`, `es_sched`, `es_irq_ebpf`
and `es_sched_ebpf`; the privilege drop of section @sec:isolation.]

#paragraph[DD-3: A DRNG between the entropy sources and the consumers][The
consumers receive the output of a #ac("DRNG") that the entropy sources seed,
not the data of the entropy sources. This is the RBG2 construction of
#ac("SP") 800-90C @sp80090c section 5 and the hybrid #ac("DRNG") of #ac("AIS")
20/31 @ais2031 (DRG.3, DRG.4). The amount of output then does not depend on
the entropy available at the time of the request (A-AVAIL), and the security
of the output rests on the security strength of 256 bits of the #ac("DRNG")
instead of on the entropy estimate of every single request. The cost is that
the output has no full entropy; the prediction resistance path, which
generates no more than the fresh entropy of its reseed, is the alternative
for the consumer that needs it (DD-8). The decision serves G-1 and the
requirement groups R-90A, R-RBG2, R-DRG3 and R-DRG4 and is the treatment of
T-3 and T-4. Code: M-DRNGMGR (`esdm/esdm_drng_mgr.c`) with the #ac("DRNG") of
the crypto backend (section @sec:crypto); `esdm_security_strength`.]

#paragraph[DD-4: Several DRNG instances][Behind the boundary, requests are
served from one #ac("DRNG") instance per #ac("CPU") up to the number of
workers (section @sec:numa), each with its own lock. Parallel requests thus
do not wait for one lock, and the reseed of one instance does not delay the
others. The cost is entropy: every instance needs its own seed, so a system
with slow entropy sources takes longer until all instances are fully seeded
and serves from the initial instance until then. The decision serves G-4
and G-5 and is part of the treatment of T-4. Code: M-NODE
(`esdm/esdm_node.c`), with the locks of section @sec:data-structures; meson
options `node` and `threading_max_worker_threads`.]

#paragraph[DD-5: All entropy sources concatenated][The seed is the
concatenation of the data of all entropy sources, conditioned by the seeding
of the #ac("DRNG"), as #ac("SP") 800-90C section 3.1 item 3 specifies. The
alternatives, selecting the entropy source with the highest rate or
combining the data with #ac("XOR"), were rejected: a selection loses the
entropy of the other entropy sources and makes the seed depend on one of
them, and with an #ac("XOR") a dependent or controlled entropy source can
cancel the data of another one (attacker AT-ES of section
@sec:attacker-model). The cost is that the sum of the credits is valid for
independent entropy sources only (section @sec:es-overview, AS-ES). The
decision serves G-1 and R-RBG2 and stands behind the treatments of T-12 and
T-15. Code: `esdm_get_seed_buffers` (M-ESMGR) and `esdm_drng_inject`
(M-DRNGMGR); section @sec:dp-seed-buffer.]

#paragraph[DD-6: Two stages of cryptographic conditioning][A slow entropy
source conditions its data in its own pool (the #ac("DRBG") of the kernel
module, the XDRBG-256 pools of the #ac("eBPF") entropy sources, the input
hash, blocks and XDRBG-256 of the auxiliary pool) before the seeding of the
#ac("DRNG") conditions the concatenated data a second time. The pool of the
entropy source bounds the memory for data that arrives at an arbitrary rate
and yields a block of fixed length
with a stated entropy, which #ac("SP") 800-90C section 2.6 items 4 and 5
assume of an entropy source; without it, the seed buffer would have to hold
the raw data of every entropy source. Both stages use cryptographic
operations only (section @sec:data-processing). The decision serves G-8 and
R-90B. Code: `esdm_xdrbg_insert` and `esdm_xdrbg_extract`
(`esdm/crypto/esdm_xdrbg.c`), M-AUX, and the #ac("DRBG") of the kernel
module (`kernel/esdm_es`).]

#paragraph[DD-7: Seed levels and reseed rules][A #ac("DRNG") instance
delivers output only once it is fully seeded (section @sec:seed-levels). Its
reseed becomes due after a number of requests, a time or a number of bits
(section @sec:seeding-triggers), and a reseed is credited only when the
entropy sources deliver the security strength (section
@sec:seeding-collection). The NTG.1 rule for the Jitter #acs("RNG") and the
oversampling of #ac("SP") 800-90C are variants of these rules that the build
selects. The rules answer the requirements that table @tab:seeding-standards
compares; the sections named give the reason for each threshold. The
decision serves
G-1, G-11 and the requirement groups R-90A, R-RBG2, R-NTG1, R-DRG3 and
R-DRG4 and is the treatment of T-5 and T-10. Code: `esdm_fully_seeded`,
`esdm_drng_must_reseed`, `esdm_get_seed_entropy_osr` and `esdm_drng_seed_es`;
meson options `sp80090c`, `es_jent_ntg1`, `drng_reseed_threshold_bits` and
`drng_max_reseed_bits`.]

#paragraph[DD-8: Prediction resistance path][A dedicated #ac("DRNG") instance
serves the consumers whose output must rest on fresh entropy: it is
reseeded before every output block, generates at most the entropy the reseed
injected and serves one request at a time (section @sec:components). The
cost is that the entropy sources bound its output and that every local user
can consume their entropy through it (T-6). The decision serves G-11 and the
requirement groups R-RBG3, R-RBGC, R-NTG1, R-DRG4 and R-DRT1 and is part of
the treatment of T-10. Code: `esdm_get_random_bytes_pr` and `esdm_drng_get`
(M-DRNGMGR).]

#paragraph[DD-9: Entropy sources selected, credited and tested
individually][Every entropy source is enabled by its own build option and
credited with its own entropy rate (table @tab:es-overview). The
internal entropy sources, which the #ac("ESDM") implements, test their raw
data with health tests (section @sec:health-tests) and have an assessment
(chapters @sec:kernel-es-assessment and @sec:ebpf-assessment). An external
entropy source is a black box whose entropy rate the integrator sets (NG-3,
AS-ES). At most one of the timing sources is credited, because they observe
related events (section @sec:es-overview). The decision serves G-1, G-6 and
G-11 and the requirement groups R-90B and R-NTG1 and is the treatment of
T-12. Code: the meson options `es_jent`, `es_cpu`, `es_kernel`, `es_irq`,
`es_sched`, `es_irq_ebpf`, `es_sched_ebpf`, `es_hwrand`, `es_tpm2`,
`es_jent_kernel` and `es_ext` with their entropy rate options;
`esdm_config_timing_es_rate_set` (M-CONFIG); `kernel/esdm_es/esdm_health.c`
and the #ac("eBPF") programs in `esdm/es_ebpf` for the health tests.]

#paragraph[DD-10: Self tests gate the output][The #ac("ESDM") delivers no
output before the known-answer tests of its cryptographic primitives have
passed, and a failure is final; in #ac("FIPS") mode an integrity test
precedes them (section @sec:self-tests). The decision serves G-11 and the
requirement group R-FIPS and is the treatment of T-18 and, with DD-7, of
T-5. Code:
M-SELFTEST (`esdm/esdm_selftest.c`, `esdm/fips.c`); meson option `fips140`.]

#paragraph[DD-11: Replaceable crypto backend and entropy sources][The core
reaches the #ac("DRNG"), the hash and every entropy source through callback
structures, so that the cryptographic processing and the entropy source
management are replaced independently of each other (sections
@sec:flexible-design and @sec:backends). The cost is that the properties of
the #ac("DRNG") are those of the backend chosen (AS-BACKEND). The decision
serves G-9 and G-10. Code: `struct esdm_drng_cb`, `struct esdm_hash_cb` and
`struct esdm_es_cb`; meson option `crypto_backend`.]

#paragraph[DD-12: Linux interfaces in separate processes and libraries][The
replacements of the Linux interfaces are clients of the server: the #ac("CUSE")
daemons, `esdm-proc`, `libesdm-getrandom.so` and the kernel module `esdm_cdev`
(section @sec:interfaces). The code of a device interface thus stays out of the
address space that holds A-STATE, which stands behind the treatment of T-17. The
#ac("CUSE") daemons and `libesdm-getrandom.so` fall back to the kernel
#ac("RNG") while the #ac("ESDM") cannot be reached, so that a system keeps
running whose #ac("ESDM") has stopped; the cost is T-7. The decision serves G-2,
G-3 and G-4. Code: `frontends/cuse`, `frontends/getrandom` (SS-FRONTEND) and
`kernel/esdm_cdev` (SS-KMOD-CDEV); meson options `linux-devfiles` and
`linux-getrandom`.]

#paragraph[DD-13: Selection at build time][Only the generator is mandatory.
Every frontend, entropy source, interface and kernel module is selected by a
build option, and so are the configurations for the standards (chapters
@sec:build-options and @sec:configurations, section @sec:if-deployment). The
cost is that each combination is a separate build. The continuous
integration builds a part of them, including the configurations of table
@tab:config-checks (section @sec:test-gaps). The decision serves G-3 and
G-11. Code: `meson_options.txt`; the meson options `sp80090c`, `fips140`,
`es_jent_ntg1`, `ais2031_drg3` and `ais2031_drg4` for the configurations.]

#paragraph[DD-14: Status and test interfaces][The #ac("ESDM") reports its
entropy sources, their rates, its seed level and its modes in the status
(section @sec:status), and the kernel module and the #ac("eBPF") collector
give access to the raw noise data that the assessment according to #ac("SP")
800-90B section 3.1.1 needs (section @sec:test-interfaces). The decision
serves G-7 and R-90B. Code: M-INFO (`esdm/esdm_info.c`) and M-SHM;
`kernel/esdm_es/esdm_testing.c` in a module built with `BUILD_TESTING=1`,
`esdm-getrawentropy` and `esdm-ebpf-collect`; meson options
`validation-helpers` and `es_ebpf_testing`.]

#paragraph[DD-15: Reaction to system events][A clone or a restored snapshot
of a virtual machine, a resume and a fork change what the state of a
#ac("DRNG") is worth. The #ac("ESDM") seeds its instances anew or forces
their reseed on these events, and serves no output in a forked child
(section @sec:vm-clone). The decision serves G-6 and is the treatment of
T-11 and part of that of T-8. Code: M-EVENTS (`esdm/esdm_es_events.c`) with
the #ac("IOCTL") `ESDM_ES_EVENTS` of the kernel module,
`esdm_drng_mgr_atfork_child` and `esdm-server-signal-helper`.]

== Traceability of Goals, Requirements and Threats <sec:traceability>

Three tables trace the chain of the documentation. Table @tab:goal-trace leads
from each goal to the design decisions that meet it and to their
implementation. Table @tab:req-trace leads from each group of regulatory
requirements to the cryptographic or algorithmic mechanism that answers it.
Table @tab:threats of section @sec:attacker-model leads from each threat to
its treatment. In the opposite direction, each design decision of section
@sec:rationale names what it serves, and table @tab:hardening-threats
assigns each hardening measure to its threat. Section @sec:validation states
the verification of every element of the three tables.

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (auto, 1fr, 0.9fr, 2.1fr),
    table.header([Goal], [Subject], [Decisions], [Implementation and its
      description]),
    [G-1], [Seeding and reseeding, entropy sources], [DD-1, DD-3, DD-5,
      DD-7, DD-9], [M-ESMGR, M-DRNGMGR, SS-ES; sections @sec:seeding and
      @sec:es-overview],
    [G-2], [Replacement of the Linux interfaces], [DD-2, DD-12],
      [`esdm-cuse-random`, `esdm-cuse-urandom`, `esdm-proc`,
      `libesdm-getrandom.so` (options `linux-devfiles`, `linux-getrandom`);
      sections @sec:interfaces and @sec:components. Bounded by NG-1],
    [G-3], [Modularity], [DD-2, DD-12, DD-13],
      [The subsystems of table @tab:subsystems; section
      @sec:flexible-design, chapter @sec:development],
    [G-4], [Behavior of `/dev/random`, #ac("DRNG") per #ac("CPU")], [DD-4,
      DD-12], [M-NODE; `frontends/cuse`; section @sec:numa],
    [G-5], [No lock shared by all requests], [DD-4], [One lock per
      #ac("DRNG") instance (M-NODE, M-DRNGMGR); sections @sec:numa,
      @sec:seeding-concurrency and @sec:data-structures. The connections
      spread over the #ac("RPC") workers and their instances (section
      @sec:rpc)],
    [G-6], [No degradation in virtualized and headless systems], [DD-9,
      DD-15], [The timing entropy sources and their health tests (SS-KMOD-ES,
      `esdm/es_ebpf`), M-EVENTS; sections @sec:irq-processing,
      @sec:health-tests, @sec:vm-clone and @sec:vm-entropy],
    [G-7], [Quantitative testing of entropy], [DD-14],
      [`kernel/esdm_es/esdm_testing.c`, `esdm-getrawentropy`,
      `esdm-ebpf-collect`; section @sec:test-interfaces],
    [G-8], [Accepted cryptography for conditioning], [DD-6], [SS-CRYPTO,
      M-AUX; sections @sec:data-processing and @sec:crypto],
    [G-9], [Optimized and accelerated ciphers], [DD-11], [The crypto
      backends (option `crypto_backend`); section @sec:backends],
    [G-10], [Crypto separated from entropy source management], [DD-11],
      [`struct esdm_drng_cb`, `struct esdm_hash_cb`, `struct esdm_es_cb`;
      section @sec:flexible-design],
    [G-11], [Configurations for different environments], [DD-9, DD-13; for
      the standards DD-7, DD-8, DD-10], [`meson_options.txt`; chapters
      @sec:configurations and @sec:build-options; table @tab:req-trace],
  )
}
, caption: [From the goals to the design decisions and the implementation])
<tab:goal-trace>

#par(first-line-indent: 0pt)[Every goal has at least one decision, and every
decision serves a goal, a requirement group or a threat. One link is
partial: G-9 is met by the backends that DD-11 admits; the #ac("ESDM")
itself contains no optimized cipher.]

The regulatory requirements are grouped by standard and by construction or
functionality class. Table @tab:req-trace names for each group the
mechanism that answers it and the place that answers the requirements item by
item. No group is answered by hardening alone. Table @tab:seeding-standards
compares the seeding requirements of the standards.

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (auto, 1fr, 1.6fr, 1fr),
    table.header([Group], [Requirements and edition of the standard],
      [Mechanism], [Answered item by item in]),
    [R-90A], [#ac("SP") 800-90A revision 1 (June 2015) @sp80090a:
      #ac("DRBG") mechanism, security strength, limits], [The #ac("DRBG") of the crypto
      backend, by default the Hash #ac("DRBG") with SHA-512, at 256 bits;
      request length and reseed limits (DD-3, DD-7)],
      [Sections @sec:drbg
      and @sec:sp80090c; table @tab:seeding-standards],
    [R-90B], [#ac("SP") 800-90B (January 2018) @sp80090b with #ac("FIPS")
      140-3 #acs("IG") D.J and D.K (November 2026) @fips1403ig: the internal
      entropy sources], [Noise source
      of event timing; conditioning by a #ac("DRBG") or an XDRBG-256 with
      oversampling; stuck test, #acs("RCT"), #acs("APT") and start-up test;
      entropy rate from the assessment (DD-6, DD-9, DD-14)],
      [Chapters
      @sec:kernel-es-assessment and @sec:ebpf-assessment; sections
      @sec:90b-config and @sec:ebpf-deviations],
    [R-RBG2], [#ac("SP") 800-90C (September 2025) @sp80090c section 5:
      RBG2(NP), RBG2(P)], [A #ac("DRBG") seeded with the concatenated data of the
      entropy sources: 384 bits of entropy for the first seed, 256 bits for a
      reseed,
      no request after $2^17$ bits without a reseed (DD-3, DD-5, DD-7;
      option `sp80090c`)],
      [Sections @sec:sp80090c, @sec:90c-constructions,
      @sec:rbg2p and @sec:90c-config],
    [R-RBG3], [#ac("SP") 800-90C (September 2025) section 6: RBG3(RS)], [The prediction
      resistance path: a reseed requesting 320 bits of entropy before every
      block,
      output of at most the entropy delivered less 64 bits, one request at
      a time (DD-8)],
      [Section @sec:90c-constructions, table @tab:rbg3rs],
    [R-RBGC], [#ac("SP") 800-90C (September 2025) section 7: RBGC], [The prediction
      resistance path as the initial randomness source of a root (DD-8)],
      [Section @sec:rbgc],
    [R-FIPS], [#ac("FIPS") 140-3 (March 2019) with #acs("IG") 10.3.A, 10.2.A,
      10.3.E, D.T and D.U (November 2026)], [Known-answer self tests before the first output and every
      600 seconds; the #acs("HMAC") integrity test in #ac("FIPS") mode; the
      configuration of R-RBG2 (DD-10; option `fips140`)],
      [Sections
      @sec:fips140-config and @sec:self-tests],
    [R-NTG1], [#ac("AIS") 20/31 version 3.0 (September 2024) @ais2031:
      NTG.1], [240 bits of entropy
      from the Jitter #acs("RNG") in its NTG.1 mode before the first output;
      health tests; output of the prediction resistance path bounded by the
      fresh entropy; cryptographic post-processing (DD-7, DD-8, DD-9; option
      `es_jent_ntg1`)],
      [Sections @sec:ntg1-2022 and @sec:ntg1-pr, table
      @tab:ais-ntg1],
    [R-DRG3], [#ac("AIS") 20/31 version 3.0 (September 2024): DRG.3], [The #ac("DRNG") with backtracking
      resistance at 256 bits, seeded by DD-7 (DD-3; option
      `ais2031_drg3`)],
      [Sections @sec:ais2031 and @sec:drg3-drg4, table
      @tab:ais-drg3],
    [R-DRG4], [#ac("AIS") 20/31 version 3.0 (September 2024): DRG.4, and
      PTG.3 on the prediction resistance path], [As R-DRG3, with the reseed limit of $2^17$ bits and
      the prediction resistance path on demand (DD-7, DD-8; option
      `ais2031_drg4`)],
      [Sections @sec:drg3-drg4, @sec:drg4-ptg3 and
      @sec:physical-es, table @tab:ais-drg4],
    [R-DRT1], [#ac("AIS") 20/31 version 3.0 (September 2024): DRT.1], [The seed of the root from the
      prediction resistance path of an NTG.1 build (DD-8)],
      [Section
      @sec:drt1, table @tab:ais-drt1],
  )
}
, caption: [From the regulatory requirements to the mechanisms])
<tab:req-trace>

#par(first-line-indent: 0pt)[The following list states, by group, what no
mechanism of the #ac("ESDM") answers: a duty of the operator or the
integrator, or a property that this document does not show.]

/ R-90A: The integrator
  selects a #ac("DRBG") of #ac("SP") 800-90A. Its validation is not
  shown. No nonce is claimed for the default build.

/ R-90B: The operator boots with
  `fips=1` for the health tests of the kernel module. The integrator
  measures on the target. Every other entropy source is assessed
  outside of this document (NG-3). The XDRBG-256 is handled like a
  vetted component on the basis of section @sec:90b-3151. The
  deviations are listed in the sections named.

/ R-RBG2: The integrator credits assessed and
  independent entropy sources only, physical ones only for RBG2(P). The
  validation is not shown. The failure of an entropy source is reported
  in the log and the status, not at the interfaces, and the output ends
  at the reseed limits, not with the failure of the last credited
  entropy source (requirement 12). The buffers of the entropy sources
  are not assessed against a second read (requirement 11).

/ R-RBG3: The integrator credits physical entropy sources only. The validation
  is not shown; the form of the reseed differs from the standard as the
  section states.

/ R-RBGC: The requirements on the tree are those of the
  software of the caller. The validation is not shown.

/ R-FIPS: The operator runs the
  #ac("ESDM") in #ac("FIPS") mode (`fips=1` or
  `ESDM_SERVER_FORCE_FIPS`). The installer provides the reference values
  of the integrity test, which covers `esdm-server` and the #ac("ESDM")
  library, not the Jitter #acs("RNG") and the library of the crypto
  backend. No validated module is claimed (NG-4).

/ R-NTG1: The claim rests on the Jitter #acs("RNG") in its NTG.1 mode,
  the only way to NTG.1 with the #ac("ESDM"). Its two noise sources and
  its health tests (NTG.1.1) are those of the library. The entropy per bit
  of NTG.1.5 is that of the credited entropy sources. NTG.1.6 is an
  assumption, as is DRG.3.10.

/ R-DRG3: A conformity proof exists for the Hash and the
  #ac("HMAC") #ac("DRBG") only. DRG.3.10 is an assumption.

/ R-DRG4: The integrator credits
  physical entropy sources only. PTG.3 needs a validated PTG.2 source.
  DRG.4.11 is an assumption, as is DRG.3.10.

/ R-DRT1: All requirements on the tree are
  duties of the integrator; the #ac("ESDM") answers DRT.1.3 and DRT.1.6
  only.



== ESDM Components <sec:components>

Figure @fig:big-picture shows these components of the #ac("ESDM"):

+ The #ac("ESDM") implements a #ac("DRNG"). Unless the caller uses the interface
  providing prediction resistance, the amount of output does not depend on
  the entropy available at the time of the request: an operational
  #ac("ESDM") serves the request from a seeded #ac("DRNG") instance. Only
  `esdm_get_random_bytes_full` completes every request; the non-waiting
  functions may return fewer bytes than requested or `-EAGAIN` while the
  #ac("DRNG") instances wait for their reseed. In the terminology of
  #ac("SP") 800-90A @sp80090a section 8.8, the #ac("DRNG")
  operates without prediction resistance. The #ac("DRNG") maintains a counter of
  the generate operations since the last reseed, a counter of the bits generated
  since the last full reseed and a timer of the time elapsed since
  the last reseed. If a counter or the timer reaches a threshold, the
  #ac("ESDM") seeds the #ac("DRNG") from the entropy sources with the available
  entropy.

  The #ac("ESDM") maintains one #ac("DRNG") instance per #ac("CPU") (section
  @sec:numa).

  Depending on the interface the caller uses to request data from the
  #ac("DRNG"), the #ac("ESDM") may suspend the caller until the #ac("ESDM")
  is fully seeded:

  + All interfaces using the `esdm_get_random_bytes` function generate data
    without waiting, but only once the #ac("ESDM") is operational, i.e. its
    initial #ac("DRNG") instance is fully seeded and its cryptographic self
    tests have passed. Otherwise, the function returns an error.

  + All interfaces using the `esdm_get_random_bytes_full` function generate
    data under the same condition, but wait until the #ac("ESDM") is
    operational instead of returning an error, and continue until the request
    is complete. After a failed self test, the function returns an error. The
    function `esdm_get_random_bytes_full_noblock` returns `-EAGAIN` instead
    of waiting.

  + The `esdm_get_random_bytes_pr` function uses the special #ac("DRNG")
    instance that operates with prediction resistance: the #ac("ESDM") reseeds
    it from the entropy sources, and it generates at most as much data as
    entropy was added. Thus, its output has prediction resistance as
    #ac("SP") 800-90A section 8.8 and #ac("SP") 800-90C @sp80090c section
    2.4.2 define it: a reseed from the entropy sources immediately before the
    output is generated. #ac("AIS") 20/31 @ais2031 calls the property enhanced
    forward secrecy (DRG.4.10). The functions `esdm_drng_get` and
    `esdm_get_random_bytes_pr` apply these checks, in every build and mode:

    - Require a reseed before every output block. The reseed requests 256
      bits of entropy and collects from the entropy sources of the
      #ac("ESDM") only
      when they hold at least 256 bits together; section
      @sec:seeding-collection states the exceptions. A reseed that injects
      fewer than 256 bits, because it collected nothing or collected the
      available data by one of the exceptions, ends the request: with the
      data generated so far, with no data or, from
      `esdm_get_random_bytes_pr_noblock` without data, with `-EAGAIN`. No
      output block follows a reseed below the security strength, the
      entropy that #ac("SP") 800-90A @sp80090a section 8.6.3 and #ac("SP")
      800-90C section 5.3 requirement 8 and section 6.3 requirement 6
      require of a reseed.

    - Produce at most 256 random bits from the #ac("DRNG") (i.e. the security
      strength of the #ac("DRNG")) per reseed and at most the entropy the
      reseed injected. With the #ac("SP") 800-90C oversampling in effect, a
      reseed requests 64 bits of entropy in addition (#ac("SP") 800-90C
      @sp80090c section
      6.5.2 requirement 1, RBG3(RS)), and the output is at most the injected
      entropy less these 64 bits. An output block thus has
      $min(n, floor((e - o) \/ 8), 32)$ bytes for a request of $n$ bytes,
      $e >= 256$ bits of injected entropy and an oversampling of $o$ bits, 64
      or 0 (`esdm_drng_get`).

    - Serve only one prediction resistance request at a time; the #ac("ESDM")
      answers a concurrent request with `-EAGAIN` (#ac("SP") 800-90C section
      6.5.2 requirement 2).

    With these checks, the #ac("DRNG") instance of this path is operated as
    #ac("FIPS") 140-3 #ac("IG") D.K resolution 5 @fips1403ig requires of a
    #ac("DRBG") that serves as a conditioning component: a reseed from the
    entropy sources before every output, an output of at most the security
    strength per reseed and no use of the instance in another context.

    A reseed injects less than it requested in two cases only. In the first
    case, with the oversampling in effect, entropy sources that hold 256 to
    319 bits deliver these, and the output block has 24 to 31 bytes. In the
    second case, a reseed collects by one of the exceptions of section
    @sec:seeding-collection while the entropy sources hold less than 256
    bits: it is forced, which for this instance follows a failed seed
    operation of the #ac("DRNG") (`esdm_drng_inject`), the initial
    #ac("DRNG") is not fully seeded, or an entropy source failed its last
    read. Such a reseed injects the available data and is followed by no
    output block: every output block rests on at least 256 bits of fresh
    entropy injected by its own reseed. The entropy of a reseed without
    output stays
    in the #ac("DRNG") and is not counted for a later block. The request is
    not held until further collections reach 256 bits: it ends as the
    interface defines it for a reseed without entropy, and the caller
    repeats it.

    The tests "ESDM PR request
    bounded by its reseed", "ESDM PR request with a reseed below the seed
    size", "ESDM PR request with a forced reseed below the seed size" and
    "ESDM PR request during another PR request" assert the three
    checks; section @sec:validation states what they do not reach (R-RBG3).

    Resolution 7 note 1 of #ac("IG")
    D.K considers a #acs("CAVP")-validated #ac("SP") 800-90A #ac("DRBG") that
    meets resolution 5 a vetted conditioning component. This document does
    not show the #acs("CAVP") validation: it is a property of the #ac("DRBG")
    of the crypto backend in a validated module, and it does not exist for
    the ChaCha20 #ac("DRNG"). Where it exists, the output of this path
    may seed another #ac("DRBG")\; table @tab:path-classes and section
    @sec:rbgc state the build options and the construction (#ac("SP") 800-90C
    section 7) for that use.

    As the function may thus generate less data than requested, the caller
    must be prepared to receive no data at all. The function
    `esdm_get_random_bytes_pr_noblock` returns `-EAGAIN` instead of waiting
    for the #ac("ESDM") to become operational and instead of returning no data.

+ The #ac("ESDM") seeds the #ac("DRNG") with the concatenated data of the
  entropy sources enabled at compile time, in the order of the array `esdm_es`
  in `esdm/esdm_es_mgr.c`, which section @sec:dp-seed-buffer lists.

  The #ac("ESDM") adds the entropy estimates of the data of all entropy sources
  to form the entropy estimate of the seed data (#ac("SP") 800-90C section
  2.6 item 8; section @sec:es-overview states the condition of independence).
  The entropy credited to the #ac("DRNG") after seeding is at most the
  security strength of the #ac("DRNG") implementation in use, 256 bits. The
  data of an entropy source configured with an entropy rate of zero, or
  unable to deliver entropy at the time, is not part of the seed: the
  #ac("ESDM") passes it to the #ac("DRNG") as additional input (#ac("SP")
  800-90C @sp80090c section 2.6 item 2), see section @sec:dp-seed-buffer. The
  data of the #acs("eBPF")-based entropy sources is part of the seed once
  their #ac("eBPF") programs are loaded, regardless of their entropy rate.

  By design, none of these entropy sources can dominate the others in
  providing seed data to the #ac("DRNG"), because:

  + During boot time, the amount of available entropy triggers the (re)seed
    of the #ac("DRNG"), as the next section explains.

  + At runtime, either the #ac("DRNG"), when it reaches the thresholds above, or
    a user space caller triggers the reseed. The entropy sources do not trigger
    the reseed of a fully seeded #ac("DRNG").

+ For the backtracking resistance of the pools and of the #ac("DRBG") of the
  kernel module (#ac("SP") 800-90A section 8.8; #ac("AIS") 20/31: enhanced
  backward secrecy, DRG.3.7), the #ac("ESDM") applies these steps:

  + The output of the auxiliary pool and of the conditioning pools of the
    #ac("eBPF") entropy sources is the output of an XDRBG-256: an extraction
    reseeds the #ac("XDRBG") and generates its output together with its new
    state, so that the output never reveals the state. The auxiliary pool
    wipes the bits of its blocks as it passes them to its #ac("XDRBG")
    (section @sec:dp-aux).

  + The kernel module conditions the recorded timestamps of the
    scheduler and interrupt entropy sources with a #ac("DRBG") whose state
    update provides backtracking resistance: likewise an XDRBG-256 or the
    HMAC_DRBG of the kernel crypto #ac("API") on kernels without the SHA-3
    library.

#par(first-line-indent: 0pt)[The crypto backend, selected at compile time from
those listed in section @sec:backends, determines the #ac("DRNG") mechanism and
the hash. By default, an #ac("SP") 800-90A Hash #ac("DRBG") implementation along
with a SHA-512 hash implementation is available. Both are C implementations
without external dependencies, verified with known-answer tests (section
@sec:self-tests).]

== Subsystems and Modules <sec:decomposition>

Table @tab:subsystems decomposes the #ac("ESDM") into subsystems, each with
the security domain it runs in (section @sec:security-domains), and table
@tab:modules the core subsystem into modules. Chapter
@sec:interface-spec enumerates the external interfaces; the interfaces
between the subsystems are those named in the last column. Figure
@fig:subsystems shows the subsystems where they run with these interfaces,
figure @fig:core-modules the modules of the core subsystem with the main
calls between them. In both figures, an arrow points from the caller or client
to the element it uses; a dashed arrow denotes shared memory or an event that
is read, not a call.

#figure(
  image("../figures/subsystems.svg", width: 92%),
  placement: auto,
  caption: [The subsystems of the #ac("ESDM") and the interfaces between
    them],
) <fig:subsystems>

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (auto, 1.12fr, 0.86fr, 0.92fr, 1.2fr),
    table.header([Subsystem], [Purpose], [Code], [Domain], [Interfaces to
      other subsystems; described in]),
    [SS-CORE], [The generator: entropy source manager, #ac("DRNG") manager,
      configuration, status, self tests], [`esdm/`], [D-SERVER],
      [`esdm.h` to SS-RPC, SS-EGD and SS-SERVER; the callbacks
      `struct esdm_es_cb` to SS-ES and `struct esdm_drng_cb`,
      `struct esdm_hash_cb` to SS-CRYPTO. Sections @sec:architecture,
      @sec:seeding, @sec:es-manager, @sec:drng-manager],
    [SS-ES], [The entropy sources: one module per source], [`esdm/esdm_es_*.c`,
      `esdm/es_cpu/`, `esdm/es_ebpf/`], [D-SERVER], [Called by SS-CORE
      through `struct esdm_es_cb`; #ac("IOCTL", pl: true) to SS-KMOD-ES,
      system calls and devices of the kernel, the socket of SS-ESEXT.
      Sections @sec:irq-processing to @sec:ext-es],
    [SS-CRYPTO], [#ac("DRNG"), hash and #ac("XOF") implementations: builtin
      or a crypto library], [`esdm/esdm_builtin_*.c`, `esdm/esdm_openssl.c`
      and the other backends, `crypto/`], [D-SERVER], [Called by SS-CORE
      through the crypto callbacks. Section @sec:crypto],
    [SS-RPC], [The #ac("RPC") protocol: server in `esdm-server`, client
      library], [`service-rpc/`], [D-SERVER; client part in D-CLIENT,
      D-FRONTEND, D-ADMIN], [Calls SS-CORE through `esdm.h`; the two Unix
      domain sockets. Section @sec:rpc],
    [SS-EGD], [The #ac("EGD") protocol: server in `esdm-server`, client
      library], [`service-egd/`], [D-SERVER; client part in D-CLIENT,
      D-KERNEL (`esdm_cdev`)], [Calls SS-CORE through `esdm.h`; the
      #ac("EGD") sockets. Section @sec:egd],
    [SS-SERVER], [The process around the generator: start-up, namespaces,
      privilege drop, supervisor, signals], [`frontends/server/`,
      `common/linux_support.c`], [D-SERVER, D-SUPERVISOR], [Starts SS-CORE,
      SS-RPC and SS-EGD. Sections @sec:isolation and @sec:fv-supervisor],
    [SS-FRONTEND], [The Linux interfaces and tools: #ac("CUSE") daemons,
      `esdm-proc`, `libesdm-getrandom.so`, OpenSSL providers, kernel seeder,
      auxiliary client, `esdm-tool`, signal helper], [`frontends/`],
      [D-FRONTEND, D-CLIENT, D-ADMIN], [Clients of SS-RPC and SS-EGD;
      readers of the status segment of SS-CORE. Section @sec:interfaces,
      chapter @sec:tools],
    [SS-ESEXT], [External entropy sources: the provider library, the
      #acs("PKCS")\#11, #ac("PC/SC") and #ac("KMIP") providers], [`es-ext/`],
      [D-PROVIDER], [The provider socket, read by SS-ES. Section
      @sec:ext-es],
    [SS-KMOD-ES], [The kernel module `esdm_es`: interrupt and scheduler
      entropy sources, system events], [`kernel/esdm_es/`,
      `kernel/shared/`], [D-KERNEL], [`/dev/esdm_es` to SS-ES and SS-CORE.
      Sections @sec:irq-processing, @sec:sched-events, @sec:vm-clone],
    [SS-KMOD-CDEV], [The kernel module `esdm_cdev`: character devices
      served from the #ac("ESDM")], [`kernel/esdm_cdev/`], [D-KERNEL],
      [Client of SS-EGD. Section @sec:egd],
    [SS-COMMON], [Shared support: logging, threads, locks, buffers, the
      #ac("FIPS") integrity test], [`common/`], [Every domain in user
      space], [Linked into the other subsystems. Chapter @sec:hardening],
  )
}
, caption: [Subsystems of the #ac("ESDM")]) <tab:subsystems>

#figure(
  image("../figures/core-modules.svg", width: 100%),
  placement: auto,
  caption: [The modules of the core subsystem SS-CORE and the main calls
    between them],
) <fig:core-modules>

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (auto, 1.2fr, 1.7fr, 0.87fr),
    table.header([Module], [Code], [Purpose], [Described in]),
    [M-LIB], [`esdm/esdm_lib.c`], [Initialization, re-initialization and
      finalization of the library; starts the worker threads], [Section
      @sec:architecture],
    [M-ESMGR], [`esdm/esdm_es_mgr.c`], [Entropy source manager: the list of
      entropy sources, the seed buffers, the fully seeded and operational
      state, the monitor thread], [Sections @sec:seeding, @sec:es-manager],
    [M-DRNGMGR], [`esdm/esdm_drng_mgr.c`], [#ac("DRNG") manager: the
      instances, seeding and reseeding, the reseed worker, the output
      functions, the fork handler], [Sections @sec:seeding,
      @sec:drng-manager, @sec:state-machines],
    [M-NODE], [`esdm/esdm_node.c`], [The #ac("DRNG") instances per node],
      [Section @sec:numa],
    [M-AUX], [`esdm/esdm_es_aux.c`], [The auxiliary pool and the calls that
      write into it], [Section @sec:aux],
    [M-CONFIG], [`esdm/esdm_config.c`], [Entropy rates, limits and switches,
      with the rules between the entropy rates], [Section @sec:es-overview],
    [M-INFO], [`esdm/esdm_info.c`], [The status as #ac("JSON") and text],
      [Section @sec:status],
    [M-SELFTEST], [`esdm/esdm_selftest.c`, `esdm/fips.c`], [Self tests of
      the primitives and entropy sources, the verdict that gates the output,
      the integrity test], [Section @sec:self-tests],
    [M-SHM], [`esdm/esdm_shm_status.c`], [The status shared memory segment
      and its semaphores], [Sections @sec:status, @sec:fv-shm-status],
    [M-EVENTS], [`esdm/esdm_es_events.c`], [System events of the kernel
      module], [Section @sec:vm-clone],
  )
}
, caption: [Modules of the core subsystem SS-CORE]) <tab:modules>

== ESDM Data Processing <sec:data-processing>

The #ac("ESDM") processes the data of the entropy sources with these
operations before injecting it into the #ac("DRNG"):

- $"SHA"()$: the hash of the crypto backend, SHA-512 or SHA3-512 (section
  @sec:backends).
- $"SHAKE256"(x, l)$: the extendable output function SHAKE256 of the crypto
  backend, returning $l$ bits of output for the input $x$.
- $"XDRBG.Extract"$: the extraction of an XDRBG-256 (section @sec:dp-aux).
- $"DRBG.Seed"$ and $"DRBG.Generate"$: the operations of the #ac("DRBG") of
  the kernel module `esdm_es`.

=== Scheduler and Interrupt Entropy Sources <sec:dp-sched-irq>

+ Timestamp: The #ac("IRQ") and the scheduler entropy sources of the kernel
  module obtain their timestamps with `random_get_entropy` and divide them by
  the #ac("GCD"). The kernel module calculates the #ac("GCD") from the first 100
  timestamps after loading the module or after a reset of an entropy source
  and fixes it thereafter. Both entropy sources share this one #ac("GCD"): a
  reset of either restarts its calculation for both. The quotient is the raw
  entropy value $t$, a
  64-bit integer; until the #ac("GCD") is calculated, the timestamp is used
  undivided. The function `esdm_time_process` implements this step.

+ Health test: Each timestamp is subject to the health tests of section
  @sec:health-tests. Stuck timestamps are not recorded.

+ Concatenation: The #ac("IRQ") and scheduler entropy sources concatenate the
  received timestamps in a per-#acs("CPU") ring of 4,096 slots, which holds up
  to 4,095 timestamps#footnote[The size of the ring derives from the
  compile-time configurable oversampling rate `ESDM_ES_OSR` of the kernel
  module, which defaults to 3: the ring has the smallest of 4,096, 8,192,
  16,384 and 32,768 slots that holds the timestamps of the largest request.
  It always holds one timestamp less than it has slots.].
  When the ring is full, they drop newly received timestamps. The function
  `esdm_es_ring_add` implements this step:

  $ "CP"_"CPU" = t_(n-k) || t_(n-k+1) || ... || t_(n-1) || t_n $ <eq:cp>

=== Interrupt Entropy Source <sec:dp-irq>

+ #ac("DRBG", cap: true) seeding: When the #ac("ESDM") requests data from the
  interrupt entropy source, the kernel module collects the timestamps needed
  for one output block of the size of the security strength $s = 256$ bits of
  the #ac("DRBG") from the per-#acs("CPU") rings. It walks the rings of the
  online #ac("CPU", pl: true) in their order and stops once it has that
  number, so that $"CPUX"$ of the equation below is the last #ac("CPU") it
  reached. It
  passes them to its #ac("DRBG") as seed. These are $ceil((s + o) dot r \/ 256)$
  timestamps, where $r$ is the number of timestamps credited with 256 bits of
  entropy ($256 dot "ESDM_ES_OSR"$ by
  default) and $o$ the oversampling. When the kernel is built with
  `CONFIG_CRYPTO_FIPS` and booted with `fips=1`, $o$ is 65 bits: the
  #ac("SP") 800-90C oversampling of 64 bits (#ac("SP") 800-90C @sp80090c
  section 2.6 item 11) plus one bit, so that the #ac("DRBG") state holds full
  entropy after its update. For the instantiation of the #ac("DRBG"), $o$ is
  129 bits: the oversampling is 128 bits there, as for the initial seed with
  384 bits of entropy. Otherwise, $o$ is 0.
  If the rings hold fewer timestamps, the kernel module generates no data
  and the timestamps remain in the rings. The first seed instantiates the
  #ac("DRBG"), all later ones reseed it. The function
  `esdm_es_drbg_pool_extract_block` implements this step:

  $ "EP"_n = "DRBG.Seed"("EP"_(n-1), "CP"_("CPU0") || "CP"_("CPU1") || ...
    || "CP"_("CPUX")) $ <eq:ep-cpu>

  The #ac("DRBG") is the XDRBG-256 of section @sec:xdrbg, which the kernel
  module compiles from `esdm/crypto/esdm_xdrbg.c`, over the SHAKE256 of the
  SHA-3 library of the kernel (`CONFIG_CRYPTO_LIB_SHA3`). From Linux 7.2 on,
  the module requires this library. On an older kernel without it, the
  #ac("DRBG") is the HMAC_DRBG with SHA-512 of the kernel crypto #ac("API").

+ Generation: The #ac("DRBG") generates one output block with the additional
  input "ESDM_IRQ_DRBG" for domain separation, which is also its
  personalization string:

  $ B_n = "DRBG.Generate"("EP"_n, s, "\"ESDM_IRQ_DRBG\"") $ <eq:ep-all>

+ Concatenation: The #ac("DRBG") generates as many blocks as needed for the
  number of bits $b$ the #ac("ESDM") requests (256, 320 or 384 bits), each with
  its own seed. A kernel module built without `CONFIG_CRYPTO_FIPS` accepts
  256 bits only: it refuses the two larger sizes and keeps delivering 256
  bits. The kernel module delivers the data only if the rings hold
  the timestamps of all blocks; the data is then credited with $b$ bits of
  entropy. The function `esdm_es_drbg_pool_extract` implements this step:

  $ E_n = "MSB"_b (B_(n,1) || ... || B_(n, ceil(b \/ s))) $ <eq:e>

=== Scheduler Entropy Source <sec:dp-sched>

The scheduler entropy source applies the same processing as the interrupt
entropy source, with its own per-#acs("CPU") rings and #ac("DRBG") instance,
and with the additional input "ESDM_SCH_DRBG":

$ "SP"_n = "DRBG.Seed"("SP"_(n-1), "CP"_("CPU0") || "CP"_("CPU1") || ...
  || "CP"_("CPUX")) $ <eq:sp-cpu>

$ B_n = "DRBG.Generate"("SP"_n, s, "\"ESDM_SCH_DRBG\"") $ <eq:sp-all>

$ S_n = "MSB"_b (B_(n,1) || ... || B_(n, ceil(b \/ s))) $ <eq:s>

The kernel module performs this operation in process context when the
#ac("ESDM") requests random data from the entropy source.

=== eBPF-based Scheduler and Interrupt Entropy Sources <sec:dp-ebpf>

+ Time delta: The #ac("eBPF") programs obtain the timestamp of an event with
  `bpf_ktime_get_ns` and divide it by the #ac("GCD") of the first 100
  timestamps of the #ac("CPU"). The timestamp is subject to the health tests of
  section @sec:health-tests. For each timestamp passing them, the programs
  record the difference to the preceding passing timestamp of the same
  #ac("CPU"), a 64-bit integer $d$.

+ Concatenation: The #ac("eBPF") programs concatenate the deltas in a
  per-#acs("CPU") batch of 64 deltas. They pass the batch to a #ac("BPF") ring
  buffer when it is full or when no delta was collected for 250 ms.

+ Insertion: The #ac("ESDM") reads the batches from the ring buffer and inserts
  the deltas into the XDRBG-256 conditioning pool $"XP"$ of the entropy source
  as seed data of its next reseed. The functions `esdm_ebpf_consume` and
  `esdm_xdrbg_insert` implement this step.

+ Extraction: The #ac("ESDM") extracts the pool with the XDRBG-256
  operations of section @sec:dp-aux, with the additional input
  $alpha$ = "ESDM eBPF pool"
  followed by the name of the entropy source. The function `esdm_ebpf_get_ent`
  implements this step:

  $ E^"eBPF"_n = "XDRBG.Extract"("XP", d_(m-k) || ... || d_m, alpha) $
  <eq:ebpf>

=== Auxiliary Entropy Pool <sec:dp-aux>

This section specifies the XDRBG-256 operations that the auxiliary pool and
the conditioning pools of the #ac("eBPF") entropy sources share and then the
state and the operations of the auxiliary pool. Section @sec:aux gives the
reasons for the design, its relation to the standards and its evidence.

#paragraph[XDRBG-256 operations][An XDRBG-256 pool $P$ is the #ac("XDRBG")
over SHAKE256 @xdrbg with a state $V$ of 512 bits, implemented in
`esdm/crypto/esdm_xdrbg.c` (section @sec:xdrbg). Its additional input
$alpha$ names the pool; for the auxiliary pool $"AP"$ it is "ESDM aux pool"
(`ESDM_AUX_XDRBG_ALPHA`), without a terminating zero byte. A pool has three
operations:]

+ Insertion: When data $D_m$ is inserted into the pool, its SHAKE256 context
  absorbs the data, and the data becomes part of the seed of the next reseed.
  The function `esdm_xdrbg_insert` implements this step.

+ Reseed: An extraction reseeds the #ac("XDRBG") with the data inserted
  since the last extraction, where
  $"encode"(alpha, n) = alpha || (85 n + |alpha|)$ appends one byte to $alpha$
  and $V'_(n-1)$ is the state left by the previous extraction:

  $ V_n = "SHAKE256"(V'_(n-1) || D_(m-k) || ... || D_m || "encode"(alpha, 1),
    512) $ <eq:ap>

  The first extraction instantiates the #ac("XDRBG") with

  $ V_1 = "SHAKE256"(D_1 || ... || D_m || "encode"(alpha, 0), 512) $

+ Generation: The #ac("XDRBG") generates an output $A_n$ of at most its
  security strength of 256 bits together with the new state $V'_n$, which
  starts the SHAKE256 context of the pool for the next reseed. The function
  `esdm_xdrbg_extract` implements the reseed and this step:

  $ V'_n || A_n = "SHAKE256"(V_n || "encode"(alpha, 2), 512 + |A_n|) $ <eq:a>

#par(first-line-indent: 0pt)[The reseed and the generation together form the
operation]

$ A_n = "XDRBG.Extract"(P, D_(m-k) || ... || D_m, alpha) $

#paragraph[State of the auxiliary pool][The auxiliary pool consists of three
parts in one structure (`struct esdm_aux_pool` in `esdm/esdm_es_aux.c`,
`pool` in the member names below), which one lock serializes:]

- The input hash: a running context of the hash of the #ac("ESDM"), $"SHA"$,
  with the message $"IM"$ absorbed since it was last emptied
  (`pool->hash_has_data`: $"IM"$ is not empty), the entropy $c$ in bits that
  $"IM"$ is credited with (`pool->hash_ent_bits`), the time $tau$ of the first
  credit (`pool->hash_time_s`) and the entropy $g$ that may still be
  credited to the data $"IM"$ holds without credit (`creditable_bits`).

- The blocks $"AB"_1, ..., "AB"_j$, a queue of $j <= N_A$ blocks with
  $"AB"_1$ the oldest (`blocks`, `blocks_used`). A block
  (`struct esdm_aux_block`) holds up to 64 bytes of a digest of the input
  hash (`data`), its length $l_i$ in bytes (`len`), the number of bytes
  already consumed (`off`), the entropy $e_i$ of the remaining bytes in
  bits (`ent_bits`) and its retirement time $rho_i$ (`retire_s`).

- The XDRBG-256 $"AP"$ (`xdrbg`), which generates the output and absorbs all
  data that receives no credit.

#par(first-line-indent: 0pt)[In addition, the pool holds the generator of
the fuzz (`fuzz_prng`) and the entropy it reports, $h_"aux pool"$
(`avail_bits`), an atomic value for readers that do not take the lock. The
oversampling $o_A$ of the pool is 64 bits while the #ac("SP") 800-90C
oversampling is in effect (`esdm_compress_osr`, section @sec:architecture)
and 0 bits otherwise or in a build with the meson option
`aux-has-full-entropy` (`esdm_aux_osr`). The mode is set before `esdm_init`
(`esdm_config_force_fips_set`); the pool does not handle a mode that changes
at runtime.
Table @tab:aux-constants lists the constants. Every operation restores these
invariants before it releases the lock:]

+ A credit never raises $c$ above $512 + o_A$. The room of the input hash is
  $r_A = 512 + o_A - min(c, 512 + o_A)$ bits (`esdm_aux_hash_room`); without
  an input hash, $r_A = 0$.

+ $g <= 512$, and $g = 0$ while $"IM"$ is empty.

+ For every block, $"off"_i < l_i <= 64$ and
  $8 (l_i - "off"_i) - 7 <= e_i <= 8 (l_i - "off"_i)$: a block is credited
  with at most the bits it holds and holds at most seven bits more. The
  bytes consumed are wiped in the block, and a block without remaining
  bytes is removed.

+ $rho_i <= tau_i + a$, with $tau_i$ the time of the first credit of the
  message of block $i$ and $a$ the maximum age in effect when it was closed.

+ $h_"aux pool"$ is the value of equation @eq:h-aux.

#figure(
  {
    show: small-table
    table(columns: (0.7fr, 0.8fr, 2.6fr),
      table.header([Constant], [Value], [Source and reason]),
      [Block size], [64 bytes, 512 bits], [`ESDM_AUX_BLOCK_SIZE`. The digest
        size of SHA-512 and SHA3-512: a block is a full digest, so that no
        entropy of a hash operation is cut off and the oversampling is spent
        once per 512 bits, not once per 256 bits. One block covers the
        largest request of a seeding, 384 bits (section
        @sec:seeding-request). It is also the size of the state $V$ of the
        XDRBG-256; a build check in `esdm_get_digestsize`, which reports the
        value for both, enforces it.],
      [Blocks $N_A$], [1 by default, 1 to 1,024], [Meson option
        `num-aux-blocks`. Its description: more blocks make the #ac("ESDM")
        more robust on bursts of seedings.],
      [Chunk of output], [At most 256 bits],
        [`ESDM_XDRBG_SECURITY_STRENGTH_BITS`; paragraph "Chunks of at most
        256 bits" of section @sec:aux-pool.],
      [Oversampling $o_A$], [64 or 0 bits], [`ESDM_OVERSAMPLE_ES_BITS`;
        paragraph "Oversampling once, at the input hash" of section
        @sec:aux-pool.],
      [Maximum age $a$], [1,200 s by default, 1 to 86,400 s], [Meson option
        `aux-block-max-age`; paragraph "Retirement" of section
        @sec:aux-pool.],
      [Fuzz $f$], [0 to $floor(a \/ 8)$ full seconds],
        [`ESDM_AUX_FUZZ_DIVISOR`; paragraph "Retirement" of section
        @sec:aux-pool.],
      [Limit of a later credit], [512 bits per insertion of data without
        entropy], [One block (`ESDM_AUX_BLOCK_BITS`); paragraph "Data without
        credit" of section @sec:aux-pool.],
      [Reported maximum], [$512 dot N_A$ bits], [`esdm_aux_max_entropy`:
        what the blocks hold when all are full. With all blocks in use, a
        new block replaces the oldest one.],
    )
  },
  caption: [Constants of the auxiliary pool],
) <tab:aux-constants>

#paragraph[Preparation][Every operation that reads or changes the credit
first removes the entropy the pool must no longer deliver
(`esdm_aux_drop_outdated_entropy`). $t$ is the current time in full seconds
of `CLOCK_BOOTTIME`, which also counts while the system is suspended.
Withdrawing all credit means wiping all blocks and emptying the input hash:
$j = 0$, $"IM"$ empty, $c = 0$, $g = 0$ (`esdm_aux_drop_credit`).]

+ No clock: if the time cannot be read, all credit is withdrawn, because no
  age is known.

+ Retirement of blocks: every block with $rho_i <= t$ is wiped and removed;
  the order of the others is kept (`esdm_aux_drop_old_blocks`).

+ Retirement of the input hash: if $c > 0$ and $tau + a <= t$, the input
  hash is emptied (`esdm_aux_drop_old_input_hash`). A message without
  credit is not retired.

#par(first-line-indent: 0pt)[The insertion of data without entropy is the
only operation without this preparation: it does not affect the credit.]

#paragraph[Insertion][`esdm_pool_insert_aux` inserts the data $D$ with the
entropy $e$ stated by the caller, capped at $|D|$:]

+ Data without entropy ($e = 0$, `esdm_aux_stir`): $"AP"$ absorbs
  $lambda_"X" || D$ by the insertion step above, and the input hash absorbs
  $lambda_"H" || D$, so that the two absorb different messages:

  $ "IM"' = "IM" || lambda_"H" || D, quad g' = 512 $ <eq:aux-stir>

  $lambda_"X"$ is the string "ESDM aux drbg" (`ESDM_AUX_DOMAIN_XDRBG`) and
  $lambda_"H"$ the string "ESDM aux hash" (`ESDM_AUX_DOMAIN_HASH`), both of
  13 bytes, without a terminating zero byte. $c$, $tau$ and the blocks are
  unchanged: in the input hash, $D$ waits without credit. For an empty $D$,
  nothing is absorbed, and without an input hash, only $"AP"$ absorbs $D$.

+ Data with less entropy than bits ($0 < e < |D|$,
  `esdm_aux_insert_whole`): the position of the entropy in $D$ is unknown,
  so $D$ is not split. Without an input hash ($r_A = 0$), $D$ is inserted as
  in case 1. Otherwise the input hash absorbs $D$ as a whole, and

  $ "IM"' = "IM" || D, quad c' = c + min(e, r_A) $ <eq:aux-credit>

  If $c$ was 0, $tau = t$. If $c' = 512 + o_A$, the input hash is closed.
  The entropy of $D$ beyond the room is not credited, and the input hash is
  not closed early to make room for it: a block made by an insertion is
  always a full one, so that the pool can fill up to the maximum it reports.

+ Data with full entropy ($e = |D|$, `esdm_aux_insert_full_entropy`): every
  part of $D$ has full entropy, so $D$ is split. While data remains, the
  input hash absorbs the next $min(ceil(r_A \/ 8), "rest")$ bytes with
  equation @eq:aux-credit and is closed when it is full. Without an input
  hash, $D$ is inserted as in case 1.

#par(first-line-indent: 0pt)[A hash operation that fails empties the input
hash, and the insertion returns the error: the content of the input hash is
lost with its credit (`esdm_aux_hash_update`).]

#paragraph[Closing of the input hash][The closing turns the message of the
input hash into the newest block (`esdm_aux_hash_close`). The entropy the
input hash yields is]

$ y(c) = min(max(c - o_A, 0), 512) $ <eq:aux-yield>

#par(first-line-indent: 0pt)[bits (`esdm_aux_hash_yield`). The closing takes
place only if $y(c) > 0$; otherwise the input hash is unchanged. With all
blocks in use ($j = N_A$), the oldest block $"AB"_1$ is wiped and removed
first (`esdm_aux_block_remove`) and its credit is withdrawn: room is always
available for fresh entropy.]

+ Block: the block consists of the leftmost bytes of the digest that hold
  the entropy and is credited with it:

  $ "AB"_(j+1) = "MSB"_(8 ceil(y(c) \/ 8)) ("SHA"("IM")),
    quad e_(j+1) = y(c) $ <eq:aux-block>

+ Retirement time: $rho_(j+1) = tau + a - f$, where the fuzz $f$ is drawn
  uniformly from the full seconds $0, ..., floor(a \/ 8)$ by a xoshiro256++
  generator (`xoshiro_generate_interval` in `common/xoshiro_prng.c`) that
  `esdm_aux_init` seeds from the #ac("RNG") of the operating system
  (`esdm_aux_block_retire_time`). Without such a seed, $f = 0$.

+ Reset: the digest buffer is wiped and the input hash is emptied and
  initialized for a new message: $"IM"$ empty, $c = 0$, $g = 0$.

#par(first-line-indent: 0pt)[The regular closing takes place when the input
hash is full, $c = 512 + o_A$: the block has 512 bits of entropy. The early
closing
takes place in an extraction that finds no block ($j = 0$), with the current
credit of the input hash: the block has $y(c) < 512$ bits. Figure
@fig:aux-block-states shows the life of a block; the oldest block is
replaced, as it is retired, when a block is closed with all blocks in use.]

#figure(
  image("../figures/aux-block-states.svg", width: 78%),
  caption: [Life of a block of the auxiliary pool; $c$ is the credit of the
    input hash and $o$ the oversampling $o_A$],
) <fig:aux-block-states>

#paragraph[Extraction][When the #ac("ESDM") requests $b$ bits from the
auxiliary pool (256, 320 or 384 bits, section @sec:seeding-request), the
pool generates the output in chunks of $k_1 = min(b, 256)$ and
$k_2 = b - k_1$ bits (`esdm_aux_get_backtrack`, `esdm_aux_get_pool`). For
each chunk $i$ with $k_i > 0$:]

+ Seed bits: the pool takes up to $k_i \/ 8$ bytes $S_i$ from the blocks,
  oldest first, and wipes them there (`esdm_aux_blocks_take`). When no
  block is left, it closes the input hash early and continues with the new
  block. From a block with the remaining entropy $e$, a part of $n$ bytes
  carries

  $ h(n) = min(e, 8 n) $ <eq:aux-take>

  bits, and $h(S_i)$ is the sum over the parts of $S_i$. $S_i$ is shorter
  than the chunk, or empty, when the blocks and the input hash are
  depleted.

+ Reseed and generation: $"AP"$ absorbs $S_i$ and extracts the chunk, with
  $Z$ the data $"AP"$ absorbed without credit since the last extraction:

  $ A_i = "XDRBG.Extract"("AP", Z || S_i, alpha), quad |A_i| = k_i $
  <eq:aux-extract>

#par(first-line-indent: 0pt)[The output and its credit are]

$ A_n = A_1 || A_2, quad h_A = h(S_1) + h(S_2) <= b $ <eq:aux-out>

#par(first-line-indent: 0pt)[The pool thus always delivers $b$ bits, with
$h_A = 0$ when it is depleted (figure @fig:aux-extraction). The only
exception is a failure of the SHAKE256: the #ac("XDRBG") discards its state,
the output buffer is wiped, and the request is answered with $h_A = 0$ and
no data. The seed bits taken for the failed output are lost; the remaining
blocks and the input hash keep their credit.]

#figure(
  image("../figures/aux-extraction.svg", width: 92%),
  caption: [Extraction of a request of 384 bits in two chunks from a pool
    that holds one full block],
) <fig:aux-extraction>

#paragraph[Credit for data already inserted][`esdm_pool_add_entropy`
credits $e > 0$ bits to the data that waits in the input hash without credit
(case 1 of the insertion), after the preparation (`esdm_aux_credit`). Then]

$ e' = min(e, g, r_A), quad c' = c + e', quad g' = g - e' $
<eq:aux-later-credit>

#par(first-line-indent: 0pt)[$"IM"$ is unchanged, and no data moves. If $c$ was
0, $tau = t$; if $c' = 512 + o_A$, the input hash is closed. The credited
data thereby follows the path of data inserted with entropy, with its
oversampling. Nothing is credited and a warning is logged if $e' = 0$. This
is the case when the input hash holds no data without credit, because none
was inserted or the input hash was emptied since ($g = 0$). It is also the
case when the credits since the last insertion of data without entropy add
up to 512 bits ($g = 0$).]

#par(first-line-indent: 0pt)[`esdm_pool_set_entropy` wipes all blocks after
the preparation and sets $c = 0$ and $tau = 0$. The input hash keeps $"IM"$,
which then consists of data without credit only: $g = 512$ if $"IM"$ is not
empty, and $g = 0$ otherwise. A value above zero is then credited by equation
@eq:aux-later-credit; with zero, the function is the reset of the entropy
source (`esdm_aux_reset`).]

#paragraph[Reported entropy][After every operation the pool publishes
(`esdm_aux_update_avail`)]

$ h_"aux pool" = min(sum_(i=1)^j e_i + y(c), 512 dot N_A) $
<eq:h-aux>

#par(first-line-indent: 0pt)[This is the value of `esdm_get_aux_ent`, of the
#ac("IOCTL") `RNDGETENTCNT` and of the status report. A reader of this value
retires outdated blocks itself when it obtains the lock of the pool without
waiting; otherwise it reports the value published last.]

#paragraph[Initialization and release][`esdm_aux_init` initializes the lock
once and then, under the lock, allocates the SHAKE256 context of $"AP"$
(releasing a previous one, so that $"AP"$ has no state) and the input hash,
withdraws all credit and seeds the generator of the fuzz unless it is
seeded. It fails if the hash has a digest of less than 64 bytes
(`esdm_aux_hash_alloc`). `esdm_reinit` runs this operation: after it, the
pool holds no data and no credit. `esdm_aux_fini` wipes and releases $"AP"$,
the blocks and the input hash under the lock; the lock itself is kept.]

#paragraph[Examples][Figure @fig:aux-accounting shows, to scale, what one
block costs and delivers with and without the oversampling. Table
@tab:aux-examples follows the accounting for a pool of one block
($N_A = 1$) that starts empty, with entropy in bits and data in bytes.]

#figure(
  aux-accounting(),
  caption: [Entropy accounting of one block of the auxiliary pool: credited
    input, block and chunks of output, with and without the oversampling],
) <fig:aux-accounting>

#figure(
  {
    show: small-table
    table(columns: (auto, 1.3fr, 1.6fr, auto),
      table.header([$o_A$], [Operation], [State after it],
        [$h_"aux pool"$]),
      [0], [Insertion of 64 bytes with 512 bits], [$c = 512$, full: regular
        closing, one block of 512 bits], [512],
      [0], [Extraction of 256 bits], [One chunk with 32 bytes of the block,
        $h_A = 256$; 32 bytes left], [256],
      [64], [Insertion of 64 bytes with 512 bits], [$c = 512 < 576$: no
        closing; $y(c) = 448$], [448],
      [64], [Extraction of 384 bits], [Early closing: block of 56 bytes,
        448 bits. Chunks of 256 and 128 bits with 32 and 16 bytes of it,
        $h_A = 384$; 8 bytes left], [64],
      [64], [Instead: insertion of 72 bytes with 576 bits], [$c = 576$,
        full: regular closing, one block of 512 bits], [512],
      [0], [Insertion of 100 bytes with 300 bits], [$c = 300$; not split],
        [300],
      [0], [Extraction of 256 bits], [Early closing: block of 38 bytes
        (304 bits) with 300 bits. One chunk with 32 bytes,
        $h_A = min(300, 256) = 256$; 6 bytes (48 bits) with 44 bits left],
        [44],
      [0], [Extraction of 256 bits], [One chunk reseeded with the 6 bytes,
        $h_A = 44$; 256 bits of output], [0],
      [64], [Insertion of 32 bytes without entropy], [$c = 0$, $g = 512$],
        [0],
      [64], [Later credit of 256 bits], [$c = 256$, $g = 256$;
        $y(c) = 192$], [192],
      [64], [Later credits of 512 and of 64 bits], [$c = 512$, $g = 0$:
        256 bits of the first credited, none of the second; $y(c) = 448$],
        [448],
    )
  },
  caption: [Entropy accounting of the auxiliary pool, by example; "with $n$
    bits" states the entropy credited],
) <tab:aux-examples>

=== CPU Entropy Source <sec:dp-cpu>

Two independent values govern the #ac("CPU") entropy source (section
@sec:cpu):

- The data multiplier $m$ is the number of data bits of the #ac("CPU")
  instruction that the #ac("ESDM") assumes to carry at least one bit of entropy
  (`cpu_es_multiplier` in `esdm/es_cpu`). It is 1 for RDSEED, RNDRRS and PRNO,
  2 for DARN and the seed #ac("CSR") of RISC-V, and 2,048 for RDRAND. RDSEED
  returns a seed of the conditioned entropy source of the #ac("CPU")
  @intel-drng (section 3.3.2). RDRAND returns the output of a #ac("DRBG")
  that generates at most 511 samples of 128 bits per seed, so that more than
  1,022 values of 64 bits span a reseed @intel-drng (sections 3.2.3 and
  5.2.5); the #ac("ESDM") reads twice that amount per value, because the key
  size of that #ac("DRBG") may be 128 bits and two seeds are needed for 256
  bits (comment of `cpu_es_multiplier` in `esdm/es_cpu/cpu_random_x86.h`).
  For DARN and the seed #ac("CSR") of RISC-V, the code names the Power ISA
  and section 4.2 of the RISC-V scalar cryptography specification as the
  source of the value 2; these two documents were not verified for this
  document. The meson option `es_cpu_multiplier` sets a lower bound.

- The entropy rate $r_C$ is the entropy the #ac("ESDM") credits to 256 bits of
  output (meson option `es_cpu_entropy_rate`, 8 by default). The claim of the
  vendor behind $m$ cannot be verified, so the #ac("ESDM") credits only a
  fraction of it (section @sec:cpu-entropy).

#par(first-line-indent: 0pt)[For a request of $b$ bits, $b$ capped at the
digest size of the hash, the #ac("ESDM") processes the data in these steps
(`esdm_cpu_get` with `esdm_get_cpu_data` and, for $m > 1$,
`esdm_get_cpu_data_compress` in `esdm/esdm_es_cpu.c`):]

+ Collection: With $m = 1$, the #ac("ESDM") reads $b$ bits and uses them as
  they are, $C_n = C_1$. With $m > 1$, it reads $m dot b$ bits (with the
  #ac("SP") 800-90C oversampling, $m dot (b + 64)$ bits) in blocks
  $C_1, ..., C_k$ of $b$ bits, the last one shorter. The oversampling scales
  with $m$ because it counts entropy, not data: the hash needs 64 bits of
  entropy more than it outputs (#ac("SP") 800-90C @sp80090c section
  3.2.2.2), and 64 bits of entropy require $64 dot m$ data bits.

+ Hashing ($m > 1$):

  $ C_"cond" = "SHA"(C_1 || ... || C_k) $ <eq:c-cond>

+ Truncation ($m > 1$):

  $ C_n = "MSB"_b (C_"cond") $ <eq:c>

+ Crediting: regardless of $m$, the #ac("ESDM") credits $C_n$ with

  $ h_C = min(r_C dot b \/ 256, b) $ <eq:h-c>

  bits of entropy. Only $r_C = 256$ claims full entropy, and only this value
  requires the 64 bits of oversampling; with the default $r_C = 8$, they add
  margin.

#par(first-line-indent: 0pt)[For example, for RDRAND with $b = 256$ and the
oversampling, the #ac("ESDM") reads $2048 dot 320$ bits, i.e. 80 KiB, hashes
them, keeps 256 bits and credits them with $min(8 dot 256 \/ 256, 256) = 8$
bits.]

=== Temporary Seed Buffer Construction <sec:dp-seed-buffer>

+ Concatenation: The temporary seed buffer $T$ used to seed the #ac("DRNG") at
  the time $n$ is a concatenation of one or more of these entropy source data
  sets, depending on the compile-time configuration, each held in its own
  slot together with its entropy estimate:

  + the interrupt entropy source buffer $E$,
  + the scheduler entropy source buffer $S$,
  + the #acs("eBPF")-based interrupt entropy source buffer $E^"eBPF"$,
  + the #acs("eBPF")-based scheduler entropy source buffer $S^"eBPF"$,
  + the Jitter #acs("RNG") output $J$,
  + the #ac("CPU") entropy source output $C$,
  + the kernel #ac("RNG") entropy source output $K$,
  + the Linux #ac("HWRAND") framework $H$,
  + the #ac("TPM") 2.0 output $M$,
  + the output of the Jitter #acs("RNG") of the kernel crypto #ac("API") $J^"K"$,
  + the output of the external entropy source $X$,
  + the auxiliary pool entropy source $A$ and
  + the current time $t$ (`CLOCK_MONOTONIC`).

  The order is that of the array `esdm_es` and has no effect on the entropy
  of the seed: #ac("SP") 800-90C @sp80090c section 2.3 sets no requirement
  on the order in which the entropy sources are accessed. The function
  `esdm_get_seed_buffers` implements this step:

  $ T_n = E_n || S_n || E^"eBPF"_n || S^"eBPF"_n || J_n || C_n || K_n || H_n
    || M_n || J^"K"_n || X_n || A_n || t $ <eq:t>

+ Separation: The #ac("ESDM") places the data of an entropy source other than an
  #acs("eBPF")-based one that is configured with an entropy rate of zero, or
  unable to deliver entropy at the time, in the slot of a second buffer of the
  same layout, the additional input $U_n$. It leaves the slot of that entropy
  source in $T_n$ empty. The function `esdm_es_seed_slot` implements this
  step. The #ac("ESDM") seeds the #ac("DRNG") with $T_n$ as seed and $U_n$ as
  additional input.

  The separation follows #ac("SP") 800-90C @sp80090c section 2.6 item 2 and
  section 3.1 item 1: only validated entropy sources provide seed material,
  the output of non-validated ones is additional input and is obtained by a
  separate process. The #ac("ESDM") treats an entropy source credited with no
  entropy as a non-validated one. The #acs("eBPF")-based
  entropy sources are the exception: a loaded #ac("eBPF") entropy source
  reports its pool size as the maximum entropy regardless of its entropy rate
  (`esdm_ebpf_max_entropy`), so its data stays in $T_n$ even with the default
  rate of zero, credited with no entropy. The code states no reason for this
  difference. It does not change the entropy accounting, because the data is
  credited with zero bits, but it places the data of an entropy source that
  is treated as non-validated into the seed material. For a build that loads
  an uncredited #ac("eBPF") entropy source, this is a deviation from
  #ac("SP") 800-90C section 2.6 item 2 and section 5.3 requirement 3. An
  #ac("SP") 800-90C configuration therefore either credits the #ac("eBPF")
  entropy source after its assessment or leaves it out of the build (section
  @sec:90c-config).

== ESDM Architecture <sec:architecture>

This section outlines the concept of the #ac("ESDM") shown in figure
@fig:big-picture.

The slow entropy sources collect and accumulate their entropy in the
per-#acs("CPU") rings of the kernel module, which hold uncompressed, only
concatenated entropy data, in the conditioning pools of the #ac("eBPF") entropy
sources and in the auxiliary pool.

When the #ac("DRNG") is to be seeded, the #ac("ESDM") requests data from all
entropy sources, in parallel threads with the meson option
`es_parallel_fetch`, which is enabled by default. The kernel module
conditions the recorded
timestamps with its #ac("DRBG"), and the #ac("ESDM") extracts the XDRBG-256
pools.

The entropy sources generate data of the size the caller requests and credit
it with at most the available entropy. The auxiliary pool always returns the
requested size of data, regardless of the entropy it holds. Thus, data that
is injected into the #ac("ESDM") without entropy credit also contributes to
the seed for the #ac("DRNG").

The #ac("DRNG") always attempts to seed itself with 256 bits of entropy, its
security strength $s$, or 384 bits ($3s \/ 2$) for the initial seeding with
the #ac("SP") 800-90C oversampling in effect; section @sec:seeding relates
these amounts to the standards. The oversampling is in effect in every build
with the meson option `sp80090c`, `fips140`, `ais2031_drg3` or
`ais2031_drg4`, in every mode: `esdm_init` switches it on
(`esdm_es_oversampling`). The kernel module decides for its entropy sources
by the `fips=1` of the kernel alone (section @sec:dp-irq).
If the entropy sources cannot deliver that amount, the #ac("DRNG") uses the
available entropy and records the amount of entropy it was seeded with. During
boot, the #ac("ESDM") reseeds the #ac("DRNG") from the entropy sources if all
entropy sources collectively have at least 256 bits of entropy available (384
bits with the #ac("SP") 800-90C oversampling in effect). The initialization of
the #ac("ESDM") immediately performs a forced seeding, of the initial
#ac("DRNG") instance (section @sec:numa) first and of the further instances
as long as the
entropy sources deliver (`esdm_force_fully_seeded_all_drbgs`).

#par(first-line-indent: 0pt)[The #ac("ESDM") performs a forced seeding for every
seeding of a #ac("DRNG") that is not fully seeded, for the reseed of a
#ac("DRNG") that reached its maximum output without a full reseed and for a
reseed requested with `esdm_drng_force_reseed`. The forced seeding is one atomic
operation: the #ac("ESDM") triggers a regular reseed as often as needed to
obtain 256 bits of entropy and reach the fully seeded level and adds up the
entropy obtained from the entropy sources. This is permissible because the
#ac("DRNG") produces no output between these reseeds: a #ac("DRNG") being
brought up remains locked throughout, and one that reached its maximum output is
locked for each injection and serves no request until the seeding is complete.]

The repetition stops as soon as a further collection cannot bring the
#ac("DRNG") closer to the fully seeded level (`esdm_fully_seeded_progress`):
when no entropy source delivered entropy, and for the initial seeding under the
NTG.1 rule when the Jitter #acs("RNG") delivered none.
The NTG.1 rule counts the entropy of the Jitter #acs("RNG") alone (section
@sec:seed-levels), so the collections of the other sources do not add up to it.
The #ac("DRNG") then remains not fully seeded, and the next seeding repeats the
attempt (section @sec:not-fully-seeded). The repetition also stops after a
failed seed operation of the #ac("DRNG") (section @sec:seeding-injection): the
data the collection obtained is lost with it, and a seed operation that fails
permanently would otherwise consume one collection after another from the
entropy sources while they deliver. The decision follows the rule that applies
when the collection is injected: a #ac("DRNG") that leaves the fully seeded
state during the reseed of its exhausted output needs the initial seed.

The
tests "ESDM NTG.1 seeding with another entropy source that delivers" and
"ESDM seeding with a seed operation that fails" and the property
`SeedingBounded` of the model of section @sec:fv-reseed verify that the seeding
terminates. The function `esdm_drng_seed_es` implements the forced seeding. A
reseed of a fully seeded #ac("DRNG") collects the entropy without holding the
lock of the #ac("DRNG"), which continues to serve requests meanwhile, and locks
it only to inject the seed (`esdm_drng_reseed_seed_locked`). Figure @fig:seeding
illustrates the seeding operation of a #ac("DRNG").

#figure(
  image("../figures/drng-seeding.svg", width: 78%),
  placement: auto,
  caption: [#ac("DRNG", cap: true) Seeding Operation],
) <fig:seeding>

In each (re)seed, the #ac("DRNG") requests the full seed from all entropy
sources. A single seeding thus reaches the seeding level of 256 bits when the
entropy sources can deliver that much entropy; otherwise, the forced seeding
adds up the entropy of several seedings.

Before the initial #ac("DRNG") instance is fully seeded, the #ac("ESDM")
delivers no random data: the waiting interfaces wait, the others return an
error.

At runtime, the #ac("DRNG") operates as a deterministic random number generator
with these properties:

- One #ac("DRNG") generate operation produces at most 4096 bytes
  (`ESDM_DRNG_MAX_REQSIZE`) or $2^16$ bytes in a build that limits the output
  without a full reseed (see below). Both stay within the $2^19$ bits per
  request of #ac("SP") 800-90A @sp80090a section 10 and of #ac("AIS") 20/31
  @ais2031 DRG.3.2 and DRG.4.2; the code gives the lower default as a margin to
  that limit, without a derivation. For longer random numbers, the #ac("ESDM")
  performs multiple #ac("DRNG") generate operations. The #ac("DRNG", pl: true)
  update their state during the generate operation for backtracking resistance.

- The #ac("ESDM") reseeds the #ac("DRNG") from the entropy sources only if they
  collectively hold at least 256 bits of entropy, unless the reseed is forced
  (section @sec:seeding). Otherwise, it reseeds the #ac("DRNG") with the current
  time only. The #ac("DRNG") continues its operation and attempts to reseed
  again when one of these conditions is met again:

  - the last reseeding of the #ac("DRNG") took place more than 600 seconds
    ago#footnote[In one test, this interval did not empty the rings of the
    interrupt entropy source on a quiet system: a #ac("KVM") guest without
    fast entropy sources and with a minimal user space, where only the
    #ac("SSH") daemon was running and no user performed any operation,
    collected more than 256 bits of entropy from the interrupt entropy source
    within that time frame, satisfying the #ac("DRNG") reseed requirement.]\;
    a caller can set the interval at runtime to at most
    3600 seconds (`esdm_set_reseed_max_time`), where an interval of 0 seconds
    reseeds the #ac("DRNG") before every request and a request that does not
    wait returns without output (`-EAGAIN`) if it cannot reseed, as does a
    request whose seed operation fails (`-EFAULT`); or

  - $2^20$ #ac("DRNG") generate operations are performed, whichever comes first,
    or

  - the number of bits generated since the last full reseed
    reaches the threshold of the meson option `drng_reseed_threshold_bits`
    (disabled by default; at most 98,304 bits in a build with the meson
    option `sp80090c`, `fips140` or `ais2031_drg4` and without
    `ais2031_drg3`), or

  - the #ac("DRNG") is forced to reseed before the next generation of random
    numbers with the `RNDRESEEDCRNG` #ac("IOCTL") or the matching #ac("RPC") and
    #ac("EGD") interfaces (`esdm_drng_force_reseed`).

  The values bound the output that an attacker who has learned the state can
  predict (AT-STATE of section @sec:attacker-model), while high-volume
  requests from user space do not cause a reseed for every request: the
  comment of `ESDM_DRNG_RESEED_THRESH` names the balance between frequent
  reseeds and the conservation of entropy. Neither the 600 seconds nor the
  $2^20$ operations are derived from a requirement; #ac("SP") 800-90A allows
  $2^48$ requests between reseeds (section @sec:drbg)#footnote[With generate
  operations of at most 4096 bytes (`ESDM_DRNG_MAX_REQSIZE`) and at most
  $2^20$ of them before a reseed (`ESDM_DRNG_RESEED_THRESH`), at most
  $4096 dot 2^20 = "4,294,967,296"$ bytes can be obtained from the
  #ac("DRNG") without a reseed operation.].

- A reseed worker thread reseeds the per-#acs("CPU") #ac("DRNG") instances
  (section @sec:numa) ahead of the requests, so that a request does
  not wait for the collection of entropy: in each pass, the worker reseeds the
  #ac("DRNG") instances whose reseed is due and brings up the #ac("DRNG")
  instances that are not fully seeded, each seeding on its own thread, at
  most as many at once as there are Jitter #acs("RNG") collectors (section
  @sec:jent). The seed time of a per-#acs("CPU") #ac("DRNG") instance is
  deferred by a random offset of up to a tenth of the reseed interval, so that
  the #ac("DRNG") instances do not all become due at once. The worker sleeps
  until the next reseed becomes due, at most 20 seconds. The function
  `esdm_drng_reseed_worker` implements it. Both the worker and a request reseed
  the initial #ac("DRNG") instance when its reseed is due. Only a request
  reseeds the prediction resistance #ac("DRNG") instance, for every output
  block.

- If the #ac("DRNG") received no full reseed for the last $2^30$
  #ac("DRNG") generate operations, because the reseeds of the previous items
  failed, the #ac("DRNG") reverts to an unseeded
  state and produces no random numbers. If it is the initial #ac("DRNG")
  instance, the #ac("ESDM") is no longer operational and behaves as during
  boot time, see section @sec:not-fully-seeded.

  This limit is chosen for availability alone. A reseed with the current
  time adds no entropy: the seed buffers are empty except for
  the timestamp, and the #ac("DRNG") is not marked as fully reseeded
  (`esdm_get_seed_buffers`, `esdm_drng_inject`). Between two full
  reseeds, a #ac("DRNG") of the default build can thus serve $2^30$
  generate operations of up to 4096 bytes, i.e. up to 4 TiB. During that
  time, its output rests on the 256 bits of entropy of its last full seed and
  on the
  backtracking resistance of the #ac("DRNG") alone: an attacker who learns
  the state in between predicts all output until the next full reseed, which
  the reseeds after $2^20$ operations or 600 seconds are intended to prevent
  and do prevent only while the entropy sources deliver. The default favors a
  system that continues to serve when its entropy sources stall over one that
  blocks its consumers. A system that must bound the output per full seed
  is built with the meson option `sp80090c`, `fips140` or `ais2031_drg4`,
  with which a #ac("DRNG") starts no further generate operation once it has
  produced $2^17$ bits without a full reseed (next bullet), or sets
  `drng_max_reseed_bits` directly.

- If the number of bits generated since the last full reseed
  reaches the threshold of the meson option `drng_max_reseed_bits` (disabled
  by default; at most $2^17$ bits in a build with the meson option
  `sp80090c`, `fips140` or `ais2031_drg4` and without `ais2031_drg3`), the
  #ac("DRNG") starts no further generate operation until the reseed worker
  reseeds it fully. The $2^17$ bits are the limit of #ac("SP")
  800-90C @sp80090c section 5.3 requirement 6 and of #ac("AIS") 20/31 DRG.4.10;
  the threshold of `drng_reseed_threshold_bits` at three quarters of it allows
  the reseed to be attempted before the limit stops the instance: the
  asynchronous reseed of a per-#acs("CPU") #ac("DRNG") instance has the last
  quarter of the output
  in which to complete, whereas an earlier attempt would query the entropy
  sources more often (comment in `common/meson.build`). A generate operation
  started before
  the limit completes. The initial #ac("DRNG") instance, which already
  stops at the threshold of `drng_reseed_threshold_bits`, is also reseeded by
  the next request. Without a reseed worker, a per-#acs("CPU") #ac("DRNG")
  instance reverts to an unseeded state instead.

#par(first-line-indent: 0pt)[The reseed interval is measured with
`CLOCK_MONOTONIC_COARSE`, which does not advance while the system is
suspended: the time of a suspend does not count toward the 600 seconds. Tests
of the suite `security` check the reseed on the interval and on a lowered
request threshold (section @sec:security-tests).]

=== Fully Seeded Level <sec:seed-levels>

The #ac("DRNG") is “fully” seeded when it reaches 256 bits of entropy or 384
bits for the initial seeding with the
#ac("SP") 800-90C oversampling in effect. The function `esdm_fully_seeded`
implements this check. With the Jitter #acs("RNG") in its #ac("AIS") 20/31
@ais2031 NTG.1 mode (meson option `es_jent_ntg1`), the initial seeding
instead requires that the Jitter #acs("RNG") delivers at least 240 bits of
entropy: it applies the start-up rule of NTG.1.4 to its two noise sources
internally, and no other entropy source counts for the rule. The build
requires `es_jent_entropy_rate=256` with this mode, so that one collection
delivers them.

The 240 bits
are counted over the collections of one seeding: the forced seeding of section
@sec:architecture injects every collection into the locked #ac("DRNG") and
adds up the entropy the Jitter #acs("RNG") delivered (`esdm_drng_seed_es`),
as long as the seeding continues. A seeding counts neither
the collections of an earlier seeding nor
a collection whose seed operation failed or that was made before an
`esdm_reset`.

The first sentence of the condition of NTG.1.4 reads "The
entropy pool has collected at least 240 bits of min-entropy from at least
two different noise sources each" @ais2031 and sets no limit on the number
of collections; where the internal state of the #ac("DRNG") does not
coincide with the entropy pool, the requirement demands a seeding of the
#ac("DRNG") after the condition is met. The #ac("ESDM") keeps no pool for
the collections of a seeding: the state of the locked #ac("DRNG")
accumulates them, and the injection that completes the 240 bits is its last
seeding before the output. This document does not show that an evaluation
accepts this accumulation as the entropy pool of NTG.1.4. The test "ESDM
NTG.1 seeding with another entropy source that delivers" asserts the summing
(section @sec:ntg1-2022).

"Fully seeded" is a term of the #ac("ESDM"), not of
a standard; it implements the rule that a #ac("DRBG") is instantiated before
its first use (#ac("SP") 800-90C @sp80090c section 5.3 requirement 4).

The #ac("ESDM") is operational once its initial #ac("DRNG") instance is fully
seeded. It generates random numbers once the self tests of its cryptographic
primitives have passed as well. When the #ac("DRNG") reaches the fully seeded
level, the #ac("ESDM") wakes up
the user-space callers waiting for a fully seeded #ac("DRNG") via the
`getrandom` system call or `/dev/random`. A caller of the #ac("ESDM")
#ac("API") function `esdm_get_random_bytes_full` waits synchronously until the
#ac("DRNG") reaches the fully seeded level.

=== DRNG Instances <sec:numa>

To prevent bottlenecks in large systems, the #ac("ESDM") instantiates the
#ac("DRNG") once for each #ac("CPU") (meson option `node`, enabled by default),
limited to the number of worker threads of the meson option
`threading_max_worker_threads` (64 by default) and at runtime with
`esdm_config_max_nodes_set` or the option `--small_memory` of the #ac("ESDM")
server, which uses one #ac("DRNG") instance. The code numbers these instances
as nodes: a request maps the #ac("CPU") it runs on to a node, modulo the
number of instances (`esdm_config_curr_node`). A node #ac("DRNG") is the
instance of a node. The #ac("DRNG") instance of node
zero is the initial #ac("DRNG") instance. The #ac("ESDM") instantiates all
#ac("DRNG", pl: true) at the same time when it initializes. In addition, the
#ac("ESDM") maintains the #ac("DRNG") instance operated with prediction
resistance, which is seeded for every output block it generates.

The #ac("ESDM") seeds the different #ac("DRNG", pl: true) without reusing
entropy and without relying on random numbers from an #ac("ESDM") that is not
yet sufficiently seeded. It seeds the #ac("DRNG", pl: true) in the order of the
nodes, starting with node zero (section @sec:architecture): once the #ac("DRNG")
of a node is fully seeded, the #ac("ESDM") seeds the #ac("DRNG") of the next
node when it again has 256 bits of entropy available. With the reseed worker,
several #ac("DRNG") instances are brought up concurrently, each from entropy
collected for it. Figure @fig:numa illustrates the seeding strategy: each
#ac("DRNG") instance is freshly seeded with a separate seed buffer.

#figure(
  image("../figures/numa-drng.svg", width: 90%),
  caption: [#ac("DRNG", cap: true) Instances with seeding strategy],
) <fig:numa>

When producing random numbers, the #ac("ESDM") attempts to obtain the random
numbers from the #ac("DRNG") of the current #ac("CPU"): it probes the
#ac("DRNG") instances starting with that one, omits the instance of node
zero, skips the instances that are busy, not fully seeded or beyond their
output budget and uses the first remaining one. If none is found or if
the chosen instance produces nothing, the #ac("DRNG") of node zero serves the
request. The function `esdm_drng_get_sleep` implements this selection. A worker
thread of the #ac("RPC") interfaces of the #ac("ESDM") server starts the probing
with its own #ac("DRNG") instance instead of the instance of its #ac("CPU"):
worker $i$ with node $1 + (i mod (N - 1))$ for $N$ #ac("DRNG") instances
(`esdm_config_thread_node_set`).

=== Replaceable Components <sec:flexible-design>

The management logic reaches the #ac("DRNG") only through a table of
callbacks (section @sec:backends), so the #ac("DRNG") can be replaced by
another deterministic random number generator without a change of the
management logic. The ChaCha20 #ac("DRNG"), for use when the #ac("SP")
800-90A #ac("DRBG") is not desired, and the crypto backends are implemented
in this way.

To replace a component, an integrator must implement all functions of its
table:

- `struct esdm_drng_cb` in `esdm/esdm_crypto.h` for another #ac("DRNG"): its
  allocation, its deallocation and its usage,
- `struct esdm_hash_cb` in `esdm/esdm_crypto.h` for the conditioning hash,
- `struct esdm_xof_cb` in `esdm/crypto/esdm_xof.h` for the SHAKE256 of the
  XDRBG-256 pools.

The build selects the implementations at compile time; table @tab:backends
lists them with the default.

New entropy sources can also be added, including outside of the #ac("ESDM")
code as an external entropy source (section @sec:ext-es).

== ESDM Data Structures <sec:data-structures>

The #ac("ESDM") uses these main data structures:

- The interrupt and scheduler entropy sources of the kernel module record
  their data in per-#acs("CPU") rings. The rings are written without locks,
  because only a single writer uses the ring of the currently executing
  #ac("CPU"). The
  lock of the #ac("IOCTL") interface of the kernel module serializes the reading
  of the rings for seeding the #ac("DRBG") of the kernel module, while a spin
  lock that the writers do not use orders a reset of the rings against a reading
  of them. The readers take these locks only when a seed buffer is filled,
  i.e. at the reseed periods of the #ac("DRNG") (section @sec:architecture);
  the entropy collection in the interrupt and the scheduler path takes no
  lock.

- The #ac("eBPF") entropy sources collect their data in per-#acs("CPU") maps of
  the #ac("eBPF") programs, which operate without locks. A separate lock
  protects each of their conditioning pools. One lock protects the auxiliary
  pool with its input hash, its blocks and its XDRBG-256, and the entropy it
  reports is an atomic value that is read without the lock (section
  @sec:dp-aux).

- The cryptographic algorithm data structures hold the reference to the
  #ac("DRNG") instance and the hash instance and associated metadata needed for
  its operation. A separate lock guards the state of each #ac("DRNG")
  instance, and a second lock serializes its seedings, so that the entropy for
  one #ac("DRNG") is collected once. The seedings of different #ac("DRNG")
  instances run concurrently, because the entropy sources lock themselves. A
  read-write lock guards the array of the per-#acs("CPU") #ac("DRNG") instances;
  it is taken for writing only to release the array during shutdown. The
  #ac("ESDM") does not replace the hash references at runtime, so it uses the
  hash without a lock: the caller keeps the hash state, on its stack for the
  built-in hash.

== Structure of the Entropy Source Sections <sec:es-structure>

The sections @sec:irq-processing to @sec:ext-es describe the entropy sources
in the order of the seed buffer (section @sec:dp-seed-buffer), with two
exceptions: the auxiliary pool precedes the other external ones, and the
kernel Jitter #acs("RNG") follows the Jitter #acs("RNG"). Section
@sec:health-tests lies between them and specifies the health tests of the
internal entropy sources. Every section of an entropy source has the same
seven subsections in the same order, so that the entropy sources can be compared
and an item that an entropy source does not have is stated as missing:

/ Noise Source and Collection: the noise source in the sense of #ac("SP")
  800-90B @sp80090b section 2.2.1, and how and when its data reaches the
  #ac("ESDM").
/ Conditioning: the conditioning component (#ac("SP") 800-90B section 2.2.2)
  between the noise source and the seed buffer, or the statement that the
  #ac("ESDM") applies none.
/ Entropy Rate: the entropy the #ac("ESDM") credits, with its option, its
  default, its unit and the justification of the default, or the statement
  that there is none.
/ Health Tests: the tests on the raw data (#ac("SP") 800-90B section 2.2.3
  and chapter 4), the component that runs them and the condition.
/ Build Options: the options that build and configure the entropy source,
  with the handling of a failing entropy source.
/ Classification: the entropy source under #ac("SP") 800-90B, under
  #ac("SP") 800-90C @sp80090c section 2.3 (physical or non-physical) and under
  #ac("AIS") 20/31 @ais2031.
/ Evidence: the tests, the model and the assessment behind the statements of
  the section.

#par(first-line-indent: 0pt)[Section @sec:es-overview compares the entropy
sources in one table. The data an entropy source delivers is conditioned a
second time by the seeding of the #ac("DRNG") (section @sec:seeding); section
@sec:90c-constructions relates the two stages to #ac("SP") 800-90C. The
classification of an entropy source states what the design provides; the
compliance claims and their conditions are those of chapter
@sec:configurations.]

== Interrupt Processing – ESDM-internal Entropy Source <sec:irq-processing>

The interrupt entropy source records the time of every interrupt in the
kernel module `esdm_es` and delivers the conditioned timestamps to the
#ac("ESDM") on request.

Figure @fig:irq-processing shows which parts of the interrupt processing
execute in #ac("IRQ") context and which in process context. This section
lists the operations executed in interrupt context, section @sec:seeding the
steps executed in process context. The figure depicts one interrupt arriving
on #ac("CPU") 0; an interrupt on another #ac("CPU") undergoes the same steps
with the #acs("CPU")-local ring of that #ac("CPU"), which the figure does not
show.

#figure(
  image("../figures/irq-processing.svg", width: 100%),
  caption: [Interrupt Processing],
) <fig:irq-processing>

#es-item[Noise Source and Collection] <sec:irq-collection>

The noise source is the variation of the time at which interrupts arrive, read
from the high-resolution time source of the kernel (`random_get_entropy`). With
the kernel patch `0002-ESDM-interrupt-entropy-source-hooks`, the #ac("ESDM")
hooks a callback into the interrupt handler at the same location where the
kernel #ac("RNG") places its callback hook (`add_interrupt_randomness`
@linux-random). While the callback is registered, the kernel #ac("RNG") does not
receive the interrupt events; section @sec:krng-entropy states the consequence
for the kernel #ac("RNG") entropy source. The #ac("ESDM") reads the entropy
source via the #ac("IOCTL", pl: true) of the device `/dev/esdm_es` of the kernel
module (`kernel/shared/esdm_es_ioctl.h`).

The #ac("ESDM") interrupt processing callback receives the number of the
interrupt from the interrupt handler, which it does not use. This callback is
the hot code path in the #ac("ESDM"), so it is kept as short as possible and
operates without locking.

The interrupt entropy source operates in these steps, of which only the
first is executed in the interrupt handler:

+ The callback obtains a high-resolution timestamp, divides it by the
  #ac("GCD"), runs the health tests on it and stores it in the ring of the
  #ac("CPU") it runs on, as specified in section @sec:dp-sched-irq. The
  division eliminates bits that do not change; a #ac("GCD") of 1,000 or more
  indicates a timer too coarse to deliver entropy and stops the crediting of
  entropy (`ESDM_GCD_MAX` in `kernel/esdm_es/esdm_es_timer_common.c`,
  section @sec:noise-source). The entropy lies in the variations of the time of events
  and in their time delta variations.

+ When the #ac("ESDM") queries the entropy that the entropy source holds, the
  kernel module translates the number of timestamps recorded in the rings of
  all #ac("CPU", pl: true) into an entropy statement.

+ When the #ac("ESDM") requests data from the interrupt entropy source with the
  `ESDM_IRQ_ENT_BUF_IOCTL` #ac("IOCTL"), the kernel module conditions the
  recorded timestamps (section @sec:irq-conditioning). This takes place in
  process context.

+ The #ac("ES") monitor, a thread of the #ac("ESDM") server, polls the interrupt
  entropy source for its entropy level about every 0.54 seconds ($2^29$ ns,
  `ESDM_ES_MONITOR_INTERVAL_NS`, a value without a derivation in the code) until
  all #ac("DRNG", pl: true) become fully seeded. Every time the entropy level
  reaches the entropy rate configured for the interrupt entropy source (the meson
  option `es_irq_entropy_rate`, 256 bits by default), the monitor triggers a
  reseed (section @sec:seeding).

+ Once all #ac("DRNG") instances are fully seeded, the #ac("ES") monitor stops
  polling the interrupt entropy source. It thus triggers the reseed of the previous
  step only while a #ac("DRNG") instance is not fully seeded: during boot and
  again after an instance has left the fully seeded state (section
  @sec:not-fully-seeded). The entropy sources do not trigger the reseed of a
  fully seeded #ac("DRNG").

#par(first-line-indent: 0pt)[The kernel module registers its callback once
the kernel #ac("RNG") has reached full entropy (`wait_for_random_bytes` in
`kernel/esdm_es/esdm_es_irq.c`), so that the kernel #ac("RNG") is fully
seeded before the #ac("ESDM") takes over its main entropy source. To prevent
starvation of the kernel #ac("RNG"), the
`esdm-kernel-seeder` reseeds the kernel #ac("RNG") periodically with data
obtained from the #ac("ESDM") server; section @sec:tool-esdm-kernel-seeder
gives the amount of data, the interval and the entropy credited.]

If the underlying system does not support a high-resolution timestamp, the
kernel module refuses to load.

#es-item[Conditioning] <sec:irq-conditioning>

The conditioning component is the #ac("DRBG") of the kernel module: the
XDRBG-256 of section @sec:xdrbg or the #ac("HMAC") #ac("DRBG") with SHA-512 of
the kernel crypto #ac("API") on a kernel without the SHA-3 library. Section
@sec:dp-irq specifies its seeding and generation, figure @fig:collection-pool
depicts it. The #ac("DRBG") is reseeded with the timestamps before every
output block, generates at most its security strength of 256 bits per reseed
and serves no other purpose: these are the conditions under which #ac("FIPS")
140-3 #ac("IG") D.K resolution 5 @fips1403ig admits a #ac("DRBG") as
conditioning component (section @sec:igdj-c3). The conditioning runs in
process context, not in the interrupt handler, which only stores the
timestamp: the interrupt path stays short, at the cost of rings that hold
unconditioned timestamps until the next request.

#figure(
  image("../figures/collection-pool-processing.svg", width: 80%),
  placement: auto,
  caption: [Kernel Entropy Source Data Extraction],
) <fig:collection-pool>

#es-item[Entropy Rate] <sec:entropy-interrupts>

The kernel module assumes 1/`ESDM_ES_OSR` bits of entropy per timestamp, i.e.
one third of a bit with the default oversampling rate of 3: its compile-time
parameter `CONFIG_ESDM_IRQ_ENTROPY_RATE`, the number of interrupts needed for
256 bits of entropy, is $256 dot "ESDM_ES_OSR"$. The #ac("ESDM") converts
the value $v$ of the meson option `es_irq_entropy_rate` (256 by default) into
the number of interrupts credited with 256 bits of entropy,
$256 dot 256 \/ v$, and passes that number to the kernel module. The kernel
module uses the larger of that number and its own, so that the option only
lowers the credit: with the default `ESDM_ES_OSR` of 3, every value from 86
to 256 yields the same crediting. The justification is the
same as for the scheduler entropy source (section @sec:entropy-sched-events):
the measurements of chapter @sec:kernel-es-assessment.

#es-item[Health Tests] <sec:irq-health-tests>

The kernel module applies the health tests of section @sec:health-tests to the
interrupt entropy source: the stuck test on every timestamp, and the
#ac("RCT"), the #ac("APT") and the start-up test of #ac("SP") 800-90B
@sp80090b section 4.4 and section 4.3 requirement 4 when the kernel is booted
with `fips=1`. The interrupt and the scheduler entropy source keep separate
test states, so that a failure of one does not reset the test state and
the rings of the other. The #ac("GCD") is shared: the reset that follows a
failure of either restarts its calculation for both (section
@sec:dp-sched-irq).

#es-item[Build Options] <sec:irq-options>

The kernel module `esdm_es` (`kernel/esdm_es`) is built with `BUILD_ES_IRQ=1`,
the default of its Makefile; the meson option `es_irq` (enabled by default)
builds its reader into the #ac("ESDM"), `es_irq_entropy_rate` sets the entropy
rate. Without the kernel module, the reader finds no device and the entropy
source delivers nothing. While the rings hold fewer timestamps than a request
needs, the kernel module delivers no data (section @sec:seeding-slow).

#es-item[Classification] <sec:irq-class>

Under #ac("SP") 800-90B, the interrupt entropy source is an entropy source
with one noise source, health tests and a conditioning component, assessed in
chapter @sec:kernel-es-assessment. Under #ac("SP") 800-90C section 2.3 it is a
non-physical entropy source (table @tab:physical-es). Under #ac("AIS") 20/31
it is a non-physical noise source in the sense of NTG.1.4. It does not count
for the NTG.1 rule of the #ac("ESDM"), which counts the Jitter #acs("RNG")
alone (section @sec:seed-levels). It cannot seed a
DRG.4, whose requirement DRG.4.1 admits physical #ac("RNG", pl: true) only.

#es-item[Evidence] <sec:irq-evidence>

The #ac("SP") 800-90B assessment with its measurements is chapter
@sec:kernel-es-assessment, within the limits of section
@sec:measurement-limits. The model `EsdmKernelEs` checks the concurrency of
the rings, the health test state and the reader (section @sec:fv-kernel-es).
The suite `kernel_health` runs the health tests of the kernel module on
timestamp sequences with known results (section @sec:90b-43-7).
The suite `es` tests the reader of the #ac("ESDM") (`tests/es/es_irq_test.c`),
and the interfaces of section @sec:test-interfaces deliver the raw data.

== Scheduler Events – ESDM-internal Entropy Source <sec:sched-events>

The scheduler entropy source records the time of every task wakeup in the
kernel module `esdm_es`. It shares the data processing of the interrupt
entropy source (section @sec:irq-processing); the subsections state the
differences. Figure @fig:sched-processing depicts how the #ac("ESDM") handles
a scheduling event.

#figure(
  image("../figures/sched-processing.svg", width: 100%),
  caption: [Scheduler-event Processing],
) <fig:sched-processing>

#es-item[Noise Source and Collection] <sec:sched-collection>

The noise source is the variation of the time at which tasks are woken up.
With the kernel patch `0001-ESDM-scheduler-entropy-source-hooks`, the
#ac("ESDM") hooks into the scheduling operation of the Linux kernel that runs
every time a task is woken up (`ttwu_stat` called by `try_to_wake_up`).

The callback obtains a high-resolution timestamp and processes it like the
timestamp of an interrupt (section @sec:irq-collection, figure
@fig:sched-pool): it divides the timestamp by the #ac("GCD"), subjects it to
the health tests and stores it in the #acs("CPU")-local ring, or drops it
when the ring is full.

#figure(
  image("../figures/sched-pool-management.svg", width: 62%),
  placement: auto,
  caption: [Scheduler Event Recording],
) <fig:sched-pool>

The scheduler entropy source may be related to the interrupt entropy source,
because an #ac("IRQ") may trigger a scheduler event (e.g. with the flag
`TIF_NEED_RESCHED`). Therefore, both may be used at the same time, but at most
one of them is credited with entropy (section @sec:es-overview).

#es-item[Conditioning] <sec:sched-conditioning>

When the #ac("DRNG") is to be (re)seeded, the #ac("DRBG") of the scheduler
entropy source, a separate instance of the #ac("DRBG") of section
@sec:irq-conditioning, conditions the timestamps of the per-#acs("CPU") rings,
as specified in section @sec:dp-sched. Entropy that a request does not use
remains in the state of the #ac("DRBG") and in the rings. The entire
conditioning takes place in process context, not in the scheduling operation.

#es-item[Entropy Rate] <sec:entropy-sched-events>

The kernel module assumes 1/`ESDM_ES_OSR` bits of entropy per timestamp of a
scheduling event, as for an interrupt (section @sec:entropy-interrupts): its
compile-time parameter `CONFIG_ESDM_SCHED_ENTROPY_RATE`, the number of
scheduling events needed for 256 bits of entropy, is
$256 dot "ESDM_ES_OSR"$. The #ac("ESDM") converts the value of the meson
option `es_sched_entropy_rate` into a number of scheduling events in the same
way (0 by default: the scheduler entropy source receives no entropy credit
unless configured), and the kernel module uses the larger of that number and
its own.

The fast-moving least significant bits of a high-resolution timestamp
provide its entropy, as the quantitative measurements of interrupt and
scheduler timestamps in chapter @sec:kernel-es-assessment support. The
#ac("ESDM") records the entire 64-bit timestamp after its division by the
#ac("GCD") and leaves its compression to the conditioning by the #ac("DRBG").

The Linux kernel allows unprivileged user space processes to monitor scheduling
events by reading the process listing with a certain degree of accuracy. The
precision with which a local attacker observes or predicts the time of a
scheduling event bounds the entropy of its timestamp from above: with a
timestamp of nanosecond resolution and an attacker who knows the time of the
event to the microsecond, a factor of $2^10$ lies between the two, so that at
most 10 bits of the timestamp are unknown to this attacker. The microsecond is
an assumption for illustration, not a measured property of an attacker; a more
precise observer leaves fewer bits. The entropy credited does not rest on this
bound: the kernel module credits a third of a bit per timestamp, which is
justified by the measurements of chapter @sec:kernel-es-assessment and stays
below one bit, i.e. it holds as long as the attacker cannot predict the
timestamp to its last bit.

#es-item[Health Tests] <sec:sched-health>

The health tests are those of the interrupt entropy source (section
@sec:irq-health-tests), with their own test state; section
@sec:health-tests specifies them.

#es-item[Build Options] <sec:sched-options>

The kernel module is built with `BUILD_ES_SCHED=1` for this entropy source
(disabled by default in its Makefile); the meson option `es_sched` (enabled by
default) builds its reader into the #ac("ESDM"), `es_sched_entropy_rate` sets
the entropy rate. The handling of missing data is the same as for the
interrupt entropy source (section @sec:irq-options).

#es-item[Classification] <sec:sched-class>

The classification is the same as for the interrupt entropy source (section
@sec:irq-class). For NTG.1.4, the scheduler and the interrupt entropy source
do not count as two noise sources of different principles in the #ac("ESDM"):
at most one of them is credited.

#es-item[Evidence] <sec:sched-evidence>

The evidence is the same as for the interrupt entropy source (section
@sec:irq-evidence); the test of the reader is `tests/es/es_sched_test.c`.

== eBPF-based Entropy Sources – ESDM-internal Entropy Sources <sec:ebpf>

The #acs("eBPF")-based scheduler and interrupt entropy sources collect the
event timing of the scheduler and the interrupt entropy sources on a Linux
kernel without kernel patches. Figure @fig:ebpf illustrates their processing.

#figure(
  image("../figures/ebpf-processing.svg", width: 100%),
  caption: [#ac("eBPF", cap: true) Entropy Source Processing],
) <fig:ebpf>

#es-item[Noise Source and Collection] <sec:ebpf-collection>

The noise sources correspond to those of the kernel module: the variation of
the time of context switches and of the entry of interrupt handlers, read
with `bpf_ktime_get_ns`. The scheduler events are not the same: the kernel
module records task wakeups (`ttwu_stat`), the #ac("eBPF") program context
switches (`sched_switch`).

+ The #ac("eBPF") programs are attached to the `tp_btf/sched_switch` and the
  `tp_btf/irq_handler_entry` tracepoints. They obtain the timestamp of the
  event, divide it by the #ac("GCD") of the time source and apply the health
  tests of section @sec:health-tests to it.

+ The #ac("eBPF") programs collect the difference of each passing timestamp
  to the preceding passing one of the same #ac("CPU") in per-#acs("CPU")
  batches, which they pass to a #ac("BPF") ring buffer as specified in section
  @sec:dp-ebpf.

#par(first-line-indent: 0pt)[The #ac("ESDM") server loads the #ac("eBPF")
programs during its privileged initialization, which requires root or the
capabilities `CAP_BPF` and `CAP_PERFMON`. The batch of
`ESDM_EBPF_BATCH_EVENTS` (64) deltas bounds the number of transfers to user
space; the flush after `ESDM_EBPF_FLUSH_DEADLINE_NS` (250 ms) bounds the time
a collected delta of a #ac("CPU") that became idle remains unaccounted
(`esdm/es_ebpf/esdm_es_ebpf.c`). When the entropy sources are unloaded, the
#ac("ESDM") zeroizes every collected raw sample, including the
per-#acs("CPU") state of the #ac("eBPF") programs and the ring buffer. On a
kernel on which the collected raw samples could not be erased again, the
#ac("ESDM") refuses to start.]

#es-item[Conditioning] <sec:ebpf-conditioning>

The conditioning component is an XDRBG-256 pool per entropy source in the
#ac("ESDM") server (sections @sec:dp-ebpf and @sec:xdrbg):

+ The #ac("ESDM") server reads the batches from the ring buffer and inserts them
  into the XDRBG-256 conditioning pool of the entropy source as specified in
  section @sec:dp-ebpf. It stops reading once that pool holds all the entropy
  one output block can carry; batches arriving at a full ring buffer are
  dropped.

+ An extraction generates the output of the size of the request (256, 320
  or 384 bits) in blocks of at most the security strength of 256 bits. For
  each block, it fetches the deltas the block still lacks from the ring
  buffer, reseeds the XDRBG-256 with the inserted deltas and generates the
  block. Section
  @sec:ebpf-igdj states how this relates to the conditions of #ac("FIPS")
  140-3 #ac("IG") D.K resolution 5 for a #ac("DRBG") as conditioning
  component.

#es-item[Entropy Rate] <sec:ebpf-rate>

The entropy rate of the meson options `es_sched_ebpf_entropy_rate` and
`es_irq_ebpf_entropy_rate` (0 by default, in bits of entropy per 256 bits of
data) is applied to the 64 bits of each delta and capped at 1/OSR bits per
event with the oversampling rate of the meson options `es_sched_ebpf_osr` and
`es_irq_ebpf_osr` (1 by default), which also determines the cut-off values
of the health tests. The default of zero is justified as follows: the entropy
of the deltas depends on the system, and the measurements of chapter
@sec:ebpf-assessment cover one system. The integrator must determine the rates
with the measurement tooling in `tests/es_ebpf_testing` before crediting the
entropy sources. Of these and the interrupt and scheduler entropy sources of
the kernel module, at most one is credited with entropy (section
@sec:es-overview).

#es-item[Health Tests] <sec:ebpf-health>

The #ac("eBPF") programs run the health tests of section @sec:health-tests,
including the start-up test, for each #ac("CPU") on the timestamps of that
#ac("CPU"). They run when the #ac("SP") 800-90C oversampling is in effect or
in #ac("FIPS") mode. Otherwise none of them runs, including the stuck test.

#es-item[Build Options] <sec:ebpf-options>

The meson options `es_sched_ebpf` and `es_irq_ebpf` (disabled by default)
build the entropy sources. They require libbpf 1.2 or later, and at runtime a
kernel with #ac("BTF") information (`/sys/kernel/btf/vmlinux`) and a
high-resolution clock; otherwise the entropy source is disabled. After a
permanent health test failure, the entropy source is credited with no entropy
until it is reset (section @sec:health-tests).

#es-item[Classification] <sec:ebpf-class>

The classification is the same as for the interrupt entropy source (section
@sec:irq-class), with the assessment of chapter @sec:ebpf-assessment in place
of that of the kernel module. An uncredited, loaded #ac("eBPF") entropy source
is the only case in which data credited with no entropy is part of the seed
instead of the additional input (section @sec:dp-seed-buffer).

#es-item[Evidence] <sec:ebpf-evidence>

Chapter @sec:ebpf-assessment gives the #ac("SP") 800-90B assessment and the
measurements on one system. The suite `es` tests the health tests, the pool
and the two entropy sources (`tests/es/es_ebpf_health_test.c`,
`es_ebpf_health_seq_test.c`, `es_ebpf_pool_test.c`, `es_irq_ebpf_test.c`,
`es_sched_ebpf_test.c`). No model covers the #ac("eBPF") programs.

== Health Tests of the Internal Entropy Sources <sec:health-tests>

The #ac("ESDM") implements three health tests: the stuck test, the
#ac("RCT") and the #ac("APT"). They are implemented in
`kernel/esdm_es/esdm_health.c` for the entropy sources of the kernel module
and in `esdm/es_ebpf/esdm_es_ebpf_health.bpf.h` for the #ac("eBPF") entropy
sources; both implementations use the cut-off values of
`kernel/shared/esdm_health_cutoffs.h`. The kernel module runs the #ac("RCT")
and the #ac("APT") over the timestamps of all #ac("CPU", pl: true), whereas
the #ac("eBPF") entropy sources run every test, including the start-up test,
per #ac("CPU") on the timestamps of that #ac("CPU").

The #ac("ESDM") performs these health tests only for the internal entropy
sources. The other entropy sources, such as the entropy sources
feeding the auxiliary pool, the Jitter #acs("RNG") or the #acs("CPU")-based
entropy sources, are self-contained: the #ac("ESDM")
has no access to their raw noise data and contains no model of them on which
appropriate health tests could be based. It treats all of them as
external entropy sources. The user must ensure either that they
implement all required health tests – the #ac("ESDM") operates
the Jitter #acs("RNG") with its health tests enforced (`JENT_FORCE_FIPS`) when
the #ac("SP") 800-90C oversampling is in effect, in #ac("FIPS") mode or in its
NTG.1 mode – or that the #ac("ESDM") credits them with zero bits
of entropy by means of the following settings:

- Sources feeding the auxiliary entropy pool: Invoke the interface functions
  that provide entropy data with the value 0 for the entropy rate.

- #acs("CPU")-based entropy source: `es_cpu_entropy_rate=0`

- Jitter #acs("RNG"): `es_jent_entropy_rate=0`

#par(first-line-indent: 0pt)[The #ac("ESDM") still obtains data from these
entropy sources.]

The kernel module performs the stuck test on every timestamp and drops stuck
timestamps. It performs the #ac("RCT"), the #ac("APT") and the #ac("SP")
800-90B start-up test only when the kernel is booted with `fips=1`
(`esdm_sp80090b_health_requested` in `kernel/esdm_es/esdm_health.c`). The
#ac("eBPF") entropy sources perform their health tests only when the
#ac("SP") 800-90C oversampling is in effect or in #ac("FIPS") mode. Otherwise
they perform none, including the stuck test.

#paragraph[Default configuration][The default build credits the interrupt
entropy source of the kernel module with 256 bits (meson option
`es_irq_entropy_rate`), and a kernel booted without `fips=1` runs neither
the #ac("RCT") nor the #ac("APT") nor the start-up test of #ac("SP") 800-90B
on it. In this configuration, only the stuck
test, the check for a high-resolution timer at load time and the #ac("GCD")
analysis guard the raw data: a timer that degrades at runtime without
delivering identical or linearly spaced values remains undetected, and the
entropy remains credited. A system that credits the interrupt or the scheduler
entropy source and has to detect such a degradation is booted with `fips=1`.]

In addition, the #ac("ESDM") credits the entropy sources only if it detects a
high-resolution timestamp. Systems with a low-resolution timestamp do not
deliver sufficient entropy for the interrupt entropy source, so the health
tests are not applicable either.

#paragraph[Stuck Test][The stuck test calculates the first, second and third
discrete derivatives of the timestamp to be recorded in the per-#acs("CPU")
ring. It considers the timestamp non-stuck only if all three values are
non-zero. The first derivative verifies that two successive timestamps are not
equal, i.e. not “stuck”. The second derivative verifies that two successive time
differences are not equal. The third derivative verifies that the time
differences do not change by the same amount twice in a row.]

The second and third derivatives are tested for this reason: the entropy
lies in the variations of the occurrence of the events, i.e. in the time
differences of successive events, which are already the first discrete
derivative of time. The stuck test therefore checks the time differences
themselves: that they are not stuck (the second derivative of the timestamp
is not zero) and that they do not form a linear signal, i.e. do not grow or
shrink by a constant step (the third derivative of the timestamp is not
zero).

#paragraph[Repetition Count Test][The #ac("ESDM") uses a developer-defined
variant of the #ac("RCT") specified in #ac("SP") 800-90B @sp80090b section
4.4.1. Section 4.5 of that standard permits such a variant if it detects the
failures that the approved test detects; section @sec:90b-44 gives the
argument. Instead of counting identical consecutive values, the #ac("RCT")
counts the timestamps that the stuck test, which compares consecutive
timestamps by their discrete derivatives, found stuck: a stuck timestamp
increments the #ac("RCT") counter, and any other timestamp resets it to zero.]

The #ac("RCT") uses the false positive probability $alpha = 2^(-30)$, within
the range of $2^(-40)$ to $2^(-20)$ that #ac("SP") 800-90B @sp80090b section
4.3 requirement 3 recommends. With the assumed entropy of $H = 1 \/ "OSR"$ bits
per timestamp, the formula $C = 1 + ceil(-log_2 alpha \/ H)$ of section 4.4.1
gives $1 + 30 dot "OSR"$ identical values, which the implementation counts as
$30 dot "OSR"$ repetitions after the first value (`CONFIG_ESDM_RCT_CUTOFF`).
This is the cut-off value for an intermittent failure; the cut-off value for
a permanent failure is $60 dot "OSR"$, calculated with $alpha = 2^(-60)$.
Section 4.3 requirement 2 of #ac("SP") 800-90B permits different cut-off
values for intermittent and persistent failures.

When the #ac("RCT") counter reaches the cut-off value, the #ac("ESDM")
triggers the health test failure discussed below. The kernel module writes an
error to the kernel log that names the entropy source and distinguishes a
start-up, a runtime and a permanent failure, but does not identify the failed
test. It reports the state of its health tests to the #ac("ESDM") server,
which logs a failure and shows the state in its status (section
@sec:90b-43-2). The #ac("eBPF") entropy sources write the failing test
(#ac("RCT") or #ac("APT")) to the log of the #ac("ESDM") server.

#paragraph[Adaptive Proportion Test][The #ac("ESDM") implements the #ac("APT")
of #ac("SP") 800-90B @sp80090b section 4.4.2. As the entropy is present in
the least significant bits of the timestamp, the #ac("APT") covers only
those bits: the four least significant bits.]

The #ac("APT") uses a window size of 512 timestamps, the size that
#ac("SP") 800-90B section 4.4.2 prescribes for a non-binary noise source. The
cut-off value depends on the assumed entropy of 1/OSR bits per timestamp and
is calculated for $alpha = 2^(-30)$, and for $alpha = 2^(-60)$ for a permanent
failure, by the rule of section 4.4.2 that a window exceeds the cut-off with a
probability of at most $alpha$; table 2 of that section tabulates
$alpha = 2^(-20)$ only. With one bit of entropy per timestamp, the cut-off
value is 325 (355 for a permanent failure); with the default oversampling rate
of 3 of the kernel module, it is 459 (479 for a permanent failure). The values
are taken from `kernel/shared/esdm_health_cutoffs.h`; section @sec:90b-43-3
gives the formula by which they are calculated.

#paragraph[Runtime Health Test Failures][If the #ac("RCT") or the #ac("APT")
health test fails, whether during initialization or at runtime, the following
actions are taken:]

+ The entropy source invalidates the entropy it collected.

+ The entropy source starts the #ac("SP") 800-90B start-up health test
  described below: it has to observe new events and collect their entropy
  before it provides data.

#par(first-line-indent: 0pt)[After a permanent failure, an entropy source of
the kernel module delivers no entropy until the kernel module is loaded
again (section @sec:90b-43-2); the kernel module additionally panics the
kernel if the module parameter `esdm_panic_on_permanent_health_failure` is
set. After a permanent failure, the #ac("ESDM") no longer credits an
#ac("eBPF") entropy source with entropy until it is reset, and its self test
fails.]

#paragraph[SP 800-90B Start-up Tests][The start-up test applies the health
tests above to the first 1,024 timestamps obtained from the events of the
entropy source, the minimum of #ac("SP") 800-90B @sp80090b section 4.3
requirement 4. If the #ac("RCT") or the #ac("APT") detects a single error, the
entropy source invalidates the collected entropy and restarts the #ac("SP")
800-90B start-up health test.]

Until the #ac("SP") 800-90B start-up health test completes, the entropy source
delivers no data. All random number output interfaces of the #ac("ESDM")
generate data only once the #ac("ESDM") is operational, i.e. once its initial
#ac("DRNG") is fully seeded (section @sec:seed-levels). Thus, none of them
provides random numbers before the #ac("DRNG") is seeded from entropy sources
that completed their #ac("SP") 800-90B start-up test or from other entropy
sources.

In summary, the following rules apply:

- Output interfaces covered by the health tests: they deliver data only
  under the rules above. They are #ac("DRNG") output, not #ac("SP") 800-90B
  entropy sources; table @tab:path-classes gives their #ac("SP") 800-90C
  classes.

  - `/dev/random`
  - `/dev/urandom`
  - `getrandom(2)` system call irrespective of `GRND_INSECURE`
  - `esdm_get_random_bytes_full` #ac("API") call
  - `esdm_get_random_bytes_pr` #ac("API") call
  - `esdm_get_random_bytes` #ac("API") call

- Output interfaces bypassing the health tests

  - the fallback of the #ac("CUSE") daemons and of `libesdm-getrandom.so` to the
    kernel #ac("RNG") while the #ac("ESDM") server cannot be reached or refuses
    a request, for `/dev/urandom` and `GRND_INSECURE` also while the #ac("ESDM")
    is not operational
  - `libesdm-getrandom.so` in #ac("PID") 1 and in a process running the
    #ac("ESDM") itself, which always use the kernel #ac("RNG")

== Auxiliary Entropy Pool – ESDM-external Entropy Sources <sec:aux>

The auxiliary pool receives the data of those data sources and entropy
sources external to the #ac("ESDM") that deliver at times which the
#ac("ESDM") does not control. It has to meet four requirements:

- to retain entropy that arrives before a seeding requires it (G-1, DD-6),
- to deliver it as bits for which full entropy can be claimed under
  #ac("SP") 800-90C (R-90B),
- to let data without credit stir the seed of the #ac("DRNG") without ever
  being counted (T-1) and
- never to reveal its content (A-STATE).

#par(first-line-indent: 0pt)[Figure
@fig:aux-pool shows the design: an input hash, blocks with full entropy and
one XDRBG-256. Section @sec:dp-aux specifies the state and every operation;
this section gives the design decisions with their reasons, the relation to
the standards and the evidence.]

#figure(
  image("../figures/aux-pool-processing.svg", width: 88%),
  caption: [Auxiliary pool: data with entropy pass the input hash and the
    blocks; data without credit go to the XDRBG-256, which generates the
    output, and wait in the input hash; the dashed paths withdraw credit],
) <fig:aux-pool>

#es-item[Noise Source and Collection] <sec:aux-injecting>

The auxiliary pool has no noise source of its own: its data and its entropy
originate from the writers. Table @tab:aux-writers lists the three ways of
inserting data.

#figure(
  {
    show: small-table
    table(columns: (0.9fr, 1.5fr, 1.6fr),
      table.header([Way], [Interfaces], [Credit]),
      [Data with its entropy, the preferred way], [`esdm_pool_insert_aux`;
        the privileged #ac("IOCTL") `RNDADDENTROPY` on `/dev/random`; the
        privileged #ac("RPC") call `esdm_rpcc_rnd_add_entropy`; the write
        command of the #ac("EGD") protocol for a caller with the user
        #ac("ID") 0], [The entropy stated by the caller, at most 8 bits per
        byte: the #ac("IOCTL") refuses more with `EINVAL`, the #ac("RPC")
        call with `-EINVAL`],
      [Data without entropy], [Writes to `/dev/random` and `/dev/urandom`;
        `esdm_rpcc_write_data`; the write command of the #ac("EGD") protocol
        for other callers; the start-up data of the #ac("ESDM")], [None],
      [Later credit for data without entropy], [`esdm_pool_add_entropy`; the
        privileged #ac("IOCTL") `RNDADDTOENTCNT`; the privileged #ac("RPC")
        call `esdm_rpcc_rnd_add_to_ent_cnt`;
        `esdm_egd_client_add_to_entropy_count`], [At most 512 bits per insertion
        of data without entropy (section @sec:dp-aux)],
    )
  },
  caption: [Ways of inserting data into the auxiliary pool],
) <tab:aux-writers>

The first way is preferred: the entropy is stated for the data to which it
belongs and is credited in one step. The later credit exists for
compatibility with the #ac("IOCTL") `RNDADDTOENTCNT` of the random devices
of the kernel (header comment of `esdm/esdm_es_aux.c`); its caller states an
amount of entropy without identifying the data.

The start-up data is the current time, data of the #ac("CPU") entropy
source and, if available, a machine-specific personalization string
(`esdm_es_mgr_initialize`).

The #ac("ESDM") wakes the writers when the pool reports less entropy than
the write wakeup threshold (`write_wakeup_threshold`, by default the
reported maximum of table @tab:aux-constants). It evaluates and publishes
this need after every operation that changes, or may change, the entropy of
the pool or the threshold, and in every round of the #ac("ES") monitor
(`esdm_aux_monitor`, every $2^29$ ns) for entropy that became outdated
without an operation; section @sec:if-shm-writer lists the events. A
process that uses `libesdm` without `esdm_init_monitor` has no such round:
the next operation on the pool then drops outdated entropy and publishes the
need. A writer waits with select(2) or poll(2) for `/dev/random` to become
writable, or with
`esdm_aux_timedwait_for_need_entropy` of `libesdm_aux_client` for a
semaphore of the status shared memory segment. The #acs("ESDM")-external
entropy sources can thereby provide entropy at least once per reseed.

#es-item[Conditioning] <sec:aux-pool>

The auxiliary pool is a separate entropy source, whose output the seed
buffer concatenates with the output of the other entropy sources (section
@sec:dp-seed-buffer; #ac("SP") 800-90C @sp80090c section 2.6 item 8 for the
concatenation of independent entropy sources). Its conditioning chain is the
input hash followed by the XDRBG-256, with the blocks between them. Each
paragraph below states one design decision with its reason and the rejected
alternative.

#paragraph[Input hash][Data inserted with entropy is conditioned by the hash
of the #ac("ESDM") (`esdm_default_hash_cb`): the built-in SHA-512, SHA3-512
with the meson option `hash_sha3_512`, or the SHA-512 or SHA3-512 of the
crypto backend (section @sec:backends). There are two reasons. First, an
approved hash function of #ac("FIPS") 180 or #ac("FIPS") 202 is in the list
of vetted conditioning components (#ac("SP") 800-90B @sp80090b section
3.1.5.1.1), which the #ac("XDRBG") is not (section @sec:xdrbg): the
full-entropy claim for the blocks does not depend on the argument by which
the #ac("ESDM") treats the XDRBG-256 like a vetted component. Second, every
crypto backend provides this hash, and the self tests cover it with a
known-answer test (section @sec:self-tests), so that the pool requires no
primitive of its own. A fixed SHA3-512 was rejected: a build that takes its
primitives from a crypto backend would condition entropy with a built-in
primitive outside of that backend, and the pool would need a separate self
test.]

#paragraph[Oversampling once, at the input hash][A vetted conditioning
function that is to produce an output block with full entropy requires an
entropy of the output length plus 64 bits (#ac("SP") 800-90C section
3.2.2.2, which refers to its section 2.6 item 11; #ac("FIPS") 140-3
#ac("IG") D.K resolution 19 @fips1403ig: $h_"in" >= n_"out" + 64$). While
the #ac("SP") 800-90C oversampling is in effect, the pool
spends the 64 bits once per block, at the input hash (equation
@eq:aux-yield), and not again per chunk of output: input credited with
576 bits yields 512 bits of output (figure @fig:aux-accounting). Otherwise
the pool spends none. The meson
option `aux-has-full-entropy` sets the oversampling of the pool to 0: it
states that the writers deliver full entropy, for which the conditioning is
unnecessary (#ac("SP") 800-90C section 3.2.2.2).]

#paragraph[Blocks][The digest is stored as a block, and the blocks are used
oldest first. A block decouples the insertion from the extraction: the
writer is credited when it inserts, and the seeding takes the bits it needs
later, in parts. The pool relies on #ac("SP") 800-90C section 2.1 for the
parts: a full-entropy bitstring may be truncated to any length, and the
truncated bitstring has an entropy equal to its length (equation
@eq:aux-take). The number of blocks $N_A$ bounds the memory and the entropy
the pool keeps. A block closed with all blocks in use replaces the oldest
one, so that a full pool holds the most recent entropy it received: the
entropy that waited longest for a seeding is the most exposed to the attack
the retirement addresses. An extraction that finds no block closes the
input hash early, so that entropy below a full block is not withheld from a
seeding.]

#paragraph[XDRBG-256 as output function][The output of the pool is not the
block bits themselves, but the output of one XDRBG-256 that is reseeded
with them (equation @eq:aux-extract), for three reasons:]

- The XDRBG-256 absorbs all data without credit – writes of unprivileged
  users, the start-up data of the #ac("ESDM"), data inserted with entropy
  while the pool has no input hash –
  so that this data stirs every later output without being counted (T-1).

- The output never reveals the state (equation @eq:a), which is the
  backtracking resistance of the pool (section @sec:crypto). The #ac("ESDM")
  therefore does not mix the seed buffer back into the pool.

- The pool always delivers output: when the blocks and the input hash are
  depleted, a chunk is nevertheless generated and credited with fewer bits
  or none. The output is not truncated to the credited entropy, because the
  uncredited data shall reach the #ac("DRNG") (comment of
  `esdm_aux_get_pool`).

#paragraph[Data without credit][Data without entropy takes two paths: into
the XDRBG-256 and into the input hash, where it waits without credit
(equation @eq:aux-stir). A later credit raises the credit of the input hash
(equation @eq:aux-later-credit), so that the credited data reaches the
output in the same way as data inserted with entropy. The reason is that the
data flows in one direction only: no output of the XDRBG-256 re-enters the
pool, and the later credit needs no state of the XDRBG-256. The later credit
is limited to one block, 512 bits, per insertion of data without entropy,
and to the room of the input hash. The data of each path is prefixed with a
distinct string, so that the XDRBG-256 and the input hash absorb different
messages (comment of `esdm_aux_stir`). Two alternatives were rejected:]

- A feedback: the XDRBG-256 generates 512 bits, which are inserted into the
  input hash with the later credit. Data would flow against the direction
  of the pool in this one place.

- A second credit counter at the XDRBG-256: the pool would account for
  entropy in two places, and the credit would bypass the input hash and its
  oversampling.

#par(first-line-indent: 0pt)[`esdm_pool_set_entropy` wipes the blocks and
withdraws the credit of the input hash, which keeps its data: the data is
harmless without credit, and a level above zero is assigned to it (comment
of the function).]

#paragraph[Chunks of at most 256 bits][#ac("FIPS", cap: true) 140-3
#ac("IG") D.K resolution 5 limits the output of a #ac("DRBG") that serves
as conditioning component to its security strength per reseed, 256 bits for
the XDRBG-256. `esdm_aux_get_pool` therefore generates each chunk by a
separate reseed and generate operation (`esdm_xdrbg_extract`). A request
of 320 or 384 bits, which the seeding issues where the #ac("SP") 800-90C
oversampling is in effect (section @sec:seeding-request), takes a second
chunk of 64 or 128 bits, as in the kernel module (section @sec:90b-315). Two
alternatives were rejected:]

- One generate operation for the whole request exceeds the limit.

- A cap of the request at 256 bits, with the remainder left to the next
  collection of the seeding, lets two #ac("DRNG") instances that are seeded
  simultaneously share the two collections of an initial seed, so that neither
  obtains it. The pool therefore keeps its lock over both chunks.

#paragraph[Retirement][A block is wiped at the maximum age $a$ after the
first credit of its message, less its fuzz, and the input hash is emptied at
that age (steps 2 and 3 of the preparation). The retirement is the treatment
of T-24, as defense in depth: a local process that reads memory of the
server through a microarchitectural defect of the #ac("CPU") reads at a
limited rate, and entropy that waits in the pool for a seeding is the secret
that remains in place longest. The decisions and their limits are as follows:]

- Bound: the retirement bounds the time for which the bits of a block exist
  in the memory of the server before they are used; the bits that are used
  are wiped when they are taken (`esdm_aux_blocks_take`). It does not
  counter an attacker who reads a block within its lifetime. Without
  retirement, T-24 would have no bound for the pool.

- Start of the age: the age counts from the first credit (comments of
  `esdm_aux_hash_add` and `esdm_aux_credit`). Data that waits in the input
  hash without credit is not retired, and the bound does not cover the time
  before a later credit.

- Maximum age: the cost is entropy that a writer delivered and no seeding
  used. The default of 1,200 seconds, twice the default reseed interval of
  the #ac("DRNG", pl: true), keeps entropy inserted after one reseed until
  the next one; a system on which the pool is fed less frequently is
  configured with a longer age. The age is a build setting;
  `esdm_aux_block_max_age_set` is internal to the library and used by the
  tests only.

- Fuzz: blocks filled by one burst of input are not retired all at once.
  A pool of several blocks would otherwise fall from full to empty in one
  step, and the writers would have to refill all of it at once. The
  divisor 8 keeps the lifetime of a block, counted from the first credit of
  its message, at no less than seven eighths of
  the maximum age – 1,050 seconds by default, above the default reseed
  interval – and spreads the retirements of a burst over 150 seconds (figure
  @fig:aux-retirement). The fuzz is not a secret, so that a
  non-cryptographic generator suffices (comment of
  `esdm_aux_block_retire_time`).

#figure(
  aux-retirement(),
  caption: [Retirement of a block with the default maximum age],
) <fig:aux-retirement>

#paragraph[Atomicity and failures][One lock serializes all operations
(section @sec:data-structures): an extraction completes before the next
operation begins, so that no block bit is delivered twice. The delivered
block bytes, the digest and the seed bits are wiped with `memset_secure`
(section @sec:secrets). A failure of the hash or of the SHAKE256 loses the
credit of the data it affects and no other credit (paragraphs
"Insertion" and "Extraction" of section @sec:dp-aux).]

#paragraph[Rejected alternative: several XDRBG-256 pools][Several XDRBG-256
pools with an entropy counter each, of which an insertion or an extraction
chooses one, were rejected for four reasons:]

- Accounting: the 64 bits of the oversampling are deducted from every output
  of at most 256 bits, so that 512 bits of output cost 640 bits of credit
  and a pool credited with 512 bits delivers 384 bits.

- Store and output function in one: the state of 512 bits holds the credited
  entropy, a request above 256 bits generates its second output from the
  state the first one left, and the input of an output has no lower bound.
  With the blocks as the store, every chunk is generated after a reseed
  with as many bits of them as it is long.

- Data without entropy has to be inserted into every pool to reach every
  output; one XDRBG-256 absorbs it once.

- Each pool has its own lock; a single pool with one lock requires no
  selection of a pool.

#par(first-line-indent: 0pt)[Version 1.2.3 had this structure with the hash
of the #ac("ESDM") in place of the XDRBG-256: several hash pools, each with
an entropy counter and a lock.]

#paragraph[Relation to the standards][Table @tab:aux-standards states which
requirement the pool meets by its construction and which by an assumption.
The statements on the input hash hold for an implementation of the hash
that is validated as #ac("SP") 800-90B section 3.1.5.1.2 presumes; the
#ac("ESDM") provides no such validation (section @sec:igdj-c3).]
#figure(
  {
    show: small-table
    table(columns: (0.9fr, 1.2fr, 1.4fr, 1.2fr),
      table.header([Source], [Requirement], [Auxiliary pool], [Status]),
      [#ac("SP") 800-90B 3.1.5.1.1], [The conditioning component is one of
        the vetted functions], [Input hash: SHA-512 or SHA3-512. XDRBG-256:
        not in the list], [Hash: met. #ac("XDRBG"): section @sec:90b-3151],
      [#ac("SP") 800-90C 3.2.2.2, 2.6 item 11; #ac("IG") D.K resolution 19,
        second criterion], [Entropy of the output length plus 64 bits for an
        output with full entropy], [A full block: 576 bits credited, 512
        bits out. A block closed early: $c$ bits credited, $c - 64$ bits
        of the digest kept], [Met for a full block. Early closing: met in
        the reading of resolution 19 with $n_"out"$ the truncated length;
        #ac("SP") 800-90C 3.2.2.2 requests the 64 bits beyond the full
        output block],
      [#ac("IG") D.K resolution 19, third criterion], [$n_"out"$ at most
        the security strength of the cryptographic function], [$n_"out"$ is
        512 bits for a block and at most 256 bits for a chunk], [Chunk:
        met. Block: met if the strength of the hash is taken as its output
        length of 512 bits; see below],
      [#ac("SP") 800-90C 2.1], [A full-entropy bitstring may be truncated
        to any length], [Blocks are delivered in parts], [Met],
      [#ac("IG") D.K resolution 5], [Output of a #ac("DRBG") as conditioning
        component at most its security strength per reseed; reseed before
        every output; no other use], [Chunks of at most 256 bits, each
        after a reseed; the XDRBG-256 serves nothing else], [Met],
      [#ac("IG") D.K resolution 5], [No output without at least $n_"in"$
        bits with $h_"in"$ bits of entropy before it], [A depleted pool
        generates chunks with fewer seed bits or none, credited with their
        entropy], [Deviation, as for the #ac("eBPF") pools (section
        @sec:ebpf-igdj)],
      [#ac("SP") 800-90C 2.6 item 11; #ac("IG") D.K resolution 19 for the
        XDRBG-256], [$s + 64$ bits of fresh entropy before $s$ full-entropy
        bits of a #ac("DRBG")], [$k <= 256$ bits of a block before a chunk
        of $k$ bits; no second oversampling], [By assumption AS-AUX-FE],
    )
  },
  caption: [Requirements on the conditioning and how the auxiliary pool
    meets them],
) <tab:aux-standards>

#paragraph[AS-AUX-FE: full entropy of a chunk][The authors assume that a
chunk of $k <= 256$ bits, generated by the XDRBG-256 immediately after a
reseed with $k$ bits of a block, has full entropy, and the #ac("ESDM")
credits it with $k$ bits (equation @eq:aux-out). The assumption concerns the
entropy accounting, not the attacker model. It rests on three grounds:]

- The seed bits have full entropy, as they are bits of a block (table
  @tab:aux-standards).

- The chunk is no longer than its seed bits, so that no entropy is claimed
  that was not inserted.

- The chunk is no longer than the security strength of the XDRBG-256.

#par(first-line-indent: 0pt)[#ac("IG", cap: true) D.K resolution 19 note 1
states the case: if $n_"out"$ bits of full entropy are provided to a vetted
conditioning component, its output maintains full entropy. The note applies
to the XDRBG-256 on the grounds of section @sec:90b-3151 only, as the
#ac("XDRBG") is not in the list of vetted conditioning components. The
literal text of #ac("SP") 800-90C section 2.6 item 11 – $s + 64$ bits of
fresh entropy inserted into the #ac("DRBG") immediately before $s$
full-entropy bits are generated – is not met at the XDRBG-256: the 64 bits
are applied once, at the input hash. The item is met by the assumption, not
by the construction. For an evaluation that does not accept the assumption,
a chunk is the output of a conditioning component that received as much
entropy as it outputs: by the Output_Entropy function of #ac("SP") 800-90B
section 3.1.5.1.2, a vetted component then delivers one bit less than its
output length (table @tab:vetted-loss), and no full entropy. Section
@sec:90c-config states the consequence for the #ac("SP") 800-90C
configuration.]

#paragraph[Security strength of the hash][The third criterion of resolution
19 holds for a block of 512 bits if the security strength of SHA-512 and
SHA3-512 as conditioning function is their output length; `esdm/esdm_es_aux.h`
takes this position (`esdm_security_strength`), and table 1 of #ac("SP")
800-90B gives 512 bits as their narrowest internal width and output length.
#ac("IG", cap: true) D.K does not define the security strength of a hash
function in the resolution. Irrespective of the reading, no seeding obtains more
than 256 bits of a block per chunk, and a #ac("DRNG") is credited with at
most its security strength of 256 bits per seed (section @sec:seeding).]

#es-item[Entropy Rate] <sec:aux-rate>

The auxiliary pool has no entropy rate and no option for one: a privileged
writer states the entropy of each insertion, and data of other writers is
credited with zero bits (table @tab:aux-writers). The justification of a
credit is the responsibility of the writer. Section @sec:dp-aux specifies
the accounting and table @tab:aux-examples follows it. An operator observes
these effects:

- With the oversampling in effect, a block of 512 bits costs 576 bits of
  credit: a pool of one block credited with 512 bits reports 448 bits, and
  512 bits once credited with 576 bits. A later credit is subject
  to the same accounting.

- The reported maximum, $512 dot N_A$ bits, is also the size of the pool
  that `esdm_avail_poolsize_aux` and the file `poolsize` report, with and
  without the oversampling.

- Entropy expires: credit that no seeding used is withdrawn at the maximum
  age less the fuzz, by default between 1,050 and 1,200 seconds after the
  first credit of its block.

- A credit beyond the room or beyond the limit of a later credit is not
  counted.
#es-item[Health Tests] <sec:aux-health>

The #ac("ESDM") runs no health test on the data written into the auxiliary
pool: it has no access to the noise source behind it. The tests are the
responsibility of the writer (section @sec:health-tests).

#es-item[Build Options] <sec:aux-options>

The auxiliary pool is part of every build. The meson option `num-aux-blocks`
(1 by default) sets the number of blocks, `aux-block-max-age` (1,200 by
default) the maximum age of a block in seconds and `aux-has-full-entropy`
(disabled by default) the oversampling of the pool (section
@sec:aux-pool). The input hash follows the hash of the #ac("ESDM") (meson
options `crypto_backend` and `hash_sha3_512`). The state of the entropy
source in the status report names the #ac("XOF") of the XDRBG-256, the
input hash, the number of blocks and the maximum age
(`esdm_aux_es_state_json`).

#es-item[Classification] <sec:aux-class>

The auxiliary pool is a conditioning component for the entropy sources of its
writers, not an #ac("SP") 800-90B entropy source by itself. Whether its
content is that of a validated, physical or non-physical entropy source
depends on the writer (table @tab:physical-es); for an #ac("SP") 800-90C
configuration, section @sec:sp80090c states the duty of the administrator
and the restriction to one credited writer. Under #ac("AIS") 20/31, it is the
path by which a PTG.2 or PTG.3 #ac("RNG") outside of the #ac("ESDM") seeds
the #ac("DRNG") (section @sec:drg4-ptg3).

#es-item[Evidence] <sec:aux-evidence>

The kinds of verification follow section @sec:validation: known-answer
tests for the deterministic conditioning, functional tests for the
accounting, fault injection for the failure paths and model checking for the
concurrent operations. Table @tab:aux-evidence lists the existing evidence.

#figure(
  {
    show: small-table
    table(columns: (0.9fr, 1.3fr, 1.7fr),
      table.header([Property], [Evidence], [What it shows]),
      [Output as specified (equations @eq:aux-block and @eq:aux-extract)],
        [`tests/esdm/esdm_aux_xdrbg_test.c` ("ESDM aux pool XDRBG-256"),
          cases "Known answer" and "Known answer, chunked"], [The output for
        a fixed input equals a value computed independently of the
        #ac("ESDM") with Python's hashlib, for SHA-512 and SHA3-512 and for
        an oversampling of 0 and 64 bits, whether the data is inserted at
        once or in parts],
      [Chunks of at most 256 bits; oversampling spent once], [The same
        test, case "Strength"], [A block of 512 bits is closed at a credit of
        512 bits plus the oversampling; every request is the output of an
        XDRBG-256 reseeded with the block bits, generating at most 256 bits
        per reseed, and is credited with these bits; the entropy reported is
        the entropy delivered; data without entropy is absorbed by the
        XDRBG-256 and by the input hash, led by $lambda_"X"$ and
        $lambda_"H"$],
      [Accounting (equations @eq:aux-credit and @eq:h-aux)], [The
        same test, cases "Accounting" and "Partial fill"], [Data with less
        entropy than bits is not split; a pool never reports more than
        $512 dot N_A$ bits; a later credit is subject to the
        oversampling, is limited to 512 bits and is refused without data;
        insertions with partial entropy fill the pool to its maximum],
      [Retirement], [The same test, cases "Retire" and "Retire fuzz"],
        [With a maximum age of 4 s, a block is delivered before and retired
        after the maximum age, with the credit of the input hash, and the
        entropy read after the maximum age follows; the fuzz stays within
        its bounds],
      [SHAKE256 failure], [`tests/esdm/esdm_aux_xof_failure_test.c` ("ESDM
        aux pool XOF failure")], [The known-answer test of the XDRBG-256
        detects a failing and a corrupting #ac("XOF")\; an extraction with a
        failing #ac("XOF") delivers no data and no credit, and the remaining
        credit is kept],
      [Hash failure], [`tests/esdm/esdm_aux_hash_failure_test.c` ("ESDM aux
        pool hash failure")], [A hash with a digest that is too short is
        refused; a failing update or final operation loses the credit of
        the input hash; a hash that cannot be initialized is released, and
        the pool credits no data and fails its self test],
      [Credit through the prediction resistance path], [The tests "ESDM PR
        request …" of `tests/esdm` with `tests/esdm/pr_test.h`], [A
        seeding obtains from the pool what it reports, with the
        oversampling of the pool taken once],
      [Need for entropy published], [`tests/esdm/esdm_aux_need_test.c`
        ("ESDM aux pool need for entropy"), cases "Add", "Monitor" and
        "Stir"; the model of the auxiliary pool, properties `NeedSettles`,
        `NeedCurrent` and `NeedFollows`], [The need is published after a
        later credit that credits nothing and dropped outdated blocks, by
        the round of the #ac("ES") monitor when blocks become outdated
        without an operation, and after a failing input hash lost its
        credit; in the model, for every interleaving of the operations
        within its bounds],
      [Concurrent writers and seedings], [The model of the auxiliary pool
        (section @sec:fv-aux)], [Among others, no chunk is credited with more
        than the security strength (`CreditFitsStrength`)],
      [Primitives], [Self tests (section @sec:self-tests)], [Known-answer
        tests of the hash and of the XDRBG-256; the self test of the pool
        checks that both contexts exist (`esdm_aux_selftest`)],
    )
  },
  caption: [Evidence for the auxiliary pool],
) <tab:aux-evidence>

#par(first-line-indent: 0pt)[These limits remain:]

- The assumption AS-AUX-FE is an argument, not a test: no test can show
  full entropy of an output.

- The distribution of the fuzz is printed by the test and not checked;
  only its bounds are.

- No test covers the path without a clock, `esdm_pool_set_entropy` with a
  value above zero while blocks exist or the order in which several blocks
  are used.

- When blocks expire while no operation touches the pool, the need for
  entropy in the status shared memory segment follows at the next round of
  the #ac("ES") monitor, up to $2^29$ ns after the expiry, and without the
  monitor at the next operation (section @sec:if-shm-writer).

- The entropy of the data is that stated by the writer (AS-ES); the
  #ac("ESDM") verifies no credit.

== Jitter RNG – ESDM-external Entropy Source <sec:jent>

The Jitter #acs("RNG") @jent is a library that derives entropy from the
variation of the execution time of code. The #ac("ESDM") treats it as an
external entropy source.

#es-item[Noise Source and Collection] <sec:jent-collection>

The noise source is that of the library @jent. The #ac("ESDM") requests
random bits from the library when the #ac("DRNG") is to be seeded
(`jent_read_entropy_safe`). It collects no data ahead of the request. The
#ac("ESDM") allocates several collectors, each with its own lock, so that
the seedings of several #ac("DRNG") instances collect concurrently (section
@sec:jent-options).

#es-item[Conditioning] <sec:jent-conditioning>

The #ac("ESDM") applies no conditioning of its own: the library conditions
its noise data internally @jent, and the #ac("ESDM") copies its output into the
seed buffer.

#es-item[Entropy Rate] <sec:jent-entropy>

The meson option `es_jent_entropy_rate` (256 by default, in bits of entropy
per 256 bits of data) sets the entropy rate: by default one bit of entropy
per generated data bit. The justification is the entropy assessment in
the documentation of the library @jent; this document does not repeat it.
While a collector fails, the #ac("ESDM") credits the Jitter #acs("RNG") with
no entropy.

#es-item[Health Tests] <sec:jent-health>

The health tests are those of the library. The #ac("ESDM") enforces them
(`JENT_FORCE_FIPS`) with the #ac("SP") 800-90C oversampling in effect, in
#ac("FIPS") mode or in its NTG.1 mode
(`esdm/esdm_es_jent.c`); otherwise it does not pass this flag. The self test
of the entropy source (section @sec:self-tests) repeats the start-up tests of
the library, and with version 3.8.0 or later the known-answer tests of its
conditioning component for every collector. After a failure, the entropy
rate is zero until a later self test passes.

#es-item[Build Options] <sec:jent-options>

The meson option `es_jent` (enabled by default) builds the entropy source.
The #ac("ESDM") allocates as many Jitter #acs("RNG") collectors as the meson
option `es_jent_instances` or the option `--es_jent_instances` of the
#ac("ESDM") server specifies (meson option 0 to 64, where the default 0
selects 4 in a build with the meson option `sp80090c`, `fips140` or
`ais2031_drg4` without `ais2031_drg3`, and 1 otherwise; server option 1 to
64). The reason for the larger default is that such a build reseeds after at
most $2^17$ bits of output (section @sec:architecture) and the collection
dominates the duration of a seeding. The #ac("ESDM") allocates the Jitter
#acs("RNG") with the oversampling rate of the meson option `es_jent_osr` (3
by default; 3 to 20, the range of the library).
With a Jitter #acs("RNG") of version 3.7.0 or later, the meson options
`es_jent_max_mem` and `es_jent_hash_loop_count` adjust its memory size and its
hash loop count, and the meson option `es_jent_ntg1` selects its NTG.1 mode
(section @sec:jent-class). The build requires `es_jent_entropy_rate=256`
with `es_jent_ntg1`.

#es-item[Classification] <sec:jent-class>

Under #ac("SP") 800-90B, the Jitter #acs("RNG") is a self-contained entropy
source whose assessment belongs to the library; under #ac("SP") 800-90C
section 2.3 it is non-physical (table @tab:physical-es). Under #ac("AIS")
20/31, it is by default one non-physical noise source in the sense of NTG.1.4.
With the meson option `es_jent_ntg1` and a Jitter #acs("RNG") of version
3.7.0 or later providing secure memory, the #ac("ESDM") operates the Jitter
#acs("RNG") in its own NTG.1 mode (`JENT_NTG1`): the library then applies the
start-up rule of NTG.1.4 – 240 bits of min-entropy from each of its two noise
sources – internally. Only such a build meets the start-up rule of
NTG.1.4, and its status lists "NTG.1(2024)"; section
@sec:ntg1-2022 states the claim and its conditions.

#es-item[Evidence] <sec:jent-evidence>

The assessment is that of the library @jent, outside of this document. The
suite `es` tests the entropy source and its collectors
(`tests/es/es_jent_test.c`, `es_jent_instances_test.c`).

== Kernel Jitter RNG – ESDM-external Entropy Source <sec:jent-kernel>

The Jitter #acs("RNG") of the Linux kernel crypto #ac("API") is a separate
entropy source with its own slot in the seed buffer. Its items are:

/ Noise source and collection: the #ac("ESDM") reads it via the `libkcapi`
  library @libkcapi, on request.
/ Conditioning: none in the #ac("ESDM").
/ Entropy rate: the meson option `es_jent_kernel_entropy_rate` (256 by
  default, in bits of entropy per 256 bits of data). The #ac("ESDM") has no
  assessment of the kernel implementation; the default adopts the rate of
  the library, and section @sec:es-overview states that the two Jitter
  #acs("RNG", pl: true) are not shown to be independent.
/ Health tests: those of the kernel; none in the #ac("ESDM"). The self test
  of the entropy source requires two reads to differ, by the rule of section
  @sec:tpm2-health; after a repeated output, the entropy rate is zero until a
  later self test passes.
/ Build options: the meson option `es_jent_kernel` (disabled by default). The
  meson option `es_jent_kernel_name` (`jitterentropy_rng` by default) or, at
  runtime, the option `--es_jent_kernel_name` of the #ac("ESDM") server names
  the kernel crypto #ac("API") #ac("RNG"), e.g. for a jitterentropy kernel
  module registering its #ac("RNG") under another name.
/ Classification: as the Jitter #acs("RNG") in user space, without its NTG.1
  mode.
/ Evidence: `tests/es/es_jent_kernel_test.c` and
  `es_jent_kernel_name_test.c` of the suite `es`; no assessment in this
  document.

== CPU-based Entropy Source – ESDM-external Entropy Source <sec:cpu>

The #ac("CPU") entropy source reads the random number instruction of the
#ac("CPU"). The #ac("ESDM") treats it as an external entropy source.

#es-item[Noise Source and Collection] <sec:cpu-collection>

The noise source is inside the #ac("CPU") and not accessible to the
#ac("ESDM"). The #ac("ESDM") requests random bits from the instruction when
the #ac("DRNG") is to be seeded. Depending on the underlying #ac("CPU"), only
one such source is available, such as RDSEED on Intel x86 (or RDRAND if RDSEED
is not available), the POWER #ac("CPU") DARN instruction, the seed #ac("CSR")
of RISC-V, the PRNO #ac("TRNG") function of IBM Z or the RNDRRS register of
ARMv8 (`esdm/es_cpu`).

#es-item[Conditioning] <sec:cpu-conditioning>

Whether the #ac("ESDM") assumes that the #ac("CPU") instruction provides full
entropy, which its data multiplier expresses, determines how the #ac("ESDM")
collects the data: it either uses the data unchanged or fetches the multiple
and conditions it with the hash of the crypto backend. This is independent of
the entropy the #ac("ESDM") credits to the #ac("CPU") entropy source. Section
@sec:dp-cpu specifies both.

#es-item[Entropy Rate] <sec:cpu-entropy>

The meson option `es_cpu_entropy_rate` (8 by default, in bits of entropy per
256 bits of data) sets the entropy rate: the #ac("ESDM") assumes that the
output of the #ac("CPU") entropy source contains entropy of one 32nd of its
size, irrespective of its data multiplier (section @sec:dp-cpu). The estimate
is conservative because the design and implementation of those entropy
sources are not public and cannot be reviewed; the value 8 itself is not
derived from a measurement.

#es-item[Health Tests] <sec:cpu-health>

The #ac("ESDM") runs no health test on the #ac("CPU") entropy source: the raw
noise data is not accessible. Its self test requires two reads to differ
(section @sec:tpm2-health gives the rule for equal reads). A failed read credits no entropy until the next successful read (section
@sec:seeding-slow).

#es-item[Build Options] <sec:cpu-options>

The meson option `es_cpu` (enabled by default) builds the entropy source,
`es_cpu_entropy_rate` sets the entropy rate and `es_cpu_multiplier` a lower
bound of the data multiplier (section @sec:dp-cpu).

#es-item[Classification] <sec:cpu-class>

The #ac("ESDM") treats the instruction as a self-contained entropy source
whose #ac("SP") 800-90B validation, if any, is that of the #ac("CPU") vendor
and must be shown by the integrator (section @sec:sp80090c). Its noise source
is physical (table @tab:physical-es). Under #ac("AIS") 20/31, it can serve as
the physical #ac("RNG") of DRG.4.1 only with the evidence that DRG.4.1
requires, which this document does not contain.

#es-item[Evidence] <sec:cpu-evidence>

The suite `es` tests the reading and the compression
(`tests/es/es_cpu_test.c`, `es_cpu_x86_test.c`, `es_cpu_compress_test.c`).
There is no assessment: the entropy rests on the claim of the vendor (section
@sec:cpu-entropy).

== Kernel RNG Entropy Source – ESDM-external Entropy Source <sec:krng>

The #ac("ESDM") can use the kernel #ac("RNG") as an entropy source. It is a
second source in another security domain, D-KERNEL
(section @sec:security-domains), and observes events the #ac("ESDM") does
not; section @sec:es-overview names the entropy sources with which it shares
a noise source.

#es-item[Noise Source and Collection] <sec:krng-collection>

The kernel #ac("RNG") since Linux 5.17 collects entropy from the timing of
interrupts, input and disk events and from the #ac("RNG") instruction of the
#ac("CPU"), extracts it from its pool with BLAKE2s and generates its output
with ChaCha20 (`drivers/char/random.c` @linux-random). The kernel #ac("RNG")
before Linux 5.17 extracts with SHA-1 instead. The #ac("ESDM") queries the
kernel #ac("RNG") for random numbers with the `getrandom(2)` system call and
the flag `GRND_NONBLOCK`.

#es-item[Conditioning] <sec:krng-conditioning>

The #ac("ESDM") applies no conditioning of its own. What it reads is the
output of the #ac("DRNG") of the kernel, not of a noise source.

#es-item[Entropy Rate] <sec:krng-entropy>

The meson option `es_kernel_entropy_rate` (128 by default, 0 to 256, in bits
of entropy per 256 bits of data) sets the entropy rate. This document gives
no justification for the value 128: the kernel #ac("RNG") has no assessment, and
the value is a convention of the default build (section @sec:es-overview).

With the #ac("SP") 800-90C oversampling in effect, the #ac("ESDM") sets the
entropy rate of the kernel #ac("RNG") entropy source to zero: the kernel
#ac("RNG") has no #ac("SP") 800-90B assessment and applies no
health tests of #ac("SP") 800-90B to its noise sources, so the #ac("ESDM")
assumes for #ac("SP") 800-90C that it provides no entropy. The
same applies while the scheduler entropy source of the kernel module is credited
with entropy, because interrupts may trigger scheduling events, and after a self
test of the entropy source found a repeated output.

When the #ac("ESDM") initializes the interrupt entropy source of the kernel
module, it caps the entropy rate of the kernel #ac("RNG") entropy source at
`ESDM_ES_IRQ_MAX_KERNEL_RNG_ENTROPY` (4) bits of entropy, because the interrupt
entropy source deprives the kernel #ac("RNG") of its main entropy source. The
code assumes that the remaining noise sources of the kernel #ac("RNG") deliver
at least this amount; no assessment supports the value. A rate set at runtime
afterwards is capped at the same value only while the interrupt entropy
source of the kernel module or the #acs("eBPF")-based one is credited.

#es-item[Health Tests] <sec:krng-health>

The #ac("ESDM") runs no health test on the kernel #ac("RNG"), and the kernel
#ac("RNG") applies no health test of #ac("SP") 800-90B to its noise sources.
The self test of the entropy source requires two reads to differ, by the
rule of section @sec:tpm2-health (`esdm_krng_selftest`); after a repeated
output, the entropy rate is zero
until a later self test passes.

#es-item[Build Options] <sec:krng-options>

The meson option `es_kernel` (enabled by default) builds the entropy source
and `es_kernel_entropy_rate` sets the entropy rate.

#es-item[Classification] <sec:krng-class>

The kernel #ac("RNG") is not an #ac("SP") 800-90B entropy source: it has no
#ac("SP") 800-90B assessment. For #ac("SP") 800-90C it is a non-validated
entropy source, whose output section 2.6 item 2 admits as additional input
only; the #ac("ESDM") therefore sets its rate to zero with the oversampling in
effect. Table @tab:physical-es lists it as non-physical. Under #ac("AIS")
20/31, this document claims no functionality class for it.

#es-item[Evidence] <sec:krng-evidence>

The suite `es` tests the reading and the rule that the entropy rate is zero
in #ac("FIPS") mode and with the scheduler entropy source enabled
(`tests/es/es_krng_test.c`). There is no assessment of the entropy.

== Linux HWRAND Entropy Source – ESDM-external Entropy Source <sec:hwrand>

The #ac("HWRAND") entropy source reads the hardware random number generator
framework of the Linux kernel.

#es-item[Noise Source and Collection] <sec:hwrand-collection>

The #ac("ESDM") reads `/dev/hwrng`, which provides the data of the one
hardware #ac("RNG") the kernel currently selected (`current_rng` in
`drivers/char/hw_random/core.c` @linux-hwrng), e.g. a #ac("TPM") or a
virtio-rng device. The noise source is that of the device. A dedicated thread
reads the device with a deadline, so that a stalled device does not stall the
seeding; section @sec:seeding-slow states the deadline, the handling of a
failing device and its recovery.

#es-item[Conditioning] <sec:hwrand-conditioning>

The #ac("ESDM") applies no conditioning of its own; a conditioning of the
device or its driver is not visible to it.

#es-item[Entropy Rate] <sec:hwrand-rate>

The meson option `es_hwrand_entropy_rate` (0 by default, in bits of entropy
per 256 bits of data) defines the entropy rate. The default is zero for two
reasons: the #ac("ESDM") does not know which device is behind `/dev/hwrng`
and has no assessment of it, and a credited device that serves one read at a
time serializes the seedings (section @sec:tpm2-rate). With an entropy rate
of zero, the data is only part of the additional input of the #ac("DRNG"),
and the seeding skips the device when it is busy with another seeding.

#es-item[Health Tests] <sec:hwrand-health>

The #ac("ESDM") runs no health test on the data. Its self test passes when
the last read did not fail (table @tab:tpm2-hwrand).

#es-item[Build Options] <sec:hwrand-options>

The meson option `es_hwrand` (enabled by default) builds the entropy source
and `es_hwrand_entropy_rate` sets the entropy rate.

#es-item[Classification] <sec:hwrand-class>

The class is that of the device behind `/dev/hwrng`, which the #ac("ESDM")
cannot determine: physical on bare metal, from the host with virtio-rng
(table @tab:physical-es). An #ac("SP") 800-90B validation or an #ac("AIS")
20/31 class of the device is to be shown by the integrator before the entropy
source is credited.

#es-item[Evidence] <sec:hwrand-evidence>

The suite `es` tests the entropy source and the reader thread
(`tests/es/es_hwrand_test.c`, `es_reader_test.c`). There is no assessment in
this document.

== TPM 2.0 Entropy Source – ESDM-external Entropy Source <sec:tpm2>

The #ac("TPM") 2.0 entropy source reads the #ac("RNG") of a #ac("TPM") 2.0
through its command interface.

#es-item[Noise Source and Collection] <sec:tpm2-collection>

The #ac("ESDM") reads the #ac("RNG") of a #ac("TPM") 2.0 with the command
`TPM2_GetRandom`, sent to the resource manager device `/dev/tpmrm0` without a
#ac("TSS") library. The noise source is inside the #ac("TPM"). The kernel can
expose the same #ac("TPM") through `/dev/hwrng` (`tpm_add_hwrng` in
`drivers/char/tpm/tpm-chip.c` @linux-tpm, section @sec:hwrand). The
#ac("ESDM") nevertheless addresses the #ac("TPM") directly:


- The #ac("HWRAND") interface offers no `TPM2_StirRandom`: a read of
  `/dev/hwrng` calls the read function of the driver and nothing else
  @linux-hwrng. Only the command interface of the #ac("TPM") can supply it
  with data for its internal #ac("RNG") before it delivers data.

- The #ac("HWRAND") framework has one active backend (`current_rng`
  @linux-hwrng). When the #ac("TPM") is read directly, `/dev/hwrng` remains
  available to another hardware #ac("RNG"), e.g. virtio-rng or an
  #acs("RNG") of the chipset, and both feed the #ac("ESDM") as independent
  entropy sources.

- The command protocol reports the transient states `TPM_RC_RETRY`,
  `TPM_RC_YIELDED` and `TPM_RC_TESTING`, which the #ac("ESDM") retries;
  `/dev/hwrng` returns data or an error number.

#par(first-line-indent: 0pt)[Table @tab:tpm2-hwrand compares the two entropy
sources.]

#figure(
  table(columns: (auto, 1fr, 1fr),
    table.header([Property], [#ac("TPM", cap: true) 2.0 entropy source],
      [#ac("HWRAND", cap: true) entropy source]),
    [Device], [`/dev/tpmrm0` (configurable), read and write], [`/dev/hwrng`,
      read only],
    [#ac("RNG", cap: true)], [the #ac("TPM")], [the backend the kernel
      selected],
    [Protocol], [`TPM2_GetRandom`, response code checked, transient states
      retried], [`read()` of 32-byte chunks],
    [Stir], [`TPM2_StirRandom`, optional], [none],
    [Self test], [two reads differ, or a third one does],
      [the last read did not fail],
    [Entropy rate], [`es_tpm2_entropy_rate`, 0 by default],
      [`es_hwrand_entropy_rate`, 0 by default],
  ),
  caption: [#ac("TPM", cap: true) 2.0 and #ac("HWRAND") entropy sources],
) <tab:tpm2-hwrand>

#paragraph[Commands][One `TPM2_GetRandom` command requests 32 bytes: a
header of 10 bytes – the tag `TPM_ST_NO_SESSIONS` (0x8001), the size and the
command code 0x17B, the values of `TPM2_ST_NO_SESSIONS` and
`TPM2_CC_GET_RANDOM` of the kernel @linux-tpm – and the requested size of 2
bytes, all big-endian. The #ac("ESDM") repeats the command until the request
is filled, accepts a response only if its size and the size of the returned
buffer match the request, and sends a command answered with a transient state
up to five times, with a back-off of 10 to 40 ms between the attempts
(`esdm_es_tpm2_transceive` in `esdm/esdm_es_tpm2.c`).]

#es-item[Conditioning] <sec:tpm2-conditioning>

The #ac("ESDM") applies no conditioning of its own. It can supply the
#ac("TPM") with additional data for its #ac("RNG") before every read:

#paragraph[Stir][With the meson option `es_tpm2_stir` (disabled by default),
a `TPM2_StirRandom` command precedes every `TPM2_GetRandom`. The #ac("ESDM")
assumes that the #ac("TPM") mixes the given data into the state of its
#ac("RNG"), so that every 32 bytes come from a state that received new data –
at the cost of a second command per 32 bytes. The specification of the
#ac("TPM") 2.0 library, which defines the command, was not verified for this
document. The stirred data is the time of the request as two
`struct timespec` in host byte order, of `CLOCK_REALTIME` and of
`CLOCK_MONOTONIC` – 32 bytes on 64-bit Linux – credited with no entropy. It
separates the requests of different systems and times; no output of the
#ac("ESDM") enters the #ac("TPM"), so the state of the #ac("ESDM") does not
leave its security domain:]

```c
/* inject real and monotonic time as additional input without entropy */
(void)clock_gettime(CLOCK_REALTIME, &stir_clock_real);
(void)clock_gettime(CLOCK_MONOTONIC, &stir_clock_monotonic);
memcpy(stir_buf + sizeof(uint16_t), &stir_clock_real,
       sizeof(stir_clock_real));
memcpy(stir_buf + sizeof(uint16_t) + sizeof(stir_clock_real),
       &stir_clock_monotonic, sizeof(stir_clock_monotonic));
```

#par(first-line-indent: 0pt)[If the #ac("TPM") rejects the stir, the read
fails as with any other error.]

#es-item[Entropy Rate] <sec:tpm2-rate>

The meson option `es_tpm2_entropy_rate` defines the entropy rate, 0 by
default, in bits of entropy per 256 bits of data. The default is zero because
the #ac("TPM") executes one command at a time, so a seeding that waits for it
waits for every other seeding. Without
credit, its data is additional input, and a seeding skips the #ac("TPM")
while another one reads it. The integrator credits it only with the rate
that its assessment yields.

#es-item[Health Tests] <sec:tpm2-health>

The #ac("ESDM") runs no health test on the data of the #ac("TPM"). The self
test, repeated every 600 seconds with the self tests of section
@sec:self-tests, requires two reads of 32 bytes to differ. A sound source
delivers two equal reads by chance, with a probability that is negligible
at this length but not zero: two equal reads are therefore followed by a
third one, and only three equal reads are a repetition. The self tests of
the other entropy sources and of the providers of section @sec:ext-es that
compare reads follow the same rule. A repetition withholds the credit until
a later self test passes.

#es-item[Build Options] <sec:tpm2-options>

The meson option `es_tpm2` (enabled by default) builds the entropy source.
The option `es_tpm2_rm_path` names the device, `es_tpm2_entropy_rate` sets
the entropy rate and `es_tpm2_stir` (disabled by default) enables the stir. According to
the comment of `esdm/esdm_es_tpm2.c`, a #ac("TPM") blocks while it executes
a long command of another process, and a hung virtual #ac("TPM") blocks
indefinitely. The #ac("ESDM") therefore reads it on a dedicated thread, with
one deadline for all commands of one read; section
@sec:seeding-slow states the deadline, the handling of a failed read and the
recovery. A device absent at initialization leaves the entropy source
disabled.

#es-item[Classification] <sec:tpm2-class>

The class is that of the #ac("TPM"): physical for a hardware #ac("TPM"), not
for a virtual one (table @tab:physical-es). Its #ac("SP") 800-90B validation
or #ac("AIS") 20/31 class is that of the certification of the #ac("TPM"), to
be supplied by the integrator; this document claims none.

#es-item[Evidence] <sec:tpm2-evidence>

The suite `es` tests the entropy source (`tests/es/es_tpm2_test.c`): without
a #ac("TPM"), that the entropy source disables itself; with a #ac("TPM"),
which may be a software #ac("TPM"), the command exchange, the parsing of the
responses and the entropy accounting. There is no assessment in this
document.

== External Entropy Source – ESDM-external Entropy Source <sec:ext-es>

The external entropy source connects a noise source that is not part of the
#ac("ESDM") – an #ac("HSM"), a smart card, the #ac("RNG") of a key management
system – through a provider: a separate process that serves the noise
source on a Unix domain socket. Section @sec:hsm describes the providers
`esdm-es-pkcs11`, `esdm-es-pcsc` and `esdm-es-kmip`, section
@sec:writing-es-ext how to write one.

#es-item[Noise Source and Collection] <sec:ext-collection>

The noise source is that of the provider. The provider serves it on a Unix
domain socket of the type `SOCK_SEQPACKET`. The design follows from three
requirements:


- Isolation: the code of a vendor – a #acs("PKCS")\#11 module, a #ac("PC/SC")
  stack – runs in the provider with the privileges its device needs. The
  #ac("ESDM") loads no foreign code into its address space and keeps its
  privileges dropped; a crash of a provider affects only that provider.

- Message boundaries: `SOCK_SEQPACKET` delivers one message per datagram, so
  the protobuf messages need no framing of their own, and a message is never
  read in part.

- Trust: any party able to create the socket could feed the #ac("ESDM") data
  credited as entropy. The #ac("ESDM") therefore accepts a provider only if
  `SO_PEERCRED` reports root or the user given with `--es_ext_uid` (meson
  option `es_ext_peer_uid`). It trusts the reports of an accepted provider and
  caps only its credit.

#par(first-line-indent: 0pt)[Figure @fig:es-ext shows one connection and
table @tab:es-ext-requests the requests. `es-ext/pb/es_ext.proto` declares
them as the methods of the service `EntropySource`, each with a request and a
response message of its own. The socket carries no #ac("RPC") framing: a call
is the message `Request` with the request message of its method, and the
answer is the message `Response` with the response message of that method or
with an error:]

```protobuf
service EntropySource {
	rpc GetEntropy(GetEntropyRequest) returns (GetEntropyResponse);
	rpc Selftest(SelftestRequest) returns (SelftestResponse);
	rpc Status(StatusRequest) returns (StatusResponse);
	rpc Info(InfoRequest) returns (InfoResponse);
}

message Request {
	uint32 version = 1;
	oneof request {
		GetEntropyRequest get_entropy = 2;  // length: the bytes asked for
		SelftestRequest selftest = 3;
		StatusRequest status = 4;           // max_length of the answer
		InfoRequest info = 5;
	}
}

message Response {
	uint32 version = 1;
	oneof response {
		sint32 error = 2;                   // a negative errno
		GetEntropyResponse get_entropy = 3; // data, entropy_bits
		SelftestResponse selftest = 4;
		StatusResponse status = 5;          // json
		InfoResponse info = 6;              // entropy_rate, name
	}
}
```

The provider server of `libesdm_es_ext` implements the service in
`es-ext/server`, and the #ac("ESDM") calls it through the client in
`es-ext/client`; both contain one file per method.

#figure(
  image("../figures/es-ext-sequence.svg", width: 46%),
  caption: [One connection to the provider of the external entropy source],
) <fig:es-ext>

#figure(
  table(columns: (auto, 1.2fr, 1.6fr),
    table.header([Request], [Answer], [Use]),
    [INFO], [Declared entropy rate or none, name of up to 32 bytes],
      [First request of every connection; the rate applies if none is
      configured],
    [SELFTEST], [Pass, or an error number], [Second request of every
      connection, then
      periodically; a failure withholds the credit until a self test passes],
    [GET_ENTROPY], [1 to 512 bytes and their entropy, at most 8 bits per
      byte], [Seeding],
    [STATUS], [#ac("JSON", cap: true) object of up to 1024 bytes], [Part of
      the status of the #ac("ESDM"), requested by the #ac("ES") monitor],
  ),
  caption: [Requests of the external entropy source protocol],
) <tab:es-ext-requests>

#es-item[Conditioning] <sec:ext-conditioning>

The #ac("ESDM") applies no conditioning of its own to the blocks of the
provider; a conditioning in the provider or its device is not visible to it.

#es-item[Entropy Rate] <sec:ext-rate>

The #ac("ESDM") credits a block with the entropy the provider claims for it,
capped by the entropy rate of the entropy source in bits of entropy per 256
bits of data: the rate configured with the meson option
`es_ext_entropy_rate` or the option `--es_ext_entropy_rate` of the
#ac("ESDM") server, otherwise the rate the provider declares in its answer
to INFO, otherwise 0. A provider claiming more entropy than the block holds
violates the protocol. The justification of the rate is the assessment of
the provider and its device; the #ac("ESDM") has none of its own.

#es-item[Health Tests] <sec:ext-health>

The health tests are those of the provider. The #ac("ESDM") instructs the
provider to test itself with the request SELFTEST (table
@tab:es-ext-requests).

#es-item[Build Options] <sec:ext-options>

The meson option `es_ext` (enabled by default) builds the entropy source. The
option `--es_ext` of the #ac("ESDM") server or the meson option `es_ext_path`
configures the path of the socket; without it, the entropy source is
inactive. The options `--es_ext_uid` (meson option `es_ext_peer_uid`) and
`--es_ext_entropy_rate` (meson option `es_ext_entropy_rate`) set the accepted
user and the entropy rate.

#paragraph[Failures][The connection carries one request at a time. A request
has a time limit of 2 seconds; an error, a timeout or an answer violating the
protocol closes the connection, as a late answer would otherwise be mistaken
for the next one. The #ac("ESDM") connects at its initialization. Afterwards
only the #ac("ES") monitor connects again, at most every 5
seconds after a failure, starting with INFO and a self test: the provider may
have been restarted with a newly initialized noise source. A seeding never
connects, and an application that uses `libesdm.so` without the monitor
(`esdm_init_monitor`) does not reconnect. A failing provider
receives no credit until it delivers again, and the #ac("ES") monitor probes
it in the meantime. A seeding waits at most 2 seconds for the connection –
behind a reconnection, a self test or another seeding – and otherwise skips
the provider without counting a failure. A provider not answering STATUS
within 500 ms is disconnected and not queried again for one minute, so that a
slow provider does not delay the status.]

#es-item[Classification] <sec:ext-class>

The class is that of the provider and its device (table @tab:physical-es):
the #ac("ESDM") adds the transport and the cap of the credit. An #ac("SP")
800-90B validation or an #ac("AIS") 20/31 class, e.g. PTG.2 of a smart card,
is a property of the device that the integrator shows; section @sec:hsm
states what the providers of the #ac("ESDM") assume.

#es-item[Evidence] <sec:ext-evidence>

The suite `es_ext` tests the protocol, the provider library, the providers
and the reader of the #ac("ESDM") (`tests/es_ext`); three fuzzing harnesses
cover the checks of the protocol, the provider server and the reader (section
@sec:fuzzing). There is no assessment of a device in this document.

== Entropy Sources: Rates, Health Tests and Independence <sec:es-overview>

Table @tab:es-overview compares the entropy sources; the default rate is the
entropy the default build credits to 256 bits of data.

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (1.15fr, 1.2fr, 1.25fr, 1.25fr, 1.5fr),
    table.header([Entropy source], [Default rate], [Health tests on the raw
      data], [Evidence for the rate], [Shares its noise with]),
    [Interrupt, kernel module], [256], [Stuck test always; #ac("RCT"),
      #ac("APT") and start-up test with `fips=1` only], [#ac("SP") 800-90B
      assessment of chapter @sec:kernel-es-assessment, within the limits of
      section @sec:measurement-limits], [Scheduler and #ac("eBPF") timing
      sources (at most one credited); kernel #ac("RNG") (capped at 4 bits)],
    [Scheduler, kernel module], [0], [As above], [As above], [As above;
      kernel #ac("RNG") (set to 0 while credited)],
    [Interrupt and scheduler, #ac("eBPF")], [0], [All tests in the
      #ac("eBPF") programs, with the oversampling in effect or in
      #ac("FIPS") mode only], [Measurements of chapter
      @sec:ebpf-assessment on one system; to be measured on the target],
      [The other timing sources (at most one credited); kernel #ac("RNG")],
    [Jitter #acs("RNG")], [256], [Those of the library, enforced with the
      oversampling in effect, in #ac("FIPS") mode or in its NTG.1 mode],
      [Assessment of the Jitter #acs("RNG") library @jent, outside
      of this document], [Kernel Jitter #acs("RNG") (same #ac("CPU"), no rule)],
    [Kernel Jitter #acs("RNG")], [256; not built by default], [Those of the
      kernel], [As above], [Jitter #acs("RNG") (no rule)],
    [#ac("CPU")], [8], [None in the #ac("ESDM")], [Claim of the vendor, not
      verifiable; hence 8 instead of 256], [Kernel #ac("RNG"), which mixes
      the same instruction in (no rule)],
    [Kernel #ac("RNG")], [128; 4 with the interrupt entropy source of the kernel
      module present; 0 with oversampling or a credited scheduler entropy
      source], [None of
      #ac("SP") 800-90B], [None: no assessment], [Interrupt sources (cap),
      #ac("CPU") (no rule)],
    [#ac("HWRAND")], [0], [None in the #ac("ESDM")], [Assessment of the
      device, to be supplied by the integrator], [#ac("TPM") 2.0 when
      `/dev/hwrng` is backed by the #ac("TPM") (no rule)],
    [#ac("TPM") 2.0], [0], [None in the #ac("ESDM")], [Certification of the
      #ac("TPM"), to be supplied by the integrator], [#ac("HWRAND") (no
      rule)],
    [External entropy source], [Declared by the provider, or the configured
      cap], [Those of the provider], [Assessment of the provider],
      [Depends on the provider],
    [Auxiliary pool], [Credited by the writer (root)], [None],
      [Responsibility of the writer], [Depends on the writer],
  )
}
, caption: [Entropy sources, default entropy rates, health tests, evidence
  and shared noise sources]) <tab:es-overview>

#paragraph[Default entropy rates][The default rates follow no single rule
(column "Evidence for the rate" of table @tab:es-overview). The interrupt
entropy source carries its full rate on the basis of its assessment, the
Jitter #acs("RNG") on the basis of the assessment of the library. The
#ac("CPU") entropy source is reduced to 8 bits because its design cannot be
reviewed. The 128 bits of the kernel #ac("RNG") are a convention of the
default build without an assessment. The default build is thus a pragmatic
configuration for a general-purpose system: it reaches the fully seeded
level from the Jitter #acs("RNG") alone and does not depend on the rate of
the kernel #ac("RNG"). It is not an assessed configuration. A configuration
with a claim – #ac("SP") 800-90C, #ac("FIPS") 140-3, #ac("AIS") 20/31 – sets
every rate deliberately (chapter @sec:configurations); with the oversampling
in effect, the #ac("ESDM") sets the rate of the kernel #ac("RNG") to zero
itself.]

#paragraph[Independence of the entropy sources][The entropy of a seed is the
plain sum of the entropy the entropy sources credit (`esdm_entropy_rate_eb`,
equation @eq:h-t-buffer). The sum is not capped. A sum of entropy values is
valid only for independent sources: #ac("SP") 800-90C @sp80090c section 2.6
item 8 and section 3.1 items 2 and 3 permit the sum for independent entropy
sources, and section 2.6 item 1 regards entropy sources as independent when
their security boundaries do not overlap. The #ac("ESDM") enforces
independence where a dependency is known to it:]

- The four timing sources – interrupt and scheduler, kernel module and
  #ac("eBPF") – observe related events. The build refuses a configuration
  that credits more than one of them, and setting the rate of one of them at
  runtime sets the others to zero (`esdm_config_timing_es_rate_set`).

- The kernel #ac("RNG") draws on interrupt timing. Its rate is set to zero
  while the scheduler entropy source of the kernel module is credited, and
  capped at 4 bits when the #ac("ESDM") initializes the interrupt entropy
  source of the kernel module. A rate set at runtime afterwards is capped at 4 bits
  only while that entropy source or the #ac("eBPF") interrupt entropy source
  is credited. With the #ac("eBPF") interrupt entropy source, this cap is all
  that applies: the rate of the build is not changed.

#par(first-line-indent: 0pt)[It enforces nothing for the following pairs,
whose entropy it adds although they overlap:]

- The #ac("CPU") entropy source and the kernel #ac("RNG"), which mixes the
  same #ac("CPU") instruction into its pool (`arch_get_random_seed_long`,
  `arch_get_random_long` in `drivers/char/random.c` @linux-random): of the
  128 + 8 bits of the default build, up to 8 bits are counted twice.

- The Jitter #acs("RNG") in user space and the Jitter #acs("RNG") of the
  kernel, which measure the execution timing of the same #ac("CPU"). They
  are separate implementations with separate memory, yet no analysis shows
  their outputs to be independent: a build that enables both and credits
  both with 256 bits counts up to 256 bits twice.

- The #ac("HWRAND") and the #ac("TPM") 2.0 entropy source, when the kernel
  backs `/dev/hwrng` with the same #ac("TPM") (`tpm_add_hwrng` @linux-tpm).

- The #acs("eBPF")-based scheduler entropy source and the kernel #ac("RNG").

#par(first-line-indent: 0pt)[For these pairs, the integrator credits one
entropy source of the pair and sets the other to zero. The data of the latter
still enters the #ac("DRNG") as additional input. Independence of the remaining
combinations – e.g. the Jitter #acs("RNG") and the interrupt entropy source –
is an assumption of this design: they observe different physical effects
through different code, but share the #ac("CPU") and its clock. The
concatenation and joint conditioning of all data ensures that a dependent or
malicious entropy source cannot reduce the entropy of another one. It does
not make the sum of dependent credits valid.]

== System Events: Clones, Suspend, Resume and Shutdown <sec:vm-clone>

Four system events affect the value of the state of the #ac("ESDM").
A snapshot, a clone or a restore of a virtual machine duplicates the memory
of the #ac("ESDM") server, and with it the state of every #ac("DRNG")
instance and of the pools: two machines, or one machine twice, continue from
the same state and deliver the same random numbers until their states
diverge. A suspend stops the system for an unknown time, during which its
memory may have been read. A shutdown terminates the consumers that wait for
the #ac("ESDM"). Table @tab:system-events lists the reaction of the
#ac("ESDM") to each event and the source that reports it.

#figure({
  show: small-table
  table(columns: (0.9fr, 1.5fr, 1.6fr),
    table.header([Event], [Reported by], [Reaction of the #ac("ESDM")]),
    [#ac("VM") generation change: snapshot restored, clone started], [The
      kernel module `esdm_es`, from the #ac("VM") generation notification of
      the kernel (`CONFIG_VMGENID`)], [All credited entropy is dropped,
      every #ac("DRNG") instance is reset to not fully seeded and
      seeded anew (`esdm_reset`, `esdm_force_fully_seeded_all_drbgs`). The
      blocking interfaces resume service once the initial instance is fully
      seeded from entropy collected after the event, with the exception of
      a later credit (paragraph “Limits”)],
    [Suspend, hibernation], [The kernel module, from the power management
      notification; or `esdm-server-signal-helper --suspend`, which signals
      the server], [The suspend notification of the status shared memory
      segment wakes the waiters of the #ac("CUSE") daemons and of the
      auxiliary clients],
    [Resume], [The kernel module, from the power management notification; or
      `esdm-server-signal-helper --resume` over the privileged #ac("RPC")
      interface, in a build without it over the #ac("EGD") interface], [A
      reseed of every fully seeded #ac("DRNG") instance is forced
      (`esdm_drng_force_reseed`). The initial instance reseeds before its
      next output. Exception: a request that does not wait and finds the
      instance being seeded or no collector of the Jitter #acs("RNG") free
      is served first. The reseed worker is woken to reseed the node
      instances,
      which serve from their previous seed until that reseed is injected],
    [Shutdown, reboot, halt], [The kernel module, from the reboot
      notification], [As for a suspend],
  )
},
  caption: [System events, their source and the reaction of the #ac("ESDM")],
) <tab:system-events>

#paragraph[The kernel module as the source][The kernel module `esdm_es`
counts each event since it was loaded and provides the counts to the holder
of a descriptor of `/dev/esdm_es` (#ac("IOCTL") `ESDM_ES_EVENTS`,
`kernel/shared/esdm_es_ioctl.h`); `poll` reports the descriptor readable
while a count differs from the count the descriptor last read. The module
resets its own entropy sources for the event before it increments the count,
so that entropy read after a new count was collected after the event. This
part of the module does not depend on its entropy sources: when built with
neither of them (`BUILD_ES_IRQ=0 BUILD_ES_SCHED=0`), the module requires no
kernel patch, no #ac("DRBG") and no high-resolution timer, builds against an
unmodified kernel and only reports the events. A kernel without
`CONFIG_VMGENID` does not report the #ac("VM") generation; the first word
returned by the #ac("IOCTL") states this.]

#paragraph[The server][When the #ac("ESDM") starts its threads
(`esdm_init_monitor`), it opens the device – which requires `CAP_SYS_ADMIN`
and is therefore done before the privileges are dropped – and starts a thread
that waits in `poll` for the events (`esdm/esdm_es_events.c`). The thread
logs each event and carries out the reaction of table @tab:system-events.
Without the module or with a module that does not support the #ac("IOCTL"),
no thread is started: the systemd units of `esdm-server-signal-helper` then
remain the means of notifying the server of a suspend and a resume, and
nothing reports a #ac("VM") generation change. Both paths may be active
simultaneously; a reaction carried out twice is harmless.]

#paragraph[Limits][The reaction to a #ac("VM") generation change is not
instantaneous: between the resumption of the clone and the reaction lie the
notification of the kernel, the wakeup of the thread and the locks of the
#ac("DRNG") instances. A request that a #ac("DRNG") instance serves in this
window still draws on the duplicated state. The window is short – the thread
blocks in `poll` and does not sample – but it is not zero, and the
#ac("ESDM") cannot close it from user space. Random numbers delivered before
the snapshot was taken and still held by a consumer, such as the internal
state of a consumer's own generator, are duplicated as well and are beyond the
reach of the #ac("ESDM"). The reset withdraws the credit of the auxiliary
pool and wipes its blocks, but the input hash keeps its data (section
@sec:aux-pool). A later credit after the event (`esdm_pool_add_entropy`, e.g.
the #ac("IOCTL") `RNDADDTOENTCNT`) credits up to 512 bits to this data, which
both clones hold. A hypervisor that does not provide the #ac("VM")
generation device, or a system without the kernel module, leaves the clone
undetected. The #ac("DRNG") instances then diverge only with their next
reseed with entropy collected after the clone: at the latest after 600
seconds or $2^20$ generate operations, provided the entropy sources deliver.
The procedure that clones or restores the machine has to force a reseed
itself, with `esdm-server-signal-helper --resume`, the `RNDRESEEDCRNG`
#ac("IOCTL") or a restart of the server (chapter @sec:tools). Only the
restart ensures that no output after it rests on the duplicated state: a
forced reseed leaves the node instances serving from their previous seed
until the reseed worker has reseeded them. A resume resets the entropy
sources of the kernel module only: the server forces the reseed and keeps
the auxiliary pool, so that blocks that were in memory during the suspend
keep their credit.]

#paragraph[Fork][A fork has the same effect within one system as a clone has
between systems. A process that embeds `libesdm.so` and forks passes a copy
of every #ac("DRNG") state to its child, which would repeat the output of
the parent, and the child has none of the seeding threads. The #ac("ESDM")
therefore does not continue across a fork: a fork handler
(`pthread_atfork`, registered by `esdm_drng_mgr_initialize`) marks the
child, resets every #ac("DRNG") instance to not fully seeded and clears
the copied states of the built-in #ac("DRNG", pl: true). In the child, every
call for random data or for a seed fails with `-EOPNOTSUPP`, and `esdm_fini`
returns immediately. States held by another crypto backend, the auxiliary
pool and the buffers of the entropy sources remain in the memory of the
child – releasing them would call into code whose locks may have been held
at the time of the fork – but are never delivered. The child cannot
initialize the #ac("ESDM") again: an application that needs it in its
children initializes it after the fork or uses the #ac("RPC") client
library. A `clone` system call that
bypasses the fork handlers is not detected. The #ac("ESDM") server is not
affected, as it initializes the #ac("ESDM") after its own forks.]

#paragraph[Containers][A container shares the kernel of its host. The
kernel module and the #ac("eBPF") entropy sources exist once per kernel, and
the sockets of the server are visible only within its mount namespace. A
container that has the sockets bind-mounted uses the #ac("ESDM") of the host
with the rights of an unprivileged local user of table @tab:attackers;
running a server per container gives each container its own #ac("DRNG")
instances, which then compete for the entropy sources of the one kernel. The
#ac("ESDM") keeps no state per container.]

== DRNG Seeding Operation <sec:seeding>

A seeding collects the data of the entropy sources in the seed buffer $T_n$ and
the additional input $U_n$ (section @sec:dp-seed-buffer) and injects both into
one #ac("DRNG") instance; figure @fig:seeding shows its control flow. The
code is in `esdm/esdm_es_mgr.c` (collection) and `esdm/esdm_drng_mgr.c`
(triggers and injection).

#paragraph[Requirements of the standards][Table @tab:seeding-standards
relates the seeding and the reseeding to #ac("SP") 800-90A revision 1
@sp80090a, #ac("SP") 800-90C of September 2025 @sp80090c and #ac("AIS") 20/31
version 3.0 @ais2031, and shows where they differ. The table states what the
mechanism does and under which build options; whether a configuration
complies with a standard is stated in chapter @sec:configurations, which
also assigns the paths to the constructions RBG2(P), RBG2(NP), RBG3(RS) and
RBGC (section @sec:90c-constructions) and to the classes DRG.3, DRG.4 and
NTG.1 (appendix @sec:ais2031-requirements).]

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (0.7fr, 1fr, 1.1fr, 1.1fr, 1.5fr),
    table.header([Item], [#ac("SP", cap: true) 800-90A], [#ac("SP", cap: true)
      800-90C], [#ac("AIS", cap: true) 20/31], [#ac("ESDM", cap: true)]),
    [Entropy of the initial seed], [At least $s$ bits in the entropy input,
      and a nonce (sections 8.6.3 and 8.6.7)], [$3s \/ 2$ bits from the
      entropy sources in place of the nonce (section 2.6 item 11, section
      5.3 requirement 8, section 6.3 requirement 6)], [Min-entropy of at
      least 240 bits in the effective internal state (DRG.3.4, DRG.4.4); 240
      bits from each of two noise sources before the first output
      (NTG.1.4)], [256 bits; 384 bits with the oversampling in effect. With
      `es_jent_ntg1`, the rule is instead 240 bits of entropy from the
      Jitter #acs("RNG") in every build: a build with the oversampling then
      requests 384 bits, and the rule does not enforce them (section
      @sec:seed-levels)],
    [Entropy of a reseed], [At least $s$ bits (section 8.6.3)], [At least $s$
      bits (section 5.3 requirement 8); $s + 64$ bits for $s$ bits of an
      RBG3(RS) construction (section 6.5.2 requirement 1)], [As the initial
      seed (DRG.3.4, DRG.4.4)], [256 bits, or the time alone and no credit;
      320 bits on the prediction resistance path with the oversampling in
      effect, and no output of that path after a reseed below 256 bits
      (sections @sec:seeding-request and @sec:components)],
    [Output between two reseeds], [At most $2^48$ requests (section 10.1
      table 2, section 10.2.1 table 3)], [Less than $2^17$ bits before a
      generate operation starts (section 5.2.3, section 5.3 requirement 6)],
      [DRG.4.10: at most $2^17$ bits until the next reseed; DRG.3: no
      limit], [A reseed is due after $2^20$ operations or the reseed
      interval, 600 seconds by default, in every build; the limit of $2^17$ bits in a build with `sp80090c`,
      `fips140` or `ais2031_drg4` without `ais2031_drg3`, checked before a
      generate operation starts, which then completes with up to $2^19$
      bits; the default build
      has no limit in bits and stops after $2^30$ operations without a full
      reseed (section @sec:architecture)],
    [Length of one request], [At most $2^19$ bits (section 10.1 table 2,
      section 10.2.1 table 3)], [That of #ac("SP") 800-90A (section 5.2.3)],
      [At most $2^19$ bits (DRG.3.2, DRG.4.2)], [$2^15$ bits; $2^19$ bits in
      a build with the limit in bits],
    [Prediction resistance], [A reseed within the generate request (sections
      8.8 and 9.3.3)], [A reseed request followed by a generate request
      (section 2.4.2, section 5.2.2, note 2 of the note to readers)],
      [Enhanced forward secrecy (DRG.4.10)], [A reseed before every output
      block of the prediction resistance path, under one lock (section
      @sec:components)],
    [Data of an entropy source without credit], [Additional input (section
      8.7.2)], [Additional input or personalization string only (section 2.6
      item 2, section 5.3 requirement 3)], [Additional input must not weaken
      the #ac("DRNG") (DRG.3.8, DRG.4.8)], [Additional input $U_n$; the
      exception of the #ac("eBPF") entropy sources is stated in section
      @sec:dp-seed-buffer],
  )
}
, caption: [Seeding and reseeding in the standards and in the #ac("ESDM")])
<tab:seeding-standards>

#par(first-line-indent: 0pt)[The standards differ in three points that the
build options reflect. First, #ac("SP") 800-90C requires $3s \/ 2$ bits of
entropy for the instantiation where #ac("SP") 800-90A requires $s$ bits and a
nonce, and
#ac("AIS") 20/31 requires 240 bits. The default build seeds with 256 bits,
which meets the 240 bits of #ac("AIS") 20/31 and the entropy input of
#ac("SP") 800-90A. This document claims no nonce of #ac("SP") 800-90A
section 8.6.7 for it. The builds with the oversampling seed with 384 bits.
With `es_jent_ntg1`, the rule of the initial seeding is the 240 bits from
the Jitter #acs("RNG") in every build: a build with the oversampling
requests 384 bits, and the rule does not enforce them.
Second, #ac("SP") 800-90C and DRG.4 bound the output between two reseeds at
$2^17$ bits, #ac("SP") 800-90A at $2^48$ requests, and DRG.3 sets no bound.
The #ac("ESDM") checks its limit of $2^17$ bits before a generate operation
starts: an operation started below the limit completes with up to $2^19$
bits.
Third, a reseed that finds less than 256 bits is carried out with the time
alone and without credit in every build, so that no reseed is credited with
less than the security strength; the builds with the limit in bits then stop
the instance, whereas the default build continues up to $2^30$ operations.]

=== Triggers <sec:seeding-triggers>

Table @tab:seeding-triggers lists the events that start a seeding.

#figure(
  table(columns: (1fr, 2fr, auto),
    table.header([Trigger], [Condition], [Function]),
    [Reseed worker], [A fully seeded node #ac("DRNG") whose reseed is due or
      a #ac("DRNG") not yet fully seeded], [`esdm_drng_reseed_pass`],
    [Due reseed], [$2^20$ generate requests, `drng_reseed_threshold_bits`
      generated bits, the reseed interval (600 seconds by default; section
      @sec:architecture) since the last seeding or a forced reseed],
      [`esdm_drng_must_reseed`],
    [Request], [The initial #ac("DRNG"), or any #ac("DRNG") without a reseed
      worker, reseeds inline; a node #ac("DRNG") wakes the worker and keeps
      serving], [`esdm_drng_get_reseed`],
    [Prediction resistance], [Every output block], [`esdm_drng_seed_es`],
    [Forced reseed], [`RNDRESEEDCRNG`, `RpcRndReseedCRNG`, the #ac("EGD")
      command 0xe8], [`esdm_drng_force_reseed`],
    [Entropy arrives], [Data inserted into the auxiliary pool or reported by
      an entropy source while not all #ac("DRNG", pl: true) are fully seeded
      and the entropy sources hold at least the boot threshold, 256 bits by
      default],
      [`esdm_es_add_entropy`],
  ),
  caption: [Triggers of a seeding],
) <tab:seeding-triggers>

The reseed worker runs the seedings on separate threads, as many at a time
as there are Jitter #acs("RNG") collectors (`es_jent_instances`): collecting the
data takes most of the time of a seeding, so a seeding starts as soon as it is
due and a collector is free, not after the slowest seeding of a round.

=== Requested Entropy <sec:seeding-request>

A seeding requests the security strength of 256 bits from every entropy
source. With the #ac("SP") 800-90C oversampling, the initial seeding of a
#ac("DRNG") requests 128 bits more (#ac("SP") 800-90C @sp80090c section 2.6
item 11 and section 5.3 requirement 8: $3s \/ 2$ bits), and the reseed of the
prediction resistance #ac("DRNG") 64 bits more (#ac("SP") 800-90C section
6.5.2 requirement 1; table @tab:seeding-standards):

```c
static inline uint32_t esdm_get_seed_entropy_osr(bool do_full_init,
                                                 bool full_entropy)
{
	uint32_t requested_bits = esdm_security_strength();

	/* Apply oversampling during initialization according to SP800-90C */
	if (esdm_es_oversampling() && do_full_init)
		requested_bits += ESDM_SEED_BUFFER_INIT_ADD_BITS;  /* 128 */
	/* RBG3(RS), see SP800-90C sec. 6.5.2 requirement 1 */
	if (esdm_es_oversampling() && full_entropy)
		requested_bits += ESDM_OVERSAMPLE_ES_BITS;         /* 64 */
	return requested_bits;
}
```

#par(first-line-indent: 0pt)[A regular reseed thus requests 256 bits, the
reseed of the prediction resistance #ac("DRNG") 320 bits and the initial
seeding 384 bits (`esdm/esdm_es_aux.h`). Each slot of $T_n$ and $U_n$ holds 32
bytes, 48 bytes in a build with the oversampling compiled in.]

=== Collection <sec:seeding-collection>

`esdm_get_seed_buffers` always writes the current time (`CLOCK_MONOTONIC`)
into both buffers, credited with no entropy. It reads the entropy sources only
if one of the following conditions holds:

- The reseed is forced. Every seeding of an instance that is not fully
  seeded is forced (`esdm_drng_seed_es`).
- The initial #ac("DRNG") is not yet fully seeded.
- The entropy sources together report at least 256 bits.
- A Jitter #acs("RNG"), #ac("CPU"), #ac("HWRAND") or #ac("TPM") 2.0 entropy
  source failed its last read. These recover only by being read, the last
  two after a retry interval.

#par(first-line-indent: 0pt)[Otherwise the seeding
injects the time alone, so that a #ac("DRNG") is reseeded with entropy of at
least the security strength, as #ac("SP") 800-90A @sp80090a section 8.6.3 and
#ac("SP") 800-90C @sp80090c section 5.3 requirement 8 require, or with no
entropy at all:]

```c
if (!force && fully_seeded && (esdm_avail_entropy() < req_ent) &&
    !esdm_es_read_failed()) {
	for_each_esdm_es (i) {
		seedbuf->entropy_es[i].e_bits = 0;
		if (addtl)
			addtl->entropy_es[i].e_bits = 0;
	}
	goto wakeup;
}

esdm_es_fetch(seedbuf, addtl, requested_bits);
```

#par(first-line-indent: 0pt)[A collection that takes place while the entropy
sources report less than 256 bits, under one of the other three conditions,
injects the data it obtained. Such an injection does not count as a full
reseed (`esdm_drng_inject`); on the prediction resistance path no
output block follows an injection of less than 256 bits of entropy (section
@sec:components).]

#par(first-line-indent: 0pt)[`esdm_es_seed_slot` assigns each entropy source
its slot: an entropy source with a maximum entropy above zero writes into
$T_n$, every other one into $U_n$ – an entropy source configured with an
entropy rate of zero as well as one that currently fails or is not credited.
Each slot is wiped before its entropy source is read.]

#paragraph[Parallel fetch][With the meson option `es_parallel_fetch` (enabled
by default), `esdm_es_fetch` reads all entropy sources at the same time – the
credited ones, those of $U_n$ and the auxiliary pool – on one thread each and
joins them once:]

```c
/*
 * The slots are cleared here before the threads fetching into them
 * are started. One join for both buffers: the wait is for the slowest
 * source there is rather than for the slowest of each buffer.
 */
for_each_esdm_es (i) {
	struct entropy_es *eb_es = esdm_es_seed_slot(seedbuf, addtl, i);

	if (!eb_es)
		continue;

	args[n].es_idx = i;
	args[n].eb_es = eb_es;
	args[n].requested_bits = requested_bits;
	n++;
}
thread_fork_join(esdm_es_get_ent_thread, args, sizeof(args[0]), n);
```

#par(first-line-indent: 0pt)[A seeding thus lasts as long as its slowest entropy
source, not as long as all of them together. `thread_fork_join`
(`common/threading_support.c`) starts ordinary threads instead of taking them
from the thread pool of the #ac("ESDM"): the join then waits for exactly the
threads of this seeding, which cannot deadlock behind unrelated work in the
pool. The entropy sources are read sequentially on a system with one
#ac("CPU"), during the shutdown – where threads not visible to the
cancellation could outlive the buffers they write into – and for an entropy
source whose thread cannot be started.]

=== Slow and Failing Entropy Sources <sec:seeding-slow>

A seeding holds the seed lock of its #ac("DRNG"), and the initial seeding the
#ac("DRNG") lock as well. An entropy source that blocks would therefore
block the #ac("DRNG"). Some devices block a read indefinitely. `/dev/hwrng`
waits for a kernel mutex (`reading_mutex`) that is held across the read of
the driver, and the virtio-rng driver waits for its data without a timeout
@linux-hwrng. `/dev/tpmrm0` waits for any process using the #ac("TPM").
Table @tab:seeding-slow lists how each kind of entropy source is bounded.
The alternative of a non-blocking read does not bound the wait for the mutex
(comment of `esdm/esdm_es_hwrand.c`). The #ac("ESDM") therefore reads these
devices on a separate thread and waits for it only until a deadline, as
described below the table. The deadline of 2 seconds and the probe
interval of 10 seconds are the constants `ESDM_ES_HWRAND_READ_TIMEOUT_MS`,
`ESDM_ES_TPM2_READ_TIMEOUT_MS` and `ESDM_ES_HWRAND_PROBE_INTERVAL_SEC`,
`ESDM_ES_TPM2_PROBE_INTERVAL_SEC`. They bound the time that a seeding, and
with it a consumer waiting for a #ac("DRNG") that is being brought up, can
lose to one device (A-AVAIL, attacker AT-DEVICE of section
@sec:attacker-model). Their values, like the 2 seconds and 5 seconds of the
external entropy source, are not derived in the code.

// Floats: broken, the short table leaves one row alone at the foot of the
// page.
#figure(placement: auto,
  table(columns: (1fr, 1.6fr, 1.6fr),
    table.header([Entropy source], [Skipped by a seeding], [Recovery]),
    [#ac("HWRAND", cap: true), #ac("TPM") 2.0], [After a read failed or
      exceeded the deadline of 2 s; while another read runs and the source is
      credited with nothing; while a timed-out read is still blocked in the
      kernel], [The #ac("ES") monitor probes it at most every 10 s; without a
      monitor, a seeding does so once no read was attempted for 10 s],
    [External], [After a request failed or exceeded 2 s; for this seeding
      only, if the connection is not free within 2 s], [Reconnection by the
      #ac("ES") monitor, at most every 5 s],
    [Jitter #acs("RNG"), #ac("CPU")], [Never: a failed read credits no
      entropy, but the next seeding reads again], [The next successful read],
    [Interrupts, scheduler], [The kernel module delivers no data while its
      rings hold fewer timestamps than the request needs], [New events],
  ),
  caption: [Bounds of slow and failing entropy sources],
) <tab:seeding-slow>

`esdm/esdm_es_reader.c` reads #ac("HWRAND") and the #ac("TPM") on a separate
thread per read; the seeding waits for it only until the deadline and then
cancels it. A thread that the kernel holds in an uninterruptible wait
terminates once the device returns; until then every request immediately
receives `-EBUSY`, which is not counted as a failure. A failing entropy source
credits no entropy, so its data, if any, moves to $U_n$.

=== Concurrency <sec:seeding-concurrency>

- The seed lock of a #ac("DRNG") serializes its seedings, so that the entropy is
  collected once rather than by every path that finds the reseed due. Seedings
  of different #ac("DRNG", pl: true) run concurrently.

- A fully seeded #ac("DRNG") continues to serve requests while its seeding
  collects data, which takes milliseconds with a slow source, and is locked
  only to inject the seed. A #ac("DRNG") being brought up and the prediction
  resistance #ac("DRNG") remain locked throughout. One prediction resistance
  request is served at a time.

- The entropy sources lock themselves, so that two seedings never obtain the
  same data: the auxiliary pool with its lock, under which the bits of a
  block are taken and wiped, the interrupt and scheduler entropy sources
  with a mutex each, #ac("HWRAND") and the #ac("TPM") with one read at a
  time, the external entropy source with one request at a time, and the
  Jitter #acs("RNG") with `es_jent_instances` collectors, each with its own
  lock, of which a seeding takes a free one.

#par(first-line-indent: 0pt)[The model `EsdmReseed` checks the concurrent
execution of the output calls, the reseed worker and the #ac("ES") monitor
(section @sec:fv-reseed), the model `EsdmAuxPool` the writers and the
extracting seedings of the auxiliary pool (section @sec:fv-aux).]

=== Injection <sec:seeding-injection>

`esdm_drng_inject` passes both buffers to the seed callback of the
#ac("DRNG") (section @sec:crypto), $T_n$ as seed and $U_n$ as additional
input:

```c
if (esdm_test_drng_seed_fails() ||
    drng->drng_cb->drng_seed(drng->drng, inbuf, inbuflen, addtl,
			     addtllen) < 0) {
	esdm_logger(LOGGER_WARN, LOGGER_C_DRNG,
		    "seeding of %s DRNG failed\n", drng_type);
	atomic_store(&drng->force_reseed, true);
	return false;
}
```

#par(first-line-indent: 0pt)[A failed seed operation forces the next reseed
and ends the seeding: `esdm_drng_seed_es` counts nothing of the collection
and performs no further one, the #ac("DRNG") remains unchanged, and the next
seeding retries (section @sec:architecture).
`esdm_test_drng_seed_fails` allows a test to fail the seed operation in a
build with the meson option `testmode` and is false in every other build.
The seeding wipes both buffers with `memset_secure` once the #ac("DRNG") holds
them. It marks the #ac("DRNG") fully seeded when the collected entropy reaches
the requested amount (section @sec:seed-levels); otherwise the initial seeding
repeats the collection under the condition of section @sec:architecture.]

=== Loss of the Fully Seeded Level <sec:not-fully-seeded>

A #ac("DRNG") instance loses the fully seeded level at the two limits of
section @sec:architecture: $2^30$ generate operations, or the number of bits
of the meson option `drng_max_reseed_bits`, without a full
reseed (`esdm_unset_fully_seeded`). The #ac("ESDM") then generates no
random numbers with the instance until it has received sufficient entropy for a
full reseed; another #ac("DRNG") instance serves the requests
meanwhile. While the reseed worker is active, a node #ac("DRNG")
instance at the limit of `drng_max_reseed_bits` keeps the level and serves
no request until the worker has reseeded it (state "budget spent" of section
@sec:sm-drng). The initial #ac("DRNG") instance already stops serving
requests at the threshold of `drng_reseed_threshold_bits`, which leaves the
remaining output for its reseed.

If the instance that loses the level is the initial #ac("DRNG") instance
(section @sec:seed-levels), the #ac("ESDM") marks itself as not operational.
This blocks all blocking interfaces, as during boot while the #ac("ESDM") is
not yet fully seeded. The #ac("ESDM") attempts to recover once it has
received sufficient entropy.

== State Machines <sec:state-machines>

A few finite state machines determine much of the behavior of the
#ac("ESDM"): whether a call delivers data, waits or fails follows from their
states. This section describes each of them with its state variables, its
transitions and the operations each state permits. The states are those of
the code;
where the code keeps a state as flags and counters, the state is the
predicate over them that the code tests. The concurrent execution of these
machines is model checked (section @sec:design-fv); the graphs here show
one instance at a time.

=== The ESDM as a Whole <sec:sm-esdm>

The state of the library is held in `esdm_avail` (`esdm/esdm_drng_mgr.c`)
and in the flags `esdm_operational`, `esdm_fully_seeded` and
`all_online_nodes_seeded` of `esdm_state` (`esdm/esdm_es_mgr.c`). Figure
@fig:sm-esdm shows the states.

#figure(
  image("../figures/fsm-esdm.svg", width: 86%), placement: auto,
  caption: [States of the #ac("ESDM") as a whole],
) <fig:sm-esdm>

- Loaded to available: `esdm_init` allocates the initial and the prediction
  resistance #ac("DRNG") instance and runs the crypto self test. A failure of
  either returns to the loaded state, and `esdm_init` fails.

- Available to operational: the initial #ac("DRNG") instance reaches the
  fully seeded level (`esdm_init_ops`): within `esdm_init`, which seeds it
  synchronously, if the entropy sources deliver the seed at that time, and
  otherwise by a later seeding. The waiters of the blocking calls are woken, and
  the status segment reports the operational state. A blocking call that
  finds the #ac("ESDM") not operational seeds before it waits. The reseed
  worker brings the instances up while the call waits; in a process without
  one – `libesdm` used without `esdm_init_monitor` – the waiting call
  repeats the seeding itself at the interval of the #ac("ES") monitor of
  $2^29$ ns, one waiting call at a time (`esdm_drng_wait_retry`), and
  returns once the entropy sources deliver. `esdm_get_seed` waits for all
  #ac("DRNG") instances in the same way.

- Operational to available: the initial #ac("DRNG") instance loses the fully
  seeded level – it exceeded the limit of generate operations without a full
  reseed, or `esdm_reset` ran after a change of the #ac("VM") generation
  (section @sec:vm-clone). A node #ac("DRNG") instance that loses its seed
  only leaves the state with all nodes seeded.

- Finalized is an absorbing state. After `esdm_fini`, `esdm_init` and
  `esdm_reinit` return `-ESHUTDOWN`. Every output call, including
  `esdm_get_seed`, returns `-EOPNOTSUPP` (`esdm_drng_mgr_check_finalized`)
  without collecting from the entropy sources, which are shut down.
  `esdm_fini` also terminates the calls that are waiting when it runs: a
  call that waits for the operational state and `esdm_get_seed`, which
  waits for the seed level of all #ac("DRNG") instances. The wait
  polls its condition every 100 ms, and the call returns `-EOPNOTSUPP` or
  the data it had generated before. The server stops its #ac("RPC") handlers
  and the #ac("EGD") worker before it calls `esdm_fini`, so that no request
  of a client reaches the finalized library.

- The forked child is an absorbing state as well: a fork handler marks the
  child, in which every output call fails (section @sec:vm-clone).

#par(first-line-indent: 0pt)[Table @tab:sm-calls gives the result of the
output calls in each state. A failed self test (section @sec:sm-selftest)
overrides the state: every call then returns `-EOPNOTSUPP`.]

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (1.35fr, 0.9fr, 1.2fr, 1.35fr, 0.9fr),
    table.header([Call], [Loaded], [Available, not\ operational],
      [Operational], [Finalized, forked child]),
    [`esdm_get_random_bytes`], [`-EOPNOTSUPP`], [`-EOPNOTSUPP`], [Data;
      `-EAGAIN` if the #ac("DRNG") instances await their reseed],
      [`-EOPNOTSUPP`],
    [`esdm_get_random_bytes_full`], [Waits], [Seeds, then waits until
      operational; seeds again while it waits if no reseed worker runs],
      [Data], [`-EOPNOTSUPP`],
    [`esdm_get_random_bytes_full_noblock`], [`-EAGAIN`], [`-EAGAIN`], [Data
      or `-EAGAIN`], [`-EOPNOTSUPP`],
    [`esdm_get_random_bytes_pr`], [Waits], [As
      `esdm_get_random_bytes_full`], [As
      many bytes as fresh entropy allows, possibly none; `-EAGAIN` while
      another request holds the instance], [`-EOPNOTSUPP`],
    [`esdm_get_random_bytes_pr_noblock`], [`-EAGAIN`], [`-EAGAIN`], [Data or
      `-EAGAIN`], [`-EOPNOTSUPP`],
    [`esdm_get_seed`], [`-EOPNOTSUPP`: the self tests have not passed],
      [Waits until all #ac("DRNG")
      instances are seeded; `-EAGAIN` without waiting], [Seed data once all
      #ac("DRNG") instances are seeded; `-EAGAIN` during another seed request
      and, unless the call waits, when an instance lost its seed level],
      [`-EOPNOTSUPP`],
  )
}
, caption: [Result of the output calls in the states of the #ac("ESDM")])
<tab:sm-calls>

=== A DRNG Instance <sec:sm-drng>

Every #ac("DRNG") instance – the initial one, one per node, the prediction
resistance one – is a `struct esdm_drng` (`esdm/esdm_drng_mgr.h`) with the
flags `fully_seeded`, `initiated` and `force_reseed`, a counter of the
generate operations remaining until the next reseed, the generate operations and
bits since the last full seed, and the time of the last seeding. Figure
@fig:sm-drng shows the states of an instance other than the prediction
resistance one; "reseed due" and "budget spent" are predicates over the
counters, not stored states. They correspond to two limits: at the first,
the reseed threshold, a reseed is requested and the instance still serves;
at the second, the maximum of bits without a full reseed, the instance stops
serving until that reseed is completed.

#figure(
  image("../figures/fsm-drng.svg", width: 88%), placement: auto,
  caption: [States of a #ac("DRNG") instance],
) <fig:sm-drng>

- Seeding: every injection resets the counter of generate operations and the
  time. Only an injection that reaches the fully seeded level sets
  `fully_seeded` and clears the counts since the last full seed. An instance
  that is not fully seeded is seeded by the forced seeding of section
  @sec:architecture, which repeats collections until the level is reached,
  a further collection cannot bring the instance closer to it or a seed
  operation fails.

- Reseed due: the counter of $2^20$ generate operations expired, the reseed
  interval elapsed, the bit threshold was reached or a reseed was forced
  (`esdm_drng_force_reseed`, a failed seed operation of the #ac("DRNG")). A
  node #ac("DRNG") instance is then reseeded by the reseed worker, the
  initial one by the next request or by the worker. The instance serves
  requests meanwhile.

- Reseed with the time only: when the entropy sources hold less than the
  seed requires, the injection carries the current time alone. It clears the
  counter and the time, but neither sets nor clears `fully_seeded`, and it
  does not clear the bits since the last full seed. An instance in this
  situation remains in the state "reseed due" with respect to the bit
  threshold.

- Loss of the seed: after $2^30$ generate operations or the maximum of bits
  without a full reseed, the instance returns to not fully seeded
  (`esdm_unset_fully_seeded`). The count of generate operations advances at
  each injection that is not a full one, by the number of operations since
  the preceding injection.

- Budget spent: the due reseed has not been carried out, and the output
  since the last full seed reached the maximum of bits without a full reseed.
  A node #ac("DRNG") instance then keeps its flag while the reseed worker
  runs, but serves no request until the worker reseeds it; the initial
  instance serves the requests meanwhile. Without a running worker, the
  instance loses its seed instead.

#par(first-line-indent: 0pt)[The prediction resistance instance has three
states of its own: not initiated, fresh and spent. Every block of a request
seeds it under its lock; if the collection does not initiate it or if the
seeding injected less than 256 bits of entropy, the request ends with the
blocks generated so far, possibly none.
A block
delivers at most as many bits as the seeding injected, less the
oversampling, and the generate operation sets the instance to spent again.
The instance has no reseed worker, no reseed threshold and no limit of
generate operations: its output never rests on an older seed.]

=== The Self Test Verdict <sec:sm-selftest>

The verdict of the crypto self tests is held in one variable,
`esdm_selftest_result` (`esdm/esdm_selftest.c`), with three values (figure
@fig:sm-selftest). Every pass of the self tests – at initialization, every
600 seconds where the periodic worker runs (section @sec:self-tests), on
demand over the privileged #ac("RPC") interface – records its
outcome: a pass moves the verdict from undone to passed and otherwise changes
nothing; a failure sets it to failed from any value. The failed verdict is
final for the lifetime of the process. Output requires the verdict passed,
so that the undone state gates the output as the failed state does; seeding
is refused only once the verdict is failed. A failure does not change the
operational state of section @sec:sm-esdm: the #ac("ESDM") remains
operational and refuses output.
The model `EsdmSelftest` checks this gate (section @sec:fv-selftest), and a
test of the suite `security` checks that a failed self test stops all output
(section @sec:security-tests).

#figure(
  image("../figures/fsm-selftest.svg", width: 88%),
  caption: [States of the self test verdict],
) <fig:sm-selftest>

=== Delivery of an Entropy Source <sec:sm-es>

An entropy source that reads a device or a provider can fail and recover.
Figure @fig:sm-es shows the two machines the #ac("ESDM") maintains for this
purpose: one for the #ac("HWRAND") and the #ac("TPM") 2.0 entropy source,
and one for the external entropy source. A source in a state without credit
reports no entropy, and the data it still delivers enters the #ac("DRNG") as
additional input.

#figure(
  image("../figures/fsm-es-delivery.svg", width: 92%), placement: auto,
  caption: [Delivery states of the device and the external entropy
    sources],
) <fig:sm-es>

- #ac("HWRAND"), #ac("TPM") 2.0: a read that fails or exceeds its deadline
  marks the source failed. A failed source is not read for seeding; the
  monitor probes it and returns it to the delivering state when a probe
  succeeds (deadline and probe interval: table @tab:seeding-slow). Where no
  monitor runs – a process using the library without `esdm_init_monitor` –
  a seeding performs the probe once no read was attempted for the probe
  interval. A read still in progress when its deadline passes is abandoned,
  and further requests find the reader busy until it ends.

- External entropy source: a connection is credited only after the provider
  passed its self test. An error of a read withholds the credit until the
  provider delivers again; a timeout or a violation of the protocol drops
  the connection, which is re-established after the reconnection interval. A
  status query that is not answered in time is not repeated for a minute;
  requests for entropy resume with the next connection (times: paragraph
  "Failures" of section @sec:ext-options).

- #ac("CPU") and Jitter #acs("RNG"): a failed read withholds the credit
  until the next successful read. These sources are read on every seeding,
  so they recover immediately; a failed collector of the Jitter #acs("RNG")
  withholds the credit of the whole entropy source.

- Each entropy source also keeps the outcome of its own self test: a source
  whose self test failed is credited with no entropy until a later self
  test passes.

=== Health Tests of the Kernel Module <sec:sm-health>

In #ac("FIPS") mode, each entropy source of the kernel module has a start-up
test: a counter of #ac("APT") windows that still have to pass
(`sp80090b_startup_blocks` in `kernel/esdm_es/esdm_health.c`). Figure
@fig:sm-health shows its states. Two windows of 512 timestamps constitute
the start-up test. A failure of the #ac("RCT") or the #ac("APT") sets the
counter to three: the window in which the failure occurred, which does not
count, and a new start-up test. The rings are reset at the first failure of
a window and again when that window completes, so that no data collected
around a failure is delivered. While a change of the counter and its reset
are in progress, the start-up test counts as not passed (section
@sec:fv-kernel-es).

#figure(
  image("../figures/fsm-health.svg", width: 78%), placement: auto,
  caption: [States of the start-up test of an entropy source of the kernel
    module],
) <fig:sm-health>

The entropy source collects timestamps in every state, but delivers entropy
in the passed state only: the reader checks the state before it collects
and again after the last block (section @sec:dp-irq). A failure that reaches
the cut-off of a permanent failure leads to the permanent failure state from
any state, directly where both cut-off values of the #ac("APT") coincide
(section @sec:90b-44): the entropy source drops its timestamps and delivers
no entropy until the kernel module is loaded again (section @sec:90b-43-2).
The kernel additionally panics if the module was loaded with
`esdm_panic_on_permanent_health_failure`. Outside of #ac("FIPS") mode the
machine does not run, and the start-up test counts as passed.

The timestamps first pass a second machine: the #ac("GCD") of the timer is
unknown until 100 timestamps are collected, and until then the timestamps are
used undivided; it is then known, or found too coarse (1,000 or more), in
which case the entropy sources credit no entropy. A reset of an entropy
source returns the #ac("GCD") to unknown. Once a timer was found too coarse,
the kernel module credits no entropy until it is loaded again.

=== Further State Machines <sec:sm-other>

Three further machines are described where they belong: the start-up of
`esdm-server` up to the privilege drop in figure @fig:server-startup, its
supervisor in section @sec:fv-supervisor, and the operational flag and the
connections of the kernel module `esdm_cdev` in sections @sec:fv-kernel-cdev
and @sec:fv-kernel-cdev-conn. An #ac("RPC") connection of the server has no
state beyond open and closed: a request is read, carried out and answered
within one event, and a connection idle for the idle timeout is closed, after
the requests written to it until then are answered.

== Model Checking of the Concurrent Design <sec:design-fv>

The #ac("ESDM") is concurrent throughout: several threads request output
while a worker reseeds, clients connect and disconnect at any time, and
signals and system events arrive in between. Whether a call delivers data,
waits or fails follows from the state machines of section
@sec:state-machines, and their correctness is a property of every
interleaving of the threads that run them. A test exercises only some of
these interleavings. The design therefore includes models of its concurrent
parts, which a model checker explores for all interleavings within bounds;
for a property that does not hold, it returns the trace that violates it.

#paragraph[Scope of the models][The models cover the parts whose behavior is
the logic of threads, locks, flags and state machines: the seeding, the
reseeding and the output of the #ac("DRNG") manager, the gate of the self
tests on the output (section @sec:output-gate), the auxiliary pool, the
status in shared memory, the #ac("CUSE") frontends, the #ac("EGD") server,
the supervisor of the server process, the #ac("RPC") server and client, and
the kernel modules `esdm_es` and `esdm_cdev`. The cryptographic primitives,
the entropy sources themselves, the parsers and the memory safety are not
subject to model checking; they are covered by the methods of chapter
@sec:testing.]

#paragraph[Method][The models are written in PlusCal @pluscal and TLA+
@tla, a language for specifying concurrent systems, and checked with its
model checker TLC. Every participating thread of the code is a process of a
model, and one step of a process is one access to an atomic variable, one
critical section under a lock or one system call. Whatever the code does not
control – an entropy source that credits any amount or none, a failing call,
a client, a signal, the passing of time – is a nondeterministic choice. The
properties are invariants, such as that an #ac("ESDM") that is not fully
seeded outputs nothing, and liveness properties, such as that every call
for random bytes returns. The models are part of the source tree
(`tests/tla`); the flake check, which #ac("CI") runs, checks them except
for the configurations marked as slow, which are run manually.]

#paragraph[Role in the design][The sections of this chapter name the model
that checks a mechanism where they describe it. A defect of
version 1.2.3 that a model revealed is fixed in the code, and the model then
checks the fixed code. Table @tab:fv-findings lists the findings and
their state.]

#paragraph[Status and limits][The model checking is a preview and work in
progress. The models and their report are not fully reviewed and are
subject to change in future versions, and no claim of conformance rests on
them. The models are written by an #ac("LLM") from the code and checked
against it manually, and no refinement proof connects the two. The model
checker covers finite instances with a bounded number of threads, instances
and clients. Data are abstracted to counts and time to events. The results
hold under the assumptions stated with the models. The models are of use
nevertheless: they found defects in code that had passed the test suite,
and they give an #ac("LLM") that works on the code a precise description of
the concurrent parts to reason with.]

#par(first-line-indent: 0pt)[The models, their assumptions, their
properties, the results and the findings are the subject of the formal
verification report: scope (section @sec:fv-scope), approach (section
@sec:fv-approach), assumptions (section @sec:fv-assumptions), the models
(section @sec:fv-models), their validation against the code (section
@sec:fv-validation), limitations (section @sec:fv-limitations) and findings
(section @sec:fv-findings).]

== Cryptographic Primitives Used by the ESDM <sec:crypto>

=== Crypto Backends <sec:backends>

The #ac("ESDM") obtains its cryptographic primitives – the #ac("DRNG"), the
conditioning hash and the SHAKE256 of the XDRBG-256 – from the crypto
backend selected with the meson option `crypto_backend` as listed in table
@tab:backends. The glue code is in `esdm/esdm_*.c` and
`esdm/esdm_botan.cpp`, the built-in primitives in `crypto`.

#figure(
  {
    show: small-table
    show table.cell: set align(left + top)
    table(
      columns: (auto, 1fr, auto, auto),
      table.header(
        [Backend], [#ac("DRNG", cap: true)], [Hash], [SHAKE256],
        table.hline(stroke: 0.8pt),
      ),
      [builtin (default)],
      [#ac("SP", cap: true) 800-90A Hash #ac("DRBG") with SHA-512
      (`drng_hash_drbg`, default) or
        ChaCha20 #ac("DRNG") (`drng_chacha20`)],
      [SHA-512 (`hash_sha512`) or \ SHA3-512 (`hash_sha3_512`)],
      [builtin],
      [OpenSSL 3.0 \ or later],
      [#ac("SP", cap: true) 800-90A Hash #ac("DRBG") with SHA-512 (default),
      #acs("CTR") #ac("DRBG") with AES-256 or
        #ac("HMAC") #ac("DRBG") with SHA-512 (`openssl_drng_type`)],
      [SHA3-512], [OpenSSL],
      [Botan 3.2 \ or later],
      [#ac("SP", cap: true) 800-90A #ac("HMAC") #ac("DRBG") with SHA-512
      (default) or ChaCha20 #ac("RNG"), with fast
        key erasure with Botan 3.14 or later (`botan_drng_type`)],
      [SHA3-512], [Botan],
      [GnuTLS 3.6.7 \ or later],
      [#ac("SP", cap: true) 800-90A #acs("CTR") #ac("DRBG") with AES-256 and the
      Block_Cipher_df derivation
        function added by the #ac("ESDM")],
      [SHA-512], [nettle 3.6 \ or later],
      [leancrypto @leancrypto 1.6 \ or later],
      [XDRBG-256 with SHAKE256],
      [SHA3-512], [leancrypto],
    )
  },
  caption: [#ac("ESDM", cap: true) crypto backends],
) <tab:backends>

The library-based backends can use the assembler and hardware-accelerated
implementations of their libraries. This document states no measurement of
their effect per backend.

#paragraph[Callback interface][The #ac("ESDM") accesses every primitive
through a table of callbacks (`esdm/esdm_crypto.h`), never through a direct
library call. The seed management – entropy accounting, thresholds,
locking – is therefore the same code for every backend, and a backend can be
replaced, e.g. by a library validated for #ac("FIPS") 140-3, without changing
it (sections @sec:flexible-design and @sec:adding-backend). A #ac("DRNG") is
defined by:]

```c
struct esdm_drng_cb {
	const char *(*drng_name)(void);
	int (*drng_selftest)(void);
	int (*drng_alloc)(void **drng, uint32_t sec_strength);
	void (*drng_dealloc)(void *drng);
	int (*drng_seed)(void *drng, const uint8_t *inbuf, size_t inbuflen,
			 const uint8_t *addtl, size_t addtllen);
	ssize_t (*drng_generate)(void *drng, uint8_t *outbuf, size_t outbuflen);
};
```

#par(first-line-indent: 0pt)[`struct esdm_hash_cb` defines in the same way
the hash used for the compression of the #ac("CPU") entropy source and for
the input hash of the auxiliary pool
(`hash_init()`, `hash_update()`, `hash_final()`, `hash_desc_zero()` and the
allocation); the auxiliary pool requires a digest of at least 64 bytes and
fails its initialization with a shorter one (section @sec:aux-pool).
`struct esdm_xof_cb` defines the SHAKE256 of the XDRBG-256
(`esdm/crypto/esdm_xof.h`).
The builtin backend fills the table with its Hash #ac("DRBG")
(`esdm/esdm_builtin_hash_drbg.c`), and the build selects one table at compile
time (`esdm/esdm_drng_mgr.c`), so that no backend can be switched at runtime:]

```c
const struct esdm_drng_cb esdm_builtin_hash_drbg_cb = {
	.drng_name = esdm_hash_drbg_name,
	.drng_selftest = esdm_hash_drbg_selftest,
	.drng_alloc = esdm_hash_drbg_alloc,
	.drng_dealloc = esdm_hash_drbg_dealloc,
	.drng_seed = esdm_hash_drbg_seed,
	.drng_generate = esdm_hash_drbg_generate,
};

const struct esdm_drng_cb *esdm_default_drng_cb =
#if defined(ESDM_DRNG_HASH_DRBG)
	&esdm_builtin_hash_drbg_cb;
#elif defined(ESDM_BOTAN)
	&esdm_botan_drbg_cb;
/* ... ChaCha20, GnuTLS, leancrypto, OpenSSL */
#endif
```

#par(first-line-indent: 0pt)[`drng_seed()` receives $T_n$ and $U_n$ of a
seeding (section @sec:seeding-injection). The self test of a #ac("DRNG")
compares its output for a known seed with the known answer and, as a negative
test, requires the output for a seed differing in its first byte to differ
(`esdm_hash_drbg_selftest`); section @sec:self-tests states when the self tests
run.]

=== DRBG <sec:drbg>

The default #ac("DRBG") of the #ac("ESDM") is the built-in #ac("SP") 800-90A
Hash #ac("DRBG") with SHA-512 (`crypto/hash_drbg.c`); the crypto backends of
section @sec:backends provide other #ac("DRBG") types. The #ac("ESDM")
always instantiates all #ac("DRNG", pl: true) with the same #ac("DRNG")
type.

The #ac("ESDM") mixes the seed and reseed data obtained from the entropy
sources and the #acs("ESDM")-external sources (section @sec:seeding) into the
#ac("DRBG") with the instantiate and reseed functions of #ac("SP") 800-90A.
The data of the entropy sources configured with an entropy rate of zero is
its additional input. The #ac("DRBG") generates output with the “generate”
function of #ac("SP") 800-90A, for the two kinds of interfaces below.

#paragraph[`/dev/urandom` and `esdm_get_random_bytes`][Users of
the `/dev/urandom` interface or the `esdm_get_random_bytes` #ac("API") receive
data that the #ac("DRNG") “generate” function generates on demand.]

The #ac("ESDM") segments data requests on either interface into blocks of at
most 4096 bytes or $2^16$ bytes in a build limiting the output without a full
reseed. It invokes the #ac("DRNG") “generate” function individually for each
block. The maximum output per #ac("DRBG") “generate” request is $2^19$
bits or $2^16$ bytes: #ac("SP") 800-90A @sp80090a section 10.1 table 2 for
the Hash and the #ac("HMAC") #ac("DRBG") and section 10.2.1 table 3 for the
#ac("CTR") #ac("DRBG") with AES. The #ac("ESDM") does not exceed it.

The #ac("ESDM") also counts the #ac("DRNG") “generate” requests since the
last reseed. The same tables of #ac("SP") 800-90A allow $2^48$ requests
between reseeds. The #ac("ESDM") uses the lower maximum of $2^20$ requests
(`ESDM_DRNG_RESEED_THRESH`), which bounds the output that an attacker who
learned the state can predict. At that threshold, the #ac("ESDM") reseeds
the #ac("DRBG") (section @sec:seeding) before the next #ac("DRNG")
“generate” operation. A node #ac("DRNG") instance (section @sec:numa) is
instead reseeded by the reseed worker while it continues to generate.

The reseed threshold and the cap on the random numbers generated with one
#ac("DRNG") “generate” operation keep the #ac("DRBG") within these two limits
of #ac("SP") 800-90A section 10 and thereby within the limits on the seedlife
that section 8.6.8 requires an implementation to enforce. The entropy of the
seed and of the reseed is covered in table @tab:seeding-standards. The
requirements of #ac("SP") 800-90A on the #ac("DRBG") mechanism itself are
those of its implementation in the crypto backend; this section makes no
claim for them (section @sec:sp80090c).

#paragraph[`/dev/random` and `esdm_get_random_bytes_full`][These
interfaces provide data only once the #ac("ESDM") is fully seeded (section
@sec:seed-levels) and fully initialized, including the completion of the
#ac("SP") 800-90B start-up health test (section @sec:health-tests) if it
gathers entropy from internal entropy sources that run it.]

=== ChaCha20 DRNG <sec:chacha20>

In place of the #ac("SP") 800-90A #ac("DRBG"), the #ac("ESDM") can use a
standalone C implementation of ChaCha20 as #ac("DRNG") (meson option
`drng_chacha20` of the builtin crypto backend). Its components, described
below, operate on a state defined by @rfc7539, section 2.3. Figure
@fig:chacha20 shows the initialization of the #ac("DRNG"), its seeding with
the state update operation and one generate operation for more than 512 bits
of data.

#figure(
  image("../figures/chacha20-drng.svg", width: 90%), placement: auto,
  caption: [ChaCha20 #ac("DRNG") operation],
) <fig:chacha20>

#paragraph[State Update Function][The function
`esdm_cc20_drng_update` in `crypto/chacha20_drng.c` updates the state of the
ChaCha20 #ac("DRNG") in one of two ways:]

- It XORs the key part of the ChaCha20 state with the key-sized part of the
  last output block of the generate operation that was not delivered.
- If less than a key-sized part of it is left or no output block was
  generated, it generates one output block of ChaCha20 and XORs its first
  key-sized part with the key part of the ChaCha20 state.

#par(first-line-indent: 0pt)[In addition, the function increments the nonce
part of the state by one to meet the uniqueness requirement of @rfc7539
chapter 4.]

#paragraph[Seeding Operation][The seeding operation processes a seed of
arbitrary length. It segments the seed into chunks of the ChaCha20 key size
and processes them sequentially in these steps:]

+ #acs("XOR") the key-sized seed chunk into the ChaCha20 key location
  of the state.
+ Invoke the state update function with a fresh output block.
+ Repeat the previous steps for all unprocessed key-sized seed chunks.

#par(first-line-indent: 0pt)[If the last seed chunk is smaller than the
ChaCha20 key size, only the available bytes of the seed are XORed into the key
location. This is logically equivalent to padding the right side of the seed
with zeroes until that block is equal in size to the ChaCha20 key. The
seeding operation processes the additional input in the same way after the
seed.]

The invocation of the state update function after each chunk makes the key
into which the next chunk is XORed depend on all preceding chunks. This
document gives no analysis of the dependencies that remain between the seed
chunks.

#paragraph[Generate Operation][The random numbers from the ChaCha20 #ac("DRNG")
are the data stream produced by ChaCha20, i.e. without the final #ac("XOR") of
the data stream with plaintext. The #ac("DRNG") generate function invokes
ChaCha20 as often as needed for the requested number of random bytes.]

After the generate operation concludes, the #ac("DRNG") invokes the state
update function to provide backtracking resistance for the ChaCha20 state
that was used to generate the random numbers.

=== XDRBG-256 <sec:xdrbg>

The #ac("XDRBG") is a #ac("DRBG") built from an extendable-output function
@xdrbg. The output function of the auxiliary pool and the conditioning pools
of the #ac("eBPF") entropy sources are each an XDRBG-256 – the #ac("XDRBG")
over SHAKE256 with a state of 512 bits and a security strength of 256 bits –
with the instantiate, reseed and generate steps specified in section
@sec:dp-aux. `esdm/crypto/esdm_xdrbg.c` implements it
with the SHAKE256 of the crypto backend (`struct esdm_xof_cb`). The kernel
module `esdm_es` compiles the same implementation over the SHAKE256 of the
kernel, where the kernel provides it (`CONFIG_CRYPTO_LIB_SHA3`), to
condition the timestamps of its entropy sources. The additional input
$alpha$ of at most 84 bytes separates the different pools; the bound follows
from the encoding of its length together with the step number in one byte
(`ESDM_XDRBG_MAX_ALPHA`). One generate step produces at most 344 bytes, the
amount that three blocks of SHAKE256 hold besides the new state
(`ESDM_XDRBG_MAX_CHUNK`); a longer output takes several steps, each starting
from the state left by the previous one.

The #ac("XDRBG") is not in the list of vetted conditioning components of
#ac("SP") 800-90B @sp80090b section 3.1.5.1.1. The #ac("ESDM") treats it
like a vetted component on the grounds stated in section @sec:90b-3151, the
authoritative place for this statement and its consequence for an
evaluation: the acceptance of the XDRBG-256 as conditioning component of the
Jitter #acs("RNG") from its version 3.7.0 on by #ac("NIST") and the
#ac("BSI"). #ac("FIPS", cap: true) 140-3 #ac("IG") D.K resolution 7 note 2
@fips1403ig announces that the #ac("XDRBG") is to be added to that list.

== ESDM External Interfaces <sec:interfaces>

The #ac("ESDM") provides the interfaces listed below. This section
describes their design and its reasons. Chapter @sec:interface-spec specifies
each of them in full: the calls and commands, the wire formats, the
parameters, the errors and the limits. Table @tab:interfaces gives for each
interface the path that serves it, whether it waits and what it serves
while the #ac("ESDM") server cannot be reached; section
@sec:interface-classes states which class of the standards the output of a
path meets.

/ #ac("ESDM", cap: true) library #ac("API"): `esdm.h` documents it (section
  @sec:if-lib).

/ #ac("ESDM", cap: true) server #ac("RPC") #ac("API"): `esdm_rpc_client.h`
  documents it (section @sec:rpc).

/ #ac("EGD", cap: true) interface: See section @sec:egd.

/ `/dev/random` and `/dev/urandom` device files: The #ac("CUSE") daemons,
  character devices in user space @libfuse-cuse, serve both files with the
  semantics of the devices of the kernel, `random(4)` @man-pages-linux.

  One addition is made: a file opened with the flag `O_SYNC` is served from
  the prediction resistance path, with the #ac("ESDM") #ac("API") call
  `esdm_get_random_bytes_pr`, on both devices. All considerations
  for this call therefore apply to them. The addition allows a caller of the
  device files to request that the #ac("DRNG") be reseeded with fresh entropy
  immediately before the output is generated. This
  is the condition of prediction resistance in #ac("SP") 800-90C
  @sp80090c, section 2.4.2; table @tab:path-classes gives the classes of
  that path. As `read()` has no argument for the request, a flag of `open()`
  carries it. `O_DSYNC` alone does not select the path.

  On an error of a
  request, the #ac("CUSE") daemons serve it from the device file of the
  kernel (fallback, section @sec:attacker-model). The privileged
  #ac("IOCTL", pl: true) require the capability `CAP_SYS_ADMIN` of the
  caller, as `random(4)` states for the devices of the kernel, so that the
  replacement grants no more than the devices it replaces. One exception
  exists: a daemon started with `--pid_namespace`, or one to which
  #ac("FUSE") reports no #ac("PID") of the caller, cannot look up the
  capability and accepts the user root without it. Section
  @sec:if-cuse specifies the operations, their errors and their fallback.

/ `/proc/sys/kernel/random/*` interfaces: The files of `random(4)`
  @man-pages-linux, served by `esdm-proc` (section @sec:if-proc).

/ getrandom and getentropy #ac("API", pl: true): `libesdm-getrandom.so`
  replaces `getrandom(2)` and `getentropy(3)` @man-pages-linux in the
  processes that load it. The flags of `getrandom()` select the path:
  `GRND_INSECURE` the plain one, `GRND_RANDOM` the prediction resistance
  one, the flag `GRND_SEED` of the #ac("ESDM") the seed, and no flag the
  full one; with `GRND_NONBLOCK`, the variants that do not wait are used.
  `getrandom(2)` describes `GRND_RANDOM` as drawing from the source of
  `/dev/random`\; the kernel header documents the flag as having no effect
  @linux-uapi-random. The #ac("ESDM") assigns it a meaning that it lacks in
  the kernel, the prediction resistance path, and thereby treats `GRND_RANDOM`
  like `/dev/random` opened with `O_SYNC`. The cost is that such a request
  waits for the entropy sources. On an error of a request, the
  `getrandom` system call of the kernel serves it, with the exceptions of
  the fallback in section @sec:attacker-model. Section @sec:if-getrandom
  specifies both functions.

/ OpenSSL RAND providers (meson option `openssl-rand-provider`): five
  provider modules serve the RAND algorithms of OpenSSL from the
  #ac("ESDM"), three over the #ac("RPC") interface and two over the
  #ac("EGD") interface; of each kind, one serves every request from the
  prediction resistance path. Sections @sec:integration-openssl and
  @sec:if-ossl specify them.

/ Kernel character devices of the kernel module `esdm_cdev`:
  `/dev/esdm_random` is served like `esdm_get_random_bytes_full`, waiting
  until the #ac("ESDM") is operational, `/dev/esdm_urandom` like
  `esdm_get_random_bytes`\; opened with `O_SYNC`, either one is served from
  the prediction resistance #ac("DRNG"), as `/dev/esdm_pr` always is. The
  third device exists for readers that cannot open with `O_SYNC`\; the
  source names the virtio-rng backends of QEMU and Cloud Hypervisor as its
  purpose (`kernel/esdm_cdev/esdm_cdev_main.c`). The module leaves the
  devices of the kernel untouched, and while the #ac("ESDM") cannot be
  reached, no other source serves the requests: they wait or fail, so that
  data read from these devices always originates from the #ac("ESDM").
  Section @sec:if-kmod-cdev specifies the devices, the files
  in `/proc/esdm` and the #ac("IOCTL", pl: true).

/ External entropy sources: the #ac("ESDM") server reads the providers of
  external entropy sources over a Unix domain socket (section
  @sec:ext-es).

/ Status: See section @sec:status.

=== RPC Interface <sec:rpc>

The #ac("ESDM") server provides two #ac("RPC") interfaces on Unix domain sockets
of the type `SOCK_SEQPACKET`: the unprivileged one on `esdm-rpc-unpriv.socket`,
which every user may access, and the privileged one on `esdm-rpc-priv.socket`,
which only root can access and whose operations the server only executes for a
caller with the user #ac("ID") 0, as reported by `SO_PEERCRED`. The
#ac("RPC") interfaces separate the security domains (section
@sec:security-domains): the consumers, the #ac("CUSE") daemons and the
server run as separate processes and share nothing but these sockets.
Section @sec:if-rpc specifies the calls, the wire format, the limits and the
errors.

#paragraph[Two sockets and two checks][The operations that change the
entropy accounting or the state of the #ac("DRNG", pl: true) – inserting
entropy, clearing it, forcing a reseed, changing the settings, running the
self tests – are privileged, because any local user could otherwise credit
entropy the #ac("ESDM") does not have (the unprivileged local user of
table @tab:attackers). They are on a separate socket, so that the file
mode prevents other users from connecting at all. The check of the user
#ac("ID") in every handler backs the file mode as defense in depth:
a socket passed by systemd keeps the mode of its unit, which an
administrator can change, and the check then still holds. Its cost is one
`getsockopt()` per privileged call. `SO_PEERCRED` reports the credentials
the peer had when it connected @man-pages-linux, so that a peer cannot gain
the privilege on an existing connection.]

#paragraph[Socket type][`SOCK_SEQPACKET` delivers a message as a whole: one
send is one receive, and neither side has to assemble a message from parts
or to find its end in a stream (`esdm_rpcs_start` in
`service-rpc/server/esdm_rpc_server.c`). A stream socket would need this
code in the server, in front of the decoder; a datagram socket has no
connection to which `SO_PEERCRED` and the order of request and response
could be tied.]

#paragraph[Rationale for protobuf][The messages are protobuf messages,
described by schemas (`service-rpc/service/pb/*.proto`) from which protoc-c
generates the C code. This has four consequences on which the #ac("ESDM")
relies:]

- No hand-written parser for most messages: `protobuf_c_message_unpack`
  decodes a request with bounds checks and fails on a malformed one.

- A custom allocator: protobuf-c unpacks into a fixed buffer of the worker
  thread, which the server wipes after each request. This was the reason for
  replacing the transport protobuf-c-rpc with a dedicated server (version
  0.3.0): protobuf-c-rpc allocated memory per request that could not be
  wiped, and it was not thread-aware. The wire protocol remained that of
  protobuf-c-rpc.

- Extensibility: the decoder of protobuf-c keeps the fields it does not know
  as unknown fields and decodes the others @protobuf-c-lib, so a message of
  a newer peer still decodes. The calls are addressed by their index in the
  service definition, and the source appends new calls at its end (comments
  in the `.proto` files). An appended call or field thus does not break an
  older peer. Nothing checks this at run time: the protocol carries
  no version. Section @sec:protocol-compat states what is promised across
  releases.

- Portability: libprotobuf-c is a C library without dependencies of its own,
  available on every #ac("POSIX") system the #ac("ESDM") targets, and the
  external entropy source protocol uses the same toolchain (section
  @sec:ext-es).

#par(first-line-indent: 0pt)[The responses to the random number requests are
the exception: their encoder and decoder are written by hand, so that the
random bytes are copied once instead of twice. They check at runtime that
`RandValResponse` still has the expected two fields and fall back to the
generated code otherwise, and a fuzz harness covers them (chapter
@sec:testing).]

#paragraph[Threading][One worker thread serves the privileged interface. The
unprivileged one has as many worker threads as the #ac("ESDM") has
node #ac("DRNG") instances (`esdm_config_online_nodes`), at most the number
of the meson option `threading_max_worker_threads` (64 by default). Each
worker is assigned a node (`esdm_config_thread_node_set`), so that the
workers spread over the node #ac("DRNG") instances instead of waiting for
the lock of one.
Each worker serves its connections one request at a time in its own event
loop (`service-rpc/server/esdm_rpc_server.c`). A request that waited would
therefore delay every connection of its worker. The server thus never waits
within a request: it serves the random numbers with the non-blocking
#ac("API") calls, and the client library waits and repeats the request.]

#paragraph[Distribution of the connections][A connection belongs to one
worker for its lifetime, and a worker serves one request at a time. The
requests of different clients are therefore served concurrently, each from
the #ac("DRNG") instance of its worker, only if their connections belong to
different workers (G-5, DD-4). The kernel does not provide this
distribution. All workers of an interface hold its listening socket in their
epoll sets, each of them receives the event of a new connection
(`epoll_ctl(2)` @man-pages-linux: the default without `EPOLLEXCLUSIVE`), and
the worker that calls `accept4` first obtains the connection. Which worker
this is depends on the scheduling of the woken threads and not on the
connections they serve. The worker that accepted a connection therefore
hands it to the worker of its interface that has the fewest connections,
provided that this worker has fewer than the accepting worker had before
(`esdm_rpcs_handoff`). The mechanism rests on four decisions.]

- The measure is the number of connections of a worker: those it serves and
  those handed to it that it has not taken yet. The server knows nothing
  else about a connection when it accepts it. With equal numbers the
  connection stays with the accepting worker, which saves the hand-over.

- The numbers are exact where a decision depends on them. The accepting
  worker reads the numbers of the others without a lock, as a hint for its
  choice. The lock of the receiving worker (`handoff_lock`) then covers the
  check that this worker serves and has fewer than 1024 connections
  (`ESDM_RPCS_MAX_CONN_PER_WORKER`, section @sec:if-rpc-framing), the
  queueing of the connection and its count, so that the connections accepted
  next are directed elsewhere. A worker counts a connection of its own under
  the same lock and together with `accept4`: counted before, every worker
  woken for one connection would appear loaded to the worker that obtained
  it; counted afterwards, a connection handed over in between could exceed
  the limit.

- No connection is closed because of the hand-over. A receiving worker that
  has no free slot or no longer serves leaves the connection with the
  accepting worker. A worker that leaves its loop ends its serving under its
  lock and closes the connections queued for it there, so that none is
  queued for a worker that is gone (`esdm_rpcs_handoff_stop`). A worker
  leaves its loop when the server ends, or on an error of its own, which
  ends the server.

- No request waits for the hand-over. The receiving worker has an eventfd
  (`handoff_fd`) in its epoll set, which the accepting worker writes; it
  then takes the queued connections into its epoll set
  (`esdm_rpcs_take_handoff`). The epoll set is level-triggered and thus
  reports a request that the client sent before its connection arrived
  there.

#par(first-line-indent: 0pt)[Two alternatives were rejected. A rotation
over the workers distributes the accepted connections evenly but not the
open ones, because it takes no account of the connections that were closed,
and it hands over all connections but those that fall to the accepting
worker by chance. A worker that leaves new connections to the workers with
fewer connections by disarming its listener would have to follow the
numbers of all others: blocked in `epoll_wait`, it would have to be woken to
arm its listener again once the others have caught up. The hand-over costs
one lock operation per `accept4` and, for a connection handed over, one
write and one read of an eventfd and the wake-up of the receiving worker; it
adds nothing to a request. Three limits remain. The measure is the number
of connections and not their load: a client that sends more requests than
the others loads its worker more, and an established connection is not
moved. Every worker is still woken for a new connection. The privileged
interface has one worker and therefore no hand-over. The test "RPC server
robustness" opens four connections per worker one after the other and
checks that every worker serves four of them, give or take one, and that
each connection is answered (section @sec:test-suite); the model of section
@sec:fv-rpc-server checks that a connection handed over is taken or closed
with its worker and that the server closes no connection without a cause.]

#paragraph[Connections of a client][The client library keeps a pool of
connections per interface in a process: as many as #ac("CPU", pl: true) are
online, at most the number set with `esdm_rpcc_set_max_online_nodes`. A call
checks one connection out for one request, so that a connection carries the
request of one thread at a time (`esdm_rpcc_get_service`); the first request
on a connection establishes it (`esdm_client_invoke`). A thread is handed
the connection it checked out last, and at its first call the connection of
the #ac("CPU") it runs on. The
requests of a thread thus reach one worker of the server and the #ac("DRNG")
instance of that worker, and a process with one thread opens one connection
(G-5, DD-4). Three rules cover the threads that meet on a connection.]

- A thread that finds its connection checked out is handed another one that
  is free, and keeps it. Two threads that started with the same connection
  therefore meet once.

- A connection that another thread waits for is passed over like one that
  is checked out. The thread that returned it and calls again would
  otherwise lock it before the waiting thread has woken up, at every call.

- A thread that is handed no connection by these rules waits for the one it
  started with. Among the threads that wait for one connection its mutex
  decides, which guarantees no order (section @sec:fv-rpc-client).

#par(first-line-indent: 0pt)[Two alternatives were rejected. The connection
of the #ac("CPU") on which the thread runs at each call, the choice up to
version 1.2.3, needs no state per thread. The scheduler moves a thread
between its calls, however. Such a thread opens a connection for every
#ac("CPU") it runs on, up to the size of the pool. Each of them counts in
the distribution of the server, although the thread uses one at a time, and
another worker serves the thread after every move. A connection per thread
would let the number of connections of a process grow with the number of its
threads; the pool bounds it by the number of #ac("CPU", pl: true), and no
more threads run at a time. Two limits remain. With more threads than
connections, threads wait for a connection, without a bound on the wait
other than the fairness of the mutex. A thread keeps its connection, and
with it its worker, also when other workers have less to do: an established
connection is not moved, as stated above. The test "RPC client connection
choice" checks the rules without a server: two threads that start with the
same connection hold one each afterwards, a waiting thread obtains the
connection while the thread that returned it is handed the other one, and a
thread that is moved over all #ac("CPU", pl: true) keeps its connection. The
test "RPC server robustness" checks that the server holds one connection
after the requests of one thread from four #ac("CPU", pl: true) (section
@sec:test-suite). The model of section @sec:fv-rpc-client lets a call start
with any connection of the pool; its results do not depend on the choice.]

#paragraph[Prediction resistance requests][A prediction resistance request
obtains at most 32 bytes (`ESDM_RPC_MAX_PR_REQUEST_SIZE`). This is the
maximum that one reseed of the prediction resistance #ac("DRNG") delivers,
256 bits (section @sec:interface-classes): a larger request would take several
collections of entropy, during which the worker serves no other connection.
The #ac("ESDM") serves one prediction resistance request at a time, as a
precaution against a caller that floods the server with requests to the
slowest path (`esdm_get_random_bytes_pr_noblock`). A privileged consumer
would then rarely be served among unprivileged ones. When a request of a
caller with the user #ac("ID") 0 returns `-EAGAIN`, the server therefore
rejects the other callers for up to 3 seconds
(`ESDM_RPCS_PR_PRIV_RESERVE_NS`), until the next request of such a caller
returns otherwise. The reservation does not guarantee that the privileged
caller is served next. The cost is that a
privileged caller can delay the prediction resistance requests of all
others; the attacker model trusts root (section @sec:attacker-model).]

The models `EsdmRpcServer` and `EsdmRpcClient` check the concurrent parts of
the server and of the client library (sections @sec:fv-rpc-server and
@sec:fv-rpc-client); fuzz harnesses cover the requests, the responses and
their codec (section @sec:fuzzing).

=== EGD Interface <sec:egd>

The #ac("ESDM") server optionally serves the protocol of the Entropy Gathering
Daemon @egd-protocol on Unix domain sockets of the type `SOCK_STREAM`,
accessible by all users. The interface exists for consumers that obtain
random numbers from an #ac("EGD") socket and for clients that are to require
nothing but a stream socket: no #ac("RPC") client library and no protobuf
(section @sec:integration-egd). The sockets are `esdm-egd.socket`, enabled
with the systemd socket unit
`esdm-server-egd.socket` or the option `--egd_socket` of the server
(`/run/esdm-egd.socket` by default, meson option
`esdm-server-egd-socket-path`), and `esdm-egd-pr.socket`, enabled with the
systemd socket unit `esdm-server-egd-pr.socket` or the option
`--egd_socket_pr` (`/run/esdm-egd-pr.socket` by default, meson option
`esdm-server-egd-pr-socket-path`). Section @sec:if-egd specifies the
commands, the wire format of every request and reply, the treatment of short
and failed requests, and the limits.

#paragraph[Prediction resistance as a property of the socket][The #ac("EGD")
protocol cannot select prediction resistance per request. A consumer that
only knows the five commands of the protocol is therefore directed to a
second socket, which serves the reads of the #ac("EGD") protocol from the
prediction resistance #ac("DRNG"). The alternative, a command of the
#ac("ESDM"), exists as well, but only a client written for the #ac("ESDM")
can send it.]

#paragraph[Commands of the ESDM][The functions that the #ac("EGD") protocol
cannot express are provided by commands specific to the #ac("ESDM"), 0xe0 to
0xec:
prediction resistant reads, a read with the semantics of `/dev/urandom`
(`esdm_get_random_bytes`), the state of the #ac("ESDM"), the status as text
and as #ac("JSON") document, reads and insertions of up to 64 KiB and the
privileged commands. Their numbers are distant from the commands 0x00 to
0x04, so that no #ac("EGD") client sends one by accident, and a peer that
does not know them closes the connection, which a client interprets as "not
supported" (`service-egd/esdm_egd_protocol.h`). They are framed like the
commands of #ac("EGD"): a command byte, arguments of a fixed size, and an
answer whose size follows from the request or from a length preceding it.]

#paragraph[Privilege][Crediting entropy to the auxiliary pool, clearing its
entropy, reseeding the #ac("DRNG", pl: true) and setting
`write_wakeup_threshold` and `urandom_min_reseed_secs` are carried out only
for a caller with the user #ac("ID") 0 as reported by `SO_PEERCRED`, and so
is the entropy claim of the write command 0x03: honoring it from any local
user would allow that user to control the entropy accounting of the
#ac("ESDM"). The #ac("RPC") interface applies the same rule (section
@sec:rpc). Data of other users is inserted without credit. The #ac("EGD")
protocol has one socket for all its commands, including the write command,
so that the check is made per command and not by a separate socket.]

#paragraph[Threading][One worker thread serves all connections of both
sockets in an event loop, which never waits within a request: it serves the
random numbers from `esdm_get_random_bytes_full_noblock`, or
`esdm_get_random_bytes_pr_noblock` on the second socket, and completes a
blocking read over as many rounds of the loop as the entropy needs. The
protocol carries no request identifiers; the answers of a connection keep
the order of its requests.]

The client library `libesdm_egd_client` (`esdm_egd_client.h`) owns one
connection, serializes the requests on it and reconnects after a restart of
the server or a `fork()` of the caller. The OpenSSL providers
`libesdm-egd-provider.so` and `libesdm-egd-provider-pr.so` are based on it.
The kernel module `esdm_cdev` connects to `esdm-egd.socket` with up to four
kernel sockets and uses the commands of the #ac("ESDM") to serve its
devices and files (section @sec:if-kmod-cdev). The
model `EsdmEgd` checks the worker of the #ac("EGD") server (section
@sec:fv-egd), the model of section @sec:fv-kernel-cdev-conn the connections
of the kernel module; fuzz harnesses cover the #ac("EGD") server and client
(section @sec:fuzzing).

=== ESDM Status <sec:status>

The #ac("ESDM") keeps its status as #ac("JSON") documents (`esdm/esdm_info.c`):
the general status (`esdm_status_json`) with the version of the library, the
#ac("DRNG"), the security strength, the satisfied standards, the seeding state,
the entropy level, the state of every entropy source, the #ac("DRNG") instances,
the reseed worker and the periodic self tests, and the state of a single
#ac("DRNG") instance (`esdm_status_drng_json`, `esdm_status_drng_pr_json`). The
#ac("ESDM") renders the text form of the status (`esdm_status`) from the
#ac("JSON") document, so that the two forms cannot differ in content. It
answers a request for a status that does not fit into the buffer of the
caller with `-EMSGSIZE`. The status is available via the
#ac("RPC") and the #ac("EGD") interfaces, `esdm-tool --status` and the files
`/proc/sys/kernel/random/esdm_type` and `/proc/esdm/status`. The status flags of
the satisfied standards are “#ac("FIPS") 140”, “DRG.3”, “DRG.4”, “SP800-90C”,
“NTG.1(2011)” and “NTG.1(2024)”. “NTG.1(2011)” refers to the superseded version
of #ac("AIS") 20/31 @ais2031-2011 and is kept for the consumers of the status;
this document covers version 3.0 @ais2031 only.

#paragraph[Meaning of the flags][The flags report how the #ac("ESDM") was
built and started, not that the running configuration meets the class. Table
@tab:status-flags gives the condition the code evaluates for each flag
(`esdm_status_json` in `esdm/esdm_info.c`, with the conditions of the
classes in `esdm/esdm_drng_mgr.c`) and what the flag does not
check. Two flags report more than this document claims: “NTG.1(2011)”
appears in every build, and “DRG.4” appears in every build with the meson
option `ais2031_drg4`, also when non-physical entropy sources are credited.
Requirement DRG.4.1 of #ac("AIS") 20/31 @ais2031 does not permit this: it
requires a #ac("PTRNG") as the origin of the seed material (section
@sec:physical-es). An auditor therefore reads the flags together with the
entropy rates of the entropy sources in the same status, as the worked
examples of section @sec:examples do; the flags alone prove no class. The
over-reporting of the status is a defect of the code, which this document
records instead of repeating the claim.]

#figure(
  table(columns: (auto, 1.2fr, 1.4fr),
    table.header([Flag], [Condition in the code], [Not checked]),
    [#ac("FIPS") 140], [#ac("FIPS") mode is active (`fips140` build with the
      kernel in #ac("FIPS") mode, or forced)], [The entropy rates
      configured],
    [DRG.3], [Built with `ais2031_drg3` or `ais2031_drg4`], [The entropy
      sources credited],
    [DRG.4], [Built with `ais2031_drg4`], [Whether only physical entropy
      sources are credited (DRG.4.1)],
    [SP800-90C], [The oversampling is in effect, and the build is not a
      DRG.3 build without DRG.4], [Whether the credited entropy sources
      have an #ac("SP") 800-90B validation],
    [NTG.1(2011)], [None: always listed], [Everything],
    [NTG.1(2024)], [The Jitter #acs("RNG") operates in its own NTG.1 mode],
      [Whether it delivers its entropy, so that it reaches 240 bits
      (NTG.1.4)],
  ),
  caption: [Status flags of the satisfied standards and the conditions behind
    them],
) <tab:status-flags>

The #ac("ESDM") server also maintains a status shared memory segment with
semaphores that the #ac("CUSE") daemons and `libesdm_aux_client` use to
determine the operational state and the need for entropy without an #ac("RPC")
call (section @sec:if-shm).

== ESDM Self Tests <sec:self-tests>

The self tests serve two requirements: a cryptographic algorithm is tested
before its first use (ISO/IEC 19790:2012 section 7.10.3.2 as quoted in
#ac("FIPS") 140-3 #ac("IG") 10.3.A @fips1403ig), and a defect of the crypto
backend that a known answer reveals produces no output (AT-DEFECT of section
@sec:attacker-model). During its start-up phase, the #ac("ESDM") tests all
cryptographic primitives with known-answer tests, each accompanied by
negative tests, implemented in `esdm/esdm_selftest.c`:

- the conditioning hash of the crypto backend,
- the XDRBG-256 together with its SHAKE256,
- the #ac("DRNG"): the built-in Hash #ac("DRBG") is instantiated, reseeded
  and generates twice (`esdm/esdm_builtin_hash_drbg.c`), the sequence that
  #ac("IG") 10.3.A resolution 6 accepts as one known-answer test of the
  instantiate, reseed and generate functions.

#par(first-line-indent: 0pt)[In addition, the #ac("ESDM") instructs every
entropy source to test itself. A periodic worker repeats the self tests
every 600 seconds. The worker needs the thread pool: `esdm_init_monitor` or
the first output request starts it, and a process that uses the library
without a thread pool runs the self tests at initialization only. The worker
ends after a pass in which a self test of a cryptographic algorithm failed. The privileged `esdm_rpcc_selftest` #ac("RPC") #ac("API")
call or `esdm-tool --selftest` triggers the self tests as well. The #ac("ESDM")
generates no random numbers and delivers no seed data while the
cryptographic self tests have not passed; their failure is final. The
#ac("ESDM") logs an entropy source failing its self test, reports it in the
status and credits it with no entropy until a later self test passes.]

The repetition every 600 seconds is not required at security levels 1 and 2:
ISO/IEC 19790:2012 section 7.10.3.8, as quoted in #ac("IG") 10.3.E, requires a
periodic self test without external control at levels 3 and 4 only. The
interval is not derived in the code.

In #ac("FIPS") mode, i.e. in a build with the meson option `fips140` if
`/proc/sys/crypto/fips_enabled` is set or the environment variable
`ESDM_SERVER_FORCE_FIPS` is present, the #ac("ESDM") performs the
pre-operational self tests before it starts (`esdm/fips.c`): an
#acs("HMAC")-SHA256 known-answer test and the integrity test of the
executable and of the #ac("ESDM") library against
the reference value of the #ac("HMAC") file next to each of them, which
`esdm-tool --fips-targetfile` and `--fips-checkfile` create. A missing
reference value counts as a failed integrity test. The known-answer test runs
first, because the algorithm of the integrity technique has to pass its self
test before the integrity test uses it (#ac("IG") 10.2.A). Whether the self
tests of this section meet all requirements of #ac("IG") 10.3.A for a
validated module depends on the crypto backend and on the validation; this
document shows the tests named here and claims no more.

== ESDM Test Interfaces <sec:test-interfaces>

Compiling the kernel module `esdm_es` with `BUILD_TESTING=1` enables the
following interfaces for the entropy sources built into the module. They
give access to the raw noise data that #ac("SP") 800-90B @sp80090b section
3.1.1 requires for the assessment. A module for a production system is built
without `BUILD_TESTING=1`: the interfaces expose data of the noise source.
Three properties limit the effect of a module that nevertheless contains
them. The
files are in the debugfs, which only root can access. The #ac("ESDM") does not
use any data obtained through these interfaces to feed the entropy pool. As
defense in depth behind the access rights of the debugfs, the module creates
no files and stores no data while the lockdown mode of the kernel locks down
the debugfs (`security_locked_down` in `kernel/esdm_es/esdm_testing.c`).

#paragraph[Raw noise data][The files `esdm_raw_hires` of the interrupt
entropy source and `esdm_raw_sched_hires` of the scheduler entropy source in
`/sys/kernel/debug/esdm_es` provide the raw unconditioned noise data
collected while the read operation is in progress: the time deltas of the
events that are otherwise injected into the entropy pool. A time delta is
the difference of two successive timestamps of a #ac("CPU") divided by the
#ac("GCD"), a 64-bit value – undivided while the #ac("GCD") is not yet
calculated. With the module parameter `boot_raw_hires_test=1` or
`boot_raw_sched_hires_test=1`, the module stores the time deltas of the
first 1,024 events recorded after it registered the hook of the entropy
source, for the restart tests of #ac("SP") 800-90B section 3.1.4; the first
read of the file after loading the module then provides this data.]

#paragraph[Performance data][The files `esdm_irq_perf` and `esdm_sched_perf`
in the same directory provide the number of cycles used to process one
interrupt or scheduler event, which measures the performance impact of the
#ac("ESDM") on the interrupt handler and on the scheduler. With the module
parameter `boot_irq_perf=1` or `boot_sched_perf=1`, the module stores the
performance data of the first 1,024 events recorded by the #ac("ESDM")\; the
first read of the file after loading the module then provides this data.]

// Not split: its last lines would stand alone on a page
#block(breakable: false)[
#par(first-line-indent: 0pt)[`esdm-getrawentropy` and `esdm-extractlsb`
convert the data of the files into the input of the #ac("SP") 800-90B
assessment tools (sections @sec:tool-esdm-getrawentropy and
@sec:tool-esdm-extractlsb).]

For the #ac("eBPF") entropy sources, `esdm-ebpf-collect` and the scripts in
`tests/es_ebpf_testing` (meson option `es_ebpf_testing`) obtain the raw time
deltas and perform the #ac("SP") 800-90B assessment with the restart test. The
collector refuses to run in #ac("FIPS") mode, and the #ac("ESDM") server
itself never records raw data.
]
