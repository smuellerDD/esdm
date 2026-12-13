Changes 1.2.4
* EGD interface: esdm-server serves the EGD (Entropy Gathering Daemon) protocol
on a socket of its own (esdm-server-egd.socket, --egd_socket) and, for the
prediction resistance DRNG, on a second one (esdm-server-egd-pr.socket,
--egd_socket_pr), for consumers such as the rndegd backend of libgcrypt or
RAND_egd() of OpenSSL. Commands of the ESDM (0xe0 to 0xec of
esdm_egd_protocol.h) add what the EGD protocol cannot express: prediction
resistant reads, a read with the semantics of /dev/urandom, the state, the
status, reads and insertions of up to 64 KiB, and for a privileged peer the
pool and reseed operations. libesdm_egd_client is the client library with
functions for all of them; libesdm-egd-provider.so and
libesdm-egd-provider-pr.so are OpenSSL 3 RAND providers on it. They need
nothing but the one EGD socket and work where the RPC interface cannot be
reached, the sandboxed pre-authentication child of OpenSSH included

* The two interfaces of the server are build options: esdm-server-rpc and
esdm-server-egd, both enabled by default, of which a server needs at least one.
A disabled interface is not part of the build: neither its code in the server
nor its client library, socket units, OpenSSL provider modules and tests.
Without the RPC interface the server always serves the EGD interface - given
no socket, the one of esdm-server-egd-socket-path - esdm-kernel-seeder is not
built, and linux-devfiles and linux-getrandom have to be disabled. esdm-tool
of such a build works over the EGD interface and refuses, with the reason,
--drng-status, --drng-status-json, --jent-status, --get-seed, --selftest,
--set-es-rate and --stress-init-fini, for which the EGD protocol has no
command; esdm-server-signal-helper --resume sends the reseed command of the
EGD interface

* Kernel module esdm_cdev (kernel/esdm_cdev): /dev/esdm_random,
/dev/esdm_urandom, /dev/esdm_pr and /proc/esdm, served from the ESDM over its
EGD socket with the ioctls of the random devices of the kernel - the
counterpart of the CUSE frontend in the kernel, which leaves the devices of
the kernel untouched. Nothing is served from elsewhere while the ESDM is not
reachable. /dev/esdm_pr serves the prediction resistance DRNG without O_SYNC,
for the virtio-rng backends of QEMU and Cloud Hypervisor. esdm-cdev-check
holds the checks of the module, installed with the build option
esdm-cdev-check

* eBPF-based scheduler and interrupt entropy sources (es_sched_ebpf,
es_irq_ebpf): no kernel patch, SP800-90B health tests in the eBPF program,
conditioning with an XDRBG-256 of which no generate operation emits more than
256 bits, zeroization of every collected raw sample when the sources are
unloaded. The raw entropy tooling with the SP800-90B restart test is in
tests/es_ebpf_testing (build option es_ebpf_testing)

* External entropy sources: provider processes written against libesdm_es_ext
(esdm_es_ext.h) serve them over a Unix domain socket in protobuf, and the
ESDM reads one with esdm-server --es_ext (build options es_ext, es_ext_path,
es_ext_entropy_rate, es_ext_peer_uid). The providers esdm-es-pkcs11
(es_pkcs11), esdm-es-pcsc (es_pcsc, PC/SC smart cards) and esdm-es-kmip
(es_kmip, RNG Retrieve of a KMIP server, written in Rust with rustls) come
with the ESDM.
A provider program creates its socket with the mode 0660 (--mode). Note for
integrators: esdm-server connects again after its privilege drop and has to
be in the group of the socket then - start it with --groupname and the group
of the provider, or give the socket to the group of the server with the
provider option --group

* Kernel module esdm_es: moved from addon/linux_esdm_es to kernel/esdm_es and
built from the source tree, sharing the IOCTL interface, the seed sizes and
the health test cutoffs with the ESDM. It needs Linux 6.1 or later and
post-processes with the XDRBG-256 over the SHAKE256 of the kernel where the
kernel has its SHA-3 library, which Linux 7.2 and later require. Changes of
its interface and behaviour:
  - The requested entropy and the entropy rate belong to the descriptor of
    /dev/esdm_es they are set on
  - The state is reported as JSON; ESDM_IRQ_STATUS and ESDM_SCHED_STATUS are
    gone. The new IOCTLs ESDM_IRQ_HEALTH and ESDM_SCHED_HEALTH report the
    state of the SP800-90B health tests and the number of failures; the ESDM
    logs a failure and shows it in the status of the entropy source
    (health_state, health_test_failures, permanent_failure). An ESDM and a
    module of different versions work together without the health state
  - The module reports system events - a changed VM generation, suspend,
    resume, shutdown - with the IOCTL ESDM_ES_EVENTS and poll(). The ESDM
    drops all credited entropy and seeds every DRNG anew after a VM
    generation change, reseeds every DRNG after a resume and raises the
    suspend notification of the status segment on a suspend and a shutdown.
    Built without entropy source (BUILD_ES_IRQ=0 BUILD_ES_SCHED=0), the
    module only reports the events and needs no kernel patch
  - A permanent SP800-90B health test failure is sticky: the entropy source
    delivers nothing until the module is loaded again (SP800-90B section
    4.3), instead of restarting its startup test.
    esdm_panic_on_permanent_health_failure keeps its meaning, the panic
  - fix: the RCT and the APT fail at their cutoffs, one sample earlier, and
    APT windows start with their base sample; a failing health test resets
    the source once per window
  - Raw entropy interface (BUILD_TESTING=1): a read delivers runs of up to
    1024 consecutive deltas instead of 128, so that the 1000 values
    esdm-getrawentropy reads are the consecutive samples of SP800-90B section
    3.1.1; only the debugfs files of the built sources are created
  - fix: when its interrupt entropy source starts, the ESDM caps the entropy
    rate of the kernel RNG at 4 bits instead of setting it to 4 bits: a rate
    of 0 stays 0

* Auxiliary pool: new structure in place of the pools of the ESDM hash. Data
inserted with entropy go into an input hash, the hash of the ESDM, which
counts their credit. Once it holds 512 bits and the oversampling, its digest
becomes a block of 512 bits with full entropy; the pool keeps the blocks and
uses the oldest first, and with all blocks in use a new block replaces the
oldest one. One XDRBG-256 generates the output in chunks of at
most 256 bits, each after a reseed with as many bits of the blocks; it also
absorbs all data without credit. What changes for users:
  - The build option num-aux-pools is replaced by num-aux-blocks, the number
    of blocks the pool keeps (1 by default)
  - The SP800-90C oversampling of 64 bits (sp80090c, fips140, ais2031_drg3,
    ais2031_drg4; none with aux-has-full-entropy) is applied once per block,
    at the input hash: 576 bits of credited input give 512 bits of output. A
    pool of one block reports 512 bits when full, also as pool size and as
    default of the write wakeup threshold
  - Entropy expires: a block that no seeding used is wiped at the maximum age
    after its first credit, 1200 seconds by default (build option
    aux-block-max-age), less a random offset of at most one eighth; the input
    hash is emptied at the maximum age
  - Inserting data together with their entropy (RNDADDENTROPY,
    esdm_pool_insert_aux()) is the preferred way. Data inserted without
    entropy also wait in the input hash; RNDADDTOENTCNT and
    esdm_pool_add_entropy() credit them later, by no more than the input hash
    has room for and not after it was closed into a block, retired or
    emptied. esdm_pool_set_entropy() wipes the blocks and sets the credit of
    the data in the input hash
  - The pool always delivers the data requested, credited with 0 bits when it
    is depleted
  - The hash of the ESDM must have a digest of at least 64 bytes, and the
    crypto backend must provide SHAKE256 (nettle >= 3.6 for the GnuTLS
    backend, Botan >= 3.2); esdm_get_digestsize() always reports 512 bits

* Replaced the build option ais2031 by ais2031_drg4 (DRG.4.10 reseeding
limits); the new ais2031_drg3 applies the oversampling of the entropy
sources without the reseeding limits. The NTG.1 seeding strategy with two
entropy sources is removed, as a DRG.3 can only be seeded from an NTG.1:
NTG.1 is reached only through the Jitter RNG in its own NTG.1 mode
(es_jent_ntg1 with jitterentropy >= 3.7.0), which has to deliver 240 bits
of entropy, added up over the collections of one seeding, to the initial
seeding of a DRNG. es_jent_ntg1 requires es_jent_entropy_rate=256

* Entropy sources: no entropy is buffered ahead of a request, the auxiliary
pool aside. The block buffer of the Jitter RNG is gone with
es_jent_entropy_blocks, esdm-server --jent_block_disable and
esdm_config_es_jent_async_enabled{,_set}(). Instead, es_jent_instances
collectors (build option, esdm-server --es_jent_instances 1 to 64; by default
4 in a build that reseeds often - sp80090c, fips140, ais2031_drg4 - and 1
otherwise) serve the seedings of the DRNGs side by side. With jitterentropy
>= 3.8.0 the known-answer tests of its conditioning component run for every
collector. A seeding reads the entropy sources in parallel on a system with
more than one CPU (build option es_parallel_fetch, enabled by default). The
build option es_jent_osr accepts 3 to 20, the range of jitterentropy, instead
of 3 to 256

* Kernel Jitter RNG entropy source: the kernel crypto API RNG it reads is
configurable (build option es_jent_kernel_name, esdm-server
--es_jent_kernel_name, jitterentropy_rng by default)

* TPM 2.0 and /dev/hwrng entropy sources: credited with no entropy by default
(es_tpm2_entropy_rate and es_hwrand_entropy_rate 0). The device is read by a
thread of its own with a deadline of 2 s, so that a stalled device hangs
neither the seeding nor the start, the shutdown or the status; an uncredited
device busy with another seeding is skipped

* SP800-90C compliance: all ES with zero entropy are inserted into the DRBG as
"additional info" or "personalization string" (compliance to section 2.6)

* DRNG manager:
  - Fix: a read of 4 GiB or more no longer stalls, ends early or returns a
    spurious -EAGAIN when the remaining length is converted to a chunk size
  - A worker reseeds the DRNGs proactively: a DRNG whose interval elapsed,
    whether or not data was requested from it, and instances that never
    reached the fully seeded level; the seed times are spread by a random
    offset
  - Each RPC worker serves its requests from a DRNG instance of its own. A
    reseed collects its entropy without holding the DRNG, which serves
    meanwhile; the global lock of the entropy pool is gone and the seedings
    of different DRNGs run side by side
  - max_wo_reseed and max_wo_reseed_bits are enforced before every chunk. In
    a build that caps the output without a full reseed (sp80090c, fips140,
    ais2031_drg4), a request that starts below the limit of 2^17 bits is
    completed, as SP800-90C 5.2.3 and AIS 20/31 DRG.4.10 allow, in generate
    operations of at most 2^19 bits. A DRNG may return short; the initial
    DRNG stops at its reseed threshold, the non-waiting calls return -EAGAIN
    while every DRNG waits for its reseed, and a DRNG out of its output adds
    up collections for its reseed
  - Prediction resistance: the DRNG serves only once it was fully seeded and
    is seeded with fresh entropy right before every chunk. No output follows
    a reseed that injected less than the security strength of 256 bits: the
    request ends with the data generated so far, or
    esdm_get_random_bytes_pr_noblock() without data with -EAGAIN
  - fix: a seed operation of a DRNG that fails does not count towards the
    fully seeded level, and the seeding returns after it instead of
    collecting on from the entropy sources
  - fix: esdm_get_seed() returns -EAGAIN when a DRNG lost its seed level
    during the call, and a blocking call waits again, instead of returning 0

* Self tests: the self tests of the hash and of the DRNG implementation, and a
new self test of every entropy source, run at start up, every 10 minutes and
on demand over the privileged RPC socket (esdm_rpcc_selftest(), esdm-tool
--selftest). Random bits are handed out only while the crypto self tests
passed: the verdict is checked before and after every generated chunk, a
failure stops the seedings, and waiting callers return -EOPNOTSUPP. A failing
entropy source is logged and reported and does not stop the ESDM. The DRBG
self tests use CAVP records that reseed (SP800-90A section 11.3, FIPS 140-3
IG 10.3.A), the XDRBG has a known-answer test, and every known-answer test is
accompanied by two negative tests

* FIPS 140 integrity test: a missing HMAC file is a failed test instead of a
pass, the library is attested as well as the executable, and the reference
values are written at installation time with esdm-tool. -Dfips140=true
applies the SP800-90C adjustments - oversampled entropy sources, the output
cap without a full reseed - as -Dsp80090c does

* Status: the ESDM and its entropy sources report their state as a JSON
document (esdm-tool --status-json); the status text is rendered from it, with
labels derived from the member names. It has one section per DRNG instance -
seeding state, reseed counters, time of the last seeding - which a new RPC
call and esdm-tool --drng-status[=NODE|pr] and --drng-status-json[=NODE|pr]
report for one instance. A report that does not fit into the buffer is
answered with -EMSGSIZE instead of being truncated; esdm_status() returns a
value

* esdm-tool: new --max-reseed-secs SECS, --set-es-rate ES=BITS (honored by a
server built in test mode or with buildtype=debug only), --benchmark-mode and
--stress-init-fini; --cleanup is gone
  - Fix: --wait-until-seeded checks the state after a successful final read.
    --get-random and --get-seed report errors writing hexadecimal output
  - Fix: the delay, thread and process stress tests count only complete
    reads and finish even with standard input closed or a failed worker

* Fix: esdm-tool, esdm-kernel-seeder and esdm-server-signal-helper reject
unknown options, missing option values and unexpected positional arguments
before executing the requested operation

* libesdm exports esdm_es_oversampling(), esdm_drg3_compliant() and
esdm_drg4_compliant()

* esdm-server:
  - New --keep_ipc (the RPC sockets, the status segment and the semaphores
    stay at shutdown, for CUSE daemons that survive a restart of the server)
    and --small_memory
  - New --pid_namespace, also of the CUSE daemons: the daemon is forked into
    an isolating PID namespace, the starting process remains as supervisor
    and forwards the signals, and a daemon whose supervisor ends shuts down
  - No core dumps with --memlock and in the systemd unit
  - fix: --username takes its argument; the systemd unit does not hide the
    FIPS mode from the server (ProcSubset=pid) and allows AF_ALG where the
    kernel Jitter RNG source is built; a failing start-up of the RPC server
    exits with an error instead of hanging

* Status shared memory segment, version 2. Server and CUSE daemons have to be
updated together:
  - The suspend trigger is a generation counter that only the server writes,
    so that both CUSE daemons see a suspend
  - The CUSE daemons and libesdm_aux_client attach the segment read-only and
    do not remove a segment they find
  - The semaphores (/dev/shm/sem.esdm-*) are used only when root or the user
    of the process owns them and their mode is not wider than 0644; the
    server creates such a semaphore anew, a CUSE daemon ends and
    esdm_aux_init_wait_for_need_entropy() returns -EPERM
  - fix: the need for entropy is published under a lock and after a change
    of the write wakeup threshold, the semaphores stay binary, the version
    is published after the state; esdm-server ignores SIGUSR1 until its
    handler is installed
  - fix: the server creates the segment exclusively and uses an existing one
    only if root or its own user created it and it is large enough. One it
    can neither use nor remove fails the start instead of being attached.
    The CUSE daemons and libesdm_aux_client apply the same check and end or
    return -EPERM. An empty directory at the name of a semaphore is removed

* libesdm:
  - Fix: esdm.h and esdm_rpc_client.h can be included together without
    declaring the seed flags twice
  - A process forked from one that runs the ESDM gets no output: every call
    for random data or a seed fails with -EOPNOTSUPP in the child, which
    initializes the ESDM itself if it needs it
  - Every output call returns -EOPNOTSUPP after esdm_fini(), also one that
    waits while esdm_fini() runs; esdm_init() after esdm_fini() fails with
    -ESHUTDOWN
  - esdm_get_random_bytes_full() waits again when the ESDM stopped since its
    wait, instead of failing with -EOPNOTSUPP
  - Without esdm_init_monitor(), a blocking call that waits for the ESDM to
    be seeded seeds again itself, about twice a second, instead of once
  - fix: the CPU, /dev/hwrng and TPM 2.0 sources are read again after a
    failed read instead of staying disabled; the Jitter RNG claims no
    entropy while it fails; RISC-V: the seed CSR is probed instead of
    raising SIGILL

* RPC interface:
  - Latency: a client reads the answer with a blocking socket and timeouts,
    two system calls per request instead of four, and polls again after 1 ms,
    backing off to 16 ms, instead of after one second when it waits for data
  - New esdm_rpcc_get_random_bytes_full_noblock() and
    esdm_rpcc_get_random_bytes_pr_noblock(): one request, -EAGAIN instead of
    waiting
  - The client numbers its requests in the request_id of the header, which
    was 0, and takes a response for the answer only if it echoes the
    request_id and the method_index. Another response closes the connection.
    The wire format is unchanged
  - A request without answer fails with -ETIMEDOUT after a few seconds, and a
    lost connection is connected again. Requests whose effect adds up
    (rnd_add_entropy, rnd_add_to_ent_cnt, rnd_clear_pool, rnd_reseed_crng,
    write_data) are not sent again when their answer is missing
  - fix, client: a response whose header was rejected is not decoded; an
    interrupted call does not leave its answer for the next call; waiting
    for the seeding does not pin a connection; a forked child does not shut
    down the connections of its parent;
    esdm_rpcc_get_random_bytes_full_timeout() keeps its deadline
  - The server spreads the connections over its workers: the worker that
    accepts a connection hands it to the worker with the fewest connections,
    if another one has fewer. Before, the first worker the kernel woke kept
    the connection, and few workers served most clients
  - A thread of a client keeps the connection it used last instead of taking
    the one of the CPU of each call: a process with one thread has one
    connection to the server, where it had up to one per CPU, and its
    requests stay with one worker. A thread does not take a connection that
    another thread waits for while another one is free
  - fix, server: the namespace jail covers every thread; a worker that fails
    ends the server instead of leaving its interface with fewer workers; a
    reply that cannot be sent closes the connection; the idle timer answers
    a request that reached a connection before it closes it; a failing
    accept() for want of descriptors does not spin a worker; a termination
    signal during the start of the workers does not deadlock the shutdown
  - fix: RpcRndAddEntropy refuses a claim of more entropy than the data has
    bits with -EINVAL; RpcGetRandomBytesPr answers a request above its limit
    with -EINVAL

* CUSE:
  - Privileged ioctls require CAP_SYS_ADMIN of the caller instead of the user
    root (the user root with --pid_namespace); the privileges are always
    dropped
  - Up to 1024 workers serve requests instead of 10, with libfuse 3.12 or
    later
  - fix: O_DSYNC does not select prediction resistance; reads honor
    O_NONBLOCK; poll follows the kernel device the reads fall back to, a
    poll without notification handle keeps the registration of a waiting
    poller, and a suspend notification reaches a poll in flight
  - fix: RNDADDTOENTCNT refuses a negative count with EINVAL; it and
    RNDADDENTROPY do not credit the kernel after a request whose outcome in
    the ESDM is unknown
  - fix: RNDADDENTROPY without data succeeds as with the kernel instead of
    failing with EFAULT; it credits nothing
  - fix: the content of /proc is generated per open

* getrandom library: GRND_NONBLOCK returns EAGAIN before the full seeding,
refused flags set errno, PID 1 and processes that embed libesdm use the
system call, and a request of no bytes reports the readiness of the ESDM

* esdm-kernel-seeder: a stop interrupts waiting RPCs; the unit starts as
Type=exec without systemd support

* esdm-server-signal-helper: --resume reseeds every DRNG through the
privileged RPC interface instead of writing a byte without entropy, which
triggered no reseed; --suspend signals only a server that holds the lock of
the PID file; the exit status follows the mode that ran, and a call without
mode fails

* OpenSSL providers: RAND_status() reports the state of the ESDM - ready while
it is fully seeded, not ready before, an error while it cannot be reached -
instead of always ready. fix: enabling the locking twice does not replace the
lock of the context

* Crypto backends: with Botan 3.14.0 or later, the ChaCha20 DRNG
(botan_drng_type=chacha20) runs with fast key erasure, which gives its state
backtracking resistance (AIS 20/31 DRG.3). The leancrypto backend requires
leancrypto >= 1.6.0, reports failed leancrypto self tests and refuses
unseeded output. The OpenSSL backend keeps no copy of a seed. The GnuTLS
backend requires GnuTLS >= 3.6.7. SHA-3 init wipes absorbed data

* 64 bit only: the build refuses a 32 bit target, the kernel modules esdm_es
and esdm_cdev a 32 bit kernel. The code for 32 bits is removed, with it RDSEED
and RDRAND on i386 and the ioctls of esdm_es for 32 bit tasks

* Logging: the severities are colored only on a terminal and without NO_COLOR
set

* Tests: the test coverage is extended

* Documentation: the design document, the formal verification report and the
manual are built from Typst sources (doc/typst), each as PDF/A in A4 and US
Letter, in color and in grayscale, together with a slide deck and a poster.
The user guidance of README.usage.md moved into the manual. The documentation
covers AIS 20/31 3.0 only. Manual pages of the programs and libraries are in
man

Changes 1.2.3
* Fix handling of non-blocking server response

* Reduce chunk size for the PR IPC interface to 32 bytes for more responsive
server

* CPU ES: Fix RDSEED to RDRAND fallback

* Allow PR DRNG to be used as RBG3(RS) in SP800-90C mode

* Fix SP800-90C instantiate for OpenSSL backend

Changes 1.2.2
* Add TPM 2.0 entropy source

* Reworked threading concept towards multi-connection workers for less memory usage

* Add jitterentropy status RPC call and expose in esdm-tool

* Kernel seeder: add systemd notify support, improve startup speed, double inserted entropy amount

* RPC: set non-blocking sockets, add timeout to non-blocking writes, simplify per-connection buffers, improved performance

* More robust signal handling, overflow checks and argument validation

* RPM SPEC file fixes for openSUSE

* add PPC DARN instruction availability check

* fix crasher in CUSE poller thread

* fix compilation with systemd=disabled

* esdm-server: Fix handling of SIGUSR1 sent by suspend/resume helper (they caused the server to terminate)

* Add backtracking resistance to internal state/output of aux pool

* Automatically add device specific personalization string based on product uuid from DMI, when available

* Assure 256 bit security level on all Intel CPUs

* Fixes for esdm_es and switch to 64 bit timestamps and usage of time deltas

* Support for Linux kernel 6.18 in esdm_es

* Added support for NTG.1 compliant jitterentropy-library 3.7.0

* remove minimally seeded stage

* remove placeholder for atomic DRNG

Changes 1.2.1
* Reduce lock contention and increase throughput (thanks to Markus Theil)

* Add helper tool to externalize the C API to command line (thanks to Markus Theil)

* Update OpenSSL backend (thanks to Markus Theil)

* Update Botan backend (thanks to Markus Theil)

* Update systemd for SLES / Tumbleweed to prevent shutdown hangs

* Establish AIS20/31 DRG.4 compliance (thanks to Markus Theil)

* Place Linux RNG seeder into its own application to avoid chicken-egg problem inside the ESDM (thanks to Markus Theil)

* NTG.1 updates to comply with AIS 20/31 v3.0

* Linux kernel ES: Add cryptographic post-processing with state for esdm_es (SP800-90A DRBG).
  Only use high resolution time code path from now on. All known current CPUs
  support this and allow for storage of fixed with timestamps. Timestamps
  are now stored per CPU and directly take part in a combined seed of multiple
  per-CPU buffers via a scather gather list. Clear state when suspending or
  rebooting.

* Don't expose testing interface of esdm_es when in lockdown mode.

* Add NIST test vectors for Botan HMAC-DRBG(SHA-512).

* Fix: RDRAND feature detection.

* Fix: performance with many worker threads on many core systems.

* Added improved systemd support (notify, socket activation). Switch default
  path to /run in order to prevent systemd deprecation notices. Small refactoring
  of systemd service generation to unify socket and non-socket activation paths.

* Fix: FIPS 140 init works now, added checksum generation to esdm-tool for better
  scripting.

* Add explicit OSR to esdm_es. Expose different ES' via Makefile options.

Changes 1.2.0
* fix: to prevent a DoS against the RPC channel, limit the slow operations of esdm_get_random_bytes_pr and esdm_get_seed to allow only one call in flight. If another call comes in while one process is ongoing, return -EAGAIN to free the RPC channel.

* fix: handle rogue libesdm-aux clients more gracefully - if a client received a notification to supply entropy, but it fails to send anything, the ESDM will not send a notification again. This issue is alleviated by checking the need_entropy common variable

* switch from CLOCK_REALTIME to CLOCK_MONOTONIC for wait operations

* add esdm.spec file for generating an RPM

Changes 1.1.1:
* fix: properly use the mutex absolute time argument, timedlock handling and mutex destruction in the ESDM RPC client lib

* fix: race condition in worker thread execution

Changes 1.1.0:
* fix: name of leancrypto DRNG

* fix: getentropy returns 0 on success

* enhancement: only establish connection to server once and when needed

* fix: SHM in CUSE must be attached RD/WR

* enhancement: add esdm_aux_client library

Changes 1.0.2:
* hardening: enable -fzero-call-used-regs=used-gpr

* editorial: rename logging* symbols to esdm_logging* - this is purely internal, but considering some of these symbols are externally visible, libesdm_rpc_client pollutes the namespace of consumers

* enhancement: significant performance increase of RPC communication

* fix: Poll writer woke up as status variable was not properly initialized

* fix: proper shut down sequence of ESDM daemons

Changes 1.0.1:
* enhancement/fix: add support for multiple ESDM RPC client connection initializations

* fix: If a process select/poll on a CUSE file, the system now goes properly to sleep

* fix: If there is high load on the CUSE daemons - make sure they properly shut down on reboot

Changes 1.0.0:
* fix (re)initialization of ESDM to set correct entropy level

* IRQ/Sched ES: add support to retry accessing the kernel with -i and -s flags

* enhancement: Jitter RNG ES generates data asynchronously

* enhancement: add kernel Jitter RNG ES

* enhancement: add leancrypto, OpenSSL and Botan crypto provider backends

* enhancement: add OpenSSL, Botan seed provider (leancrypto ESDM seed provider is found in leancrypto source code)

* fix: ESDM server - systemd unit executes server in current mount namespace

* editorial: apply clang-format

* fix: CUSE daemons may hang during shutdown due to busy mounts

* fix: resynchronize CUSE daemons and ESDM server upon ESDM server restart

* enhancement: ESDM server status splits up FIPS 140 and SP800-90C compliance

* rename compile time option "oversample_es" to "sp80090c" which is now disabled
  by default considering that with its enabling, the oversampling is applied
  unconditionally during startup

Changes 0.6.0:
* Move ESDM apps into separate namespaces to limit their privilege even further (e.g. no possibility to create network connections)

* Add German AIS 20/31 (draft 2022) NTG.1 compliance support

* the blocking property of an interface is implemented in the client - the
  server reports -EAGAIN for a blocking behavior

* add "emergency seeding" when entropy sources cannot collectively deliver
  256 bits of entropy, pull data repeatedly until 256 bits are received

* export esdm_rpc_client.h with all depending header files to allow external
  clients to be developed

* update IRQ/Scheduler ES health test to match LRNG

* bug fix: correctly calculate memory offsets

* enhancement: Sched/IRQ ES code in ESDM can handle if kernel-parts have
  different data structure size for sending entropy to user space

* IRQ/Sched ES: Switch to /dev/esdm_es character devices a user space interfaces

Changes 0.5.0:
* Linux kernel entropy feeder is now always enabled

* Add Linux /dev/hwrng entropy source

* FIPS IG 7.19/D.K / BSI NTG.1: use a new DRNG instance executed with PR

* Handle communication errors between client and server gracefully

* ES monitor now runs for lifetime of the ESDM

* add interface to access entropy sources - esdm_get_seed including making it accessible via getrandom(2)

* fix of deadlocks during shutdown

Changes 0.4.0:
* Start CUSE daemons independently from ESDM server

* add support for invoking DRNG with prediction resistance when opening
  /dev/random with O_SYNC or using the esdm_get_random_bytes_pr API.
  This reestablishes the NTG.1 property as well as well as supports
  using the DRBG as a conditioning component pursuent to SP800-90C and
  FIPS 140 IG 7.19 / D.K.

* initialize the DRNG immediately with 256 bits (disregarding 32/128 bits)

* add interrupt entropy source

* modify collection in scheduler ES: maintain a hash state per CPU as a per-CPU entropy pool

* add proper interrupt/signal handling code to the ESDM RPC client library

* privilege level change in CUSE is now limited to caller only

* add support to allow ld.so.preload to be used to refer to libesdm-getrandom.so for a system-wide replacement of getrandom/getentropy system call.

Changes 0.3.0:
* Replace protobuf-c-rpc with built-in RPC mechanism reducing amount of mallocs,
  performing proper zeroization and being fully thread-aware

* Testing: disable /dev/random fallbacks for verifying RPC operation

* RNDGETENTCNT returns the seed state of the auxiliary entropy pool only. This
  makes it 100% ABI compliant to random.c

* Add ChaCha20 DRNG to regular code base

* Add SHA-3 conditioning hash to regular code base

* Add /proc/sys/kernel/random files handler along with SELinux policy, tested
  with:
	- rng-tools
	- jitterentropy-rngd
	- haveged

Changes 0.2.0:
* Initial public version
