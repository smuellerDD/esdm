#import "../template.typ": *

= Secure Implementation and Hardening <sec:hardening>

This chapter addresses auditors and integrators. It describes how the
#ac("ESDM") protects itself and the secrets it holds – from the compiler
flags of its build to the systemd sandbox, the isolation and privilege drop
of the server, the handling of secrets in memory, the bounds on its input
and the conditions on its output. The chapter derives the measures from the
attacker model of section @sec:attacker-model and the security domains of
section @sec:security-domains, which it does not restate. Section
@sec:hardening-threats assigns every measure to the threat it counters.
Sections @sec:compiler-flags to @sec:kernel-module-hardening each treat one
class of measures in one structure:

/ Technology: what current compilers, the C library and the kernel offer.
/ Used: what the #ac("ESDM") uses – the flag, the call or the unit setting,
  with its place in the source tree.
/ Availability: the oldest version that offers it, how the build or the code
  detects it, and what happens without it.
/ Cost: the performance or compatibility cost, as far as it is measured in
  the repository or documented by a cited source.
/ Decision: used, used conditionally or not used, with the reason.
/ Verification: how the measure is checked.

#par(first-line-indent: 0pt)[Sections @sec:bounded-input and
@sec:output-gate summarize measures that other sections specify. Section
@sec:weakening-options names what weakens the hardening. Figure
@fig:hardening-layers shows the layers.]

#figure(
  image("../figures/hardening-layers.svg", width: 100%),
  placement: auto,
  caption: [The layers around the core of the #ac("ESDM") and the boundaries its
    clients and sources cross],
) <fig:hardening-layers>

== Threats and Measures <sec:hardening-threats>

Table @tab:threats of section @sec:attacker-model classifies every threat:
treated by cryptography, treated by hardening, accepted or out of scope.
Table @tab:hardening-threats lists the hardening measures with the threat
each belongs to, table @tab:hardening-verification the condition and the
verification of each. A measure that is the treatment of a threat is a primary
measure. A measure of defense in depth backs a primary measure or limits
the damage of an unknown defect; table @tab:hardening-threats states which
of the two applies.
The dominant case is a memory-safety defect in the code that parses the
input of an interface: the server has a single address space, so that
such a defect reaches the #ac("DRNG") states (section
@sec:security-domains).

#figure(
{
  show: small-table
  table(columns: (0.9fr, 1.15fr, 1.35fr),
    table.header([Threat], [Measure], [Mechanism]),
    [T-13, T-14: malformed, oversized or stalled requests of a client],
      [Primary: bounded input (section @sec:bounded-input)],
      [Fixed bounds on message size, connections and time; checks before
      unpacking],
    [T-17: memory-safety defect in a parser, exploited by a client],
      [Defense in depth behind the bounded input: compiler and linker
      hardening (section @sec:compiler-flags)],
      [Stack protector, fortified C library calls, stack clash protection,
      control-flow protection, cleared registers, full RELRO, #acs("PIE"),
      no executable stack],
    [T-17: the same defect, after it led to code execution in the server],
      [Defense in depth: privilege drop and namespaces (section
      @sec:isolation), systemd sandbox (section @sec:systemd-sandbox)],
      [Permanent change of the user and group #ac("ID", pl: true)\;
      mount, cgroup and network namespaces; capability bounding set, system
      call filter, read-only file system of the unit],
    [T-2: unprivileged local user calling privileged operations],
      [Primary: access control of the privileged operations (section
      @sec:isolation). Defense in depth behind the socket mode: the peer
      check on every call of the privileged #ac("RPC") socket],
      [Socket mode 0600 of the privileged #ac("RPC") socket; `SO_PEERCRED`
      for the privileged commands of the #ac("EGD") socket; `CAP_SYS_ADMIN`
      for the privileged #ac("IOCTL", pl: true) of the #ac("CUSE") daemons
      and of `esdm_cdev`. A #ac("CUSE") daemon with `--pid_namespace`
      accepts the user root instead],
    [T-8: state obtained from swap space, a core dump or a forked
      process],
      [Primary: secrets in memory (section @sec:secrets)],
      [Wiping after use, locked memory, no core dump, no output in a
      forked child, which wipes the states of the builtin
      #ac("DRNG", pl: true)],
    [T-8: residual data in a register or a stack slot],
      [Defense in depth behind the wiping: cleared call-used registers
      (section @sec:compiler-flags)],
      [`-fzero-call-used-regs=used-gpr`],
    [T-24: memory of the server read from another process through a
      microarchitectural defect of the #ac("CPU")],
      [Defense in depth behind the mitigations of the platform: bounded
      life of secrets in memory (sections @sec:secrets and @sec:aux-pool)],
      [Wiping after use; retirement of the blocks and of the input hash of
      the auxiliary pool at the maximum age `aux-block-max-age`, with a
      fuzz per block],
    [T-15: false provider of the external entropy source],
      [Primary: check of the peer of the provider socket (sections
      @sec:bounded-input and @sec:ext-es)],
      [`SO_PEERCRED`: root or `es_ext_peer_uid`],
    [T-16: stalling device or provider],
      [Primary: deadlines (section @sec:bounded-input)],
      [A deadline of 2 seconds per read; the entropy source is skipped
      (section @sec:seeding-slow)],
    [T-5, T-18: output before the #ac("ESDM") is operational or after a
      failed self test],
      [Enforcement of a treatment by cryptography: output gate (section
      @sec:output-gate)],
      [Checks before every chunk of output],
    [T-17: defect in the kernel modules],
      [Defense in depth: the hardening of the kernel build, wiped buffers
      (section @sec:kernel-module-hardening)],
      [The compiler flags of the kernel the module is built for;
      `kvfree_sensitive`, `memzero_explicit`],
  )
}
, caption: [Threats and the hardening measures that counter them])
<tab:hardening-threats>

#figure(
{
  show: small-table
  table(columns: (0.9fr, 0.9fr, 1.6fr),
    table.header([Threat, measure], [Condition], [Verification]),
    [T-13, T-14: bounded input], [None],
      [Tests "RPC server robustness" and "EGD server raw
      protocol", fuzzers (section @sec:fuzzing)],
    [T-17: compiler and linker hardening],
      [Three flags only where the compiler accepts them; fortification with
      optimization only],
      [The build configuration; no test inspects the binaries],
    [T-17: privilege drop and namespaces, systemd sandbox],
      [The sandbox only under systemd with the shipped units],
      [The units are started by the virtual machine tests (section
      @sec:vm-tests); no test probes a restriction from inside],
    [T-2: access control of the privileged operations, peer check],
      [None],
      [Tests "RPC privileged calls of a non-root peer", "EGD server raw
      protocol", "CUSE device handlers" and "esdm_cdev unprivileged ioctls";
      property `PrivAuthorized` of the model of section @sec:fv-rpc-server.
      The first test requires root (table @tab:validation-threats, T-2)],
    [T-8: secrets in memory],
      [Locking and the core dump settings only with `--memlock`],
      [Object code of the wiping recorded in the source; test "ESDM in a
      forked process"; locking and core dumps not tested],
    [T-8: cleared call-used registers],
      [Where the compiler accepts the
      flag], [The build configuration],
    [T-24: bounded life of secrets in memory], [The retirement requires a
      clock; without one the pool withdraws all credit],
      [Test "ESDM aux pool XDRBG-256": a block and the input hash are retired
      after the maximum age, a block not before the maximum age less the
      fuzz. No test mounts such an attack],
    [T-15: check of the peer of the provider socket], [None],
      [Test "External ES source of the ESDM"],
    [T-16: deadlines], [None], [Tests "ES bounded device
      read", "ES Linux HW Random" and "External ES source of the ESDM"
      for the mechanism; no test asserts the value of 2 seconds],
    [T-5, T-18: output gate], [None],
      [Test "ESDM security - self tests"; model of section
      @sec:fv-selftest],
    [T-17: the hardening of the kernel build, wiped buffers],
      [As the kernel is configured],
      [Builds against each supported kernel with the warnings as errors],
  )
}
, caption: [The hardening measures of table @tab:hardening-threats, their
  conditions and their verification]) <tab:hardening-verification>

#par(first-line-indent: 0pt)[The other threats of table @tab:threats have
no primary measure in this chapter:]

- T-1, T-3, T-4 and T-9 to T-12 are treated by the cryptographic and
  algorithmic mechanisms of the design, e.g. the attacker who influences
  entropy sources by the health tests and the entropy rates (section
  @sec:health-tests).

- T-6, T-7 and T-19 are accepted: the local user who consumes the entropy
  of the seed and prediction resistance paths, the local user who forces
  the fallback of the drop-in interfaces and the end of the server.
  Section @sec:attacker-model gives the reasons and the interfaces that
  avoid the fallback.

- T-20 to T-23 are out of scope by the assumptions of section
  @sec:attacker-model. Of these, AS-USER imposes a duty on the operator: to
  run the daemons as a user that nothing else uses (section
  @sec:usage-hardening).

#par(first-line-indent: 0pt)[Table @tab:validation-threats of section
@sec:validation states for every threat the verification that is necessary,
the verification that exists and the tests that remain for the use in
practice; the verification entries of this chapter agree with it.]

== Compiler and Linker Hardening <sec:compiler-flags>

The goal is that no build of the #ac("ESDM") lacks the hardening that the
compiler and the linker offer. All flags of this section are defense in
depth: they limit what an attacker can achieve through a memory-safety
defect, e.g. in the parser of an interface. None of them removes a defect.

/ Technology: GCC and Clang offer, under options of the same names
  @gcc-manual @clang-cmdline: a stack protector (`-fstack-protector-strong`),
  stack clash protection (`-fstack-clash-protection`), control-flow
  protection (`-fcf-protection`, Intel #ac("CET")), the clearing of call-used registers on
  return (`-fzero-call-used-regs`) and the initialization of automatic
  variables (`-ftrivial-auto-var-init`). The C library offers fortified
  string and memory functions (`_FORTIFY_SOURCE`, level 3 since glibc 2.34
  @glibc-news-234). GCC 14 combines a set of them under `-fhardened`:
  `-D_FORTIFY_SOURCE=3`, `-D_GLIBCXX_ASSERTIONS`,
  `-ftrivial-auto-var-init=zero`, `-fPIE -pie -Wl,-z,relro,-z,now`,
  `-fstack-protector-strong`, `-fstack-clash-protection` and, on x86,
  `-fcf-protection=full` @gcc-manual.

/ Used: The build sets the flags of table @tab:compiler-flags without any
  option (`meson.build`):

  ```meson
  # Hardening Compiler flags
  add_global_arguments([ '-fstack-protector-strong',
  		       '-fwrapv',
  		       '--param', 'ssp-buffer-size=4',
  		       '-fvisibility=hidden',
  		       '-Wconversion', '-Wcast-align',
  		       '-Wmissing-field-initializers', '-Wshadow',
  		       '-Wmissing-prototypes', '-Wswitch-enum', '-Wformat=2',
  		       ], language : 'c')
  ```

  With the Botan crypto backend, the C++ code is compiled with the same
  flags. The #ac("PIE") and the #ac("LTO") of the table are defaults of the
  project (`b_pie=true`, `b_lto=true`).

/ Availability: Table @tab:compiler-flags gives the first GCC release of
  each flag and how the build applies it. The build probes three flags with
  `cc.has_argument` and silently omits those that the
  compiler rejects: `-fzero-call-used-regs=used-gpr`,
  `-fstack-clash-protection` and `-fcf-protection=full`. Such a build is
  complete but lacks that protection. It passes all other flags without a
  probe: a compiler that rejects one of them fails the build. The build
  does not probe `-D_FORTIFY_SOURCE=3` either. Level 3 requires glibc 2.34
  @glibc-news-234 and `__builtin_dynamic_object_size`, which GCC supports
  from version 12 on @gcc12-changes; this document does not state how an
  older C library or compiler treats the level.

/ Cost: The repository holds no measurement of the cost of these flags, and
  this document states none. `-fwrapv` enables some optimizations and
  disables others @gcc-manual. Fortification requires optimization, so a
  build with `optimization=0` has none.

/ Decision: Every measure of `-fhardened` is used except two.
  `-D_GLIBCXX_ASSERTIONS`, which concerns the C++ standard library and so
  the Botan crypto backend only, and `-ftrivial-auto-var-init` are not set;
  neither the source tree nor its history records a decision on them. The
  #ac("ESDM") sets the flags individually instead of `-fhardened`, which
  exists only from GCC 14 on.
  `-fwrapv` defines the overflow of signed arithmetic as wrapping
  @gcc-manual: as defense in depth against an arithmetic defect, the compiler
  then does not optimize on the assumption that the overflow cannot
  occur.

/ Verification: The build configuration itself. No test and no step of the
  #ac("CI") inspects the built binaries for the flags.

#figure(
  table(columns: (auto, 1.4fr, 1.25fr),
    table.header([Flag], [Effect], [First GCC release, application]),
    [`-fstack-protector-strong`], [A guard variable in every function with
      local arrays or references to its frame, checked on return
      @gcc-manual],
      [4.9 @gcc-option-history, unconditional],
    [`-D_FORTIFY_SOURCE=3`], [Checked string and memory functions, with
      sizes known at run time],
      [12 with glibc 2.34, with optimization only],
    [`-fstack-clash-protection`], [Stack allocated one page at a time and
      each page accessed, so that an allocation cannot jump over the guard
      page @gcc-manual],
      [8 @gcc8-changes, probed],
    [`-fcf-protection=full`], [Checks that the targets of indirect
      branches and returns are valid (Intel #acs("CET")) @gcc-manual],
      [8 @gcc8-changes, probed; x86 only],
    [`-fzero-call-used-regs=used-gpr`], [Call-used general purpose
      registers that a function used are cleared on return, against
      information leakage through registers and the reuse of code
      fragments @gcc-manual],
      [11 @gcc-option-history, probed],
    [`-fwrapv`], [Signed overflow wraps instead of being undefined],
      [Unconditional],
    [`-fvisibility=hidden`, version scripts], [Only the #ac("API") is exported:
      `libesdm` and `libesdm_es_ext` list their symbols], [Unconditional],
    [#acs("PIE") (`b_pie`), `-z relro -z now`], [Address space
      layout randomization of the executables, read-only relocations
      resolved at start],
      [`b_pie=true` as a default of the project, which a build can
      override; the linker flags unconditional],
    [`-z noexecstack`], [No executable stack], [Unconditional],
    [`--gc-sections`, #acs("LTO")], [Unused code removed], [`--gc-sections`
      unconditional; `b_lto=true` as a default of the project],
  ),
  caption: [The hardening flags of the build],
) <tab:compiler-flags>

The warnings comprise those of meson's level 3 (`-Wall -Wextra -Wpedantic`)
and further ones. Sections @sec:sanitizers and @sec:fuzzing describe the
sanitizers, the static analysis and the fuzzers that additionally check the
code.

== Secrets in Memory <sec:secrets>

The goal is that no secret outlives its use in memory, in swap space, in a
core dump or in a forked process. This is the treatment of
the threat T-8 of table @tab:threats.

/ Technology: The C library offers `explicit_bzero(3)` since glibc 2.25;
  the kernel offers `mlockall(2)` with `MCL_ONFAULT` since Linux 4.4, the
  dumpable flag of a process (`PR_SET_DUMPABLE`), the core size limit
  `RLIMIT_CORE` and `madvise(2)` with `MADV_DONTDUMP` since Linux 3.4 and
  `MADV_WIPEONFORK` since Linux 4.14 @linux-man-pages.

/ Used – wiping: Seed buffers, #ac("DRNG") states, keys, the blocks of the
  auxiliary pool with the digests they are formed from and the seed bits
  they are delivered as (section @sec:aux-pool), and the buffers of every
  #ac("RPC") request are wiped as soon as they are no longer needed, with a
  `memset` that the compiler cannot remove as a dead store
  (`common/memset_secure.h`):

  ```c
  static inline void memset_secure(void *s, int c, size_t n)
  {
  	memset(s, c, n);
  	__asm__ __volatile__("" : : "r"(s) : "memory");
  }
  ```

  The #acs("PKCS")\#11 provider wipes its #ac("PIN") after the login.

/ Used – locking and core dumps: `esdm-server --memlock`, which the systemd
  unit passes, locks all memory of the server against being swapped out
  (`mlockall` with `MCL_CURRENT`, `MCL_FUTURE` and `MCL_ONFAULT`), makes the
  process not dumpable and sets a core size limit of 0
  (`frontends/server/server_main.c`); the unit sets `LimitCORE=0` as well.
  The state of the builtin ChaCha20 #ac("DRNG") is locked separately
  (`mlock` in `crypto/chacha20_drng.c`). The #acs("PKCS")\#11 provider makes
  itself not dumpable, which excludes it from core dumps and from
  `ptrace(2)` by its user.

/ Used – fork: In a child forked from a process that runs the #ac("ESDM")
  library, every call for random data or a seed fails with `-EOPNOTSUPP`
  (`pthread_atfork` handler `esdm_drng_mgr_atfork_child`). The handler wipes
  and frees the states of the builtin #ac("DRNG", pl: true) only, the Hash
  #ac("DRBG") and the ChaCha20 #ac("DRNG") (`esdm_drng_wipe_forked`). It
  takes no lock, as a lock may be held by a thread that does not exist in
  the child. It leaves the state of a #ac("DRNG") of another crypto library
  in place, as the release may hang on a lock held in that library (comments
  in `esdm/esdm_drng_mgr.c`). The auxiliary pool, the pools of the
  #acs("eBPF")-based entropy sources and the seed buffers stay in the memory
  of the child as well.

/ Availability: `memset_secure` requires the inline assembly of GCC and Clang
  and no library function. `MCL_ONFAULT` requires Linux 4.4; on an older
  kernel `mlockall` fails and the server exits, as it does when any step of
  `--memlock` fails. The lock of the ChaCha20 state is attempted in every
  process; the #ac("DRNG") continues without it when the kernel refuses
  the lock for lack of privilege or of locked memory (`EPERM`, `EAGAIN`).

/ Cost: Locked memory cannot be swapped out. `MCL_ONFAULT` locks the pages
  that were touched instead of every mapped page, which keeps the stacks of
  the threads and the reservations of the allocator out of the locked set
  (comment in `server_main.c`). The server raises its limit of locked
  memory to infinity for the lock; the unit sets `LimitMEMLOCK=infinity` and
  keeps `CAP_SYS_RESOURCE` in the capability bounding set.

/ Decision: Three settings act together, each for a reason. The dumpable
  flag is cleared because a core size limit alone does not prevent a core
  dump that the kernel pipes to a program: `RLIMIT_CORE` is not enforced
  for such dumps @linux-man-pages. The core size limit is set in addition
  because the kernel resets the dumpable flag to the value of
  `fs.suid_dumpable` when the effective user #ac("ID") changes
  @linux-man-pages. The privilege drop changes it, and systemd sets
  `fs.suid_dumpable` to 2 @systemd-coredump. The limit survives the drop,
  and `systemd-coredump` processes a core dump only when the limit of the
  process permits it @systemd-coredump. The #ac("ESDM") uses its own
  `memset_secure` instead of `explicit_bzero`, a fork handler instead of
  `MADV_WIPEONFORK` and the dumpable flag instead of `MADV_DONTDUMP`. The
  sources record the choice of the barrier of `memset_secure` among four
  candidates and no comparison with the other functions. `--memlock` is
  an option and not unconditional; the sources record no reason for that.

/ Verification: The header comment of `common/memset_secure.h` records the
  object code that GCC and Clang generate for the barrier at `-O3`. The test
  suite checks that a forked child delivers no output (section
  @sec:test-suite, test "ESDM in a forked process"). It does not check the
  effect of the memory locking and of the core dump settings. Without
  `--memlock`, the server applies neither.

== Privileges and Isolation <sec:isolation>

The goal is that a defect in the code that serves clients cannot be
exploited with the privileges of root. The access control of the privileged
operations in this section is the treatment of T-2, the unprivileged local
user who calls them; the privilege drop and the namespaces are defense in
depth behind the bounded input (section @sec:bounded-input, T-17): they
limit what code execution in the server, gained through a memory-safety
defect, can reach.

/ Technology: Linux offers the permanent change of the user and group
  #ac("ID", pl: true), namespaces (`unshare(2)`), system call filters
  (`seccomp(2)`) and Landlock access rules (`landlock(7)`)
  @linux-man-pages.

/ Used: `esdm-server` uses its root privileges only for its initialization,
  in the order of figure @fig:server-startup, and drops them permanently
  before it serves any client. It enters its own mount, cgroup and network
  namespaces (`linux_isolate_namespace` in `common/linux_support.c`) and,
  with `--pid_namespace`, a #ac("PID") namespace.

/ Availability: Of the namespaces used, the cgroup namespace is the newest;
  `unshare(2)` offers it since Linux 4.6 @linux-man-pages. A failure to
  enter the namespaces or to drop the privileges aborts the start-up
  (`esdm_rpc_server_init`).

/ Cost: None measured. The network namespace leaves the server without a
  network, which it does not use.

/ Decision: The #ac("IPC") namespace is not unshared, as the clients reach
  the semaphores and the status shared memory segment of the server through
  it (comment in `linux_isolate_namespace`). The #ac("ESDM") installs no
  system call filter and no Landlock rules of its own. The system call
  filter is that of the systemd unit (section @sec:systemd-sandbox); an
  installation that starts the server without the unit has none. The sources
  record no reason for the absence of a filter in the code.

/ Verification: The model of section @sec:fv-supervisor and the test
  "esdm-server without its supervisor" of the suite `server` verify the
  supervision in the #ac("PID") namespace. The test "RPC privileged calls of
  a non-root peer" of the suite `rpc_client` verifies the socket mode and
  the peer check of every privileged #ac("RPC") call, each separately, as
  root only (table @tab:validation-threats, T-2). This chapter names no test
  that checks the user and the namespaces of the running server.

#figure(
  image("../figures/server-startup.svg", width: 50%),
  placement: auto,
  caption: [The start-up of `esdm-server`],
) <fig:server-startup>

After the drop, the server cannot regain root privileges: it changes its real,
effective and saved user and group #ac("ID", pl: true) and drops its
supplementary groups. The drop isolates the server from the other users of
the system, not from the processes of the user it drops to: with the default
`nobody`, which other software shares, the isolation is weaker than the
attacker model assumes (section @sec:attacker-model), and the daemons are to
run as a user that nothing else uses (option `--username`, section
@sec:usage-hardening). `esdm-proc` has no such option and always drops to
`nobody`. Every
privileged #ac("RPC") call (listed in section @sec:if-rpc-p) checks, in
addition to the socket mode of 0600, that the peer is root (`SO_PEERCRED`,
`service-rpc/server/esdm_rpc_server.c`); the #ac("EGD") interface likewise
credits written data and accepts its administrative commands for root only.
The #ac("CUSE") daemons relinquish their privileges temporarily and regain
them only for the device operations that require them. They accept the
privileged #ac("IOCTL", pl: true) only from callers with `CAP_SYS_ADMIN`. A
daemon that cannot look up its caller, as with `--pid_namespace`, accepts
the user root instead, with or without the capability
(`esdm_cuse_client_privileged`).

With `--pid_namespace`, the server and the #ac("CUSE") daemons run as the
init process of their own #ac("PID") namespace, in which they see no other
process, and the process that was started remains outside as the supervisor
that forwards the signals (IF-SIG.1, section @sec:if-sig). No daemon
continues to serve after its supervisor has ended: the kernel notifies it
of the end, whatever its cause, and the daemon shuts down.

== The systemd Sandbox <sec:systemd-sandbox>

The systemd units confine the daemons further than the code can: the
restrictions hold from the first instruction of a daemon and do not depend
on its code being correct. The sandbox is defense in depth behind the
privilege drop and the bounded input: it limits what code execution in a
daemon can reach.

/ Technology: The service manager systemd offers per unit a capability
  bounding set, mount and network namespaces, a device policy, protections
  of kernel interfaces and a system call filter, which it implements with
  seccomp @systemd-exec.

/ Used: `esdm-server` runs with a capability bounding set of
  `CAP_SYS_ADMIN`, `CAP_SETUID`,
  `CAP_SETGID`, `CAP_KILL` and `CAP_SYS_RESOURCE`, a read-only file system
  except `/run` (`ProtectSystem=strict`), no network (`PrivateNetwork`,
  `IPAddressDeny=any`, `RestrictAddressFamilies=AF_UNIX`, with `AF_ALG` added
  in a build with `es_jent_kernel`), protected kernel tunables, modules, logs
  and clock, a strict device policy, a system call
  filter, `NoNewPrivileges`, `MemoryDenyWriteExecute`, `LockPersonality` and
  `RestrictSUIDSGID` (`frontends/server/esdm-server.service.in`). The unit
  grants the five capabilities as ambient capabilities as well
  (`AmbientCapabilities`). In a build with an #acs("eBPF")-based entropy
  source, it adds `CAP_BPF` and `CAP_PERFMON` to the bounding set and the
  system calls `bpf` and `perf_event_open` to the filter
  (`frontends/server/meson.build`).

/ Availability: The newest directive of the server unit is `ProtectProc`,
  which systemd offers from version 247 on @systemd-exec. An installation
  without systemd has no sandbox.

/ Cost: None measured.

/ Decision: The comments in the units explain the gaps. `@privileged`
  remains allowed, as it contains the system calls of the privilege drop, and
  `ProcSubset=pid` is not set, as it would hide
  `/proc/sys/crypto/fips_enabled`. The #ac("CUSE") daemons and `esdm-proc` mount
  over `/dev` and `/proc`, which must reach the host, so they omit the
  mount namespacing options. The kernel seeder, the suspend helper, the
  resume helper and the unit waiting for the seeding keep these options. The
  kernel seeder keeps `CAP_SYS_ADMIN` for the #ac("IOCTL", pl: true) of the
  kernel, and the suspend helper keeps `CAP_KILL` to signal the server. The
  resume helper and the unit waiting for the seeding have no capability, and
  the latter runs as a dynamic user.

/ Verification: The virtual machine tests start the daemons from their units
  (section @sec:vm-tests); one of them checks that the sandbox leaves the
  #ac("FIPS") mode of the kernel visible to the server. No test probes a
  restriction of the sandbox from inside a daemon.

== Kernel Modules <sec:kernel-module-hardening>

The kernel modules `esdm_es` and `esdm_cdev` run in the domain D-KERNEL
(table @tab:domains), which the attacker model trusts. Their hardening is
defense in depth against a defect in the modules themselves.

/ Technology: The hardening of the kernel itself, which its configuration
  selects, and the kernel functions `memzero_explicit` and
  `kvfree_sensitive` for wiping.

/ Used: The makefiles of the modules add include paths and definitions
  only (`kernel/esdm_es/Makefile`, `kernel/esdm_cdev/Makefile`), so the
  modules are compiled with the flags of the kernel they are built for. The
  modules free their buffers with `kvfree_sensitive` and clear them with
  `memzero_explicit`. `/dev/esdm_es` is opened with `CAP_SYS_ADMIN` only.

/ Availability: As the kernel is configured; the modules add no hardening
  option of their own.

/ Cost: None beyond that of the kernel configuration.

/ Decision: The build system of the kernel builds the modules and
  determines their flags.

/ Verification: The modules build with `W=1` and every warning as an error
  against each supported kernel (`flake.nix`).

== Bounded Input <sec:bounded-input>

The goal is that no client and no entropy source provider exhausts the
memory, the descriptors or the workers of the server. Every input therefore
has a fixed bound. This treats the threats T-13 to T-16 of table
@tab:threats.

An #ac("RPC") message has at most 64 KiB. The header
length and the method index are checked before anything is unpacked, and
unpacking allocates from an overflow-checked area of fixed size. A worker
serves at most 1024 connections and closes idle ones after 2 seconds, the
default of the build option `esdm-server-rpc-idle-timeout-usec`.
The #ac("EGD") server accepts
at most 2048 connections and transfers at most 255 bytes per command of the
original protocol and 64 KiB per bulk or status command. It abandons
a client that stalls a write for 30 seconds and never blocks its single
worker on a client. It has no idle timeout and no limit per user, and its
sockets are open to every user (mode 0666): a local user who holds all
connections denies the interfaces that rest on #ac("EGD"), which have no
fallback (T-6).

An external entropy source provider must run as root or
as `es_ext_peer_uid`, is self tested on every connection and timed out
after 2 seconds. Signal handlers only set flags, and every error path of
the C code passes through the same checking macros (`common/ret_checkers.h`).
Sections @sec:if-rpc-framing, @sec:if-egd and @sec:ext-es specify the
interfaces these bounds belong to.

The tests cover part of these bounds: "RPC server robustness" the idle
timer, "EGD server raw protocol" the wire protocol and that a waiting client
does not block the worker, "External ES source of the ESDM" the check of the
provider and its deadline, "ES bounded device read" the deadline of a device
(section @sec:test-suite). The fuzzing harnesses cover the #ac("RPC") and
the #ac("EGD") input and both sides of the protocol of the external
entropy source (section @sec:fuzzing). Table @tab:validation-threats states
the gaps.

== Output Only After Self Tests and Seeding <sec:output-gate>

The #ac("ESDM") delivers no random number before the self tests of its
cryptographic primitives have passed and its initial #ac("DRNG") is fully
seeded; a failed self test stops all output permanently, and a passing test
never clears a failure. The gate treats the threats T-5 and T-18 of table @tab:threats (DD-7 and
DD-10 of section @sec:rationale). It serves the second part of the asset A-AVAIL and meets the requirement of
#ac("SP") 800-90C section 8.1.2.2 to terminate the operation on a failure of
a component that is not an entropy source (section @sec:sp80090c). Section
@sec:self-tests specifies the self tests,
their schedule and the integrity test of the #ac("FIPS") mode, section
@sec:seed-levels the fully seeded level. The test "ESDM security - self
tests" verifies that a failed self test stops all output (section
@sec:security-tests). Chapter @sec:integrations shows how the integrations
preserve this property.

== Options and Defaults That Weaken Hardening <sec:weakening-options>

#warning-note[The build options `testmode`, `memory-debug` and `fuzzing`,
all disabled by default, must not be set in a production build: `testmode`
compiles in fault injection and test hooks and moves the sockets to `/tmp`,
`memory-debug` changes the allocator, and `fuzzing` exposes entry points for
the fuzzers.]

Two defaults weaken the hardening without a build option: the SELinux
policy of `esdm-proc` in `addon/` is permissive, and the #ac("CUSE") daemons
fall back to the kernel devices while the #ac("ESDM") server cannot be
reached (table @tab:interfaces).
