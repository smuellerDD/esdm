#import "../template.typ": *

= Testing the ESDM <sec:testing>

This chapter addresses auditors and developers. It describes how the
#ac("ESDM") is tested, from the functional test suite to fuzzing, the security
tests, sanitizers and static analysis, virtual machines and coverage. It also
states what is not tested automatically. The entropy assessments of chapters @sec:kernel-es-assessment and
@sec:ebpf-assessment, the self tests that the #ac("ESDM") runs (section
@sec:self-tests) and the model checking of chapter @sec:formal-verification
complement it. Figure @fig:testing shows where each kind
of test runs. Section @sec:validation relates the tests to the goals, the
regulatory requirements, the threats and the design decisions, and states
what is not verified.

#figure(
  image("../figures/testing.svg", width: 100%),
  caption: [Where the tests run],
) <fig:testing>

== The Test Suite <sec:test-suite>

`meson test` runs 177 tests in 20 suites, one per directory below
`tests/` (`core` for `tests/esdm`). The count holds for the build of the
listing below, i.e. test mode with the defaults otherwise, in the
development shell of the flake (`meson test --list`); the build options
`fuzzing` and `openssl-rand-provider` add two more suites. The suites
comprise unit tests and known-answer tests of the cryptographic primitives,
every entropy source, the health tests of the kernel module in user space
(suite `kernel_health`), the #ac("ESDM") core with its seeding, reseeding,
status and compliance modes, every #ac("RPC") call, the #ac("CUSE"),
`getrandom` and `/proc` frontends, the #ac("EGD") server and
client, the kernel seeder, the OpenSSL providers, `esdm_cdev`, the external
entropy source providers, `esdm-tool` and `esdm-server`:

```sh
meson setup build -Dtestmode=enabled
meson test -C build                      # every suite
meson test -C build --suite core         # one suite
sudo meson test -C build --suite cuse    # the tests that need root
```

A test that lacks root rights, a device or test mode is skipped (exit code 77)
instead of failing. Each test of the servers starts its own `esdm-server`
and waits for its socket. As root, these tests isolate themselves in mount
and #ac("IPC") namespaces with a private `/dev/shm` and `/tmp`
(`tests/test_namespace.h`), and the in-process tests in their own #ac("IPC")
namespace (`tests/test_ipc_ns.c`), so that tests running in parallel do not
share the shared memory segment or the semaphores of the #ac("ESDM").

#paragraph[Test mode][The build option `testmode` compiles the hooks that
the suite requires into the #ac("ESDM"): recording the seed entropy, failing
the next reads of the Jitter #acs("RNG") or the #ac("CPU") source, disabling
the fallback of the #ac("CUSE") daemons, setters for the reseed thresholds,
self test failure injection, a self test interval of 1 second instead of
600, and an #ac("RPC") server in the process of the test. It moves the
sockets, the shared memory and the #ac("CUSE") devices to separate names, so
that a test build does not interfere with an installed #ac("ESDM").]

#warning-note[Never enable `testmode` in production: its hooks inject
faults and its sockets are located in `/tmp`, a directory writable by every
user.]

== Running and Writing Tests <sec:writing-tests>

```sh
meson test -C build --list               # the tests and their suites
meson test -C build 'ESDM status text' -v   # one test, its output shown
meson test -C build --suite core --repeat 20   # flaky ones show up
meson test -C build --gdb 'ESDM status text'   # under the debugger
```

`build/meson-logs/testlog.txt` holds the output of every test of the last
run. A new test is a program in the directory of its component below
`tests/`, registered in that directory's `meson.build` with `test()` and the
suite of the directory; it returns 0 on success, 77 when it cannot run – no
root, no device, no test mode – and any other value on failure. The headers at
the top of `tests/` support the tests:

/ `test_run.h`: Runs an installed program with arguments and collects its
  output, for tests of the command lines.
/ `test_wait.h`: Waits until a daemon started by the test has created its
  socket or device, of the right type, instead of sleeping for a fixed time.
/ `test_namespace.h`, `test_ipc_ns.c`: Set up the namespaces that separate
  tests running in parallel (section @sec:test-suite).
/ `status_json_check.h`, `es_state_check.h`: Check the #ac("JSON") status
  of the #ac("ESDM") and the state an entropy source reports.
/ `test_plan.h`: Prints the plan of a test – its steps and the conditions it
  checks, with their values – for the report of the security tests (section
  @sec:security-tests).

== Fuzzing <sec:fuzzing>

The build option `fuzzing` builds libFuzzer harnesses for the input that the
#ac("ESDM") receives from other parties: the #ac("RPC") requests and
responses and their codec, the #ac("RPC") client, the #ac("EGD") server and
client, the library #ac("API"), the protocol of the external entropy source
and, with `openssl-rand-provider`, the five OpenSSL providers. The protocol
of the external entropy source has three harnesses: `es_ext_protocol_fuzz` calls
the checks of a request, a response, a status, a name and a text, which both
sides compile; `es_ext_request_fuzz` sends messages to the provider server
of `libesdm_es_ext`; `es_ext_response_fuzz` answers the requests of the
external entropy source of the #ac("ESDM") as a provider. Every
harness has a replay driver that requires no fuzzing engine; with it,
`meson test` replays seed inputs generated in code (suite `fuzz`, tests
"Fuzz seeds - …"):

```sh
CC=clang meson setup build-fuzz -Dfuzzing=enabled \
    -Dopenssl-rand-provider=enabled \
    -Db_sanitize=address,undefined -Db_lundef=false
ninja -C build-fuzz
mkdir corpus
build-fuzz/tests/fuzz/rpc_response_fuzz_replay --dump-corpus corpus
build-fuzz/tests/fuzz/rpc_response_fuzz corpus
```

A finding can be replayed with any compiler:
`rpc_response_fuzz_replay crash-<hash>`.
`tests/fuzz/README.md` gives the details and the throughput of each harness.
The package `esdm-fuzz` of the flake, which is its check `fuzz_replay`,
builds the harnesses in this way, fails when a harness has no libFuzzer
binary and runs the suite `fuzz`. It replays the seed inputs and does not
fuzz.

== Security Tests <sec:security-tests>

The suite `security` checks one security property per test, in test mode,
unprivileged:

- The output reaches more than 6 bits of min-entropy per byte
  (#ac("SP") 800-90B non-#ac("IID") estimate of 1 MiB, skipped without
  `ea_non_iid`).
- A failed self test stops all output and the periodic self test worker.
- With the Jitter #acs("RNG") as the only credited source, output stops
  once it fails. This holds for OpenSSL through the provider as well, for
  random bits and #ac("ECDSA") keys.
- The #ac("DRNG") reseeds on its interval and on a lowered request
  threshold.

#par(first-line-indent: 0pt)[Each
test prints its property, plan and steps, which
`nix build .#esdm-security-report` typesets into a report: per test its
headline, description, plan, output and code.]

== Sanitizers and Static Analysis <sec:sanitizers>

#ac("CI", cap: true) builds the #ac("ESDM") with the address and undefined
behavior sanitizers, runs the suite and a stress run of `esdm-tool` against a
server as root and searches the server log for findings. The package
`esdm-tsan` runs the suite with the thread sanitizer. The build option
`memory-debug` enables the consistency checks of the glibc allocator. CodeQL
analyzes every push to the master branch, every pull request against it and,
weekly, the master branch. The compiler warnings are those of meson's warning
level 3 and the further ones of section @sec:compiler-flags; the kernel
modules build with `W=1` and every warning as an error, against each
supported kernel.

== Virtual Machine Tests <sec:vm-tests>

The Nix flake boots NixOS virtual machines for the tests that require a kernel:

#figure(
  table(columns: (auto, 1fr),
    table.header([Check], [Boots and asserts]),
    [`live_*`], [The patched kernel with `esdm_es` and a #ac("TPM"), the latest
    kernel in addition with `fips=1`: the
      #ac("ESDM") fully seeded, the interrupt and scheduler sources credited,
      the #ac("CUSE") `/dev/random`, 25 start-up loops],
    [`ebpf_*`], [A stock kernel: the #ac("eBPF") programs load, the scheduler
      source reaches its level and stays bounded, wiped buffers on stop],
    [`cdev_*`], [`esdm_cdev`: about 20 subtests of the devices, the
    #ac("IOCTL", pl: true),
      restarts, an unreachable #ac("ESDM") and a fake #ac("EGD") server, no
      oops],
    [`events_*`], [A stock kernel with `esdm_es` built without an entropy
      source: the server logs a suspend and the resume that the module
      reports and reseeds its #ac("DRNG", pl: true) after the resume],
    [`ebpf_raw`], [One million raw deltas through the #ac("SP") 800-90B tool],
    [`egd_gnupg`], [libgcrypt with #ac("EGD") as its only source: random
    numbers,
      key generation, encryption, a restart of the #ac("ESDM")],
    [`egd_openssh`], [`sshd` through the #ac("EGD") provider under its seccomp
      filter: four key exchanges, no SIGSYS],
  ),
  caption: [The virtual machine tests of the Nix flake],
) <tab:vm-tests>

== Continuous Integration <sec:ci>

On every push to the master branch and on every pull request, #ac("CI")
builds and tests on Ubuntu 22.04, 24.04 and 26.04, on x86_64 and arm64, with
every crypto backend (builtin, OpenSSL, Botan, leancrypto, GnuTLS), with the
external entropy source providers, with the Jitter #acs("RNG") 3.6.3, 3.7.0
and its master branch, with the sanitizers and with the #acs("eBPF")-based
scheduler entropy source including a raw collection. It builds the kernel
modules against every supported kernel on x86_64 and arm64 and boots the
`live`, `ebpf` and `cdev` machines of each on x86_64. It builds this
documentation when the documentation or the flake changes.

The workflow `nix.yml` has one job per check `config_*` and `fuzz_*` of the
flake, on x86_64. A check `config_<name>` is the package
`esdm-config-<name>`: a build with the options of one configuration of
chapter @sec:configurations (table @tab:config-checks), whose check phase
runs `meson test` as an unprivileged user in the sandbox of the build. Every
option that the table does not name has its default of `meson_options.txt`,
except four that concern no configuration: `testmode`, `werror`,
`selinux=disabled` and `openssl-rand-provider=enabled`. The package takes the
source and the build inputs of the package `esdm` of the flake and none of
its meson options, as that package selects a #ac("DRNG") and entropy rates
that no configuration documents. The defaults select the builtin crypto backend
with the Hash #ac("DRBG") with SHA-512 of #ac("SP") 800-90A (section
@sec:sp80090c, item 1). The check `config_rejected`
succeeds when `meson setup` refuses `ais2031_drg3` together with
`ais2031_drg4` (section @sec:drg3-drg4). Section @sec:fuzzing describes
the check `fuzz_replay`. Section @sec:test-gaps states
the limits of these checks.

#figure({
  show: small-table
  table(columns: (auto, 1fr),
    table.header([Check], [Options of the configuration]),
    [`config_sp80090c`], [`sp80090c`, `es_jent_entropy_rate=256`, and 0 for
      `es_cpu_entropy_rate`, `es_hwrand_entropy_rate`,
      `es_tpm2_entropy_rate`, `es_jent_kernel_entropy_rate` and
      `es_ext_entropy_rate`],
    [`config_fips140`], [`fips140` and the entropy rates of
      `config_sp80090c`],
    [`config_ntg1-jent`], [`es_jent_ntg1` and 0 for `es_irq_entropy_rate`,
      `es_kernel_entropy_rate`, `es_cpu_entropy_rate`,
      `es_jent_kernel_entropy_rate` and `es_ext_entropy_rate`],
    [`config_drg3`], [`ais2031_drg3`],
    [`config_drg3-ntg1-jent`], [`ais2031_drg3`, `es_jent_ntg1` and the
      entropy rates of `config_ntg1-jent`],
    [`config_drg4`], [`ais2031_drg4`, `es_cpu_entropy_rate=256`, and 0 for
      `es_irq_entropy_rate`, `es_sched_entropy_rate`,
      `es_irq_ebpf_entropy_rate`, `es_sched_ebpf_entropy_rate`,
      `es_jent_entropy_rate`, `es_jent_kernel_entropy_rate` and
      `es_kernel_entropy_rate`],
  )
},
  caption: [The checks of the compliance configurations
    (`complianceConfigurations` in `flake.nix`)],
) <tab:config-checks>

The checks `config_sp80090c` and `config_fips140` credit one entropy source,
the Jitter #acs("RNG"), and set the rate of every other entropy source that
section @sec:90c-config names to 0. The section admits a credited entropy
source only with a validation to #ac("SP") 800-90B; the checks take the Jitter
#acs("RNG") as that entropy source, as no other entropy source delivers in
the sandbox of the build, and make no statement on its validation. The interrupt
entropy source keeps its default rate and is not present in the sandbox.
The checks `config_ntg1-jent` and `config_drg3-ntg1-jent` set the rate of
every other entropy source whose default rate is not 0 to 0: the NTG.1
claim holds only when no other entropy source is credited (section
@sec:example-ntg1).

== Coverage <sec:coverage>

The packages `esdm-coverage` and `esdm-coverage-ebpf` build the #ac("ESDM") with
gcov and the sanitizers, run the suite and report the line coverage with
gcovr, as #ac("HTML") and text; `esdm-coverage-vm` runs the suite as root in a
virtual machine with the patched kernel, `fips=1`, #ac("CUSE") and a software
#ac("TPM"), so that the tests needing root are counted as well.

== What Is Not Tested Automatically <sec:test-gaps>

The workflow `test_ci.yml` covers one family of builds: test mode with
`fips140`, which includes the build adjustments of `sp80090c`, without the
`ais2031_*` modes, compiled with gcc, on every crypto backend; one build
disables `fips140`, one builds the auxiliary pool with four blocks
(`num-aux-blocks`), and two build the server with one of its interfaces only
(`esdm-server-rpc`, `esdm-server-egd`). The checks `config_*` of the workflow
`nix.yml` add the compliance configurations of table @tab:config-checks,
within these limits:

- The suite runs as an unprivileged user in the sandbox of the build. A test
  that needs root is skipped, and no virtual machine check runs the suite of
  a configuration as root. The package `esdm-coverage-vm-ais2031` runs the
  suite of a build with `es_jent_ntg1` and `ais2031_drg4` as root in a
  virtual machine; it is not a check and is run manually.
- The sandbox does not enter the #ac("FIPS") mode, which a kernel booted
  with `fips=1` establishes. The check `config_fips140` tests the build with
  `fips140`; of the #ac("FIPS") mode it runs only the tests that force the
  mode through `esdm_config_force_fips_set`.
- The checks build one crypto backend, the builtin one with the Hash
  #ac("DRBG") with SHA-512, the default. No check builds a compliance
  configuration with the #ac("DRBG") of another backend. The entropy sources
  are those of the builder.
- No check compares the line "Standards compliance" of the status with the
  classes of its configuration (section @sec:examples).

#par(first-line-indent: 0pt)[Table @tab:ci-coverage
contrasts what the workflows of `.github/workflows/` run with what they do not
run.]

#figure({
  show: small-table
  table(columns: (1fr, 1fr),
    table.header([Run by #ac("CI") on pushes to master and on pull requests],
      [Not run by #ac("CI")]),
    [The suite as an unprivileged user, per runner and crypto backend
      (`test_ci.yml`); as root only the tests of the #ac("EGD") server
      interface, of the server with an external entropy source and, in the
      job of the #ac("eBPF") build, of the #acs("eBPF")-based scheduler
      entropy source and its health test cut-offs],
    [The tests that need root otherwise: the #ac("CUSE") devices, the
      #ac("RPC") calls against an installed server (`sudo meson test`),
      among them "RPC privileged calls of a non-root peer"],
    [The address and undefined behavior sanitizers with the suite and a
      stress run against a server],
    [The thread sanitizer (`esdm-tsan`), the coverage packages],
    [The #acs("eBPF")-based scheduler entropy source with a raw collection],
    [The `events_*`, `ebpf_raw`, `egd_gnupg` and `egd_openssh` machines; the
      #acs("eBPF")-based interrupt entropy source outside the `ebpf_*`
      machines],
    [The kernel modules against every supported kernel with their `live`,
      `ebpf` and `cdev` machines (`nix.yml`)],
    [The model checking: the flake check `tla` and the slow configurations
      (chapter @sec:formal-verification)],
    [CodeQL; this documentation with its identifier and option checks
      (`doc.yml`)],
    [Fuzzing: no job runs a harness on more than its seed inputs; the
      security report],
    [The compliance configurations of table @tab:config-checks with the
      suite as an unprivileged user, and the refusal of `ais2031_drg3` with
      `ais2031_drg4` (`config_*`, `nix.yml`)],
    [The tests of these configurations that need root; the #ac("FIPS") mode
      of a kernel with `fips=1` in these builds; these configurations with
      another crypto backend than the builtin one],
    [The fuzzing harnesses built with clang, libFuzzer and the address and
      undefined behavior sanitizers, and the replay of their seed inputs
      (`fuzz_replay`, `nix.yml`)],
    [The suites other than `fuzz` in a build with clang],
  )
},
  caption: [What #ac("CI") runs and what it does not],
) <tab:ci-coverage>

A claim of chapter @sec:configurations therefore rests on a build that
#ac("CI") produces and tests within the limits above. Before a release,
the following is run manually; nothing enforces it:

```sh
nix flake check          # VM tests, models, configurations, fuzz seeds
nix develop .#tla -c tests/tla/check.py --all            # slow models
nix build .#esdm-tsan .#esdm-coverage
sudo meson test -C build                 # the tests that need root
```

The models are kept consistent with the code manually (section
@sec:fv-limitations): a change of modeled code requires its model to be changed
and checked again, which no check enforces either.

== Necessary and Existing Verification <sec:validation>

This section states, for every goal, regulatory requirement group, threat
and design decision of section @sec:traceability, which verification is
necessary and why, and what exists in the source tree. Complete test
coverage is not attainable within a reasonable time frame and is not the
aim. Table @tab:tests-in-use lists what remains to be tested on the target
system by the party that uses the affected part or combination in practice; the
column "In use" of the tables that follow refers to its entries, and a dash
states that nothing remains. The kind of verification follows from the kind
of property:

/ Known-answer test: a deterministic primitive has one correct output for
  an input, so a comparison with a published answer verifies the
  implementation. #ac("FIPS") 140-3 #ac("IG") 10.3.A @fips1403ig requires
  such a test before the first use of an algorithm (section
  @sec:self-tests).
/ Statistical assessment: an entropy claim is a statement about a
  distribution, which no functional test decides. #ac("SP") 800-90B
  @sp80090b section 3.1 prescribes the estimation on raw data and the
  restart tests.
/ Model checking: concurrent code fails in interleavings that a test
  encounters only by chance; a model checks all interleavings of a bounded
  instance (chapter @sec:formal-verification).
/ Fuzzing: a parser at a trust boundary receives input that the attacker
  chooses, which hand-written cases do not exhaust.
/ Functional and negative test: an interface is verified by its behavior
  for a valid request and by its refusal of an invalid or unauthorized one.
/ Fault injection: a failure path does not occur in a normal run; the test
  mode of section @sec:test-suite provokes it.
/ Build check: a hardening flag is a property of the built binary, which
  only the inspection of the build or of the binary shows.
/ Measurement: a performance goal is verified by a measurement on a stated
  system.
/ Argument: a property that follows from the construction, e.g. the
  backtracking resistance of a #ac("DRBG"), is verified by the analysis of
  the construction, which the known-answer test ties to the implementation.

#par(first-line-indent: 0pt)[The tables name tests by the names that
`meson test --list` prints, suites and fuzzing harnesses by their names, models by
their sections and virtual machine tests by the checks of table
@tab:vm-tests. Table @tab:if-verification gives the same for each interface.
A test named here exists in the tree; section @sec:test-gaps states which
tests the continuous integration runs.]

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (auto, 1.6fr, 1fr),
    table.header([In use], [To test on the target system], [When]),
    [IU-1], [The suite `cuse` as root (section @sec:test-gaps)], [The
      devices of the kernel are replaced],
    [IU-2], [The latency of the requests], [A latency bound is required],
    [IU-3], [The entropy assessment of the entropy sources credited
      (section @sec:measurement-limits)], [Always: the measurements of the
      documentation cover one system],
    [IU-4], [The restart test (`analyze_restart.sh`)], [As IU-3],
    [IU-5], [The suite as root and under a kernel booted with `fips=1`
      (section @sec:test-gaps)], [A compliance claim of chapter
      @sec:configurations is made; `fips=1` for a claim in the #ac("FIPS")
      mode],
    [IU-6], ["RPC privileged calls of a non-root peer" as root (section
      @sec:test-gaps)], [Unprivileged users reach the #ac("RPC")
      interface],
    [IU-7], [Memory locking and core dump settings of the units as
      deployed (section @sec:secrets)], [The units of the tree are changed
      or replaced],
    [IU-8], [The reaction to a clone or a restore], [Virtual machines are
      cloned or restored],
    [IU-9], [Fuzzing beyond the seed inputs (section @sec:fuzzing)], [An
      interface faces untrusted peers],
    [IU-10], [The hardening of the binaries and the sandbox of the units
      as built and deployed (sections @sec:compiler-flags, @sec:isolation
      and @sec:systemd-sandbox)], [The toolchain, the build flags or the
      units differ from those of the tree],
  )
}
, caption: [Tests that remain for the use in practice]) <tab:tests-in-use>

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (auto, 1.1fr, 1.9fr, auto),
    table.header([Goal], [Necessary verification], [Existing],
      [In use]),
    [G-1], [Functional tests of seeding and reseeding with fault injection;
      model checking of the concurrent reseed], [Suite `core`: "ESDM seed
      entropy - …", "ESDM DRNG manager max w/o reseed - …", "ESDM
      asynchronous reseed worker", "ESDM seeding with a seed operation that
      fails"; suite `es` for every entropy source;
      models of sections @sec:fv-reseed and @sec:fv-aux], [–],
    [G-2], [Functional tests of every call of the replaced interfaces, also
      with the server absent], [Suites `cuse`, `getrandom` and `proc`;
      `live_*`; model of section @sec:fv-cuse], [IU-1],
    [G-3], [Build checks of the reduced configurations], [The continuous
      integration builds every crypto backend and the server with one
      interface only], [–],
    [G-4], [Functional tests of the devices and of several #ac("DRNG")
      instances], [Suites `cuse` and `esdm_cdev`, `cdev_*`; "ESDM DRNG
      manager max w/o reseed - 2 DRNG", "ESDM reseed of node DRNGs without a
      worker"], [IU-1],
    [G-5], [Measurement with parallel requests; thread sanitizer and stress
      tests for the locks; tests of the connection distribution], [Latency
      benchmark of section @sec:usage-performance; package `esdm-tsan`;
      "Parallel device stress"; "RPC request path under concurrent load" of
      the suite `fuzz`, in a build with `fuzzing` only; "RPC server
      robustness"], [IU-2],
    [G-6], [Statistical assessment in the environments named; tests of the
      system events], [Measurements in one #ac("KVM") guest (section
      @sec:kvm-measurements); "ESDM system events of the kernel module",
      `events_*`], [IU-3],
    [G-7], [Use of the raw data interfaces by the assessment tools],
      [`ebpf_raw`; the raw collection of the #ac("eBPF") job of the
      continuous integration; chapters @sec:kernel-es-assessment and
      @sec:ebpf-assessment], [IU-4],
    [G-8], [Known-answer tests of every primitive], [Suite `crypto`:
      "SHA256", "SHA512", "SHA3", "HMAC SHA256", "HMAC SHA512", "XDRBG-256",
      "Hash DRBG SHA512"; "ESDM aux pool XDRBG-256", "ES eBPF conditioning
      pool"; the self tests of section @sec:self-tests], [–],
    [G-9], [Build and tests with every backend; a measurement for the
      #ac("CPU") cost], [The backends in the continuous integration (section
      @sec:ci)], [–],
    [G-10], [Build and tests with a replaced backend and an added entropy
      source], [As G-9; suite `es_ext` for an entropy source outside of the
      core], [–],
    [G-11], [Build and test of every configuration with a claim], [The
      builds with `fips140` in the continuous integration; the checks
      `config_*` of table @tab:config-checks and `config_rejected`; "ESDM
      NTG.1 seeding by the Jitter RNG"; package `esdm-coverage-ais2031`, built
      manually], [IU-5],
  )
}
, caption: [Verification of the goals: necessary, existing, in use])
<tab:validation-goals>

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (auto, 1.1fr, 1.9fr, auto),
    table.header([Group], [Necessary verification], [Existing],
      [In use]),
    [R-90A], [Known-answer test of the #ac("DRBG")\; functional tests of its
      limits], ["Hash DRBG SHA512"; the self test of the #ac("DRBG") of each
      backend; "ESDM 4 GiB read with a limited output budget", reseed
      tests of T-10; property `OutputBound` of
      the model of section @sec:fv-reseed], [–],
    [R-90B], [Statistical assessment of the noise source; tests of the
      health tests on sequences with known results; model checking of the
      collection], [Chapters @sec:kernel-es-assessment and
      @sec:ebpf-assessment, appendix @sec:measurements; suite
      `kernel_health`: "esdm_es health tests OSR …" for the oversampling
      rates 1 to 16, 20 and 25, which run `kernel/esdm_es/esdm_health.c`
      on timestamp sequences with known results, and "esdm_es raw entropy
      interface …", which run `kernel/esdm_es/esdm_testing.c` on events of
      known values; "ES kernel health state" of the suite `es` for the
      health state that the #ac("ESDM") server reads from the kernel module;
      "ES eBPF health test sequences", "ES eBPF health cutoffs"; model of
      section @sec:fv-kernel-es; `live_*` with `fips=1`; `ebpf_raw`],
      [IU-3, IU-4],
    [R-RBG2], [Functional tests of the seed amounts and of the output
      limit in a build with the oversampling; model checking], ["ESDM seed
      entropy - …, FIPS", "ESDM get seed - all ES, FIPS", "ESDM DRNG manager
      max w/o reseed bits - …", "ESDM reseed with a single source below a
      full seed"; model of section @sec:fv-reseed; check `config_sp80090c`
      for the build with `sp80090c` and without `fips140`], [IU-5],
    [R-RBG3], [Negative tests of the limits of the prediction resistance
      path: output bounded by the entropy of the reseed, one request at a
      time], ["ESDM PR request bounded by its reseed", "ESDM PR request with
      a reseed below the seed size", "ESDM PR request with a forced reseed
      below the seed size", "ESDM PR request during another PR
      request"; properties `PROutput` and `PRReseed` of the
      model of
      section @sec:fv-reseed; "ESDM security - Jitter RNG as the only
      credited source"; "EGD server raw protocol"], [–],
    [R-RBGC], [Functional test of a consumer that seeds its #ac("DRBG")
      from the path], [Suite `openssl-rand-provider`: "OpenSSL 3.x SEED-SRC
      Provider - …"; "RPC call get_seed_test", "System call getrandom
      get_seed"], [–],
    [R-FIPS], [Known-answer tests; fault injection of a failed self test;
      negative tests of the integrity test], ["ESDM security - self tests",
      "common FIPS integrity check", "ESDM FIPS mode detection"; model of
      section @sec:fv-selftest; `live_*` with `fips=1` on the latest
      kernel; check `config_fips140`], [IU-5],
    [R-NTG1], [Functional test of the seeding rule; the verification of
      R-90B for the health tests], ["ESDM NTG.1 seeding by the Jitter RNG",
      "ESDM NTG.1 seeding with another entropy source that delivers";
      properties `Ntg1Seed` and `SeedingBounded` of the model of section
      @sec:fv-reseed; checks `config_ntg1-jent` and
      `config_drg3-ntg1-jent`; package
      `esdm-coverage-ais2031`], [IU-5],
    [R-DRG3], [As R-90A; argument for the backtracking resistance], [As
      R-90A; the conformity proofs that section @sec:ais2031 cites; checks
      `config_drg3` and `config_drg3-ntg1-jent`], [IU-5],
    [R-DRG4], [As R-DRG3; functional tests of the limit in bits], ["ESDM
      DRNG manager max w/o reseed bits - …"; check `config_drg4`; package
      `esdm-coverage-ais2031`], [IU-5],
    [R-DRT1], [Verification of the tree by the integrator], [As R-RBGC for
      the seed the #ac("ESDM") delivers], [–],
  )
}
, caption: [Verification of the regulatory requirement groups: necessary,
  existing, in use]) <tab:validation-reqs>

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (auto, 1.1fr, 1.9fr, auto),
    table.header([Threat], [Necessary verification], [Existing],
      [In use]),
    [T-1], [Argument: no call of an interface returns state], [The
      interface specification lists every call (chapter
      @sec:interface-spec)], [–],
    [T-2], [Negative tests: a privileged operation of an unprivileged
      caller is refused], ["RPC privileged calls of a non-root peer", "EGD
      server raw protocol", "CUSE device handlers", "esdm_cdev unprivileged
      ioctls", `cdev_*`; properties `PrivAuthorized` (section
      @sec:fv-rpc-server) and `PrivOnlyRoot` (section @sec:fv-egd)], [IU-6],
    [T-3, T-9], [Argument from the construction of the #ac("DRNG")\;
      known-answer tests], [As R-90A and G-8], [–],
    [T-4], [Stress tests; model checking of the liveness], ["RPC request
      path under concurrent load" of the suite `fuzz`, in a build with
      `fuzzing` only; "Parallel device stress"; models of
      sections @sec:fv-rpc-server and @sec:fv-egd; "ESDM PR request during
      another PR request"], [–],
    [T-5], [Negative tests and model checking of the output gate],
      [Properties `OutputFromSeeded` (section @sec:fv-reseed) and
      `OutputGated` (section @sec:fv-selftest); "ESDM security - self
      tests"; "EGD server raw protocol"], [–],
    [T-6], [None: accepted], [–], [–],
    [T-7], [Functional tests of the fallback and of the error of the
      interfaces without fallback], ["Read /dev/random - w/o ESDM server"
      and the tests of the same family; configuration `UrandomWaitFix` (section
      @sec:fv-cuse); `cdev_*`], [–],
    [T-8], [Inspection of the object code of the wiping; tests of the
      forked child, of the memory locking and of the core dump settings],
      [The object code recorded in `common/memset_secure.h`; "ESDM in a
      forked process"; `ebpf_*` for the wiped buffers], [IU-7],
    [T-10], [Functional tests of the reseed triggers with lowered
      thresholds], ["ESDM security - reseed on interval and request
      threshold" (requires the threshold of `drng_reseed_threshold_bits`
      above 8192 bits to isolate the request count),
      "ESDM DRNG manager max w/o reseed - …", "ESDM asynchronous
      reseed worker"; model of section @sec:fv-reseed], [–],
    [T-11], [Test of the reaction to a change of the #ac("VM")
      generation], ["ESDM system events of the kernel module"; `events_*`
      for suspend and resume], [IU-8],
    [T-12], [As R-90B; fault injection of a failing entropy source], [As
      R-90B; "ESDM security - Jitter RNG as the only credited source"], [IU-3, IU-4],
    [T-13], [Fuzzing of every parser at a trust boundary; negative tests;
      sanitizers], [The harnesses of section @sec:fuzzing; "RPC wire
      protocol", "EGD server raw protocol", "External ES protocol", "CUSE
      device handlers"; the sanitizer job of the continuous integration],
      [IU-9],
    [T-14], [Negative tests of every bound], ["RPC server robustness",
      "EGD server raw protocol", "esdm_cdev stalled writers"], [–],
    [T-15], [Negative test: a provider of another user is refused],
      ["External ES source of the ESDM", "External ES library"], [–],
    [T-16], [Fault injection: a device that does not answer], ["ES bounded
      device read", "ES Linux HW Random", "External ES source of the ESDM",
      "External ES provider program"], [–],
    [T-17], [Build check of the hardening flags; tests that probe the
      user, the namespaces and the sandbox from inside], [The build
      configuration; the units started in the virtual machine tests;
      "esdm-server without its supervisor" and the model of section
      @sec:fv-supervisor], [IU-10],
    [T-18], [Fault injection of a failed self test], ["ESDM security - self
      tests", "ESDM aux pool XOF failure", "ESDM aux pool hash failure";
      model of section
      @sec:fv-selftest], [–],
    [T-19], [Functional tests of the consumers while the server is
      absent], [As T-7; `egd_gnupg` for a restart of the #ac("ESDM")], [–],
    [T-20 to T-23], [None: out of scope], [–], [–],
    [T-24], [Functional test of the bound: secret data is removed after
      its use and after the maximum age], ["ESDM aux pool XDRBG-256", cases of
      the retirement and of its fuzz; for the wiping as T-8], [–],
  )
}
, caption: [Verification of the threat treatments: necessary, existing,
  in use]) <tab:validation-threats>

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (auto, 1.1fr, 1.9fr, auto),
    table.header([Decision], [Necessary verification], [Existing],
      [In use]),
    [DD-1], [Server and interface tests, model checking of the servers],
      [Suites `server`, `rpc_client`,
      `rpc_service` and `egd`; table @tab:if-verification], [IU-6, IU-9],
    [DD-2], [Virtual machine tests of the kernel hooks; verification of
      the privilege drop], [`live_*`, `ebpf_*`], [IU-10],
    [DD-3], [As R-90A], [As R-90A], [–],
    [DD-4], [As G-4 and G-5], [As G-4 and G-5], [IU-2],
    [DD-5], [Functional tests of the seed and of the additional input],
      ["ESDM seed entropy - …", "ESDM get seed - …", "DRNG additional
      input"], [–],
    [DD-6], [As G-8 and R-90B], [As G-8 and R-90B], [IU-3, IU-4],
    [DD-7], [As R-RBG2, T-5 and T-10], [As R-RBG2, T-5 and T-10], [–],
    [DD-8], [As R-RBG3], [As R-RBG3], [–],
    [DD-9], [As R-90B; functional tests of every entropy source and of the
      rule of the timing sources], [As R-90B; suite `es`], [IU-3, IU-4],
    [DD-10], [As R-FIPS and T-18], [As R-FIPS and T-18], [–],
    [DD-11], [As G-9 and G-10], [As G-9 and G-10], [–],
    [DD-12], [As G-2 and T-7], [As G-2 and T-7], [IU-1],
    [DD-13], [As G-3 and G-11], [As G-3 and G-11], [IU-5],
    [DD-14], [As G-7; functional tests of the status], [As G-7; "ESDM
      status text", "ESDM API call esdm_status", "RPC call status_test",
      "ESDM aux pool need for entropy"; model of section
      @sec:fv-shm-status], [IU-4],
    [DD-15], [As T-11 and T-8], [As T-11 and T-8], [IU-7, IU-8],
  )
}
, caption: [Verification of the design decisions: necessary, existing, in use])
<tab:validation-decisions>
