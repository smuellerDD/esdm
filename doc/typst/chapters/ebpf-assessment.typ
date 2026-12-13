#import "../template.typ": *
#import "../plots/histogram.typ": histogram

= eBPF Entropy Source Assessment <sec:ebpf-assessment>

This chapter addresses auditors and integrators who run the #ac("ESDM") on a
stock Linux kernel. It assesses the #acs("eBPF")-based interrupt and scheduler
entropy sources (meson options `es_irq_ebpf` and `es_sched_ebpf`, section
@sec:ebpf) against #ac("SP") 800-90B @sp80090b and #ac("FIPS") 140-3 #ac("IG")
D.J @fips1403ig. They observe events similar to those of the entropy sources
of chapter @sec:kernel-es-assessment, but with other hooks, another clock and
another conditioning component. The chapter therefore addresses the same
requirements in the same order (section @sec:ebpf-90b), refers to chapter
@sec:kernel-es-assessment where the answer is the same and lists the
deviations of the #ac("eBPF") entropy sources in section
@sec:ebpf-deviations. The measurements of section @sec:ebpf-measurements
show what the assessment yields in a #ac("KVM") guest; they provide no
entropy rate for another system (section @sec:ebpf-config). By default, the
#ac("ESDM") credits neither entropy source (`es_irq_ebpf_entropy_rate=0`,
`es_sched_ebpf_entropy_rate=0`): the integrator must determine the rates in
the deployment environment.

== Differences from the Kernel Module <sec:ebpf-differences>

Table @tab:ebpf-differences compares the #ac("eBPF") entropy sources with those
of the kernel module `esdm_es`.

#figure(
  {
    show: small-table
    show table.cell: set align(left + top)
    table(
      columns: (auto, 1fr, 1fr),
      table.header(
        [], [Kernel module `esdm_es`], [#ac("eBPF", cap: true) entropy sources],
        table.hline(stroke: 0.8pt),
      ),
      [Scheduler event], [Task wakeup (`ttwu_stat`)],
        [Context switch (`tp_btf/sched_switch`)],
      [Interrupt event], [Interrupt (`add_interrupt_randomness`)],
        [Entry of an interrupt handler (`tp_btf/irq_handler_entry`)],
      [Kernel], [Hook patches], [Stock kernel with #ac("BTF"), libbpf 1.2 or
      later], [Timestamp], [`random_get_entropy`, a cycle counter],
        [`bpf_ktime_get_ns`, the monotonic clock in nanoseconds],
      [#ac("GCD", cap: true)], [One, of the first 100 timestamps],
        [One per #ac("CPU"), of its first 100 timestamps],
      [Collected value], [Timestamp], [Delta to the preceding timestamp of
        the #ac("CPU")],
      [Health tests], [Stuck test always; #ac("RCT"), #ac("APT") and start-up
      test with
        `fips=1`; over all #ac("CPU", pl: true)],
        [All tests in #ac("FIPS") mode or #ac("SP") 800-90C mode; per
        #ac("CPU")],
      [Oversampling rate], [`ESDM_ES_OSR` of the Makefile, default 3],
        [`es_irq_ebpf_osr`, `es_sched_ebpf_osr`, default 1],
      [Credit per event], [1/`ESDM_ES_OSR` bits],
        [$min("rate" \/ 4, 1 \/ "OSR")$ bits with the entropy rate of
        `es_irq_ebpf_entropy_rate` or `es_sched_ebpf_entropy_rate`],
      [Start-up samples], [Used after the test has passed],
        [Discarded],
      [Permanent failure], [No output until the kernel module is loaded
        again; panic in addition with
        `esdm_panic_on_permanent_health_failure=1`],
        [No credit until the entropy source is reset],
      [Conditioning], [#ac("DRBG", cap: true) instance in the kernel module],
        [XDRBG-256 pool in the #ac("ESDM") server],
      [Output], [Blocks of 256 bits, each after a reseed with the timestamps
        of a full block, or nothing],
        [Blocks of at most 256 bits, each after a reseed with the deltas
        collected for it and credited with their entropy],
      [Raw data], [debugfs, all #ac("CPU", pl: true), runs of up to 1,024 deltas],
        [`esdm-ebpf-collect`, one #ac("CPU"), every delta],
      [Restart], [Load of the kernel module],
        [Load of the #ac("eBPF") programs],
    )
  },
  caption: [The #ac("eBPF") entropy sources compared with the kernel module],
) <tab:ebpf-differences>

The scheduler entropy sources thus observe different events: the kernel
module timestamps the wakeup of a task, the #ac("eBPF") program the switch of a
#ac("CPU") from one task to another. A wakeup often leads to a context switch,
but a context switch also occurs when a task blocks, yields or is preempted.
The interrupt entropy sources observe the same interrupts; the #ac("eBPF")
program is invoked once per interrupt handler, i.e. several times for an
interrupt line that devices share.

== SP 800-90B Assessment <sec:ebpf-90b>

This section contains one item per requirement of #ac("FIPS") 140-3
#ac("IG") D.J @fips1403ig and of #ac("SP") 800-90B @sp80090b sections 3
and 4, in the order of chapter @sec:kernel-es-assessment. Each item names
the section of that chapter that states the requirement, and then how the
#ac("eBPF") entropy sources meet it.

=== FIPS 140-3 IG D.J <sec:ebpf-igdj>

#paragraph[Statistical testing][Requirement: section @sec:igdj-testing. The
tool `esdm-ebpf-collect` of `tests/es_ebpf_testing`, built with the meson
option `es_ebpf_testing`, obtains the raw noise source data. The scripts
`analyze_non_iid.sh` and `analyze_restart.sh` assess them with `ea_non_iid`
and `ea_restart` of the #ac("SP") 800-90B entropy assessment tool; the README
of `tests/es_ebpf_testing` documents the procedure. Section
@sec:ebpf-measurements gives the results.]

#paragraph[Heuristic analysis][Requirement: section @sec:igdj-heuristic. The
analysis is given under #ac("SP") 800-90B section 3.2.2 requirement 3 in
section @sec:ebpf-90b-322.]

#paragraph[Additional comment 1][Requirement: section @sec:igdj-c1.
`esdm-ebpf-collect` loads its own copy of the #ac("eBPF") programs and writes
every delta of the assessed #ac("CPU"), as the program computes it for the
collection (`esdm_ebpf_collect` in
`esdm/es_ebpf/esdm_es_ebpf_common.bpf.h`). Two properties prevent the tool
from altering what it measures: it drains the ring buffer every 50 ms instead
of being woken up for every delta, and it migrates away from the assessed
#ac("CPU"). Otherwise, each of its own context switches would be an event of
the scheduler entropy source, which in turn would wake up the tool. The
collection differs from the operation in one respect: the copy runs with the
health tests disabled, so that it also records the deltas of timestamps that
the stuck test rejects in operation. As for the kernel module, the tester must
store the data in a file system in memory.]

#paragraph[Additional comment 2][Requirement: section @sec:igdj-c2. The worst
cases are those of the kernel module, a ping flood and a context switch
stressor; section @sec:ebpf-measurements measures them together with an idle
and a loaded system, and all estimates lie above the entropy the #ac("ESDM")
can credit (section @sec:ebpf-config). On a deterioration that the #ac("RCT")
or the #ac("APT") detects, the entropy source acts as the item on section 4.3
requirement 2 in section @sec:ebpf-90b-4 states.]

#paragraph[Additional comment 3][Requirement: section @sec:igdj-c3. The
conditioning component is the XDRBG-256 pool of the #ac("ESDM") server
(section @sec:dp-ebpf). Section @sec:90b-3151 states on which ground the
XDRBG-256 is assessed as a vetted conditioning component and that this
assessment is conditional; no #ac("CAVP") testing is claimed for it. The
#ac("ESDM") verifies the XDRBG-256 with the known-answer test
`esdm_xdrbg_selftest` (`esdm/crypto/esdm_xdrbg.c`), which its self test runs,
and `tests/crypto/xdrbg_tester.c` checks it against the reference
implementation. Of the conditions of #ac("IG") D.K resolution 5 for a
#ac("DRBG") as conditioning component, the pool meets three and deviates from
one:]

- Met – reseed before every output: an extraction reseeds the XDRBG-256 with
  the deltas inserted since the last extraction and then generates
  (`esdm_xdrbg_extract`).

- Met – no other use: the pool serves nothing but this conditioning.

- Met – output length: the resolution limits the output of the #ac("DRBG")
  to its security strength, 256 bits for the XDRBG-256
  (`ESDM_XDRBG_SECURITY_STRENGTH_BITS`). `esdm_ebpf_get_ent` generates the
  output in blocks of at most 256 bits, each by a reseed and a generate
  operation of its own (`esdm_xdrbg_extract`). The seeding issues requests of
  320 or 384 bits with the #ac("SP") 800-90C oversampling (section
  @sec:seeding-request). Such a request takes a second block of 64 or 128
  bits, as in the kernel module (section @sec:90b-315).

  The pool collects the deltas of one block only
  (`esdm_ebpf_events_per_block`). The deltas beyond it stay in the ring
  buffer, and the second block is reseeded with the deltas fetched from there
  for it. Each block is credited with the entropy of its deltas, less the
  oversampling.

  The test `tests/es/es_ebpf_pool_test.c` requests 384 bits from a pool that
  received the deltas of more than two blocks. It compares the output with
  that of an XDRBG-256 that generates at most 256 bits per reseed. The pool
  is credited with the 256 bits of the one block whose deltas it holds. The
  second block with deltas of its own needs the loaded #ac("eBPF") programs
  and is not covered by a test.

- Deviation – input before every output: the resolution requires at least
  $n_"in"$ bits with at least $h_"in"$ bits of entropy before each output. An
  extraction proceeds with the deltas collected so far and credits the output
  with their entropy, down to zero bits (`esdm_ebpf_get_ent`). The entropy
  credited never exceeds the entropy collected, but the input of an output
  block has no lower bound.

#paragraph[Additional comment 4][Requirement: section @sec:igdj-c4. All
restart tests of the measured system passed the sanity check and the
validation test (section @sec:ebpf-min-entropy), so that no failure is to be
analyzed. The idle interrupt entropy source has no restart test.]

#paragraph[Additional comment 6][Requirement: section @sec:igdj-c6. The
#ac("ESDM") credits $min("rate" \/ 4, 1 \/ "OSR")$ bits per delta (item on
section 3.1.3 in section @sec:ebpf-90b-31), at most 1 bit. An output block is
credited with the entropy of the deltas collected for it, at most its size;
with the #ac("SP") 800-90C oversampling, 64 bits less than collected.]

#paragraph[Additional comment 9][As section @sec:igdj-c9: no #ac("IID") claim
is made.]

=== SP 800-90B Section 3.1 <sec:ebpf-90b-31>

#paragraph[Section 3.1.1][Requirement: section @sec:90b-311. Item 1:
`esdm-ebpf-collect` writes the deltas of one #ac("CPU") in the order of the
events; 1,000,000 deltas form the sequential data set. A delta that meets a
full ring buffer is lost, and the data set continues with the following ones
without a mark; the tool does not report how long the runs of consecutive
deltas are. The idle data sets of section @sec:ebpf-measurements hold fewer
than 1,000,000 deltas and do not meet item 1. Item 2 does not apply as long
as the conditioning component is assessed as vetted; no data set of its
output was collected. Item 3: the restart tests collect the first 1,000
deltas of each of 1,000 restarts.]

#paragraph[Section 3.1.2][As section @sec:90b-312: the non-#ac("IID") track.]

#paragraph[Section 3.1.3][Requirement: section @sec:90b-313. The estimate of
the submitter is the entropy the #ac("ESDM") credits:
$min("rate" \/ 4, 1 \/ "OSR")$ bits per delta, where $"rate"$ is the entropy
rate per 256 bits of data, i.e. four deltas of 64 bits, and $"OSR"$ is the
oversampling rate. For a measured min-entropy $H$ per delta, the README of
`tests/es_ebpf_testing` derives the entropy rate $floor(H dot 256 \/ 64)$,
capped at $4 \/ "OSR"$, and the oversampling rate $"OSR" = ceil(1 \/ H)$. The
rounding is to the conservative side in both cases: the rate down, the
oversampling rate up, so that the cut-off values of the health tests are not
less strict than the measurement warrants. With an oversampling rate of 1, the
lowest value that `es_irq_ebpf_osr` and `es_sched_ebpf_osr` accept, the
#ac("ESDM") credits at most 1 bit per delta, however high the measured
min-entropy is. The two settings coexist because the entropy rate
is the unit in which the #ac("ESDM") credits every entropy source, while the
oversampling rate states the entropy $H = 1 \/ "OSR"$ that the health tests
assume; the accounting takes the smaller of the two
(`esdm_ebpf_entropy_of` in `esdm/es_ebpf/esdm_es_ebpf.c`). The data are
assessed as for the kernel module: `ea_non_iid` on the 8 least significant
bits of each delta. Section @sec:ebpf-min-entropy gives the estimates.]

#paragraph[Section 3.1.4][Requirement: section @sec:90b-314. A restart is one
run of `esdm-ebpf-collect`. It loads and attaches the #ac("eBPF") programs,
which start with zeroed per-#acs("CPU") state – no #ac("GCD"), no preceding
timestamp – as when the #ac("ESDM") server starts its entropy sources. The matrix
holds the 8 least significant bits of the first 1,000 deltas of the assessed
#ac("CPU") in each of 1,000 runs, one row per run. These are the first deltas
after the 100 timestamps that determine the #ac("GCD"). In an operation with
the health tests, the start-up test consumes the first 1,024 timestamps of a
#ac("CPU"), and the entropy source uses the deltas after them: the restart
data then precede the data of the first output, which #ac("SP") 800-90B
section 3.1.4.1 specifies for collection. Without the health tests, the restart
data are the data of the first output. The restart is that of the entropy
source, not of the system.]

#paragraph[Section 3.1.5][Requirement: section @sec:90b-315. The conditioning
component is the XDRBG-256 pool, the only element of the conditioning chain.
Its input is the deltas inserted since the last extraction, 64 bits each, so
that the input size is a multiple of the size of the noise source output. The
pool accepts deltas until they are credited with the entropy of one output
block: the security strength of 256 bits plus, with the #ac("SP") 800-90C
oversampling, 64 bits (`esdm_ebpf_events_per_block`); it credits no more, as
one block emits no more (section @sec:ebpf-igdj). The output size $n_"out"$
is that of the block: 256 bits, and 64 or 128 bits for the second block of a
request for 320 or 384 bits. Neither size is fixed: $n_"out"$ follows the
request, and $n_"in"$ is the amount collected when the block is generated.
This deviates from the requirement of fixed sizes; the #ac("ESDM") reports
the entropy credited with the output instead of a fixed entropy per block.
The narrowest internal width is the state of 512 bits (section
@sec:90b-3151). The output is not truncated beyond the generation of the
requested length.]

#paragraph[Section 3.1.5.1][Requirement and status of the XDRBG-256: section
@sec:90b-3151. Equation @eq:vetted applies with $n_"out"$ the size of the
output block and $h_"in"$ the entropy the #ac("ESDM") credits for the inserted
deltas: the output carries at most $min(h_"in", n_"out")$ bits, less the loss
of table @tab:vetted-loss. With the #ac("SP") 800-90C oversampling, the
#ac("ESDM") credits 64 bits less than collected, so that an output block
credited with its full size rests on $h_"in" >= n_"out" + 64$, the numeric
condition of #ac("IG") D.K resolution 19 for full entropy. The further
condition of that resolution on the output, $n_"out"$ no larger than the
security strength of 256 bits, holds for every block (section
@sec:ebpf-igdj). Without the oversampling,
the accounting overstates a block credited with its full size by one bit, as
for the kernel module.]

#paragraph[Section 3.1.5.2][As section @sec:90b-3152: where the XDRBG-256 is
not accepted as vetted, the pool is a non-vetted conditioning component, and
the accounting does not adapt. The #ac("eBPF") entropy sources have no
alternative conditioning component.]

#paragraph[Section 3.1.6][Requirement: section @sec:90b-316. Each #ac("eBPF")
entropy source has one noise source, the timing of context switches or of the
entry of interrupt handlers; the deltas of all #ac("CPU", pl: true) are
samples of it and enter one pool. No output of another noise source enters
the pool. The four interrupt and scheduler entropy sources observe related
events, so the #ac("ESDM") credits at most one of them (section
@sec:kernel-es-overview).]

=== SP 800-90B Section 3.2.1 <sec:ebpf-90b-321>

#paragraph[Requirement 1][Requirement: section @sec:90b-321-1. Sections
@sec:ebpf and @sec:dp-ebpf document the design, section @sec:health-tests the
health tests; this chapter gives the justification and, in sections
@sec:ebpf-measurements and @sec:ebpf-config, its limits.]

#paragraph[Requirement 2][Requirement: section @sec:90b-321-2. Section
@sec:ebpf describes the operation, and the item on #ac("IG") D.J additional
comment 1 in section @sec:ebpf-igdj how the data is obtained.]

#paragraph[Requirement 3][Requirement: section @sec:90b-321-3. The operating
conditions are a Linux kernel with #ac("BTF") information, a monotonic clock
with a high resolution and the occurrence of events. The #ac("ESDM") checks
the first two when it starts and disables the entropy source otherwise
(section @sec:ebpf): it regards the clock as coarse if the smallest step
between 256 successive readings exceeds 1,000 ns
(`esdm_ebpf_highres_timer`). As for the kernel module, the noise sources are
non-physical, and #ac("IG") D.K resolution 23 does not apply.]

#paragraph[Requirement 4][Requirement: section @sec:90b-321-4. The security
boundary spans two security domains (section @sec:security-domains): the
#ac("eBPF") programs with their maps and the ring buffer in the kernel, which
hold the noise source, the health tests and the collection, and the
conditioning pool in the process of the #ac("ESDM") server. The deltas cross
from the first to the second through the ring buffer, which the #ac("ESDM")
server reads.]

#paragraph[Requirement 5][Requirement: section @sec:90b-321-5. The output of
the entropy source is the output of the XDRBG-256 pool. The interface to the
noise source output is `esdm-ebpf-collect` with its own copy of the
#ac("eBPF") programs, which exists only in a build with `es_ebpf_testing`. The
#ac("ESDM") server never switches its programs to the recording of raw data,
and the data the tool records never reach the pool of the server, as the tool
and the server use separate programs, maps and ring buffers.]

#paragraph[Requirement 6][Requirement: section @sec:90b-321-6. The access is
restricted to a test build and to root, and the tool refuses to run in
#ac("FIPS") mode. The item on #ac("IG") D.J additional comment 1 in section
@sec:ebpf-igdj states why the collection does not alter the behavior. The
refusal has a consequence: the data of a system that operates in #ac("FIPS")
mode are collected with the #ac("FIPS") mode disabled.]

#paragraph[Requirement 7][Requirement: section @sec:90b-321-7. The item on
section 3.1.4 in section @sec:ebpf-90b-31 describes the restart.]

=== SP 800-90B Section 3.2.2 <sec:ebpf-90b-322>

#paragraph[Requirement 1][Requirement: section @sec:90b-322-1. The noise
source is the time, read with `bpf_ktime_get_ns`, at which a #ac("CPU")
switches from one task to another or enters an interrupt handler (section
@sec:ebpf-differences). The unpredictability has the origin stated for the
kernel module in sections @sec:90b-322-1 and @sec:nist-dependency.]

#paragraph[Requirement 2][As section @sec:90b-322-2, relaxed by #ac("IG") D.J
additional comment 2 (section @sec:ebpf-igdj).]

#paragraph[Requirement 3][Requirement: section @sec:90b-322-3. The expected
entropy is the credit of the item on section 3.1.3 in section
@sec:ebpf-90b-31, 0 bits by default and at most 1 bit per delta. The
technical argument and its limit with respect to #ac("IG") D.K resolution 13
are those of section @sec:90b-322-3; the measurements are those of section
@sec:ebpf-min-entropy. No stochastic model is provided.]

#paragraph[Requirement 4][Requirement: section @sec:90b-322-4. The state of
the noise source lies in #ac("eBPF") maps of the kernel and in the memory of
the #ac("ESDM") server. An unprivileged process reads neither; an adversary
with the privileges of the kernel or of the #ac("ESDM") server is outside the
scope of this assessment. When the entropy sources are unloaded, the
#ac("ESDM") zeroizes every collected raw sample (section @sec:ebpf).]

#paragraph[Requirement 5][As section @sec:90b-322-5: non-#ac("IID").]

#paragraph[Requirement 6][Requirement: section @sec:90b-322-6. The output of
the noise source is one symbol of 64 bits per event that passes the health
tests: the difference between its timestamp and the preceding passing
timestamp of the same #ac("CPU"), both in nanoseconds divided by the
#ac("GCD") of that #ac("CPU"). Unlike the kernel module, which stores the
timestamp, the #ac("eBPF") programs store the delta: the entropy lies in the
spacing of the events, and the delta is the value the assessment measures, so
that what is credited is what was assessed (`esdm_ebpf_collect`). The output
space is the integers from 0 to $2^64 - 1$. For the entropy estimation, the
symbol is reduced to its 8 least significant bits, 256 values, as for the
kernel module.]

#paragraph[Requirement 7][As section @sec:90b-322-7: no additional noise
source.]

=== SP 800-90B Section 3.2.3 <sec:ebpf-90b-323>

#paragraph[Requirement 1][Requirement: section @sec:90b-323-1. The
conditioning component is the XDRBG-256 pool of section @sec:dp-ebpf; the
item on section 3.1.5 in section @sec:ebpf-90b-31 gives its sizes.]

#paragraph[Requirement 2][Requirement: section @sec:90b-323-2. The item on
#ac("IG") D.J additional comment 3 in section @sec:ebpf-igdj names the
known-answer test.]

#paragraph[Requirements 3 and 4][As sections @sec:90b-323-3 and
@sec:90b-323-4: the XDRBG-256 has no key.]

#paragraph[Requirement 5][As section @sec:90b-323-5 for the XDRBG-256.]

=== SP 800-90B Section 3.2.4 <sec:ebpf-90b-324>

#paragraph[Requirement 1][As section @sec:90b-324-1, with the tooling of
`tests/es_ebpf_testing`: for the data of section @sec:ebpf-measurements, this
document contains neither the statement of a witness nor a signed
attestation.]

#paragraph[Requirement 2][Requirement: section @sec:90b-324-2. The tool
records the deltas as the #ac("eBPF") program computes them, before any
conditioning.]

#paragraph[Requirement 3][Requirement: section @sec:90b-324-3. The README of
`tests/es_ebpf_testing` gives the steps, and the two scripts carry them out;
they require root and no knowledge of the noise source.]

#paragraph[Requirement 4][Requirement: section @sec:90b-324-4. The tool runs
on the system that hosts the #ac("ESDM"), with the clock of the deployed
entropy sources. Two conditions differ from the operation: the #ac("FIPS")
mode and the health tests are disabled (items on requirement 6 of section
3.2.1 and on #ac("IG") D.J additional comment 1).]

#paragraph[Requirement 5][Requirement: section @sec:90b-324-5. The tool loads
the #ac("eBPF") programs of the build under validation. Section @sec:ebpf-kvm
records the versions for the measurements of this chapter.]

#paragraph[Requirement 6][Requirement: section @sec:90b-324-6. The README of
`tests/es_ebpf_testing` documents the collection so that it can be
replicated.]

#paragraph[Requirement 7][Requirement: section @sec:90b-324-7. As the item on
#ac("IG") D.J additional comment 1 in section @sec:ebpf-igdj.]

=== SP 800-90B Section 4 <sec:ebpf-90b-4>

The #ac("eBPF") programs implement the stuck test, the #ac("RCT"), the
#ac("APT") and the start-up test of section @sec:health-tests
(`esdm/es_ebpf/esdm_es_ebpf_health.bpf.h`) with the cut-off values of
`kernel/shared/esdm_health_cutoffs.h` for the configured oversampling rate.
They run all of them in #ac("FIPS") mode and in #ac("SP") 800-90C mode, the
modes for which an assessment of the entropy source is claimed
(`esdm_ebpf_fill_config`), and none of them otherwise – the stuck test
included, unlike the kernel module. The items below hold for these
two modes; in any other mode, the #ac("eBPF") entropy sources meet none of
the requirements of #ac("SP") 800-90B section 4.

#paragraph[Section 4.2][Requirement: section @sec:90b-42. A #ac("CPU")
collects no delta until its start-up test has passed
(`esdm_ebpf_health_ok`): the samples of the start-up test are discarded,
where the kernel module uses them after the test.]

#paragraph[Section 4.3 requirement 1][Requirement: section @sec:90b-43-1. The
continuous tests are the approved #ac("RCT") and #ac("APT"), with the stuck
test as a further test, and the start-up test.]

#paragraph[Section 4.3 requirement 2][Requirement: section @sec:90b-43-2. The
consuming application is the #ac("ESDM") server, of which the conditioning
pool is a part. The cut-off values and their false positive probabilities are
those of the kernel module. On an intermittent failure, the #ac("CPU")
restarts its start-up test, which stops its collection, and discards the
deltas it has not yet delivered. The #ac("ESDM") server reads the failure
from the state of the programs, invalidates the entropy credited for the
pool and for the deltas still waiting in the ring buffer – the data is pool
input without credit – and logs the failing test.
After a permanent failure, the #ac("ESDM") no longer credits the entropy
source until it is reset, its self test fails, and its status reports the
permanent failure: the entropy source delivers no credited output, and the
data it still returns carries zero bits of entropy. A reset of the entropy
source by the #ac("ESDM") clears the failure and restarts the start-up tests
(`esdm_ebpf_pool_reset`). The requirement is met.]

#paragraph[Section 4.3 requirement 3][As section @sec:90b-43-3, with the
cut-off values for the oversampling rate of `es_irq_ebpf_osr` or
`es_sched_ebpf_osr`.]

#paragraph[Section 4.3 requirement 4][Requirement: section @sec:90b-43-4.
Each #ac("CPU") runs the start-up test over its own first 1,024 timestamps,
two windows of the #ac("APT").]

#paragraph[Section 4.3 requirement 5][Requirement: section @sec:90b-43-5. A
reset of the entropy source reruns the start-up test on every #ac("CPU")
without a restart; a restart of the #ac("ESDM") server does so as well.]

#paragraph[Section 4.3 requirement 6][Requirement: section @sec:90b-43-6. The
programs test the timestamp before they compute and collect its delta, i.e.
before any conditioning.]

#paragraph[Section 4.3 requirement 7][Requirement: section @sec:90b-43-7.
Section @sec:health-tests documents the tests, this section the conditions
under which they run.]

#paragraph[Section 4.3 requirement 8][Failure modes as in section
@sec:90b-43-8. A clock without high resolution is detected when the
#ac("ESDM") starts (item on section 3.2.1 requirement 3). The #ac("GCD") of a
#ac("CPU") is limited to 1,000 as for the kernel module, but reaching the
limit does not stop the crediting.]

#paragraph[Section 4.3 requirement 9][As section @sec:90b-43-9.]

#paragraph[Section 4.4][Requirement: section @sec:90b-44. The #ac("RCT") and
the #ac("APT") are those of the kernel module, with one difference: each
#ac("CPU") runs its own instance on its own timestamps, where the kernel
module runs one instance over the timestamps of all #ac("CPU", pl: true). The
reason is given in `esdm/es_ebpf/esdm_es_ebpf_health.bpf.h`: the programs run
with migration disabled, so that state per #ac("CPU") needs neither locks nor
atomic operations. For the #ac("RCT"), the instance per #ac("CPU") is the
stricter one: a timestamp of another #ac("CPU") that is not stuck does not
reset its counter, so that it also detects one #ac("CPU") that is stuck among
others that are not. The stuck test that feeds the #ac("RCT") differs in the
other direction: the kernel module takes the three discrete derivatives
truncated to 32 bits (`esdm_delta`), the #ac("eBPF") programs in 64 bits
(`esdm_ebpf_timestamp_stuck`). A timestamp that differs from its predecessor
by a multiple of $2^32$ other than zero, or whose second or third derivative
is such a multiple, is stuck in the kernel module and passes in the
#ac("eBPF") programs; the tests of the suite `kernel_health` assert this
difference for the first derivative. The #ac("RCT") of the #ac("eBPF")
programs is therefore not the stricter one in every respect. It remains the
approved #ac("RCT") with the additional patterns of section @sec:90b-44, as
identical timestamps and derivatives that are zero in 64 bits are counted.
For the #ac("APT"), each instance fills its window of
512 timestamps from one #ac("CPU") only; this document does not show it to
be stricter than the common window.]

#paragraph[Section 4.5][As section @sec:90b-45: no approved test is
replaced.]

=== Deviations <sec:ebpf-deviations>

With the health tests running, the #ac("eBPF") entropy sources deviate from
the following requirements; every other item of this section is met or refers
to the answer of the kernel module, whose limits it shares:

- #ac("SP", cap: true) 800-90B section 3.1.5: the input and output sizes of
  the conditioning component are not fixed (section @sec:ebpf-90b-31).

- #ac("IG", cap: true) D.K resolution 5: the input of an output block has no
  lower bound (section @sec:ebpf-igdj). The output length meets the
  resolution: no generate operation emits more than the security strength of
  256 bits of the XDRBG-256.

- #ac("SP", cap: true) 800-90B section 3.1.5.1.1: the XDRBG-256 is not in
  the list of vetted conditioning components; its assessment as vetted is
  conditional (section @sec:90b-3151).

- #ac("SP", cap: true) 800-90B section 3.1.4.1: with the health tests, the
  restart data precede the data of the first output (section
  @sec:ebpf-90b-31).

- #ac("SP", cap: true) 800-90B section 3.2.4 requirement 4: the raw data are
  collected with the #ac("FIPS") mode and the health tests disabled (section
  @sec:ebpf-90b-324).

== eBPF Entropy Source Measurements <sec:ebpf-measurements>

The measurements in this section used the tooling of `tests/es_ebpf_testing`
in the #ac("KVM") guest of section @sec:kvm-measurements. They show what the
assessment of the #ac("eBPF") entropy sources yields on this system and how its
results translate into the configuration; section @sec:ebpf-config states what
they support and what they do not.

=== Test Environment and Raw Data <sec:ebpf-kvm>

- The guest of section @sec:kvm-measurements ran the stock Linux 7.3.4,
  without the hook patches, and an #ac("ESDM") built with `es_irq_ebpf`,
  `es_sched_ebpf` and `es_ebpf_testing`.

- All assessments ran on #ac("CPU") 0. The network interrupts of the guest went
  to #ac("CPU") 0, so that the flood reached it.

- `esdm-ebpf-collect` reads the timestamps with `bpf_ktime_get_ns()` like
  the deployed entropy sources, so the deltas are in nanoseconds of the
  clock source `tsc`, i.e. the #ac("TSC") of the host converted by the
  timekeeping of the guest (section @sec:kvm-measurements). It wrote them to a
  tmpfs file system, so that storing the data generated no block #ac("I/O")
  interrupts.

- The load profiles are those of section @sec:kvm-measurements: idle, load
  and flood for the interrupt entropy source, idle, load and switch for the
  scheduler entropy source. The idle collections were limited to 15 minutes
  for the interrupt and to 3 hours for the scheduler entropy source.

- The analysis follows `analyze_non_iid.sh`: `esdm-extractlsb` with the mask
  `FF` keeps the 8 #ac("LSB") of every delta, and `ea_non_iid` of the
  #ac("NIST") #ac("SP") 800-90B entropy assessment tool, version 1.1.8,
  processes them with 8 bits per symbol.

Table @tab:ebpf-stats lists the statistical properties of the raw noise
source data in the form of section @sec:raw-distribution; figures
@fig:kvm-ebpf-irq-flood to @fig:kvm-ebpf-sched-switch show three of the
distributions.

#figure(
{
  show: small-table.with(hyphenate: true, dense: true)
  show table.cell: set align(center + top)
  show table.cell.where(x: 0): set align(left + top)
  table(
    columns: (2.9fr,) + (1fr,) * 8,
    table.header(
      [Data Set], [25% Quar\u{AD}tile], [Median], [Mean],
      [75% Quar\u{AD}tile], [Std. Dev.], [Var. Coeff.], [$chi^2$ P],
      [$chi^2$ #acs("DF")],
      table.hline(stroke: 0.8pt),
    ),
    [Interrupt, load],
      [63], [127], [127.39], [191], [73.87], [0.58], [0.1851], [255],
    [Interrupt, flood],
      [64], [128], [127.65], [192], [73.85], [0.58], [0.3981], [255],
    [Scheduler, idle],
      [63], [127], [127.55], [192], [73.95], [0.58], [0.4766], [255],
    [Scheduler, load],
      [63], [127], [127.17], [191], [74.08], [0.58], [0.0007], [255],
    [Scheduler, switch],
      [70], [139], [133.25], [196], [73.47], [0.55], [0], [255],
  )
}
, caption: [Statistical properties of the raw noise source data of the
#ac("eBPF")
  entropy sources in a #ac("KVM") guest]) <tab:ebpf-stats>

#figure(
  histogram("kvm-ebpf-irq-flood"),
  caption: [#ac("eBPF", cap: true) Interrupt Entropy Source, #ac("KVM") Guest,
  Flood:
    Raw Noise Source Data Distribution],
) <fig:kvm-ebpf-irq-flood>

#figure(
  histogram("kvm-ebpf-sched-idle"),
  caption: [#ac("eBPF", cap: true) Scheduler Entropy Source, #ac("KVM") Guest,
  Idle:
    Raw Noise Source Data Distribution],
) <fig:kvm-ebpf-sched-idle>

#figure(
  histogram("kvm-ebpf-sched-switch"),
  caption: [#ac("eBPF", cap: true) Scheduler Entropy Source, #ac("KVM") Guest,
  Switch:
    Raw Noise Source Data Distribution],
) <fig:kvm-ebpf-sched-switch>

#paragraph[Interrupt entropy source][#ac("CPU", cap: true) 0 of the idle guest
received an interrupt about every 2.048 seconds. After the 100 timestamps that
determine the #ac("GCD"), the collection gathered 368 deltas in 15 minutes: too
few for an assessment. As in section @sec:kvm-measurements, an idle guest
leaves the interrupt entropy source almost without events. Under load and
under the flood, #ac("CPU") 0 received 926 and 17,921 interrupts per second,
with median deltas of 446,884 ns and 50,502 ns. The deltas are even and odd in
equal shares, and the $chi^2$ test does not reject the equi-distribution of
the 8 #ac("LSB").]

#paragraph[Scheduler entropy source][
#ac("CPU", cap: true) 0 of the idle guest switched 36 times per second. In 3
hours, the collection gathered 386,400 deltas, fewer than the 1,000,000 that
#ac("SP") 800-90B section 3.1.1 requires. Their median is 107,878 ns, and the
$chi^2$ test does not reject the equi-distribution of the 8 #ac("LSB") (figure
@fig:kvm-ebpf-sched-idle).
Under load, #ac("CPU") 0
switched 15,432 times per second with a median delta of 10,015 ns, and the
8 #ac("LSB") come close to an equi-distribution. The context switch stressor
drove #ac("CPU") 0 to 126,582 context switches per second. Half of the deltas
then lie between 7,421 ns and 7,743 ns, a range of only 322 ns that the 8
#ac("LSB") wrap around barely more than once: the distribution is skewed (figure
@fig:kvm-ebpf-sched-switch). The min-entropy estimates of section
@sec:ebpf-min-entropy account for this.]

=== SP 800-90B Min-Entropy and Restart Tests <sec:ebpf-min-entropy>

Table @tab:ebpf-min-entropy lists the results of `ea_non_iid` in bits per
delta and the configuration they lead to by the rule of the item on
#ac("SP") 800-90B section 3.1.3 in section @sec:ebpf-90b-31: the entropy rate
(column Rate) and the oversampling rate.

#figure(
{
  show: small-table.with(hyphenate: true)
  show table.cell: set align(center + top)
  show table.cell.where(x: 0): set align(left + top)
  table(
    columns: (1.8fr, 1.2fr) + (1fr,) * 6,
    table.header(
      [Data Set], [Deltas], [Deltas/s], [$H_"original"$],
      [$H_"bitstring"$], [$H$], [Rate], [#acs("OSR")],
      table.hline(stroke: 0.8pt),
    ),
    [Interrupt, load],
      [1,000,000], [926], [7.882723], [0.908621], [7.268971], [4], [1],
    [Interrupt, flood],
      [1,000,000], [17,921], [7.353758], [0.895215], [7.161717], [4], [1],
    [Scheduler, idle],
      [386,400], [36], [7.805195], [0.900560], [7.204482], [4], [1],
    [Scheduler, load],
      [1,000,000], [15,432], [7.314320], [0.914111], [7.312891], [4], [1],
    [Scheduler, switch],
      [1,000,000], [126,582], [6.638383], [0.839417], [6.638383], [4], [1],
  )
}
, caption: [#ac("SP", cap: true) 800-90B min-entropy of the #ac("eBPF") entropy
sources in a #ac("KVM") guest,
  in bits per delta, and the resulting configuration]) <tab:ebpf-min-entropy>

Table @tab:ebpf-restart lists the restart tests in the guest. Its column
$H_I$ holds the estimate $H$ of table @tab:ebpf-min-entropy of the same load
profile, without the estimate of the submitter, which is at most 1 bit per
delta (section @sec:ebpf-90b-31). The restart tests are thus validated against
the stricter value.

#figure(
{
  show: small-table.with(hyphenate: true)
  show table.cell: set align(center + top)
  show table.cell.where(x: 0): set align(left + top)
  table(
    columns: (1.8fr,) + (1fr,) * 5,
    table.header(
      [Restarts], [$H_I$], [$H_r$], [$H_c$],
      [Sanity check], [Validation],
      table.hline(stroke: 0.8pt),
    ),
    [Interrupt, load],
      [7.268971], [7.877176], [6.638383], [passed], [passed],
    [Interrupt, flood],
      [7.161717], [7.353758], [7.522373], [passed], [passed],
    [Scheduler, idle],
      [7.204482], [6.638399], [6.638383], [passed], [passed],
    [Scheduler, load],
      [7.312891], [7.353758], [7.353758], [passed], [passed],
    [Scheduler, switch],
      [6.638383], [7.353758], [7.353758], [passed], [passed],
  )
}
, caption: [#ac("SP", cap: true) 800-90B restart tests of the #ac("eBPF")
entropy sources in a #ac("KVM")
  guest, in bits per delta]) <tab:ebpf-restart>

All restart tests passed the sanity check and the validation test. They
support $min(H_r, H_c, H_I)$ bits per delta, at least 6.64 bits for every load
profile. The values 6.638383, 6.638399 and 7.353758, which recur in the
tables, are ceilings of the estimators for data sets of this size, as
section @sec:90b-314 explains: the lowest estimate of 6.64 bits is also the
value an ideal source yields. The idle interrupt entropy source has no
restart test: at one interrupt every 2.048 seconds, one row of 1,000 deltas
takes 34 minutes. At 36 context switches per second, one restart of the idle
scheduler entropy source takes about 30 seconds; its 1,000 restarts ran in
four identical guests in parallel, 250 each.

=== Configuration <sec:ebpf-config>

Every estimate of tables @tab:ebpf-min-entropy and @tab:ebpf-restart exceeds 1
bit per delta: the lowest is 6.64 bits. For both entropy sources and every
load profile, the configuration is thus the entropy rate 4 with the
oversampling rate 1: the accounting credits $min(4 \/ 4, 1 \/ 1) = 1$ bit per
delta, less than a fifth of the lowest estimate. The oversampling rate cannot
be lower than 1, so the configuration cannot express more.

In this guest, the measurements thus support `es_sched_ebpf_entropy_rate=4`
with `es_sched_ebpf_osr=1` and `es_irq_ebpf_entropy_rate=4` with
`es_irq_ebpf_osr=1`. They do not cover the interrupt entropy source of an idle
guest, which receives too few events to deliver entropy in useful time, and
they apply to no other system: the integrator must measure the deployment
environment. The #ac("ESDM") credits at most one of the four interrupt and
scheduler entropy sources (section @sec:kernel-es-overview).

The defaults have the following reasons, stated with the options in
`meson_options.txt` and in the README of `tests/es_ebpf_testing`:

- Entropy rates of 0: an entropy source is not credited before its rate has
  been measured in the deployment environment. For the interrupt entropy source,
  0 is also the recommended setting, as the kernel #ac("RNG") processes the
  same interrupt events.

- Oversampling rates of 1: the lowest value is the strictest setting of the
  health tests, as it assumes the highest entropy per event, and matches a
  source that is not credited.
