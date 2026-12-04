#import "../template.typ": *
#import "../plots/histogram.typ": histogram

// Unnumbered display equation (LaTeX equation*/displaymath).
#let display(body) = math.equation(block: true, numbering: none, body)
// "Output_Entropy" as used throughout the SP800-90B calculations: a word in
// the italic of the text, not a row of math italic letters.
#let OE = text(font: body-font, style: "italic")[Output\_Entropy]
// Table of the statistical properties of raw noise source data, one row per
// data set, in the form of the tables of the tested systems.
#let stat-table(first, caption, ..rows) = figure(
  {
    show: small-table.with(hyphenate: true, dense: true)
    show table.cell: set align(center + top)
    show table.cell.where(x: 0): set align(left + top)
    table(
      columns: (1.6fr,) + (1fr,) * 8,
      table.header(
        first, [25% Quar\u{AD}tile], [Median], [Mean],
        [75% Quar\u{AD}tile], [Std. Dev.], [Var. Coeff.], [$chi^2$ P],
        [$chi^2$ #acs("DF")],
        table.hline(stroke: 0.8pt),
      ),
      ..rows,
    )
  },
  caption: caption,
)

= Interrupt and Scheduler Entropy Source Assessment <sec:kernel-es-assessment>

This chapter is for auditors. It assesses the interrupt and the scheduler
entropy sources of the Linux kernel module `esdm_es` (`kernel/esdm_es`)
against #ac("FIPS") 140-3 #ac("IG") D.J and #ac("SP") 800-90B. The two entropy
sources share their entire processing – timestamp, #ac("GCD"), health tests,
per-#acs("CPU") rings and #ac("DRBG") – and differ only in the event that
triggers a timestamp. The chapter therefore assesses them together and states
where they differ. The #ac("ESDM") treats all other entropy sources as black
boxes, so each of them needs an assessment of its own: chapter
@sec:ebpf-assessment assesses the #ac("eBPF") entropy sources, which observe
similar events on a stock kernel. The entropy sources of the auxiliary pool, the
Jitter #acs("RNG") and the #ac("CPU") entropy source are unrelated to the two
entropy sources of this chapter; the #ac("SP") 800-90C assessment in section
@sec:sp80090c covers their combination.

== Two Entropy Sources, One Processing <sec:kernel-es-overview>

The hook patches for the supported kernel versions invoke the kernel module
for every interrupt and for every task wakeup. The kernel module health tests
the timestamps, collects them in per-#acs("CPU") rings and conditions them with
a #ac("DRBG"). The #ac("ESDM") obtains the result with the
#ac("IOCTL", pl: true) of the device file `/dev/esdm_es` (sections
@sec:irq-processing and @sec:sched-events). Table @tab:kernel-es lists what
differs between the two entropy sources.

#figure(
  {
    show: small-table
    show table.cell: set align(left + top)
    table(
      columns: (auto, 1fr, 1fr),
      table.header(
        [], [Interrupt entropy source], [Scheduler entropy source],
        table.hline(stroke: 0.8pt),
      ),
      [Event], [An interrupt handled by the kernel: hook in
        `add_interrupt_randomness`, patch
        `0002-ESDM-interrupt-entropy-source-hooks`],
        [A task wakeup: hook in `ttwu_stat`, called by `try_to_wake_up`,
        patch `0001-ESDM-scheduler-entropy-source-hooks`],
      [Kernel module build], [`BUILD_ES_IRQ=1` (default)],
        [`BUILD_ES_SCHED=1` (default 0)],
      [#ac("ESDM", cap: true) options], [`es_irq`, `es_irq_entropy_rate`
      (default 256)],
        [`es_sched`, `es_sched_entropy_rate` (default 0)],
      [Seed #ac("IOCTL")], [`ESDM_IRQ_ENT_BUF_IOCTL`], [`ESDM_SCHED_ENT_BUF_IOCTL`],
      [Health state #ac("IOCTL")], [`ESDM_IRQ_HEALTH`], [`ESDM_SCHED_HEALTH`],
      [#ac("DRBG", cap: true) personalization], ["ESDM_IRQ_DRBG"], ["ESDM_SCH_DRBG"],
      [Raw data], [`/sys/kernel/debug/esdm_es/esdm_raw_hires`],
        [`/sys/kernel/debug/esdm_es/esdm_raw_sched_hires`],
      [Restart data], [module parameter `boot_raw_hires_test=1`],
        [module parameter `boot_raw_sched_hires_test=1`],
    )
  },
  caption: [What differs between the entropy sources of `esdm_es`],
) <tab:kernel-es>

Everything else is common code: both entropy sources read the timestamp
with `random_get_entropy`, divide it by the same #ac("GCD"), apply the same
health tests with the same cut-off values and credit
1/`ESDM_ES_OSR` bits per timestamp. Each of them keeps its own health test
state, rings and #ac("DRBG") instance.

#paragraph[Only one is credited][An interrupt often wakes up a task: the
handler of a network card wakes up the process waiting for the packet, a
timer interrupt wakes up the task whose sleep expired. The wakeup then
follows the interrupt by the latency of its handling, and both entropy
sources observe the same event. The #ac("ESDM") therefore credits at most one of
them – or of the #ac("eBPF") entropy sources of chapter @sec:ebpf-assessment.
Section @sec:es-overview states how the build and the runtime configuration
enforce this for the entropy rates `es_irq_entropy_rate`,
`es_sched_entropy_rate`, `es_irq_ebpf_entropy_rate` and
`es_sched_ebpf_entropy_rate` (`esdm_config_timing_es_rate_set` in
`esdm/esdm_config.c`). The analysis of this chapter thus never adds the entropy of the two
entropy sources.]

== Noise Source Behavior <sec:noise-source>

The noise source component of an entropy source contains the
non-deterministic, entropy-producing activity: for the interrupt entropy
source the arrival timing of interrupts, for the scheduler entropy source the
timing of task wakeups. An analysis of the timestamps characterizes the
behavior of the noise sources. The timestamps are processed as follows:

- When an event occurs, the kernel module obtains a high-resolution timestamp
  with `random_get_entropy`. A cycle counter of the
  #ac("CPU") may produce this timestamp: it is unrelated to time, but
  increments at a high rate. At load time, the kernel module reads the timestamp 1,024 times back to
  back. It registers its hooks only if the timestamp changed at least 16 times
  – otherwise no high-resolution timer is present. The reason for the check is
  given in `kernel/esdm_es/esdm_es_timer_common.c`: a timestamp other than
  zero does not imply a high-resolution timer, as `random_get_entropy` of
  Linux 5.18 and later falls back to the counter of the clock source, which
  may be the jiffies counter, on a system without a cycle counter. The source
  states no reason for the two numbers; a timer that advances in fewer than
  one of 64 back-to-back reads is taken to be coarse.

- The kernel module divides the timestamp by the #ac("GCD"). It calculates the
  #ac("GCD") from the first 100 timestamps after it is loaded or an entropy
  source is reset, and processes these timestamps undivided. A #ac("GCD") of
  1,000 or more marks the timer as too coarse: the entropy sources then credit
  no entropy. The division removes low bits that never vary, so that the bits
  the assessment and the #ac("APT") evaluate are those in which the timestamps
  differ (section @sec:gcd). The division belongs to the digitization of the
  noise source, for which #ac("IG") D.K resolution 1 requires a justification
  that it conceals no failure from the health tests: for timestamps that are
  multiples of the #ac("GCD"), it removes a constant factor and no
  information, and the health tests and the raw entropy interface see the
  divided values, i.e. the data that is assessed. A later timestamp that is no
  multiple of the #ac("GCD") loses its remainder. The source states no reason
  for the window of 100 timestamps and the limit of 1,000.

- After the division by the #ac("GCD"), the health tests check the timestamp
  (section @sec:health-tests). The kernel module stores a timestamp that
  passes them as a 64-bit value in the per-#acs("CPU") ring of the entropy
  source. The #ac("DRBG") of the entropy source and the #ac("DRNG") of the
  #ac("ESDM") then post-process these values.

#par(first-line-indent: 0pt)[As these steps are static, the
noise sources rest on the variations of the timestamps divided by the
#ac("GCD"). These variations are found in their least significant bits. The raw
entropy interfaces of the kernel module (section @sec:igdj-testing) provide the
difference of two successive timestamps of a #ac("CPU"), divided by the
#ac("GCD"), as a 64-bit value. The analysis extracts the 8 least significant
bits of this value, referred to below as “raw noise source data”: #ac("SP")
800-90B section 3.1.3 requires an alphabet of more than 256 symbols to be
reduced to at most 256. Section
@sec:kvm-measurements measures both entropy sources with the current kernel
module. The measurements of the interrupt entropy source in sections
@sec:raw-distribution to @sec:worst-regular and in appendix
@sec:measurements evaluated the 8 least significant bits of the timestamp
itself (section @sec:measurement-limits).]

=== Distribution of Raw Data <sec:raw-distribution>

A perfectly operating noise source would deliver equi-distributed raw noise
source data. Appendix @sec:measurements outlines tests on the systems of table
@tab:raw-stats. The runtime data show a common pattern of the raw noise
source data, which figure @fig:riscv illustrates. This figure uses the 1,000,000
traces of the raw noise source data from the interrupt entropy source on the
RISC-V system, which has a less-than-average entropy rate.

#figure(
  histogram("riscv"),
  caption: [Interrupt Entropy Source, RISC-V: Raw Noise Source Data
    Distribution],
) <fig:riscv>

Figure @fig:riscv is read as follows:

- The histogram depicts the number of timestamps received for each of the
  256 possible timestamp values; the black line marks their distribution.

- The two dashed lines mark the 25% and 75% quartiles of the distribution at
  the timestamp values 63 and 192, the solid vertical line its mean at
  127.45 and the dotted line its median at 127.

- The figure does not depict the standard deviation of 73.89 and the
  variation coefficient of 0.579801.

#par(first-line-indent: 0pt)[The figure and these statistical values show
that, even on less-than-ideal hardware, the raw noise source data of an
entropy source instance are distributed close to the equi-distribution
expected of a perfectly operating noise source. As table @tab:raw-stats
shows, the quartiles, the mean and the standard deviation of all tested
systems are close to those of an equi-distribution, while the $chi^2$ test
rejects the equi-distribution for about half of them.]

A Chi-Squared Goodness-of-Fit test checks the distribution against an
equi-distribution. For the RISC-V system, it yields an asymptotic
significance P of 0.2343 with 255 degrees of freedom: the data cover all 256
possible timing values, and with an alpha of 5%, the test does not reject the
hypothesis that the observed data set is equi-distributed.

Table @tab:raw-stats lists the statistical properties of the tested systems.

#figure({
  show: small-table.with(hyphenate: true, dense: true)
  show table.cell: set align(center + top)
  show table.cell.where(x: 0): set align(left + top)
  table(
    columns: (2.9fr,) + (1fr,) * 8,
    table.header(
      [Test System], [25% Quar\u{AD}tile], [Median], [Mean],
      [75% Quar\u{AD}tile], [Std. Dev.], [Var. Coeff.], [$chi^2$ P],
      [$chi^2$ #acs("DF")],
      table.hline(stroke: 0.8pt),
    ),
    [AMD Ryzen 5950X – 64-bit #acs("KVM") environment],
      [64], [128], [127.6], [192], [73.88], [0.58], [0.0523], [255],
    [AMD EPYC Milan 7713 2 sockets 128 cores 8-way #acs("NUMA")],
      [63], [127], [127.48], [192], [73.91], [0.58], [0.4458], [255],
    [ARMv7 rev 5],
      [68], [128], [121.05], [191], [72.95], [0.60], [0], [255],
    [ARMv7 rev 5 (Freescale i.MX53)#footnote[USBArmory MK I]],
      [63], [128], [127.52], [192], [74], [0.58], [0.4693], [255],
    [ARMv7 rev 5 (Freescale i.MX6 Ultralite)#footnote[USBArmory MK II]],
      [63], [127], [127.15], [191], [73.96], [0.58], [0], [255],
    [ARM 64 bit AppliedMicro X-Gene Mustang Board],
      [63], [128], [127.54], [192], [73.94], [0.58], [0.7229], [255],
    [Intel Atom Z530 – using #acs("GUI")],
      [64], [128], [127.58], [192], [73.93], [0.58], [0.3181], [255],
    [Intel Sandy Bridge Clang Compile],
      [62], [125], [125.86], [187], [73.24], [0.58], [0.9347], [252],
    [Intel i7 8565U Whiskey Lake – 32-bit #ac("KVM") environment],
      [64], [128], [127.53], [192], [73.91], [0.58], [0.2893], [255],
    [Intel i7 8565U Whiskey Lake],
      [63], [127], [127.37], [191], [73.86], [0.58], [0], [255],
    [Intel Xeon E7 4870 8 sockets 160 #ac("CPU", pl: true) 8-way #ac("NUMA")],
      [64], [127], [127.44], [191], [73.89], [0.58], [0], [255],
    [Intel Xeon Gold 6234],
      [64], [126], [126.75], [190], [73.88], [0.58], [0],
      [127#footnote[Tested without #ac("GCD").]],
    [IBM POWER 8 LE 8286-42A],
      [63], [127], [127.66], [191], [73.86], [0.58], [0], [255],
    [IBM POWER 7 BE 8202-E4C],
      [64], [128], [130.07], [192], [73.96], [0.57], [0], [255],
    [IBM System Z z13 (machine 2964)],
      [56], [120], [118.27], [184], [73.58], [0.62], [0], [235],
    [IBM System Z z15 (machine 8561)],
      [58], [122], [124.3], [192], [73.54], [0.59], [0], [239],
    [MIPS Atheros AR7241 rev 1#footnote[Ubiquiti Nanostation M5 (xm)]],
      [64], [128], [127.55], [191], [73.88], [0.58], [0.5646], [255],
    [MIPS Lantiq 34Kc V5.6#footnote[AVM Fritz Box 7490]],
      [64], [127], [127.49], [191], [73.85], [0.58], [0], [255],
    [Qualcomm IPQ4019 ARMv7#footnote[AVM Fritz Box 7520]],
      [63], [127], [127.4], [191], [73.9], [0.58], [0], [255],
    [SiFive HiFive Unmatched RISC-V U74],
      [63], [127], [127.45], [192], [73.89], [0.58], [0.2343], [255],
  )
}
, caption: [Statistical properties of the raw noise source data of the
  tested systems]) <tab:raw-stats>

For some systems, the $chi^2$ P value is less than 0.05: the test rejects the
equi-distribution. In all these measurements, the other statistical values
show that the distribution is neither skewed nor otherwise distorted; some
timestamps are more likely than others, which hints at special properties of
the system. The assessment therefore takes the min-entropy estimates of
appendix @sec:measurements to illustrate the real entropy rate.

For example, the distribution of the USB Armory Mark II system in figure
@fig:usbarmory indicates that every fourth timestamp value – those with a
remainder of 3 modulo 4 – occurs only about two-thirds as often as the rest.

#figure(
  histogram("usbarmory-mk2"),
  caption: [Interrupt Entropy Source, USB Armory Mark II: Raw Noise Source
    Data Distribution],
) <fig:usbarmory>

Another example is a specific ARMv7 system with a highly periodic timer
interrupt. Figure @fig:armv7 shows that the timestamp has a pattern. Still,
its distribution does not contradict the expectation that the noise source
delivers entropy at the rate calculated in appendix @sec:measurements. In the worst case, only the
timer interrupt causes the raw noise source data, which would then exhibit a
clear pattern. The stuck health test would identify this pattern with the
second discrete derivative and disregard the timestamp for entropy
collection.

#figure(
  histogram("armv7-timer"),
  caption: [Interrupt Entropy Source, ARMv7 with a Periodic Timer Interrupt:
    Raw Noise Source Data Distribution],
) <fig:armv7>

Figure @fig:systemz shows a similar effect on an IBM System Z z13 system.
Again, the pattern does not contradict the entropy rate calculated for this
system in appendix @sec:measurements.

#figure(
  histogram("systemz-z13"),
  caption: [Interrupt Entropy Source, IBM System Z: Raw Noise Source Data
    Distribution],
) <fig:systemz>

=== Greatest Common Divisor Assessment <sec:gcd>

The figures and numbers of this section show the effect of the #ac("GCD")
application on an Intel Atom Z530 system whose #ac("GCD") is 4.

Figure @fig:without-gcd shows the distribution of the timestamp without the
#ac("GCD") application, figure @fig:with-gcd that of a new measurement with the
#ac("GCD") applied. The figures are read like figure @fig:riscv (section
@sec:raw-distribution). Table @tab:gcd-stats lists the statistical properties
of both distributions.

#figure(
  histogram("atom-without-gcd"),
  caption: [Interrupt Entropy Source, Intel Atom without #ac("GCD"): Raw
    Noise Source Data Distribution],
) <fig:without-gcd>

#figure(
  histogram("atom-with-gcd"),
  caption: [Interrupt Entropy Source, Intel Atom with #ac("GCD"): Raw Noise
    Source Data Distribution],
) <fig:with-gcd>

#stat-table([Measurement],
  [Statistical properties of the raw noise source data of the Intel Atom
    Z530 without and with the #ac("GCD") application],
  [Without #ac("GCD")],
    [64], [124], [125.99], [188], [73.84], [0.586089], [0.4263], [63],
  [With #ac("GCD")],
    [64], [128], [127.58], [192], [73.93], [0.579468], [0.3181], [255],
) <tab:gcd-stats>

Without the #ac("GCD") application, only 64 of the 256 values occur, hence the
63 degrees of freedom; with it, all 256 values occur. Thus, the #ac("GCD")
application removes the “unused” timestamp values without changing the overall
distribution.

=== Worst and Regular Case Distribution <sec:worst-regular>

The measurements in appendix @sec:measurements apply a worst case that
triggers a large number of interrupts in a short time: a ping flood or a scan
of the file system.

Two tests on the USB Armory Mark I system compare the timestamp distributions
of the worst case and of a regular case of normal system use. Table
@tab:worst-regular-stats lists their statistical properties.

#stat-table([Case],
  [Statistical properties of the raw noise source data of the USB Armory
    Mark I in the worst and in a regular case],
  [Worst case],
    [64], [128], [127.6], [192], [73.91], [0.579221], [0.9445], [255],
  [Regular case],
    [63], [128], [127.52], [192], [74], [0.580276], [0.4693], [255],
) <tab:worst-regular-stats>

The quartiles, the means and the standard deviations of the two cases differ
by at most 1, and the $chi^2$ test rejects the equi-distribution in neither
case.

=== Measurements of the Current Kernel Module <sec:kvm-measurements>

The measurements in this section used the current kernel module in a #ac("KVM")
guest. They show what the assessment of both entropy sources yields on one
virtualized system; they provide no entropy rate for another system
(section @sec:90b-reuse).

- Host: Intel Core i7-1355U with 2 performance and 8 efficiency cores,
  Linux 7.3.5, QEMU 11.1.2 with #ac("KVM").

- Guest: Linux 7.3.4 with the hook patches, `CONFIG_HZ=1000` and
  `CONFIG_NO_HZ_FULL`, 2 vCPUs pinned to two efficiency cores of the host,
  3 GiB of memory. `random_get_entropy` reads the #ac("TSC"), which runs at
  2,611 MHz; the deltas are thus in units of 0.38 ns.

- Timestamps: the guest executes RDTSC without a #ac("VM") exit – two reads
  back to back take 34 to 36 cycles, while a CPUID, which always exits, takes
  about 2,000 cycles – and thus reads the #ac("TSC") of the host, shifted by a
  constant offset and not scaled. Of the clock sources `kvm-clock`, `tsc`,
  `hpet` and `acpi_pm`, the guest uses `tsc` (kernel command line
  `clocksource=tsc`).

- Kernel module: `BUILD_TESTING=1`, built with only the interrupt entropy
  source for the measurement of that entropy source, and with only the
  scheduler entropy source for the measurement of the latter (section
  @sec:igdj-testing).

- Load profiles: _idle_, the guest without additional load; _load_,
  `stress-ng --cpu 2 --switch 1 --io 1 --hdd 1` with its files on the
  virtual disk, i.e. #ac("CPU"), context switch and block #ac("I/O") load;
  _flood_, a ping flood of one-byte #ac("ICMP") echo requests from a neighboring
  virtual machine on the same virtual switch, the worst case of the interrupt
  entropy source; _switch_, `stress-ng --switch 2`, the worst case of the
  scheduler entropy source (section @sec:igdj-c2). The neighboring virtual
  machine and the virtual switch ran on host cores of their own.

- Collection: `esdm-getrawentropy` wrote 1,000,000 deltas to `/dev/shm`,
  with the console log level at 1 and the system journal in memory without
  kernel messages (section @sec:igdj-c1). The idle collections were limited
  in time, to 15 minutes for the interrupt and to 4 hours for the scheduler
  entropy source.

Table @tab:kvm-stats lists the statistical properties of the raw noise
source data in the form of section @sec:raw-distribution. Figures
@fig:kvm-kmod-irq-flood to
@fig:kvm-kmod-sched-switch show three of the distributions.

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
      [63], [127], [127.44], [191], [73.91], [0.58], [0.6311], [255],
    [Interrupt, flood],
      [64], [128], [127.51], [191], [73.89], [0.58], [0.2717], [255],
    [Scheduler, idle],
      [64], [127.5], [127.49], [192], [73.90], [0.58], [0.8353], [255],
    [Scheduler, load],
      [62], [127], [127.14], [192], [74.32], [0.58], [0], [255],
    [Scheduler, switch],
      [65], [123], [123.94], [181], [70.64], [0.57], [0], [255],
  )
}
, caption: [Statistical properties of the raw noise source data of `esdm_es`
  in a #ac("KVM") guest]) <tab:kvm-stats>

#figure(
  histogram("kvm-kmod-irq-flood"),
  caption: [Interrupt Entropy Source, #ac("KVM") Guest, Flood:
    Raw Noise Source Data Distribution],
) <fig:kvm-kmod-irq-flood>

#figure(
  histogram("kvm-kmod-sched-idle"),
  caption: [Scheduler Entropy Source, #ac("KVM") Guest, Idle:
    Raw Noise Source Data Distribution],
) <fig:kvm-kmod-sched-idle>

#figure(
  histogram("kvm-kmod-sched-switch"),
  caption: [Scheduler Entropy Source, #ac("KVM") Guest, Switch:
    Raw Noise Source Data Distribution],
) <fig:kvm-kmod-sched-switch>

#paragraph[Interrupt entropy source][The idle guest received 1.6 device
interrupts per second: its local timer raises no interrupt that the hook
observes, and without #ac("I/O") nothing else does. In 15 minutes, the
collection gathered 1,000 deltas, too few for an assessment. A guest without
#ac("I/O") thus leaves the interrupt entropy source almost without events, and
the #ac("ESDM") seeds from its other entropy sources. Under load and under the
flood, the interrupts of the virtual disk and network devices arrived 1,676 and
12,690 times per second. Their deltas – with a median of 932,374 and 92,267
cycles – vary by far more than 256 cycles, and the 8 #ac("LSB") come close to an
equi-distribution: the $chi^2$ test does not reject it.]

#paragraph[Scheduler entropy source][
The idle guest woke tasks up 26 times per second. In 4 hours, the collection
gathered 370,000 deltas, fewer than the 1,000,000 that #ac("SP") 800-90B section
3.1.1 requires. Their median is 62,663,644 cycles, and the $chi^2$ test does
not reject the equi-distribution of the 8 #ac("LSB") (figure
@fig:kvm-kmod-sched-idle).
Under load, the median
delta between two wakeups of a #ac("CPU") is 6,062 cycles. In the switch
profile, the context switch stressor wakes tasks up so often that the deltas cluster: half of them lie
between 2,928 and 4,106 cycles. The 8 #ac("LSB") are then not
equi-distributed (figure @fig:kvm-kmod-sched-switch): the values around 128
occur up to 1.2 times as often as an equi-distribution implies. The min-entropy
estimates of section @sec:90b-313 account for this.]

=== Scope and Limits of the Measurements <sec:measurement-limits>

The measurements of this chapter show how the noise sources behave and that
the assessment procedure works. They are not a validation of the entropy
credited on another system, and they have these limits:

- Earlier versions: the measurements of sections @sec:raw-distribution to
  @sec:worst-regular and of appendix @sec:measurements come from earlier
  versions of the kernel module. Those versions evaluated the 8 least
  significant bits of the timestamp, the current one the difference of two
  successive timestamps divided by the #ac("GCD"). They characterize the
  noise source – the timing of interrupts – on many architectures; they do
  not assess the data the current kernel module processes, and they cover the
  interrupt entropy source only.

- One system: the measurements of the current kernel module (section
  @sec:kvm-measurements) come from one #ac("KVM") guest on one host, which
  reads the #ac("TSC") of the host without a #ac("VM") exit. They cover
  neither a system without virtualization nor another architecture, nor a
  guest whose timer is emulated, scaled or coarser.

- Missing and short data sets: the idle interrupt entropy source has no
  min-entropy estimate and no restart test, as it delivered 1,000 deltas in 15
  minutes. The idle data set of the scheduler entropy source holds 370,000
  deltas, fewer than the 1,000,000 of #ac("SP") 800-90B section 3.1.1; its
  estimate is listed, but does not meet that requirement.

- Runs of 128 deltas: the data sets of section @sec:kvm-measurements were
  collected with a kernel module whose raw entropy interface delivered runs
  of at most 128 consecutive deltas. They are concatenations of such runs,
  fewer than the 1,000 consecutive samples that #ac("SP") 800-90B section
  3.1.1 item 1 requires of each concatenated set (section @sec:90b-311).

#par(first-line-indent: 0pt)[An assessment for a validation therefore needs
data sets of the current kernel module from the target system, collected with
the tools of section @sec:igdj-testing, including the load profile with the
fewest events (section @sec:90b-reuse). Until then, the entropy the kernel
module credits rests on the distance between its heuristic of 1/`ESDM_ES_OSR`
bits per timestamp and the estimates measured so far, not on a measurement of
the system in use.]

== FIPS 140-3 Compliance <sec:fips1403>

#ac("FIPS", cap: true) 140-3 specifies entropy source compliance in #ac("IG")
D.J of its implementation guidance @fips1403ig. #ac("IG", cap: true) D.K
complements it with its interpretation of the #ac("SP") 800-90B requirements.
This section analyzes each requirement for compliance. Section @sec:sp80090b
analyzes the general requirement to comply with #ac("SP") 800-90B @sp80090b.
Each of the following sections first states its requirement in abbreviated
form – the text of the implementation guidance and of #ac("SP") 800-90B holds –
and then how the entropy sources meet it.

#ac("IG", cap: true) D.J continues #ac("IG") 7.18 of #ac("FIPS") 140-2
@fips1402ig under the same title, and #ac("IG") D.K continues #ac("IG") 7.19.
The additional comments 1–9 of #ac("IG") D.J carry the numbers and the
requirements of those of #ac("IG") 7.18. Comment 3 recommends the self-tests of
ISO/IEC 19790:2012 section 7.10 in place of the power-up tests of #ac("FIPS")
140-2 section 4.9.1. Comment 5 refers to #ac("IG") 9.3.A in place of #ac("IG")
7.14. The continuous random number generator test of #ac("FIPS") 140-2 #ac("IG")
9.8 has no counterpart: the health tests of #ac("SP") 800-90B section 4 take its
place. The additional comments 5, 7, 8 and 10 of #ac("IG") D.J concern the
validation process – the applicability of entropy testing, the version of the
test tool in the report of the laboratory, the entries of the certificate and
the authorship of the report – and need no analysis of the entropy sources;
section @sec:90b-313 names the version of the test tool used.

=== FIPS 140-3 IG D.J Requirement for Statistical Testing <sec:igdj-testing>

#paragraph[Requirement][The entropy source is tested for compliance with #ac("SP") 800-90B and #ac("IG") D.K; this includes statistical tests on the raw entropy data with the #ac("SP") 800-90B entropy assessment tool (#ac("IG") D.J, resolution).]

The kernel module provides the raw, unconditioned noise source data, for one
execution run and for the restart tests of #ac("SP") 800-90B section 3.1.4,
through the test interfaces of section @sec:test-interfaces when it is
compiled with the option `BUILD_TESTING=1` of its Makefile. The tools
`esdm-getrawentropy` and `esdm-extractlsb` read the data and convert them
(sections @sec:tool-esdm-getrawentropy and @sec:tool-esdm-extractlsb) for the
#ac("SP") 800-90B non-#ac("IID") statistical test tool, which provides the
min-entropy values. This collection and analysis covers the test requirement
of #ac("FIPS") 140-3 #ac("IG") D.J.

With the scheduler entropy source built, every reader of these files polls
instead of sleeping: the scheduler hook runs with the run queue lock held,
where waking up a reader would deadlock. A waiting reader thus keeps one
#ac("CPU") busy, which changes the interrupts that #ac("CPU") receives. The
interrupt entropy source is therefore to be measured with a kernel module built
without the scheduler entropy source (`BUILD_ES_SCHED=0`), whose reader sleeps.

=== FIPS 140-3 IG D.J Heuristic Analysis <sec:igdj-heuristic>

#paragraph[Requirement][Besides the statistical testing, a heuristic analysis of the entropy source is performed, as #ac("SP") 800-90B section 3.2.2 requirement 3 demands it (#ac("IG") D.J, resolution).]

Section @sec:90b-322-3 gives the heuristic analysis; sections @sec:90b-322-1
to @sec:90b-322-7 discuss the other requirements of #ac("SP") 800-90B section
3.2.2.

=== FIPS 140-3 IG D.J Additional Comment 1 <sec:igdj-c1>

#paragraph[Requirement][The vendor provides access to the raw outputs of the noise source, with a rationale why the method of data collection does not alter the statistical properties of the noise source.]

The collection of section @sec:igdj-testing covers this requirement. It
collects the timestamps of the events as the kernel module receives them: the
code path that otherwise adds a timestamp to the per-#acs("CPU") ring hands
it to a user space application instead, which stores it. Thus, the test
collects exactly the timestamps that the #ac("ESDM") would otherwise use as
noise data, and the testing does not alter the #ac("ESDM") processing.

The tester must store the raw entropy data on a backing store that generates
no interrupts, as these would alter the measurement. A file
system in memory meets this condition: `/dev/shm` where a tmpfs is mounted
there, or a tmpfs that the tester mounts for the test.

The raw entropy interfaces log two kernel messages for each run of up to
1,024 deltas. A console that prints them, such as a serial console, raises
interrupts of its own: the tester must lower the console log level during
the test (`dmesg -n 1`). The tool's progress messages to a terminal or a
network session cause interrupts as well; the tester must redirect them to
the file system in memory or discard them.

=== FIPS 140-3 IG D.J Additional Comment 2 <sec:igdj-c2>

#paragraph[Requirement][The stationarity of requirement 2 of #ac("SP") 800-90B section 3.2.2 need not be met as long as the source generates a sufficient amount of entropy even when it operates at its lowest entropy yield. If the source may deteriorate below that amount, the security policy of the module explains the action to be taken.]

The analysis of the lowest entropy yield gathers raw entropy data from
events that arrive at a high frequency. In this case, the timestamps are
close together, which limits their variations and thus the entropy they
provide.

In the extreme case, a neighboring system at a network latency as low as possible
sends a flood of #ac("ICMP") echo request messages with a size
of only one byte to the system under test. Each #ac("ICMP") request triggers an
interrupt when the network card processes it. The most extreme case executes
the #ac("ESDM") in a virtual machine and lets the #ac("VMM") host, or a
neighboring virtual machine on the same virtual switch, send a ping flood to the
virtual machine, which reduces the network latency to a minimum.

For the scheduler entropy source, the counterpart is a flood of task
wakeups: processes that wake each other up in a tight loop, such as the
context switch stressor of `stress-ng --switch`. Section
@sec:kvm-measurements measures both worst cases in a virtual machine,
together with an idle and a loaded system.

The estimates of these worst cases lie above the entropy the kernel module
credits (section @sec:90b-313), which is the guarantee the comment asks for,
for the system measured. The assessment assumes that the entropy does not
degrade when the hardware operates within the environmental constraints
documented for the #ac("CPU").

The action on a deterioration below a sufficient entropy yield, which the
security policy of the module is to explain, is the following. In a kernel
booted with `fips=1`, the
#ac("RCT") and the #ac("APT") detect a source that degrades into repetitions
or into a value more frequent than the credited entropy allows; section
@sec:90b-43-2 states the actions the kernel module then takes. Without
`fips=1`, only the stuck test and the timer checks guard the source (section
@sec:health-tests).

=== FIPS 140-3 IG D.J Additional Comment 3 <sec:igdj-c3>

#paragraph[Requirement][The approved algorithms of vetted conditioning components are tested by the #ac("CAVP") where testing is available, which reiterates #ac("SP") 800-90B section 3.1.5.1.2; the self-tests of ISO/IEC 19790:2012 section 7.10 are recommended and not mandatory for an algorithm used solely in a conditioning component.]

Each entropy source of the kernel module has one conditioning component: a
#ac("DRBG") instance of its own. The timestamps of the per-#acs("CPU") rings
are the seed of a reseed of the #ac("DRBG"), which then generates the output
block. The concatenation of the timestamps in the rings is the buffering in
front of the #ac("DRBG") and belongs to this component (#ac("IG") D.K
additional comment 3); it changes no data. Depending on the kernel, the
#ac("DRBG") is the XDRBG-256 over the SHAKE256 of the kernel or the #ac("SP")
800-90A #ac("HMAC") #ac("DRBG") with SHA-512 (section @sec:90b-315). Section
@sec:90b-3151 states on which ground each of the two is assessed as a vetted
conditioning component. Both have a security strength of 256 bits, so that the
conditioning does not lower the security strength of 256 bits of a
#ac("DRNG") of the #ac("ESDM") that is seeded from the entropy source.

#paragraph[Testing][The requirement is met as follows:]

- #ac("HMAC", cap: true) #ac("DRBG"): #ac("CAVP") testing is available for it
  through #ac("ACVTS"). The validation is that of the kernel crypto #ac("API")
  of the kernel in use; the #ac("ESDM") does not provide it, and the kernel
  module adds no self-test of this #ac("DRBG").

- XDRBG-256: the kernel module verifies it with a known-answer test when it is
  loaded (`esdm_drbg_selftest`), which is a self-test in the sense of the
  recommendation, and does not load if the test fails. Section @sec:90b-323-2
  names the tests of the implementation.

#paragraph[DRBG as conditioning component][#ac("IG", cap: true) D.K
resolution 5 sets the conditions for a #ac("DRBG") as conditioning component,
and the kernel module meets them (`esdm_es_drbg_pool_extract_block` in
`kernel/esdm_es/esdm_es_drbg.c`):]

- Reseed before every output: before each generate operation, the kernel
  module reseeds the #ac("DRBG") with timestamps credited with at least its
  security strength of 256 bits plus the oversampling of section @sec:90b-315.
  Without that many timestamps, it generates nothing.

- Output length: it generates no more than the security strength of 256 bits
  per reseed.

- No other use: it uses the #ac("DRBG") for nothing but this conditioning, so
  that the reseeds before and after a use in another context do not apply.

- Initialization and security strength: the first reseed instantiates the
  #ac("DRBG") with the personalization string of table @tab:kernel-es; the
  security strength is 256 bits.

=== FIPS 140-3 IG D.J Additional Comment 4 <sec:igdj-c4>

#paragraph[Requirement][The restart test requirement of #ac("SP") 800-90B section 3.1.4.3 is addressed; a failure of a restart test is analyzed.]

Section @sec:90b-314 describes the restart test and its results: every
restart test of the measured system passed the sanity check of #ac("SP")
800-90B section 3.1.4.3 and the validation test of section 3.1.4.2, so that no
failure is to be analyzed. The idle interrupt entropy source has no restart
test (section @sec:measurement-limits).

=== FIPS 140-3 IG D.J Additional Comment 6 <sec:igdj-c6>

#paragraph[Requirement][The security policy of the module documents the overall amount of generated entropy and the estimated amount of entropy per output bit of the source.]

In all measurements with the raw entropy tests of section @sec:igdj-testing –
of the interrupt entropy source on the systems of appendix
@sec:measurements, of both entropy sources in the #ac("KVM") guest of section
@sec:kvm-measurements (sections @sec:90b-313 and @sec:90b-314) – the
min-entropy values are above one bit of entropy per eight data bits, the
least significant bits of the timestamp, or of the time delta for the current
kernel module. Under the worst-case assumption that all other bits of the
time delta have no entropy, this value of more than one bit applies to one
timestamp.

The kernel module continuously gathers timestamps and combines them with an
entropy-preserving #ac("DRBG"). It credits each timestamp with
1/`ESDM_ES_OSR` bits of entropy. Its Makefile sets the
oversampling rate `ESDM_ES_OSR` to a value between 1 and 25, 3 by default.
The lower bound of 1 keeps the credit at no more than one bit per timestamp;
the per-#acs("CPU") rings grow with the rate, which the upper bound limits
(`kernel/esdm_es/esdm_es_timer_common.h`). Neither the source nor its history
states why the default is 3: it credits a third of a bit per timestamp, an
eighteenth of the lowest estimate of section @sec:90b-313, and makes a seed
take three times the events of a rate of 1.
The kernel module delivers data to the #ac("DRNG") only in blocks of 256 bits
for which it gathered the necessary timestamps: with the default
oversampling rate, it needs 768 timestamps for one block and delivers no
data to the #ac("DRNG") as long as it has received fewer.

As the kernel module maintains a #ac("DRBG"), the entropy content of its output
cannot exceed the #ac("DRBG") security strength of 256 bits. The per-#acs("CPU")
rings hold the received timestamps until the #ac("ESDM") requests data – once a
ring is full, the kernel module drops newly received timestamps until the next
request takes timestamps from it.

Thus, the #ac("ESDM") data generated from the #ac("DRBG") has 1 bit of entropy
per data bit, less the loss of a vetted conditioning component that section
@sec:90b-3151 quantifies.

=== FIPS 140-3 IG D.J Additional Comment 9 <sec:igdj-c9>

#paragraph[Requirement][A claim that the samples of the noise source are #ac("IID") needs a rigorous proof.]

Not applicable: the raw entropy is a non-#ac("IID") source, which the non-#ac("IID")
#ac("SP") 800-90B statistical tests process as documented in section
@sec:igdj-testing.

== SP 800-90B Compliance <sec:sp80090b>

This section analyzes the compliance of the #ac("ESDM") with #ac("SP") 800-90B
@sp80090b, section by section and requirement by requirement, in the form of
section @sec:fips1403. It considers #ac("FIPS") 140-3 #ac("IG") D.J and
#ac("IG") D.K, which alter some of the requirements of #ac("SP") 800-90B.

=== SP 800-90B Section 3.1.1 <sec:90b-311>

#paragraph[Requirement][Item 1: a sequential data set of at least 1,000,000 raw sample values of the noise source is collected, or a concatenation of sets of at least 1,000 consecutive samples each. Item 2: for a conditioning component that #ac("SP") 800-90B section 3.1.5.1.1 does not list, a data set of at least 1,000,000 consecutive outputs of the conditioning component is collected. Item 3: for the restart tests, the entropy source is restarted 1,000 times, and 1,000 consecutive samples are collected after each restart.]

The collection of raw data for the #ac("SP") 800-90B entropy testing documented
in section @sec:igdj-testing uses 1,000,000 time deltas of one entropy source
obtained in one execution round. Each of them is the difference of two
successive timestamps of a #ac("CPU"). The interface records the deltas in runs
of up to 1,024 consecutive events, as outlined in section @sec:90b-321-5. The
entropy source processes the events between two runs as usual and does not
record them. `esdm-getrawentropy` reads 1,000 deltas at once, which are one
run: the data set is a concatenation of sets of 1,000 consecutive samples,
as item 1 requires of each set. The restart data are 1,024 consecutive
deltas per restart.

The data sets of section @sec:kvm-measurements do not meet item 1 in two
respects (section @sec:measurement-limits): they were collected with runs of
at most 128 consecutive deltas, and the idle data sets hold fewer than
1,000,000 deltas.

Item 2 does not apply as long as the conditioning component is assessed as
vetted; section @sec:90b-3152 states what applies otherwise. No data set of
the output of the conditioning component was collected.

The restart tests documented in section @sec:igdj-testing perform 1,000
restarts and collect the first 1,000 time deltas after each restart.

=== SP 800-90B Section 3.1.2 <sec:90b-312>

#paragraph[Requirement][The entropy estimation follows the #ac("IID") track only if the submitter claims #ac("IID") data and the statistical tests verify the claim; otherwise it follows the non-#ac("IID") track.]

The entropy assessment of the raw entropy data including the restart tests
follows the non-#ac("IID") track.

=== SP 800-90B Section 3.1.3 <sec:90b-313>

#paragraph[Requirement][The initial entropy estimate of a non-binary noise source is $H_I = min(H_"original", n times H_"bitstring", H_"submitter")$, with the estimate $H_"submitter"$ of the submitter and the estimates per sample and per bit of the sequential data set.]

The assessment takes the raw noise source data to have more than one bit of
entropy per timestamp, and concludes from it on the entropy of an output
block (section @sec:igdj-c6). The kernel module credits only one bit of
entropy per `ESDM_ES_OSR` timestamps, i.e. a third of a bit per event with
the default of the oversampling rate, which is configured at compile time.

The collection of section @sec:igdj-testing provides the #ac("SP") 800-90B
min-entropy estimate in these steps:

+ Gather the raw entropy data of the timestamps.

+ Obtain the eight least significant bits of each time delta and concatenate
  them to form a bit stream.

+ Process the bit stream with the #ac("SP") 800-90B entropy testing tool to
  obtain the min-entropy estimate.

Table @tab:kvm-min-entropy lists the results of the measurements of section
@sec:kvm-measurements in bits per delta: $H_"original"$ and $H_"bitstring"$
of `ea_non_iid`, version 1.1.8, and the min-entropy
$H = min(H_"original", 8 dot H_"bitstring")$. The column Deltas/s gives the
rate of the collection. The data sets were collected in runs of 128 deltas
(section @sec:measurement-limits), which limit the rate for the scheduler
entropy source under load.

#figure(
{
  show: small-table.with(hyphenate: true)
  show table.cell: set align(center + top)
  show table.cell.where(x: 0): set align(left + top)
  table(
    columns: (1.8fr, 1.2fr) + (1fr,) * 4,
    table.header(
      [Data Set], [Deltas], [Deltas/s], [$H_"original"$],
      [$H_"bitstring"$], [$H$],
      table.hline(stroke: 0.8pt),
    ),
    [Interrupt, load],
      [1,000,000], [1,676], [7.859639], [0.899944], [7.199548],
    [Interrupt, flood],
      [1,000,000], [12,690], [7.325702], [0.898569], [7.188550],
    [Scheduler, idle],
      [370,000], [26], [7.806966], [0.894074], [7.152591],
    [Scheduler, load],
      [1,000,000], [21,097], [7.241443], [0.820361], [6.562888],
    [Scheduler, switch],
      [1,000,000], [263,158], [7.191294], [0.751895], [6.015163],
  )
}
, caption: [#ac("SP", cap: true) 800-90B min-entropy of `esdm_es` in a
#ac("KVM") guest, in bits per
  delta]) <tab:kvm-min-entropy>

All estimates lie far above the 1/3 bit per delta that the kernel module
credits with the default oversampling rate: the lowest one, 6.02 bits per
delta of the scheduler entropy source under the context switch stressor, is 18
times as high. The estimates support every oversampling rate the Makefile
allows, `ESDM_ES_OSR=1` included, which credits 1 bit per delta. The idle
interrupt collection is missing from the table: its 1,000 deltas are too few
for `ea_non_iid`. The idle collection of the scheduler entropy source holds
370,000 deltas, so its estimate carries a larger statistical uncertainty.
Appendix @sec:measurements lists the earlier measurements of the interrupt
entropy source on other systems, down to 1.93 bits per timestamp.

=== SP 800-90B Section 3.1.4 <sec:90b-314>

#paragraph[Requirement][The restart tests re-evaluate the initial entropy estimate with the outputs of 1,000 restarts of the entropy source: a sanity check and a validation test on the matrix of the restart data.]

A restart of an entropy source is a load of the kernel module: the module
starts without a #ac("GCD"), without a preceding timestamp, with empty rings
and with the start-up health test. Loaded with the module parameter
`boot_raw_hires_test=1` or `boot_raw_sched_hires_test=1` (section
@sec:igdj-testing), it records the first 1,024 time deltas after it
registered the hook of the entropy source. The first event of each #ac("CPU")
only provides the timestamp from which the following delta is calculated. The
kernel module registers the interrupt hook only once the Linux kernel #ac("RNG")
is initialized: from the registration on, the interrupt events no longer
reach the kernel #ac("RNG"), which must have received its seed before
(`esdm_es_irq_set_callbackfn` in `kernel/esdm_es/esdm_es_irq.c`). When the kernel module is loaded at boot, a restart is a reboot,
and the recorded deltas follow the initialization of the kernel #ac("RNG").
Unloading and loading the kernel module restarts the entropy sources without
a reboot, which the measurements of section @sec:kvm-measurements used.

#ac("SP", cap: true) 800-90B section 3.1.4.1 requires the restart data to be
collected as soon as the entropy source is ready to produce outputs for
real-world use. The recorded deltas are the first ones the entropy source
observes. In operation with `fips=1`, the start-up health test runs over
these events, and the kernel module uses them for output once the test has
passed (section @sec:90b-43-4); without `fips=1`, it uses them at once. The
restart data are therefore the data of the first output of the entropy source,
with one exception: the first 100 timestamps are processed before the
#ac("GCD") is known, and the raw entropy interface records their deltas
undivided (section @sec:igdj-testing).

The test keeps the first 1,000 deltas of each of 1,000 restarts and forms the
1,000 $times$ 1,000 matrix of #ac("SP") 800-90B section 3.1.4.1: one row per
restart, holding the 8 least significant bits of each delta. The tool
`ea_restart` of the #ac("SP") 800-90B entropy assessment tool processes the
matrix:

+ It applies the sanity check of #ac("SP") 800-90B section 3.1.4.3 to the rows
  and columns.

+ It estimates the min-entropy $H_r$ of the row data set, the rows
  concatenated, and $H_c$ of the column data set, the columns concatenated,
  with the non-#ac("IID") estimators.

+ The validation test passes if $min(H_r, H_c) >= H_I \/ 2$, with the initial
  estimate $H_I$ of section @sec:90b-313. The restart test then supports
  $min(H_r, H_c, H_I)$ bits per delta.

Table @tab:kvm-restart lists the restart tests of the guest of section
@sec:kvm-measurements. Each validates the estimate $H_I$ of table
@tab:kvm-min-entropy of the same load profile.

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
      [7.199548], [7.241443], [7.295390], [passed], [passed],
    [Interrupt, flood],
      [7.188550], [6.638383], [7.224332], [passed], [passed],
    [Scheduler, idle],
      [7.152591], [7.258976], [6.638399], [passed], [passed],
    [Scheduler, load],
      [6.562888], [7.258976], [6.638383], [passed], [passed],
    [Scheduler, switch],
      [6.015163], [7.241443], [7.258976], [passed], [passed],
  )
}
, caption: [#ac("SP", cap: true) 800-90B restart tests of `esdm_es` in a
#ac("KVM") guest, in bits per
  delta]) <tab:kvm-restart>

#paragraph[Recurring values][Several values of tables @tab:kvm-min-entropy
and @tab:kvm-restart, and of the tables of chapter @sec:ebpf-assessment,
recur to the last digit in unrelated data sets: 6.638383, 6.638399,
7.241443, 7.258976 and 7.353758. The predictors and the tuple estimates of
the tool derive their result from a few integers – the length of the longest
run of correct predictions, a tuple length and its count – and the number of
samples, so that different data sets of the same size yield the same value.
6.638383 is what the MultiMCW predictor returns for 1,000,000 symbols of 8
bits whose longest run of correct predictions is 4, and 6.638399 the same for
the LZ78Y predictor. As a control, uniformly distributed random bytes of the
kernel #ac("RNG") were assessed with the same tool: of three data sets, one
yielded 6.638399 and two 6.638383 as $H_"original"$, and their restart
matrices yielded 6.638383 and 6.638399 as $H_r$ and 7.353758, a tuple
estimate, as $H_c$. These three values are thus ceilings of the estimators
for this sample size, not properties of the noise source: they bound the
entropy from below, and the estimators cannot tell a data set at such a
ceiling from an ideal one. 7.241443 and 7.258976 did not occur in the
control runs; they are taken to be values of the same kind, which the raw
data of the measurements would have to confirm.]

All restart tests passed the sanity check and the validation test. They
support $min(H_r, H_c, H_I)$ bits per delta, at least 6.02 bits for every load
profile – again far above the 1/3 bit that the kernel module credits. Loading
the kernel module wakes tasks up itself: the median delta of the restart data
of the idle scheduler entropy source is 40,791 cycles, against 62,663,644
cycles in the steady state, and the restart test validates the estimate all
the same. The idle interrupt entropy source has no restart test: at 1.6
interrupts per second, each restart would wait more than 10 minutes for its
1,024 deltas.

=== SP 800-90B Section 3.1.5 <sec:90b-315>

#paragraph[Requirement][The input size $n_"in"$ and the output size $n_"out"$ of the conditioning component are fixed and specified, and the input size is a multiple of the size of the noise source output. The entropy of its output is assessed from these sizes, the narrowest internal width $italic("nw")$ and the entropy $h_"in"$ of the input.]

The conditioning component of each entropy source is its #ac("DRBG") instance in
the kernel module, as outlined in section @sec:components. The kernel module
seeds the #ac("DRBG") with the timestamps collected from the per-#acs("CPU")
rings of the entropy source, and the #ac("DRBG") then generates the output block
handed to the #ac("ESDM"). The following discussion applies to both operations
and to both entropy sources. The #ac("DRBG") is the only conditioning
component, so that the conditioning chain of #ac("IG") D.K resolution 3 has
one element, and the entropy rate of the entropy source is that of the output
of the #ac("DRBG").

#paragraph[No truncation of the input][The kernel module does not truncate
the timestamps: it stores the entire 64-bit timestamp divided by the
#ac("GCD"), so that the input of the conditioning component is a multiple of
64 bits, the size of the noise source output (section @sec:90b-322-6).] The
quantitative measurement of the existing entropy with the #ac("SP") 800-90B
tool set, however, uses the truncated data of its least significant bits: the
tool accepts at most 256 symbols, to which #ac("SP") 800-90B section 3.1.3
requires a larger alphabet to be reduced. The kernel module credits an entropy
of 1/`ESDM_ES_OSR` bits per timestamp, so the entropy present in the data is
always smaller than the data size.

#paragraph[Truncation of the output][The #ac("DRBG") generates at most its
security strength of 256 bits per output block, as #ac("IG") D.K resolution 5
requires of a #ac("DRBG") used as conditioning component, while its state and
the digest of its hash are 512 bits wide. The output block is thus a truncated
output of the underlying function.] The #ac("DRBG") does not export the
remaining part to any external entity but keeps it in its state – it always
uses the current #ac("DRBG") state when it generates new random data.

#ac("SP", cap: true) 800-90B section 3.1.5.1.2 states for the truncated output
of a vetted conditioning component that the entropy estimate is reduced in
proportion to the bits removed. #ac("IG", cap: true) D.K resolution 20
replaces this statement: a truncated full-entropy output of a vetted
conditioning component is a full-entropy output, and otherwise the entropy is
computed with the Output\_Entropy function, with $italic("nw")$ of the
conditioning component and $n_"out"$ the length of the truncated result. The
#ac("ESDM") accounts in this way, with $italic("nw") = 512$ and
$n_"out" = 256$. No deviation from #ac("SP") 800-90B as interpreted by the
implementation guidance remains for the truncation, on the condition that the
#ac("DRBG") is a vetted conditioning component (section @sec:90b-3151); a
non-vetted conditioning component must not be truncated at all (section
@sec:90b-3152).

The following calculation applies the Output\_Entropy function of @sp80090b
section 3.1.5.1.2 to a truncation: a SHA-512 hash processes a buffer of 1024
bits with an assumed 384 bits of entropy, and its digest is truncated to 256
bits,
$h_"out"^"SHA-512 trunc" = OE_"SHA-512"^"trunc" (1024, 256, 512, 384)$:

#display($P_"high" = 2^(-384)$)
#display($P_"low" = (1 - 2^(-384)) / (2^1024 - 1) approx 2^(-1024)$)
#display($n = min(256, 512) = 256$)
#display($psi = 2^(1024-256) dot 2^(-1024) + 2^(-384) = 2^(-256) + 2^(-384)
  approx 2^(-256) \
  U = 2^(1024-256) + sqrt(2 dot 256 dot (2^(1024-256)) dot ln(2))
  = 2^768 + sqrt(2^777 dot ln(2)) approx 2^768 \
  omega = 2^768 times 2^(-1024) = 2^(-256) \
  underline(OE_"SHA-512"^"trunc" (1024, 256, 512, 384)
  = -log_2(max(2^(-256), 2^(-256))) = 256)$)

Calculations of other entropy rates with the same formula support the
following conclusion for the truncation, as long as the input entropy is not
close to the output size (section @sec:90b-3151 gives the exact function and
the loss at the boundary):

#display($underline(OE^"trunc" (n_"in", n_"out", n w, h_"in")
  approx min(n_"in", n_"out", n w, h_"in"))$)

The #ac("ESDM") applies this function for hash truncation.

#paragraph[Concatenation][For a concatenation operation, the #ac("ESDM") adds
the entropy delivered with each data entry part.]

#paragraph[DRBG][The input of the #ac("DRBG") for one output block is the
timestamps collected from the per-#acs("CPU") rings for this block. Their
number is fixed for a given oversampling rate and mode, with one exception:
the first seed of the #ac("DRBG") takes more timestamps than a reseed. The
sizes $n_"in"$ and $h_"in"$ specified below are those of a reseed and thus
lower bounds, which is how #ac("IG") D.K resolution 4 defines the two
parameters.]

The output size $n_"out"$ of the #ac("DRBG") is its security strength of 256
bits per output block – only the second block of a request for 320 or 384
bits holds 64 or 128 bits, generated after a reseed with the input of a full
block. The kernel module generates no output at all as long as the
per-#acs("CPU") rings hold too few timestamps for all blocks of a request.
The timestamps then stay in the rings for a later request, and every output
block the #ac("ESDM") receives is credited with the full entropy of its size.

Depending on the kernel, the kernel module uses the following
#ac("DRBG", pl: true):

- Linux kernels providing the SHA-3 library (`CONFIG_CRYPTO_LIB_SHA3`), which
  Linux 7.2 and later require: XDRBG-256 with the SHAKE256 of the kernel and a
  state of 512 bits

- Older Linux kernels: #ac("SP") 800-90A #ac("HMAC") #ac("DRBG") with SHA-512
  of the kernel crypto #ac("API") (`drbg_nopr_hmac_sha512`), which requires the kernel patch exporting the
  #ac("DRBG") functions

#par(first-line-indent: 0pt)[The kernel decides, not a build option of the
kernel module. The reason is given in `kernel/esdm_es/esdm_drbg_kcapi.c`:
Linux 7.2 reduced the #ac("DRBG") of the kernel to a private #ac("HMAC")
#ac("DRBG") that cannot be seeded with the lists of timestamps of the kernel
module, so that from this version on only the XDRBG-256, which the kernel
module compiles from the sources of the #ac("ESDM"), remains. Both variants
use the hash implementation of the kernel. The choice has a cost for
a validation: the XDRBG-256 is not in the list of vetted conditioning
components (section @sec:90b-3151).]

#par(first-line-indent: 0pt)[The #ac("DRBG") operations specified in section
@sec:data-processing apply as follows:]

- Compression of entropy delivered from the entropy source when seeding the
  #ac("DRBG") with the timestamps collected from the per-#acs("CPU") rings.

- Generation of the output block of the entropy source from the #ac("DRBG")
  state.

#par(first-line-indent: 0pt)[According to @sp80090b section 2.2.1, the noise
source is the component that contains the non-deterministic,
entropy-providing process; the conditioning component and the health tests
complete it to an entropy source (section 2.2 of it). The noise source, the
health tests, the per-#acs("CPU") rings and the #ac("DRBG") of the kernel
module thus form one entropy source in the model of #ac("SP") 800-90B, with
one noise source; section @sec:90b-316 covers the requirement on additional
noise sources.]

The #ac("DRBG") of the kernel module retains its state between the output
blocks, which #ac("IG") D.K resolution 5 permits for a conditioning component:
what the #ac("DRBG") absorbed stays in its state and goes into all of its
later output. #ac("SP", cap: true) 800-90A @sp80090a section 8.8 states that
the #ac("DRBG") mechanisms it specifies, the #ac("HMAC") #ac("DRBG") among
them, are designed to provide backtracking resistance. The XDRBG-256 derives
its next state together with the output by one SHAKE256 computation (equation
@eq:a). A state read after an output block thus does not reveal the seed data
handed to the #ac("ESDM") before, as far as the underlying function is
one-way.

#paragraph[Approach for Calculating Entropy][To
reseed a #ac("DRNG"), the noise source has to deliver
256 bits of entropy. Although the per-#acs("CPU") rings receive timestamps
continuously, a reseed requires only the entropy from
$256 dot #raw("ESDM_ES_OSR")$ timestamps – 768 timestamps by default – plus
the timestamps of the oversampling in #ac("FIPS") mode.
When the per-#acs("CPU") rings hold too few timestamps for the request –
during boot, or at runtime when requests take the timestamps faster than
events deliver them – the kernel module generates no output data.
Therefore, neither entropy source delivers seed data credited with more
entropy than its accounting attributes to the collected timestamps.]

For each data processing step of section @sec:data-processing, the entropy
calculation uses these parameters:

- Function @eq:ep-cpu:

  - $n_"in"^"DRBG"$ equals 64 bits times the number of timestamps
    collected from the per-#acs("CPU") rings for one output block, which are
    $(256 + o) dot #raw("ESDM_ES_OSR")$ timestamps with the oversampling $o$
    of 65 bits in #ac("FIPS") mode – 129 bits for the first seed of the
    #ac("DRBG") – and of
    0 bits otherwise. The 65 bits are the 64 bits that #ac("SP") 800-90C
    section 3.2.2.2 requires beyond the output length for an output with full
    entropy, and the 129 bits the 128 bits that its section 2.6 item 11
    requires for an instantiation ($3s \/ 2$), each with one bit added, so that
    the condition holds after the update of the #ac("DRBG") state
    (`esdm_compress_osr` and `esdm_init_osr` in
    `kernel/esdm_es/esdm_definitions.h`). With the default oversampling rate,
    $n_"in"^"DRBG"$
    is 49,152 bits, and 61,632 bits in #ac("FIPS") mode#footnote[With the
    default oversampling rate, the per-#acs("CPU") rings hold 4,095 timestamps
    each, and they grow with larger oversampling rates: a ring has a power of
    two of slots for its index mask and holds the timestamps of the largest
    request, so that the entropy source of a system with one #ac("CPU") can
    serve it (`ESDM_ES_MAX_REQUEST_EVENTS`). When a different
    oversampling rate is chosen, the value needs to be adjusted accordingly.
    Yet, such a modified value has no impact on the entropy analysis.].

  - $n_"out"^"DRBG"$ is the security strength of the #ac("DRBG") of 256 bits.

  - $italic("nw")_("DRBG")$ is 512 bits: the state of the XDRBG-256 and the
    internal width of SHA-512 of the #ac("HMAC") #ac("DRBG").

- Function @eq:ep-all:

  - $n_"in"^"out"$ equals the size of the #ac("DRBG") state.

  - $n_"out"^"out"$ is the security strength of the #ac("DRBG") of 256 bits.

  - $italic("nw")_("out")$ is 512 bits like $italic("nw")_("DRBG")$.

=== SP 800-90B Section 3.1.5.1 <sec:90b-3151>

#paragraph[Requirement][The vetted conditioning components are those of the list of #ac("SP") 800-90B section 3.1.5.1.1. For a vetted conditioning component, the correct implementation of which is assured by #ac("CAVP") testing, the entropy of the output is $h_"out" = OE (n_"in", n_"out", italic("nw"), h_"in")$ (#ac("SP") 800-90B section 3.1.5.1.2).]

#paragraph[Vetted status][The list of #ac("SP") 800-90B section 3.1.5.1.1
names #ac("HMAC"), CMAC and CBC-MAC as keyed and the approved hash functions,
Hash\_df and Block\_Cipher\_df as unkeyed vetted conditioning components. It
names no #ac("DRBG"). #ac("IG", cap: true) D.K resolution 7 note 1 extends it:
a #acs("CAVP")-validated #ac("SP") 800-90A #ac("DRBG") may be considered a
vetted conditioning component if it is seeded with an entropy $h_"in"$ of at
least its security strength and meets the conditions of resolution 5 (section
@sec:igdj-c3). The two #ac("DRBG", pl: true) of the kernel module stand
differently:]

- #ac("HMAC", cap: true) #ac("DRBG") with SHA-512: an #ac("SP") 800-90A
  #ac("DRBG"). It is a vetted conditioning component under resolution 7 note 1
  on the condition that the implementation of the kernel crypto #ac("API") of
  the kernel in use is #acs("CAVP")-validated. The #ac("ESDM") does not provide
  this validation.

- XDRBG-256: the #ac("XDRBG") @xdrbg is no #ac("SP") 800-90A #ac("DRBG") and
  is not in the list of vetted conditioning components of #ac("SP") 800-90B
  section 3.1.5.1.1. #ac("IG", cap: true) D.K resolution 7 note 2 states that
  the #ac("CMVP") will work with the authors of the standard to add the
  #ac("XDRBG") to the list of valid vetted conditioning components. #ac("NIST")
  and the #ac("BSI") accepted the XDRBG-256 as conditioning component of the
  Jitter #acs("RNG") (jitterentropy library) from its version 3.7.0 on. On
  this ground the #ac("ESDM") handles the XDRBG-256 like a vetted conditioning
  component. Revision 2 of #ac("SP") 800-90A is announced to specify a
  #ac("DRBG") based on an #ac("XOF").

#par(first-line-indent: 0pt)[The assessment of the XDRBG-256 as a vetted
conditioning component thus rests on that acceptance, not on the list. This
document cites no certificate for it. For an evaluation, the following is
conditional on the validation authority extending the acceptance to the
#ac("ESDM"): the use of the Output\_Entropy function alone (this section), the
truncation of the output (section @sec:90b-315), the claim of full entropy
under #ac("IG") D.K resolution 19 and the exemption from #ac("SP") 800-90B
section 3.2.3 requirement 5 (section @sec:90b-323-5). Section @sec:90b-3152
states what applies without the acceptance. The same holds for the XDRBG-256
pools of the #ac("eBPF") entropy sources (chapter @sec:ebpf-assessment).]

On this basis, the entropy of the #ac("DRBG") output is calculated with the
variables of section @sec:90b-315 and these considerations:

- The entropy content of the input $h_"in"^"DRBG"$: the input entropy of the
  #ac("DRBG") is the entropy credited for the timestamps collected from the
  per-#acs("CPU") rings for the output block. The #ac("DRBG") processes them
  together with its state, which holds entropy of earlier seeds; this entropy
  is supplemental data in the sense of #ac("IG") D.K resolution 6 and is not
  credited. The entropy held in the #ac("DRBG") state is never larger than
  $italic("nw")$, the bound that step 2 of the Output\_Entropy function of
  @sp80090b section 3.1.5.1.2 applies.

- The entropy content of the input $h_"in"^"out"$: the input entropy of the
  generate operation of the #ac("DRBG") equals the entropy found in the
  #ac("DRBG") state. The entropy credited for the output of the #ac("DRBG") is
  never larger than its security strength, the output length $n_"out"$ that
  #ac("IG") D.K resolution 5 permits.

#paragraph[Narrowest internal width][Table 1 of @sp80090b section 3.1.5.1.1
gives the digest size as the narrowest internal width of #ac("HMAC") and of a
hash function: 512 bits for SHA-512. For the XDRBG-256, the table has no
entry. The assessment takes its state $V$ of 512 bits as the narrowest
internal width, in the sense of #ac("SP") 800-90B appendix E: the minimum
number of bits of the state that depends on the input and influences the
output. #ac("IG", cap: true) D.K resolution 8 requires $italic("nw")$ not to
exceed $n_"in"$, which holds: $n_"in"$ is at least 16,384 bits (section
@sec:90b-315).]

#paragraph[Function @eq:ep-cpu Output\_Entropy][The calculation of the
Output\_Entropy of a conditioning component considers the input entropy.
Equation @eq:h-t gives the heuristic input entropy awarded for one timestamp
processed by the #ac("ESDM"). Due to the concatenation of timestamps, the
entropy of multiple timestamps can be added.]

The following two calculations illustrate the formula with numbers that are
easy to follow: a SHA-512 hash over timestamps of 8 bits, each credited with
one bit of entropy. The kernel module does not hash per #ac("CPU"); its own
parameters follow below. For this hash, the entropy after receiving 1,024
timestamps is
$h_"out"^"SHA-512" = OE_("SHA-512")(8192, 512, 512, 1024)$ following
@sp80090b section 3.1.5.1.2:

#display($P_"high" = 2^(-1024)$)
#display($P_"low" = (1 - 2^(-1024)) / (2^8192 - 1) approx 2^(-8192)$)
#display($n = min(512, 512) = 512$)
#display($psi = 2^(8192-512) dot 2^(-8192) + 2^(-1024) = 2^(-512) + 2^(-1024)
  approx 2^(-512) \
  U = 2^(8192-512) + sqrt(2 dot 512 dot (2^(8192-512)) dot ln(2))
  = 2^7680 + sqrt(2^7690 dot ln(2)) approx 2^7680 \
  omega = 2^7680 times 2^(-8192) = 2^(-512) \
  underline(OE_("SHA-512")(8192, 512, 512, 1024)
  = -log_2(max(2^(-512), 2^(-512))) = 512)$)

The same calculation for only one received timestamp,
$h_"out"^"SHA-512" = OE_("SHA-512")(8, 512, 512, 1)$:

#display($P_"high" = 2^(-1)$)
#display($P_"low" = (1 - 2^(-1)) / (2^8 - 1) approx 2^(-9)$)
#display($n = min(512, 512) = 512$)
#display($psi = 2^(8-512) dot 2^(-9) + 2^(-1) = 2^(-513) + 2^(-1)
  approx 2^(-1) \
  U = 2^(8-512) + sqrt(2 dot 512 dot (2^(8-512)) dot ln(2))
  = 2^(-504) + sqrt(2^(-494) dot ln(2)) approx 2^(-247) dot sqrt(ln(2))
  approx 2^(-247) \
  omega = 2^(-247) times 2^(-9) = 2^(-256) \
  underline(OE_("SHA-512")(8, 512, 512, 1)
  = -log_2(max(2^(-256), 2^(-1))) = 1)$)

Both cases lie far from the boundary $h_"in" = n_"out"$; far from it, the
following approximation holds:

#display($h_"out"^"SHA-512" = OE_("SHA-512")
  approx min(h_"in", n_"out"^"SHA-512")$)

The same calculation with a hash of 256 bits,
$OE_("SHA-256")(8192, 256, 256, 1024) = 256$ and
$OE_("SHA-256")(8, 256, 256, 1) = 1$, leads to the same approximation:

#display($h_"out"^"SHA-256" = OE_("SHA-256")
  approx min(h_"in", n_"out"^"SHA-256")$)

#paragraph[General Form and Boundary][The four examples have an input entropy
far above or far below the output size. In general, with an input much larger
than the output ($n_"in" >> n_"out"$, so that $P_"low" approx 2^(-n_"in")$ and
$U approx 2^(n_"in" - n)$) and with $n = n_"out" <= italic("nw")$, the
Output\_Entropy function of @sp80090b section 3.1.5.1.2 reduces to $psi =
2^(-n_"out") + 2^(-h_"in")$ and $omega = 2^(-n_"out")$, hence:]

$ h_"out"^"vetted" = OE_"vetted" = -log_2 (2^(-n_"out"^"vetted") + 2^(-h_"in"))
  <= min(h_"in", n_"out"^"vetted") $ <eq:vetted>

The minimum is the limit of this function for an input entropy far from the
output size, and the #ac("ESDM") uses it as its accounting rule. At the
boundary, the function stays below the minimum by the loss of table
@tab:vetted-loss: with exactly as much input entropy as output bits, one bit
is lost, and the loss halves with every further bit of input entropy.
#ac("SP", cap: true) 800-90C @sp80090c accounts for this loss: its section
3.2.2.2 requires an entropy of the output length plus 64 bits for each use of a
vetted conditioning function that is to produce an output block with full
entropy (item 11 of its section 2.6). #ac("FIPS", cap: true) 140-3 #ac("IG")
D.K resolution 19 states the same condition, $h_"in" >= n_"out" + 64$, and two
more: the conditioning component is vetted, and $n_"out"$ does not exceed the
security strength of its cryptographic function. The kernel module meets the
two numeric conditions in #ac("FIPS") mode: $n_"out"$ is 256 bits, the
security strength of both #ac("DRBG", pl: true), and $h_"in"$ is at least 321
bits.

#block(breakable: false)[
#figure(
  table(columns: (auto, auto, auto, 1fr),
    table.header([$h_"in"$], [$n_"out"$], [$h_"out"$ by equation @eq:vetted],
      [Case]),
    [1], [256], [$1 - 2^(-255) \/ ln 2$], [One timestamp of the examples above],
    [256], [256], [255], [One output block outside of #ac("FIPS") mode ($o = 0$)],
    [257], [256], [255.415], [],
    [264], [256], [255.994], [],
    [321], [256], [$256 - 2^(-65) \/ ln 2$], [One output block in #ac("FIPS")
      mode ($o = 65$)],
    [385], [256], [$256 - 2^(-129) \/ ln 2$], [First output block of the
      kernel module in #ac("FIPS") mode ($o = 129$)],
  ),
  caption: [Output entropy of a vetted conditioning component near the
    boundary $h_"in" = n_"out"$],
) <tab:vetted-loss>
]

#paragraph[Consequence for the Kernel Module][Outside of #ac("FIPS") mode, the
kernel module collects no oversampling ($o = 0$), seeds its #ac("DRBG") with
timestamps credited with exactly 256 bits and credits the output block with 256
bits (equation @eq:h-hash-pools). By equation @eq:vetted, this block holds 255
bits: the accounting of the default configuration overstates the entropy of
each output block by one bit. The accounting does not compensate for this bit.
What stands against it is not credited: the entropy that earlier seeds left in
the #ac("DRBG") state, and the distance between the heuristic entropy of
1/`ESDM_ES_OSR` bits per timestamp and the measured entropy (sections
@sec:90b-313 and @sec:90b-314). A configuration that has to claim full entropy
for the output block – #ac("SP") 800-90C, #ac("FIPS") 140-3, DRG.4 – runs the
kernel module in #ac("FIPS") mode, where the oversampling of 65 bits brings the
loss down to $2^(-65) \/ ln 2$ bits.]

For the function @eq:ep-cpu as applied by the kernel module in #ac("FIPS") mode,
the same calculation with the parameters given in section @sec:90b-315 for one
output block of the #ac("DRBG") yields
$h_"out"^"DRBG" = OE_("DRBG")(61632, 256, 512, 321)$:

#display($P_"high" = 2^(-321)$)
#display($P_"low" = (1 - 2^(-321)) / (2^61632 - 1) approx 2^(-61632)$)
#display($n = min(256, 512) = 256$)
#display($psi = 2^(61632-256) dot 2^(-61632) + 2^(-321) = 2^(-256)
  + 2^(-321) approx 2^(-256) \
  U = 2^(61632-256) + sqrt(2 dot 256 dot (2^(61632-256)) dot ln(2))
  = 2^61376 + sqrt(2^61385 dot ln(2)) approx 2^61376 \
  omega = 2^61376 times 2^(-61632) = 2^(-256) \
  underline(OE_("DRBG")(61632, 256, 512, 321)
  = -log_2(max(2^(-256), 2^(-256))) = 256)$)

#paragraph[Function @eq:ep-all][The function @eq:ep-all uses the same
#ac("DRBG"), so that the conclusion drawn with equation @eq:vetted applies to
it as well.]

#paragraph[Conclusions for Output\_Entropy][As stated in @sp80090b section
3.1.5.1.2, vetted conditioning components may claim full entropy. The
#ac("ESDM") accounts with the limit of equation @eq:vetted, which the function
reaches up to the loss of table @tab:vetted-loss:]

- $h_"out"^"SHA-512" approx min(h_"in", n_"out"^"SHA-512")$,

- $h_"out"^"SHA-256" approx min(h_"in", n_"out"^"SHA-256")$, or

- $h_"out"^"DRBG" approx min(h_"in", n_"out"^"DRBG")$ with
  $n_"out"^"DRBG" = 256$.

#par(first-line-indent: 0pt)[Based on that conclusion, the following
illustrates the entropy rate of each processing step given in section
@sec:data-processing. This entropy assessment uses $n_"out"$, the security
strength of 256 bits of the #ac("DRBG") of the kernel module.]

#paragraph[Heuristic Entropy Assessment][When a high-resolution timer is
present, the following equation defines the heuristic entropy value of the
individual timestamps – without a high-resolution timer, the kernel module
does not load, and with a timer that the #ac("GCD") shows to be too coarse, it
credits no entropy:]

$ h_t = 1 / #raw("ESDM_ES_OSR") $ <eq:h-t>

The heuristic entropy value is appropriate if it is always lower, and thus
more conservative, than the entropy that practical measurements on the target
devices show, such as those of sections @sec:90b-313 and @sec:90b-314.

The entropy of the concatenated timestamps collected from the per-#acs("CPU")
rings of an entropy source for one output block is the sum of the entropy of
these timestamps. As the kernel module collects
$N = (256 + o) dot #raw("ESDM_ES_OSR")$ timestamps for one output block,
with the oversampling $o$ given in section @sec:90b-315, this sum is:

$ h_("CP") = sum_(n=1)^(N) (h_t)_n = 256 + o $ <eq:h-cp>

After the seeding of the #ac("DRBG") of the kernel module as specified by
equation @eq:ep-cpu, the
#ac("DRBG") state holds the sum of the entropy of the timestamps it is seeded
with and the entropy remaining in the #ac("DRBG") state, capped by the security
strength of the #ac("DRBG"). The kernel module drops timestamps received while
the per-#acs("CPU") ring of their #ac("CPU") is full, so they do not contribute.

$ h_("DRBG"_n) = min(h_("CP"_n) + h_("DRBG"_(n-1)), n_"out") $ <eq:h-pool>

This chapter does not model the auxiliary pool. Its entropy accounting –
the credit of its input hash, the entropy of its blocks and the entropy it
reports, $h_"aux pool"$ of equation @eq:h-aux – is specified in section
@sec:dp-aux.

For the output block of an entropy source as specified by equation
@eq:ep-all, the kernel module
credits the output block only with the entropy of the timestamps it
collected for this block less the oversampling $o$, capped by the security
strength of the #ac("DRBG"). It does not credit the entropy remaining in the
#ac("DRBG") state from earlier seeds. It generates an output block only if this
entropy is at least the security strength of the #ac("DRBG").

$ h_B = min(h_("CP"_n) - o, n_"out") $ <eq:h-hash-pools>

The entropy present in the buffer of the entropy source is, per output
block, the minimum of the entropy of the block and the bits requested from
it. A request takes at most the security strength of the #ac("DRBG") from a
block; a request for 320 or 384 bits in #ac("FIPS") mode takes a second
block for the remaining 64 or 128 bits:

$ "requested size"_s <= "security strength" = 256 $ <eq:requested>

$ h_s = min(h_B, "requested size"_s) $ <eq:h-s>

The temporary seed buffer concatenates the data of the entropy sources, so
its entropy is the sum of the entropy values credited for each entropy source
– provided the entropy sources are independent (section @sec:es-overview). $h_A$
denotes the auxiliary entropy rate, $h_E$ the #ac("IRQ") #ac("ES") entropy rate,
$h_S$ the
scheduler #ac("ES") entropy rate, $h_E^"eBPF"$ and $h_S^"eBPF"$ the entropy rates of
the #acs("eBPF")-based #ac("IRQ") and scheduler #ac("ES"), $h_J$ the Jitter
#acs("RNG") #ac("ES") entropy rate, $h_C$ the #ac("CPU") #ac("ES") entropy rate,
$h_K$ the kernel #ac("ES") entropy rate, $h_H$ that of the
#ac("HWRAND") entropy source, $h_M$ that of the #ac("TPM") 2.0 entropy source,
$h_J^"K"$ that of the kernel Jitter #acs("RNG") entropy source, and $h_X$ that
of the external entropy source:

$ h_T = h_A + h_E + h_S + h_E^"eBPF" + h_S^"eBPF" + h_J + h_C + h_K + h_H
  + h_M + h_J^"K" + h_X $ <eq:h-t-buffer>

The formulas show that the entropy is the sum of the entropy of all input
events, capped by the security strength of the #ac("DRBG") used.

When the kernel module generates the random numbers that fill the buffer of
an entropy source, it debits the entropy by taking the timestamps from
the per-#acs("CPU") rings. It takes the timestamps for an output block from the
ring of the first #ac("CPU") as far as that ring holds timestamps, and the
missing timestamps from the rings of the following #ac("CPU", pl: true).

For example, assume that the buffer of the interrupt entropy source is
filled with
$h_s = 256$ bits outside of #ac("FIPS") mode, i.e. with 768 timestamps with the
default oversampling rate. Assume further that the per-#acs("CPU") rings of 2
#ac("CPU", pl: true)
contain $N_("CPU0") = 555$ and $N_("CPU1") = 369$ timestamps. The debit
operation performs:

+ $N_("CPU0") = 555 - 555 = 0$ leaving
  $N_s^"not debited" = 768 - 555 = 213$

+ $N_("CPU1") = 369 - 213 = 156$

=== SP 800-90B Section 3.1.5.2 <sec:90b-3152>

#paragraph[Requirement][For a non-vetted conditioning component, the entropy of the output is $h_"out" = min(OE (n_"in", n_"out", italic("nw"), h_"in"), 0.999 dot n_"out", h' dot n_"out")$, with the entropy estimate $h'$ per bit of the conditioned sequential data set of #ac("SP") 800-90B section 3.1.1 item 2. Its output is not truncated before it is provided as output of the entropy source.]

The section does not apply as long as the #ac("DRBG") of the kernel module is
assessed as a vetted conditioning component (section @sec:90b-3151). For the
XDRBG-256, this assessment is conditional. Where the acceptance it rests on is
not granted, the XDRBG-256 is a non-vetted conditioning component, and the
following holds for the kernel module with it:

- Data: the conditioned sequential data set of 1,000,000 output blocks is to be
  collected and assessed. The kernel module has no interface that records it;
  the output blocks are those the #ac("IOCTL", pl: true) of table
  @tab:kernel-es return.

- Entropy: the output is credited with at most $0.999 dot n_"out"$ bits. It
  has no full entropy (#ac("IG") D.K resolution 3 note 2 and resolution 19),
  while the kernel module credits 256 bits per block: the accounting then
  overstates the entropy.

- Truncation: the output of the XDRBG-256 of 256 bits is taken from a
  SHAKE256 computation that also yields the next state; whether this is a
  truncation in the sense of the requirement is for the evaluation to decide.

- Evidence: #ac("SP") 800-90B section 3.2.3 requirement 5 applies (section
  @sec:90b-323-5).

#par(first-line-indent: 0pt)[The kernel module does not adapt its accounting
to this case. A validation that does not accept the XDRBG-256 as vetted is
therefore limited to the #ac("HMAC") #ac("DRBG"), i.e. to kernels without the
SHA-3 library, up to Linux 7.1 (section @sec:90b-315).]

=== SP 800-90B Section 3.1.6 <sec:90b-316>

#paragraph[Requirement][An entropy source has one primary noise source. Outputs of additional noise sources may be concatenated to its output as input of a vetted conditioning component; they are credited with no entropy.]

Each entropy source of the kernel module uses one noise source:

- The interrupt entropy source: the timing of the occurrence of interrupts.

- The scheduler entropy source: the timing of task wakeups.

#par(first-line-indent: 0pt)[The #ac("SP") 800-90B analysis covers each noise
source on its own, and the #ac("ESDM") credits at most one of the two entropy
sources (section @sec:kernel-es-overview). The timestamps of all
#ac("CPU", pl: true) come from one kind of event and one timer and are one
noise source, not copies to be combined: each timestamp is a sample of its
own. No output of another noise source enters the #ac("DRBG") of an entropy
source: the input of the #ac("DRBG") of the interrupt entropy source is
timestamps of interrupts only, that of the scheduler entropy source timestamps
of task wakeups only. The provision of the last paragraph of section 3.1.6 –
additional noise sources need a vetted conditioning component and are credited
with no entropy – is therefore not used. The #ac("ESDM") combines the output
of its entropy sources outside of them, under #ac("SP") 800-90C (section
@sec:sp80090c).]

=== SP 800-90B Section 3.2.1 Requirement 1 <sec:90b-321-1>

#paragraph[Requirement][The entire design of the entropy source is documented, with a justification why it can be relied upon to produce bits with entropy.]

The design of the two entropy sources is documented in sections
@sec:irq-processing and @sec:sched-events, the interaction of their
components – noise source, health tests, conditioning component – in sections
@sec:data-processing and @sec:health-tests. The justification is given in this
chapter: section @sec:noise-source for the behavior of the noise sources,
sections @sec:90b-313 and @sec:90b-314 for the measured entropy and section
@sec:90b-322-3 for the entropy claimed. Section @sec:measurement-limits states
what the measurements do not show.

=== SP 800-90B Section 3.2.1 Requirement 2 <sec:90b-321-2>

#paragraph[Requirement][The documentation describes the operation of the entropy source and how to obtain data from within it for validation testing.]

Sections @sec:irq-processing and @sec:sched-events describe the operation,
sections @sec:igdj-testing and @sec:90b-321-5 the interface and the tools that
obtain the raw noise source data, and section @sec:90b-reuse the commands.

=== SP 800-90B Section 3.2.1 Requirement 3 <sec:90b-321-3>

#paragraph[Requirement][The documentation describes the range of operating conditions – temperature, voltages, system activity – under which the entropy source is claimed to operate correctly. The entropy source outputs are expected to have similar entropy rates in this range.]

The noise sources are non-physical: they sample events of the operating system
with a timer of the #ac("CPU"). The operating conditions are therefore the
following, and the entropy sources claim to operate correctly only under them:

- Timer: a high-resolution timer behind `random_get_entropy`, which the kernel
  module checks when it is loaded and with the #ac("GCD") (section
  @sec:noise-source).

- Hardware: operation of the #ac("CPU") within the environmental constraints
  documented for it. The entropy sources have no sensor for temperature or
  voltage.

- System activity: events must occur. For every load profile that delivered
  enough events for an estimate, from the idle system to the worst cases of
  section @sec:igdj-c2, the measured entropy per event stays above the
  credited one (section @sec:90b-313), while the number of events per second
  varies by four orders of magnitude. An idle system without #ac("I/O")
  delivers almost no interrupts (section @sec:kvm-measurements).

#par(first-line-indent: 0pt)[#ac("IG", cap: true) D.K resolution 23 makes the
expectation of similar entropy rates over the range of environmental
conditions an assumption to be shown for entropy sources with physical noise
sources; it does not apply to the non-physical noise sources of this chapter.]

=== SP 800-90B Section 3.2.1 Requirement 4 <sec:90b-321-4>

#paragraph[Requirement][The entropy source has a well-defined conceptual security boundary, which is documented with a description of its content.]

The security boundary of each entropy source is the kernel module `esdm_es`
in the address space of the kernel. It contains the hook that the kernel
calls for an event, the reading of the timestamp, the health tests, the
per-#acs("CPU") rings and the #ac("DRBG"). The output crosses the boundary
through the #ac("IOCTL", pl: true) of the device file `/dev/esdm_es`, the raw
noise source data of a test build through debugfs (section @sec:90b-321-5).
Section @sec:security-domains places the kernel module among the security
domains of the #ac("ESDM").

=== SP 800-90B Section 3.2.1 Requirement 5 <sec:90b-321-5>

#paragraph[Requirement][With a conditioning component, the output of the entropy source is that of the conditioning component, and an additional interface gives access to the noise source output during validation testing. The interface may be disabled otherwise; its data is not processed into output of the entropy source.]

The output of the #ac("DRBG") of an entropy source, seeded with the timestamps
of its per-#acs("CPU") rings, is the output of the entropy source. The
#ac("DRBG") generates the data handed to the #ac("DRNG") on a seeding request
with the #ac("IOCTL") `ESDM_IRQ_ENT_BUF_IOCTL` or
`ESDM_SCHED_ENT_BUF_IOCTL` of
`/dev/esdm_es`.

Specific tools access the noise source output without the #ac("DRBG") operation.
These tools add interfaces that are not present, and thus not usable, when
the #ac("ESDM") is employed in production mode. These additional interfaces
gather the data for the analysis documented in section @sec:90b-313. The
collection proceeds as follows:

+ A tool switches the kernel module into raw entropy generation mode by
  reading the raw entropy interface. In this mode, the kernel module feeds each raw
  entropy event to the raw entropy collection interface and does not add it
  to the per-#acs("CPU") ring or otherwise use it.

+ When an event is received, the kernel module forwards the difference between
  its timestamp and the timestamp of the preceding event of the #ac("CPU"),
  both divided by the #ac("GCD"), to a ring buffer of 1,024 entries. The kernel
  module does not forward the first delta of a #ac("CPU") after the #ac("GCD")
  is calculated, as the preceding timestamp is still undivided.

+ The kernel module hands out the data in runs of up to 8,192 bytes, i.e.
  the 1,024 deltas of the ring buffer (`ESDM_TESTING_RUN_BYTES` in
  `kernel/esdm_es/esdm_testing.c`). For each run, it clears the ring buffer,
  enables the collection, waits until the requested part of the run is
  filled and disables the collection again. The ring buffer is filled once
  per run: a delta that finds it full is not recorded, so that none is
  overwritten before the application has it. The entropy source processes
  the deltas that are not recorded and the events between two runs – while
  the data is copied to the application and until it reads again – as usual.
  The deltas therefore come in runs of up to 1,024 consecutive events, while
  each delta still is the difference of two successive timestamps of a
  #ac("CPU"). A run meets the 1,000 consecutive samples of #ac("SP") 800-90B
  section 3.1.1 item 1 (section @sec:90b-311) when the application reads at
  least 8,000 bytes at once, as `esdm-getrawentropy` does. The buffer of a
  read holds one run, 8,200 bytes for the duration of the read; the ring
  buffer of 8,192 bytes per debugfs file is static, and neither exists
  without `BUILD_TESTING=1`. The tests "esdm_es raw entropy interface …" of
  the suite `kernel_health` (section @sec:test-suite) run
  `kernel/esdm_es/esdm_testing.c` in user space and assert the runs: of a
  read of 1,000 and of 1,024 deltas, of a longer read, with more events than
  the ring buffer holds, and of the restart data.

+ For the restart tests, the kernel module enables the collection when it is
  loaded and keeps it enabled until the ring buffer is full. The first read
  hands out the 1,024 recorded deltas.

#par(first-line-indent: 0pt)[With this approach, the tools obtain the actual
events that the #ac("ESDM") would process.]

The kernel interface is only present if the kernel module is compiled with
the option `BUILD_TESTING=1` of its Makefile, which defines
`CONFIG_ESDM_RAW_HIRES_ENTROPY` and `CONFIG_ESDM_RAW_SCHED_HIRES_ENTROPY`
for the entropy sources built. This option must not be set in
production kernel modules: the interface hands the raw noise source data to
user space. While a reader collects, the kernel module does not add the
recorded events to the per-#acs("CPU") rings, so that no raw data handed out
is processed into output of the entropy source, as the requirement demands.
In addition, the kernel module neither creates the
interface nor hands out data while the kernel is in lockdown mode, as a
defense in depth: lockdown denies the access to debugfs
(`kernel/esdm_es/esdm_testing.c`).

=== SP 800-90B Section 3.2.1 Requirement 6 <sec:90b-321-6>

#paragraph[Requirement][Where the access to raw noise source samples is restricted to special circumstances, the documentation explains why the restriction does not substantially alter the behavior of the entropy source.]

Section @sec:igdj-c1 states why the raw entropy extraction does not
substantially alter the noise source behavior.

=== SP 800-90B Section 3.2.1 Requirement 7 <sec:90b-321-7>

#paragraph[Requirement][The documentation describes the restart process applied during the restart tests.]

See section @sec:90b-314 for a description of the restart test.

=== SP 800-90B Section 3.2.2 Requirement 1 <sec:90b-322-1>

#paragraph[Requirement][The operation of the noise source is documented: how it works, where the unpredictability comes from and why it provides acceptable entropy output.]

Section @sec:noise-source describes how the noise sources work and what their
raw data look like. The unpredictability comes from the time at which an
interrupt or a task wakeup occurs, read with a timer whose resolution is far
finer than the precision with which the events can be predicted or
controlled; section @sec:nist-dependency gives the argument and states the
dependencies that exist. Sections @sec:90b-313 and @sec:90b-314 give the
measured entropy, section @sec:90b-322-3 the entropy claimed.

=== SP 800-90B Section 3.2.2 Requirement 2 <sec:90b-322-2>

#paragraph[Requirement][The behavior of the noise source is stationary; the documentation states why the entropy rate does not change significantly during normal operation. #ac("IG", cap: true) D.J additional comment 2 relaxes this requirement (section @sec:igdj-c2).]

The interrupt noise source is based on the receipt of interrupts, which
follows the usage of the system. The more #ac("I/O") the system performs, the
more interrupts the #ac("ESDM") receives. The scheduler noise source follows the
activity of the processes: a task is woken up when the #ac("I/O") it waits for
completes, when its sleep expires or when another task signals it. The
entropy rate is a function of these events and the timer only, not of
physical characteristics such as variations of temperature, voltage or
current: the noise source is purely software-based and relies on a
high-resolution timer, a cycle counter that increments at a given rate.

=== SP 800-90B Section 3.2.2 Requirement 3 <sec:90b-322-3>

#paragraph[Requirement][The documentation states the expected entropy of the noise source outputs and gives a technical argument for it; it may include a stochastic model.]

The expected entropy of the noise source outputs, the estimate
$H_"submitter"$ of #ac("SP") 800-90B section 3.1.3, is $h_t$ =
1/`ESDM_ES_OSR` bits per timestamp (equation @eq:h-t), a third of a bit with
the default oversampling rate.

The technical argument is the following. The timestamp is read with a
high-resolution timer, whose presence the kernel module checks (section
@sec:noise-source). The time of an event depends on the latency of its
delivery and handling, which varies by more than one step of such a timer even
for a strictly periodic event (section @sec:nist-dependency); in the
measurements of section @sec:kvm-measurements, the deltas vary by far more
than the 256 steps the assessment evaluates. The claim is that this variation
leaves at least $h_t$ bits of min-entropy in one timestamp. The measurements support it: the lowest
estimate of the current kernel module is 6.02 bits per delta, 18 times the
default claim (sections @sec:90b-313 and @sec:90b-314).

#ac("IG", cap: true) D.K resolution 13 requires the argument for
$H_"submitter"$ to rest on the source of the unpredictability and on how the
outputs vary with it, and not on general statistical testing alone. This
document provides no stochastic model, and it does not derive the value of
$h_t$ from the design in numbers: the oversampling rate is a build setting of
the integrator, chosen below the estimates measured on the target system
(section @sec:90b-reuse). The argument above is qualitative; whether it
satisfies the resolution is for the evaluation to decide.

=== SP 800-90B Section 3.2.2 Requirement 4 <sec:90b-322-4>

#paragraph[Requirement][The state of the noise source is protected from adversarial knowledge or influence to the greatest extent possible, and the methods are documented.]

The noise source executes in the kernel address space. Thus,
the memory separation of the operating system keeps unprivileged processes
from reading the state of the kernel module; an adversary with kernel
privileges is outside the scope of this assessment.

=== SP 800-90B Section 3.2.2 Requirement 5 <sec:90b-322-5>

#paragraph[Requirement][The noise source exhibits random behavior; the documentation indicates whether it produces #ac("IID") or non-#ac("IID") data.]

The output of the noise sources is non-#ac("IID"), as it rests on the time
deltas of events, which may depend on preceding events; no #ac("IID") claim
is made (section @sec:igdj-c9). No algorithmic rule is known that defines the
output: section @sec:nist-dependency names the dependencies that exist and how
the assessment accounts for them.

=== SP 800-90B Section 3.2.2 Requirement 6 <sec:90b-322-6>

#paragraph[Requirement][The noise source generates fixed-length bitstrings; the documentation specifies the symbol size and the possible outputs.]

The output of each noise source is one bit string of fixed length per event:
a symbol of 64 bits, the timestamp of `random_get_entropy` divided by the
#ac("GCD") – undivided for the timestamps from which the #ac("GCD") is
calculated (section @sec:noise-source). The kernel module stores this symbol
in the per-#acs("CPU") ring, and the symbols of the rings are the input of the
conditioning component (`esdm_time_process` in
`kernel/esdm_es/esdm_es_timer_common.c`).

The output space is the range of the timer of the platform, which the kernel
module holds in 64 bits, divided by the #ac("GCD"): the integers from 0 to
$2^64 - 1$ at most. Successive symbols of a #ac("CPU") increase until the
timer wraps around.

For the entropy estimation, the symbol is reduced, as #ac("SP") 800-90B
section 3.1.3 requires of an alphabet of more than 256 symbols: the raw
entropy interface delivers the difference of two successive symbols of a
#ac("CPU") as a value of 64 bits, and the assessment takes its 8 least
significant bits, a symbol of 8 bits with the 256 possible values 0 to 255
(sections @sec:noise-source and @sec:90b-313).

=== SP 800-90B Section 3.2.2 Requirement 7 <sec:90b-322-7>

#paragraph[Requirement][Additional noise sources used to increase security are described.]

Not applicable, as each entropy source implements one noise source. The two noise
sources observe related events, so the #ac("ESDM") credits at most one of the
two entropy sources (section @sec:kernel-es-overview).

However, the #ac("ESDM") employs other, completely self-contained entropy
sources, each of which may be compliant with #ac("SP") 800-90B. To seed its
#ac("DRNG"), the #ac("ESDM") concatenates the output of all entropy sources
compliant with #ac("SP") 800-90C, as outlined in section @sec:sp80090c.

=== SP 800-90B Section 3.2.3 Requirement 1 <sec:90b-323-1>

#paragraph[Requirement][The conditioning component, its implementation and its input and output sizes are documented.]

The conditioning component is the #ac("DRBG") of the kernel module. See section
@sec:90b-315 for a discussion of the input and output sizes.

=== SP 800-90B Section 3.2.3 Requirement 2 <sec:90b-323-2>

#paragraph[Requirement][The implementation of a vetted conditioning component is tested for correctness.]

The #ac("HMAC") #ac("DRBG") of the kernel crypto #ac("API") used for the
conditioning component is #acs("ACVP")-testable. The kernel module verifies the
XDRBG-256 with its known-answer test when it is loaded. It compiles the
XDRBG-256 implementation of the #ac("ESDM"), which the #ac("ESDM") test suite
verifies against the known answer of its reference implementation.

=== SP 800-90B Section 3.2.3 Requirement 3 <sec:90b-323-3>

#paragraph[Requirement][A key of the conditioning component is determined before the conditioning component generates any output.]

Neither #ac("DRBG") takes a key from outside. The XDRBG-256 has no key. The
value Key of the #ac("HMAC") #ac("DRBG") is part of its internal state: the
instantiation sets it to the fixed value of zero bytes and updates it and the
value V with the seed data (#ac("SP") 800-90A @sp80090a section 10.1.2.3). The
kernel module instantiates the #ac("DRBG") with the first seed before it
generates any output, so that the Key is determined before the first output.

=== SP 800-90B Section 3.2.3 Requirement 4 <sec:90b-323-4>

#paragraph[Requirement][A value that determines the key is not used as any other input of the conditioning component, and the input entropy $h_"in"$ does not include entropy provided to the key of a keyed function.]

As for requirement 3 (section @sec:90b-323-3), no key is supplied to either
#ac("DRBG"), so that no value determines a key apart from the input. The seed
data of the #ac("HMAC") #ac("DRBG") updates its Key and its value V by the
update function of #ac("SP") 800-90A section 10.1.2.2; the specification of
the #ac("DRBG") defines this, and #ac("IG") D.K resolution 7 note 1 accepts
the #ac("DRBG") as a whole as conditioning component.

=== SP 800-90B Section 3.2.3 Requirement 5 <sec:90b-323-5>

#paragraph[Requirement][For a conditioning component that #ac("SP") 800-90B section 3.1.5.1.1 does not list, the documentation describes it, states its narrowest internal width and its output block size and gives evidence that it is suitable.]

The requirement does not apply to a vetted conditioning component (#ac("IG")
D.K resolution 5 note 1), as which the #ac("DRBG") of the kernel module is
assessed (section @sec:90b-3151). For the XDRBG-256, whose assessment as
vetted is conditional, the items of the requirement are answered as far as
this document can:

- Description: section @sec:90b-315; the specification is @xdrbg.

- Narrowest internal width and output block size: 512 bits and 256 bits
  (section @sec:90b-3151).

- Mathematical evidence of the suitability, and the justification for input
  data that are not independent: this document gives none of its own. It
  refers to the publication of the #ac("XDRBG") @xdrbg and to the acceptance
  stated in section @sec:90b-3151.

=== SP 800-90B Section 3.2.4 Requirement 1 <sec:90b-324-1>

#paragraph[Requirement][The data is collected by the submitter with a witness of the testing laboratory, by the testing laboratory, or by the submitter in advance with a specification of the process and an attestation that it was followed.]

The requirement addresses the parties of a validation, not the entropy source.
What this document and the source code provide for each of the three ways is
the following:

- Collection by the testing laboratory, or by the submitter with a witness of
  the laboratory: the tools of `tests/validation-helpers` and the procedure of
  section @sec:90b-reuse let either party collect the data on the target
  system.

- Collection by the submitter in advance: section @sec:90b-reuse is a
  specification of the data generation process. The signed attestation that it
  was followed is the submitter's to provide; the #ac("ESDM") cannot.

#par(first-line-indent: 0pt)[For the data of sections @sec:kvm-measurements,
@sec:90b-313 and @sec:90b-314 and of appendix @sec:measurements, this document
contains neither the statement of a witness of a testing laboratory nor a
signed attestation. In the sense of this requirement, they are no data of a
validation (section @sec:measurement-limits).]

=== SP 800-90B Section 3.2.4 Requirement 2 <sec:90b-324-2>

#paragraph[Requirement][The data collected from the noise source is raw output.]

The test tools obtain the raw, unconditioned data, as their operation in
section @sec:90b-313 shows.

=== SP 800-90B Section 3.2.4 Requirement 3 <sec:90b-324-3>

#paragraph[Requirement][The data collection requires neither detailed knowledge of the noise source nor intrusive actions that may alter its behavior.]

The provided tools for gathering raw entropy include the exact steps for
performing the tests. These steps require no knowledge of the noise source.

=== SP 800-90B Section 3.2.4 Requirement 4 <sec:90b-324-4>

#paragraph[Requirement][The data is collected under normal operating conditions.]

The raw entropy tools can be executed in the same environment that hosts the
#ac("ESDM"). Thus, the data is generated under normal operating conditions.

=== SP 800-90B Section 3.2.4 Requirement 5 <sec:90b-324-5>

#paragraph[Requirement][The data is collected from the entropy source under validation, and the relevant versions of the hardware and the software are associated with it.]

The raw entropy tools run in the environment that hosts the #ac("ESDM"), on
the kernel module under validation built with `BUILD_TESTING=1`: the data is
generated on the hardware and the operating system that execute the
#ac("ESDM"). The versions are for the collecting party to record with the
data; section @sec:kvm-measurements records them for the measurements of this
chapter – the processor, the kernel versions of host and guest, the version of
QEMU and the version of the assessment tool (section @sec:90b-313). The
earlier measurements of appendix @sec:measurements come from earlier versions
of the kernel module (section @sec:measurement-limits).

=== SP 800-90B Section 3.2.4 Requirement 6 <sec:90b-324-6>

#paragraph[Requirement][The data collection method is documented so that the collection can be replicated.]

The test tools are publicly available with the #ac("ESDM") source code (appendix
@sec:source-code), which allows the replication of any raw entropy
measurements.

=== SP 800-90B Section 3.2.4 Requirement 7 <sec:90b-324-7>

#paragraph[Requirement][The documentation explains why the data collection method does not interfere with the noise source.]

Section @sec:igdj-c1 states why the raw entropy extraction does not
substantially alter the noise source behavior.

=== SP 800-90B Section 4.2 <sec:90b-42>

#paragraph[Requirement][The samples drawn from the noise source during the start-up tests and during on-demand tests are not available for normal operation until the tests are completed; they may be discarded, or used after the tests have passed.]

In a kernel booted with `fips=1`, the kernel module collects the timestamps
that pass the stuck test in the per-#acs("CPU") rings while the start-up test
runs, and it hands out no output of the entropy source until the test has
passed: the functions that report the available entropy and that generate the
output block return nothing before (`esdm_sp80090b_startup_complete_es` in
`kernel/esdm_es/esdm_health.c`, called by `esdm_es_drbg_avail_entropy` and
`esdm_es_drbg_pool_extract`). After the test has passed, the kernel module
uses the collected timestamps; a failure of the test discards them (section
@sec:90b-43-2). The on-demand test is the start-up test (section
@sec:90b-43-5), so that the same holds for it.

=== SP 800-90B Section 4.3 Requirement 1 <sec:90b-43-1>

#paragraph[Requirement][The health tests include continuous and start-up tests. The continuous tests are the approved tests of #ac("SP") 800-90B section 4.4 or developer-defined tests that meet section 4.5 of it; the developer may add further tests.]

In a kernel booted with `fips=1`, the kernel module runs the two approved
continuous health tests of #ac("SP") 800-90B section 4.4, the #ac("RCT") and
the #ac("APT") (section @sec:90b-44), and the start-up test (section
@sec:90b-43-4). The stuck test is a further developer-defined test and runs
in every mode. Without `fips=1`, the kernel module runs neither the
#ac("RCT") nor the #ac("APT") nor the start-up test, and the entropy sources
do not meet this requirement (section @sec:90b-config).

=== SP 800-90B Section 4.3 Requirement 2 <sec:90b-43-2>

#paragraph[Requirement][A failure of the health tests is notified to the consuming application. Where cut-off values tell intermittent from persistent failures, they are specified with their false alarm probabilities, with evidence that failures handled as intermittent are extremely likely to be intermittent and that a permanent failure is detected and signaled. After a persistent failure, the entropy source produces no output; the consuming application or the system may reset it.]

The consuming application is the #ac("ESDM") server, which reads the entropy
source through the #ac("IOCTL", pl: true) of `/dev/esdm_es`.

#paragraph[Cut-off values][Both health tests apply two cut-off values
(sections @sec:90b-43-3 and @sec:90b-44): the one for the false positive
probability $alpha = 2^(-30)$ marks an intermittent failure, the one for
$alpha = 2^(-60)$ a permanent failure.]

#paragraph[Intermittent failure][When the #ac("RCT") or the #ac("APT")
reaches its first cut-off value, the kernel module takes these actions
(`esdm_sp80090b_failure` in `kernel/esdm_es/esdm_health.c`):]

- It discards the timestamps collected in the per-#acs("CPU") rings of the
  entropy source and has the #ac("GCD") calculated anew.

- It restarts the #ac("SP") 800-90B start-up health test. Until the test has
  passed again, the entropy source delivers no output (section @sec:90b-42).
  The window of the #ac("APT") in which the failure fell does not count for
  the test: it passes with the rest of that window and the 1,024 samples that
  follow it, and the end of that window discards the collected timestamps
  once more (`esdm_sp80090b_startup_restart`).

- It logs the failure to the kernel log, naming the entropy source and
  whether the failure occurred during start-up or at runtime.

#paragraph[Permanent failure][The counters of both tests keep counting after
an intermittent failure: the #ac("RCT") counter is reset only by a timestamp
that is not stuck, and the window of the #ac("APT") in which the failure fell
runs to its end. A source that stays in the failure thus reaches the second
cut-off value. The kernel module then takes these actions
(`esdm_sp80090b_permanent_failure` in `kernel/esdm_es/esdm_health.c`):]

- It sets a flag of the entropy source, which nothing clears while the
  kernel module is loaded.

- It acts as for an intermittent failure, and logs the failure as a
  permanent one.

- From then on, it drops every timestamp of the entropy source before the
  health tests (`esdm_health_test`), so that neither test counts or reports
  again, and the start-up test does not pass again
  (`esdm_sp80090b_startup_complete_es`): the entropy source reports zero bits
  of available entropy and returns entropy buffers credited with zero bits,
  whatever its noise source delivers afterwards. The other entropy source of
  the kernel module is not affected.

#par(first-line-indent: 0pt)[The reset of an entropy source that failed
permanently is its restart, i.e. unloading and loading the kernel module or
rebooting, which runs the start-up test anew (section @sec:90b-43-5). The
kernel module has no other interface that clears the failure; the reset of
an entropy source through its #ac("IOCTL") does not. With the module
parameter `esdm_panic_on_permanent_health_failure=1`, the kernel module
panics the kernel in addition: the system ceases operation, and the reset is
the reboot. The description of the parameter in
`kernel/esdm_es/esdm_es_mgr.c` gives the reason for its default of off: the
panic is required only where the #ac("ESDM") is part of a #ac("FIPS") 140-3
module; elsewhere, a failed entropy source does not stop the system, which
seeds from its other entropy sources.]

#paragraph[Notification][The kernel module notifies the consuming application
through the #ac("IOCTL", pl: true) `ESDM_IRQ_HEALTH` and `ESDM_SCHED_HEALTH`
of `/dev/esdm_es` (IF-KMOD-ES.26 and IF-KMOD-ES.27 of table @tab:if-kmod-es).
Each returns the number of health test failures of its entropy source since
the kernel module was loaded and the state of its health tests
(`esdm_health_state` in `kernel/esdm_es/esdm_health.c`), one of:]

- Health tests disabled: the kernel is not booted with `fips=1`, or the
  kernel module found no high-resolution timer (section @sec:90b-43-1).

- Start-up test: the start-up test has not passed yet, and no health test has
  failed.

- Operational: the start-up test has passed.

- Intermittent failure: a health test failed, at start-up or at runtime, and
  the start-up test that the failure restarted has not passed yet.

- Permanent failure: the state that only loading the kernel module again
  ends.

#par(first-line-indent: 0pt)[The #ac("ESDM") server reads the state
whenever it asks the entropy source for its available entropy, for entropy
or for its status (`esdm_kernel_health_poll` in
`esdm/esdm_es_kernel_health.c`), and acts on it as follows:]

- It logs an error once when an intermittent failure begins, once when the
  permanent failure is reported, and once for failures of which only the
  count tells because the entropy source returned to operation between two
  reads. A state that does not change is not logged again.

- It shows the state in the status of the entropy source, in the members
  `health_state`, `health_test_failures` and `permanent_failure` of its
  #ac("JSON") object, from which the status text is rendered. The latter two
  have the names and the meaning of those of the #ac("eBPF") entropy sources
  (section @sec:ebpf-90b-4).

- It credits what the kernel module returns, which is nothing in the start-up
  and in both failure states: the entropy source reports zero bits of
  available entropy and returns entropy buffers credited with zero bits, and
  the #ac("ESDM") seeds from its other entropy sources. The state does not
  enter the seeding of the #ac("ESDM") in another way.

#par(first-line-indent: 0pt)[The notification is read, not sent: the
#ac("ESDM") server learns of a failure with its next request to the entropy
source, at the latest with the request that the failure leaves without
entropy. The kernel log has the failure when it occurs. With this, the
first sentence of the requirement is met: the consuming application is
notified of the error condition and can tell an intermittent from a permanent
failure. A kernel module that does not have the #ac("IOCTL", pl: true) fails
them with `ENOTTY`; the #ac("ESDM") server then does not show the three
members and does not ask again, and it observes a failure only by the entropy
that the entropy source no longer delivers. The requirement is met with a
kernel module and an #ac("ESDM") server of this version or later.]

#paragraph[Verification][The suite `kernel_health` (section @sec:90b-43-7)
asserts the state and the count that `esdm_health_state` returns after every
timestamp of every sequence. The test "ES kernel health state" of the suite
`es` asserts what the #ac("ESDM") server does with a reported state: the
members of the status, one log entry per change, and the unknown state for a
device that does not have the #ac("IOCTL"). No test covers the path between
the two, the #ac("IOCTL") of a loaded kernel module in a failure state: the
health tests of a loaded kernel module cannot be made to fail from user
space. A kernel module built with the cut-off values of `ESDM_RCT_BROKEN` or
`ESDM_APT_BROKEN`, which `kernel/esdm_es/esdm_health.h` describes and the
Makefile does not offer, would verify it in a virtual machine.]

#paragraph[Evidence][The requirement asks for evidence on two points:]

- Failures handled as intermittent are extremely likely to be intermittent: a
  correctly operating source with the assumed entropy reaches the first
  cut-off value with a probability of at most $2^(-30)$ per test, and the
  second one with at most $2^(-60)$. No statistical evidence beyond the
  derivation of the cut-off values is provided.

- A permanent failure is detected: the counters keep counting towards the
  second cut-off value as described above.

#par(first-line-indent: 0pt)[The requirement that the entropy source produces
no output after a persistent failure is met, with and without
`esdm_panic_on_permanent_health_failure=1`: the entropy source delivers
nothing until the system resets it by loading the kernel module again, the
reset that the requirement admits. The suite `kernel_health` (section
@sec:90b-43-7) asserts for a permanent failure of the #ac("RCT") and of the
#ac("APT") that every further timestamp is dropped and that the start-up
test does not pass again, over more samples than a start-up test after a
failure takes and with stuck as well as passing timestamps. The
configurations `Sticky` and `Permanent` of the model of section
@sec:fv-kernel-es check that no request that begins after the failure is
credited, also while requests and the events of other #ac("CPU", pl: true)
run concurrently with the failure.]

=== SP 800-90B Section 4.3 Requirement 3 <sec:90b-43-3>

#paragraph[Requirement][The false positive probability of the health tests is specified; for the approved tests, a value between $2^(-20)$ and $2^(-40)$ is recommended.]

The false positive probability specified is the $alpha$ with which the cut-off
values are calculated, the first of the two meanings that #ac("IG") D.K
resolution 15 admits; it is not an observed rate. Both tests use
$alpha = 2^(-30)$ for the intermittent and $alpha = 2^(-60)$ for the permanent
failure (section @sec:90b-43-2):

- $alpha = 2^(-30)$ lies within the recommended range of $2^(-20)$ to
  $2^(-40)$. It is the value that #ac("FIPS") 140-2 #ac("IG") 9.8 @fips1402ig
  recommends for the #ac("RCT"), which the kernel module took over
  (`kernel/esdm_es/esdm_health.c`) and applies to the #ac("APT") as well.

- $alpha = 2^(-60)$ is lower than the recommended range, which the requirement
  accepts. Neither the code nor its history states why the square of the first
  value was chosen. It makes a permanent failure of a correctly operating
  source less likely than an intermittent one by a factor of $2^30$, at the
  cost of the additional samples a failed source delivers before the second
  cut-off value is reached: 30 further stuck timestamps per unit of the
  oversampling rate for the #ac("RCT").

#par(first-line-indent: 0pt)[The cut-off values follow from $alpha$ and from
the entropy $H$ = 1/`ESDM_ES_OSR` bits assumed for one timestamp:]

- #ac("RCT", cap: true): section @sec:health-tests derives the cut-off
  values from the formula of #ac("SP") 800-90B section 4.4.1.

- #ac("APT", cap: true): the cut-off value is 459 for $alpha = 2^(-30)$ and
  non-binary data with the default oversampling rate, i.e. $H = 1 \/ 3$, and
  325 for $H = 1$. Footnote 10 of #ac("SP") 800-90B section 4.4.2 gives the
  spreadsheet formula $1 + "CRITBINOM"(W, 2^(-H), 1 - alpha)$ for it. The
  kernel module uses
  $2 + "qbinom"(1 - alpha, W - 1, 2^(-H))$ with $W = 512$ in the notation of R
  instead (`kernel/shared/esdm_health_cutoffs.h`): the first sample of a
  window is the base value and is necessarily observed, so that only the
  remaining $W - 1$ samples are binomially distributed. For $H = 1$ and
  $alpha = 2^(-30)$, both formulas yield 325. The values for
  $alpha = 2^(-60)$ were calculated with SageMath, as the floating point
  arithmetic of R does not resolve this probability. The table of the cut-off
  values was taken over from the #ac("APT") of the Jitter #acs("RNG") (commit
  `a5c78678`).

=== SP 800-90B Section 4.3 Requirement 4 <sec:90b-43-4>

#paragraph[Requirement][The start-up tests run the continuous health tests over at least 1,024 consecutive samples, which may be used once the tests have passed.]

In a kernel booted with `fips=1`, the start-up test runs the #ac("RCT") and
the #ac("APT") over 1,024 noise source samples, the minimum the requirement
sets: it has passed when two windows of the #ac("APT") of 512 samples each
have completed without a failure of either test
(`ESDM_SP80090B_STARTUP_SAMPLES`). The samples of all #ac("CPU", pl: true)
count, in the order in which the kernel module processes them. As tests of
its own, the kernel module checks for a high-resolution timer when it is
loaded and credits no entropy if the #ac("GCD") of the first 100 timestamps
shows the timer to be too coarse (section @sec:noise-source). Once the
start-up test has passed, the kernel module uses the collected samples for
output (section @sec:90b-42).

#par(first-line-indent: 0pt)[A start-up test restarted by a failure runs
over the 1,024 samples that follow the window of the #ac("APT") in which the
failure fell. It thus passes with the rest of that window and 1,024 further
samples after an intermittent failure: at least the 1,024 consecutive
samples of the requirement. After a permanent failure, the start-up test
runs again only when the kernel module is loaded again (section
@sec:90b-43-2).]

=== SP 800-90B Section 4.3 Requirement 5 <sec:90b-43-5>

#paragraph[Requirement][The entropy source supports on-demand testing, which includes at least the start-up tests, with or without a restart of the entropy source. The documentation specifies the approach.]

The approach is the restart of the entropy source: unloading and loading the
kernel module, or rebooting the kernel, runs the start-up test again, which
#ac("SP") 800-90B section 4.2 accepts as on-demand test. The kernel module has
no interface that reruns the start-up test without a restart; the reset of an
entropy source through its #ac("IOCTL") discards the collected timestamps but
does not rerun the test.

=== SP 800-90B Section 4.3 Requirement 6 <sec:90b-43-6>

#paragraph[Requirement][The health tests are performed on the noise source samples before any conditioning.]

The health tests check the raw, unconditioned timestamp data directly
obtained from the noise source, before the timestamps are injected into the
per-#acs("CPU") ring and further processed with the #ac("DRBG") conditioning
component.

=== SP 800-90B Section 4.3 Requirement 7 <sec:90b-43-7>

#paragraph[Requirement][All health tests are documented with their rationale, their rate and the conditions under which they are performed.]

Section @sec:health-tests documents the health tests, section @sec:90b-44
the rationale of the #ac("RCT") and the #ac("APT"), section @sec:90b-43-8 the
failure modes each test detects. The source code is
`kernel/esdm_es/esdm_health.c` with the cut-off values of
`kernel/shared/esdm_health_cutoffs.h`. The stuck test runs on every
timestamp in every mode.

#par(first-line-indent: 0pt)[The suite `kernel_health` of the test suite
(`tests/kernel_health`, section @sec:test-suite) verifies the implementation:
it compiles `kernel/esdm_es/esdm_health.c` for user space, once per
oversampling rate of 1 to 16, 20 and 25, and runs it on timestamp sequences
with known results. It asserts the stuck test, the cut-off values of the
#ac("RCT") and the #ac("APT"), the table of the latter recalculated from its
formula, the start-up test, the handling of an intermittent failure with the
restart of the start-up test, the handling of a permanent failure, after
which the entropy source delivers nothing, and the independence of the two
entropy sources. Table @tab:validation-reqs states
what the suite does not cover (R-90B).]

When the kernel is booted in #ac("FIPS") mode with the kernel command line
option `fips=1`, the tests execute as follows:

- During start-up, the kernel module applies the #ac("RCT") and the #ac("APT") to
  1,024 samples. The caller can trigger the start-up test again by rebooting the
  kernel or by loading the kernel module again.

- At runtime, the kernel module applies the #ac("RCT") to each received
  timestamp and the #ac("APT") to windows of 512 timestamps. If a test fails, the kernel module resets the entropy source to drop
  all existing entropy – the timestamps collected in the per-#acs("CPU") rings
  – and performs the start-up testing again.

=== SP 800-90B Section 4.3 Requirement 8 <sec:90b-43-8>

#paragraph[Requirement][Known or suspected failure modes of the noise source are documented, with developer-defined continuous tests that detect them.]

Three failure modes are known. #ac("IG", cap: true) D.K resolution 14
requires the continuous tests to detect each of them:

- Timer without high resolution: the timestamps do not vary in their low
  bits. The check at load time and the #ac("GCD") detect it (section
  @sec:noise-source); a timer that stops advancing at runtime delivers
  identical timestamps, which the stuck test rejects and the #ac("RCT")
  counts.

- Periodic events: an event source such as a periodic timer interrupt delivers
  timestamps at constant or linearly changing distances (section
  @sec:raw-distribution). The stuck test rejects timestamps whose second or
  third discrete derivative is zero, and the #ac("RCT") counts them (section
  @sec:90b-44). A periodic pattern whose derivatives are not zero at the
  resolution of the timer is not detected as such; it lowers the measured
  entropy (section @sec:nist-dependency).

- Events that an adversary triggers: an adversary can cause interrupts, e.g.
  with network packets, and task wakeups. The assessment assumes that the
  adversary does not control the time at which the kernel reads the timestamp
  to the resolution of the timer. No test detects this case; the worst cases
  of section @sec:igdj-c2 measure it.

#par(first-line-indent: 0pt)[No other failure mode of the noise sources is
known or suspected.]

=== SP 800-90B Section 4.3 Requirement 9 <sec:90b-43-9>

#paragraph[Requirement][Health tests tailored to the noise source place emphasis on the detection of misbehavior near the boundary between the nominal operating environment and abnormal conditions.]

The requirement is a recommendation of #ac("SP") 800-90B. The noise sources
are non-physical and have no environmental operating range of their own
(section @sec:90b-321-3). The boundary of their nominal operation is the
resolution of the timer and the regularity of the events, and the tests that
watch it are the timer check, the #ac("GCD") and the stuck test (section
@sec:90b-43-8).

=== SP 800-90B Section 4.4 <sec:90b-44>

#paragraph[Requirement][The approved continuous health tests are the repetition count test of #ac("SP") 800-90B section 4.4.1 and the adaptive proportion test of section 4.4.2 of it.]

The health tests of section @sec:health-tests cover the requirements of the
#ac("SP") 800-90B health tests, with the following rationale:

/ RCT: The #ac("RCT") implemented by the #ac("ESDM") compares two
  back-to-back timestamps to verify that they are not identical. If the
  number of identical back-to-back timestamps reaches the cut-off value of
  $30 dot #raw("ESDM_ES_OSR")$, i.e. 90 with the default oversampling rate,
  the #ac("RCT") raises a failure, which is reported and causes a reset of the
  entropy source. Section @sec:health-tests derives this cut-off value and
  that of the permanent failure, $60 dot #raw("ESDM_ES_OSR")$, from the
  formula of #ac("SP") 800-90B section 4.4.1 with the $alpha$ of section
  @sec:90b-43-3 and $H$ = 1/`ESDM_ES_OSR`: the 90 repetitions after the first
  value are the 91 identical values of the formula.

  The #ac("RCT") counts more than identical values: it counts every timestamp
  that the stuck test of section @sec:health-tests rejects, i.e. whose first,
  second or third discrete derivative is zero, so that it assesses up to 4
  consecutive timestamps, and a timestamp that passes resets its counter. The
  first discrete derivative is the comparison of back-to-back values of the
  “approved” #ac("RCT") specified in #ac("SP") 800-90B section 4.4.1. The second
  discrete derivative identifies linear patterns, and the third identifies
  quadratic patterns. As the additional pattern recognition does not invalidate
  the mandatory pattern recognition, the assessment considers this #ac("RCT")
  approach an enhanced version of the “approved” #ac("RCT"): it fails
  whenever the approved #ac("RCT") on the timestamps fails, unless a
  permanent failure of the #ac("APT") restarted its count before (section
  @sec:90b-45). The additional
  patterns raise the false positive probability above the $alpha$ of the
  cut-off values, by an amount this document does not quantify. Section
  @sec:90b-45 relates the test to #ac("SP") 800-90B section 4.5.

/ APT: The #ac("ESDM") implements the Adaptive Proportion Test as defined in
  #ac("SP") 800-90B section 4.4.2. One timestamp is assumed to have at least
  1/`ESDM_ES_OSR` bit of entropy (equation @eq:h-t). Section @sec:90b-43-3
  gives the resulting cut-off value for the significance level of
  $alpha = 2^(-30)$. With the default oversampling rate, the permanent failure
  applies the cut-off value of 479 for $alpha = 2^(-60)$. The cut-off values are
  tabulated for oversampling rates of 1 to 15
  (`kernel/shared/esdm_health_cutoffs.h`); a higher rate uses the values of
  15, where the cut-off equals the window size of 512, the largest value that
  #ac("FIPS") 140-3 #ac("IG") D.K resolution 16 permits, so that the #ac("APT")
  then only fails on a window of identical values. During initialization, the
  #ac("APT") sets a timestamp as the base and compares all subsequent
  timestamps to it. If both values are identical, the #ac("APT") increases its
  counter by one. The window size of the #ac("APT") is 512 timestamps, the
  size that #ac("SP") 800-90B section 4.4.2 prescribes for a noise source that
  is not binary.

  The #ac("APT") uses the four least significant bits of the timestamp
  (`ESDM_APT_LSB`), a mapping of the sample to a smaller one for a health test
  in the sense of #ac("IG") D.K resolution 22. The reason for a mapping is that
  the full timestamp of a #ac("CPU") increases and does not repeat, so that an
  #ac("APT") on it could not fail; the entropy lies in the least significant
  bits (section @sec:health-tests). The truncation hides no failure of the
  kind the #ac("APT") detects: timestamps that agree in more bits agree in
  these four, so that a value that becomes too frequent is counted. With 16
  possible values, a source whose four bits are uniformly distributed matches
  the base in one of 16 samples on average, far below the cut-off values.
  Neither the code nor its history states why four bits and not another number
  were chosen. With this mapping, the implementation is the “approved”
  #ac("APT") on the mapped samples.

=== SP 800-90B Section 4.5 <sec:90b-45>

#paragraph[Requirement][Developer-defined tests may replace the approved continuous health tests if they detect (a) a value repeated more than $100 \/ H$ times in a row with a probability of at least 99 % and (b) a change of the probability of a value from $P = 2^(-H)$ to at least $2^(-H \/ 2)$ with a probability of at least 50 % within 50,000 consecutive samples.]

The kernel module replaces neither approved test: it includes the #ac("RCT")
and the #ac("APT") of #ac("SP") 800-90B section 4.4 (section @sec:90b-44).
The criteria of this section therefore need not be shown, and by #ac("IG")
D.K resolution 21 the additional developer-defined test, the stuck test, is
not subject to them. Criterion (a) holds nevertheless: a timestamp repeated
$30 dot #raw("ESDM_ES_OSR")$ times after its first occurrence, i.e.
$30 \/ H$ times with $H$ = 1/`ESDM_ES_OSR`, raises a failure with
certainty, before $100 \/ H$ repetitions are reached. The #ac("RCT") raises
it, unless the #ac("APT") fails permanently before: that failure ends the
testing of the entropy source (section @sec:90b-43-2). For a source that
repeats one value from the first timestamp of a window of the #ac("APT") on,
this is the case from an oversampling rate of 18 on. Both cut-off values of
the #ac("APT") are then the window size (section @sec:90b-44), so that the
#ac("APT") fails permanently with value 512 of the first window, i.e. after 511
repetitions and before the $30 dot #raw("ESDM_ES_OSR") >= 540$ of the
#ac("RCT"), and the #ac("RCT") itself does not fail. The suite
`kernel_health` (section @sec:90b-43-7) asserts the failure of the
#ac("RCT") for the oversampling rates 1 to 16 and that of the #ac("APT") for
20 and 25.

== NIST Clarification Requests <sec:nist>

Beyond the requirements of #ac("FIPS") 140-3 and #ac("SP") 800-90B, #ac("NIST")
requests clarification of the following questions.

=== Sensitivity of the Timing Measurements <sec:nist-sensitivity>

The question is whether the logic that measures the timing of interrupts
and task wakeups is sensitive enough to capture the variances of that
timing.

Sensitivity means that the logic captures and measures timing variations.
The stuck test, applied to each timestamp of both entropy sources, enforces
this: it accepts a timestamp only if the first, second and third discrete
derivatives of the timestamp are non-zero. Therefore, the timestamps of
the received and processed events vary, so the #ac("ESDM") health test ensures
that the timestamp mechanism is sufficiently sensitive.

=== Dependency Between the Timing Measurements <sec:nist-dependency>

#ac("NIST", cap: true) also asks for a rationale why there are no dependencies
between individual timing measurements.

Explicit or implicit human actions create the interrupts this argument rests
on, such as those of input, network and storage devices. The #ac("ESDM")
measures the timestamp of the occurrence of these interrupts. Thus, the
#ac("ESDM") measures the effects of operations triggered by human interventions.
Timer interrupts occur as well, without human action. The timestamp has a high
resolution in the nanosecond range.

The #ac("ESDM") does not claim that the timing measurements are free of
dependencies, and its entropy claim does not need them to be. Dependencies
exist: a periodic timer produces interrupts at nearly constant distances, a
device delivers its interrupts in bursts, and the code path from the event to
the reading of the timestamp is the same for every event. The assessment
accounts for them in three ways:

- The noise source is assessed as a non-#ac("IID") source (section
  @sec:90b-313): the estimators of the non-#ac("IID") track – among them the
  Markov, the compression, the t-tuple and the longest repeated substring
  estimates and the predictors – measure the entropy of a sample given the
  samples before it, and the lowest of them is the result. A dependency
  between successive timestamps lowers this result; it is not assumed away.

- The entropy credited is a fraction of that result: 1/`ESDM_ES_OSR` bits –
  a third of a bit by default – per timestamp, against the measured rates of
  sections @sec:90b-313 and @sec:90b-314. The dependencies that matter are
  thus those of the few least significant bits of a timestamp of nanosecond
  resolution, which vary with the latency of the interrupt delivery even for
  a strictly periodic event.

- At runtime, the stuck test rejects timestamps whose first, second or third
  discrete derivative is zero, i.e. the linear and quadratic patterns of a
  periodic event at the resolution of the timer, and in #ac("FIPS") mode the
  #ac("RCT") and the #ac("APT") detect a source that degrades into
  repetitions.

#par(first-line-indent: 0pt)[What remains unaddressed is a dependency that
the estimators do not see within the 1,000,000 samples of a data set, e.g. a
pattern with a longer period. The restart tests (section @sec:90b-314) bound
it across boots.]

The same argument applies to the task wakeups of the scheduler entropy
source: the completion of #ac("I/O"), expiring timers and other tasks wake tasks
up, driven by the same activity. A timer-driven wakeup recurs periodically, but
its timestamp varies in the least significant bits with the latency of the
timer interrupt and of the scheduler. Between the two entropy sources, a
dependency exists, as an interrupt may wake up a task: the #ac("ESDM") therefore
credits at most one of them (section @sec:kernel-es-overview).

== SP 800-90B Compliant Configuration <sec:90b-config>

To use the #ac("ESDM") in an #ac("SP") 800-90B compliant way, the integrator
must observe the following compile-time settings, of the meson options of the
#ac("ESDM") and of the Makefile of the kernel module:

- `fips140` must be enabled.

- `es_irq` or `es_sched` must be enabled for the entropy source to be
  credited, to which the entropy discussion of this chapter applies.

- The oversampling rate `ESDM_ES_OSR` in the Makefile of the kernel
  module must be set such that the resulting rate of 1/`ESDM_ES_OSR` bits of
  entropy per timestamp does not exceed the rate resulting from the entropy
  assessment outlined in section @sec:90b-reuse.

- The entropy rate of the credited entropy source must be greater than zero:
  it caps the entropy rate of the kernel module. For the interrupt entropy
  source, the default of `es_irq_entropy_rate=256` leaves the rate of the
  kernel module unchanged. Crediting the scheduler entropy source requires
  `es_sched_entropy_rate=256` and `es_irq_entropy_rate=0`, as only one of
  them may be credited.

- The #ac("ESDM") Linux kernel module must be enabled and compiled as documented
  in `kernel/esdm_es/README.md`, which also lists the kernel patches to apply.
  The Makefile in this directory must have the credited entropy source
  enabled: `BUILD_ES_IRQ=1` (the default) or `BUILD_ES_SCHED=1` (not the
  default).

At runtime, the kernel must be
booted with the kernel command line option `fips=1`. Only then does the
kernel module run the #ac("RCT"), the #ac("APT") and the start-up test
(section @sec:90b-43-1). The module parameter
`esdm_panic_on_permanent_health_failure=1` is not required: the entropy
source produces no output after a permanent failure without it (section
@sec:90b-43-2).

#par(first-line-indent: 0pt)[#ac("SP") 800-90B compliance of the entropy
source is claimed for this configuration only. A system that is not operated
in #ac("FIPS") mode is outside the scope of the claim: its kernel module runs
no health tests, and this chapter makes no statement on it.]

#par(first-line-indent: 0pt)[In this configuration, the entropy source meets
the requirements of #ac("SP") 800-90B as this chapter assesses them. Two
reservations hold in every configuration. With the XDRBG-256, the assessment
of the conditioning component is conditional (section @sec:90b-3151). The
data sets measured so far were collected in runs of 128 samples and are
incomplete for the idle system (sections @sec:90b-311 and
@sec:measurement-limits): they
limit the evidence, not the entropy source.]

#par(first-line-indent: 0pt)[To verify #ac("SP") 800-90B compliance, the file
`/proc/sys/kernel/random/esdm_type` or the `esdm_rpcc_status` #ac("RPC")
#ac("API") call provides a status indicator: the state of the credited entropy
source reports #ac("SP") 800-90B compliance once the start-up health test of the
kernel module has completed.]

A configuration compliant with #ac("SP") 800-90A and #ac("SP") 800-90B must
meet the requirements of this section and one more: the #ac("ESDM")
compile-time option `drng_hash_drbg`, which provides the #ac("SP") 800-90A
#ac("DRBG") of the builtin crypto backend, must be enabled, or another crypto
backend with an #ac("SP") 800-90A #ac("DRBG") must be selected.

#par(first-line-indent: 0pt)[Section @sec:health-tests lists the output
interfaces covered by the health tests. Table @tab:path-classes lists
the classes of #ac("SP") 800-90C and #ac("AIS") 20/31 that every interface
meets.]

== Reuse of SP 800-90B Analysis <sec:90b-reuse>

To reuse the #ac("SP") 800-90B analysis of this document, the integrator must
perform the following steps on the target platform:

+ Obtain raw noise source data of the credited entropy source through its raw
  noise source interface on the intended target platform as explained in
  section @sec:90b-313. Process the obtained data with the #ac("SP") 800-90B
  tool to obtain an entropy rate. This rate must be above the entropy rate per
  time delta configured with the oversampling rate `ESDM_ES_OSR` of the
  kernel module, i.e. above 1/`ESDM_ES_OSR`. For example, the tools of
  `tests/validation-helpers` (section @sec:igdj-testing) obtain and assess 1,000,000 time deltas of the
  interrupt entropy source as follows; for the scheduler entropy source, the
  file `esdm_raw_sched_hires` takes the place of `esdm_raw_hires`:

  ```sh
  esdm-getrawentropy -f /sys/kernel/debug/esdm_es/esdm_raw_hires \
                     -s 1000000 -o /dev/shm/data.out 2>/dev/null
  esdm-extractlsb /dev/shm/data.out data.bin 1000000 FF
  ea_non_iid data.bin 8
  ```

  For the interrupt entropy source, use a kernel module built without the
  scheduler entropy source (section @sec:igdj-testing).

+ Obtain the restart data through the raw noise source interface on the
  intended target platform as explained in section @sec:90b-314, for example
  for the interrupt entropy source:

  ```sh
  for i in $(seq -w 1 1000); do
    insmod esdm_es.ko boot_raw_hires_test=1
    p=/sys/module/esdm_es/parameters/boot_raw_hires_test
    while [ "$(cat $p)" != 2 ]; do sleep 0.2; done
    dd if=/sys/kernel/debug/esdm_es/esdm_raw_hires of=/dev/shm/$i.bin \
       bs=8192 count=1 status=none
    rmmod esdm_es
  done
  ```

  Form the matrix of the first 1,000 deltas of each restart and process it
  with `ea_restart` to verify:

  + the sanity test applied to the restart data must pass, and

  + the minimum of the row-wise and column-wise entropy rates must not be
    less than half of the entropy rate from measurement (1), and the entropy
    assessment of the noise source based on the restart data must be at least
    the entropy rate per timestamp mentioned in (1).

#par(first-line-indent: 0pt)[If these steps succeed, the integrator has the
data that #ac("SP") 800-90B sections 3.1.1 to 3.1.4 require for the target
platform: the initial entropy estimate and the restart tests, which show that
the entropy credited does not exceed the entropy measured. For the other
requirements of #ac("SP") 800-90B sections 3 and 4, the integrator can refer
to sections @sec:90b-315 to @sec:90b-45 of this document, with the
configuration of section @sec:90b-config and the reservations named there. The
collection must be performed in one of the ways of section @sec:90b-324-1,
and the verdict on compliance is that of the validation.]
