#import "../template.typ": *

= SP 800-90B Entropy Measurements <sec:measurements>

Table @tab:measurements lists the #ac("SP") 800-90B @sp80090b entropy
measurements, the quantitative basis of the entropy analysis of sections
@sec:90b-315 and @sec:90b-3151. The entropy values are in bits and apply to
one timestamp generated for an interrupt event. Section @sec:sp80090b holds
the other assessments #ac("SP") 800-90B asks for.

The testing collected raw, unconditioned timestamps from the file
`/sys/kernel/debug/esdm_testing/esdm_raw_hires` of the kernel module version
used for the measurements. The current kernel module provides the
differences of successive timestamps instead (section @sec:test-interfaces);
section @sec:90b-313 describes the data collection and lists its
measurements of both entropy sources. The entropy calculation uses
1,000,000 raw timestamps collected by the #ac("ESDM"), the size #ac("SP")
800-90B @sp80090b, section 3.1.1, item 1, asks for: a sequential data set of
at least 1,000,000 samples obtained from the noise source. To speed up the raw timestamp collection and to obtain a
worst-case assessment, either a ping flood or a `find /` in an #ac("SSH")
session generated a large number of interrupts on every test system in a short
time. The ping flood generator was close to the test system in the network (e.g.
the #ac("KVM") host, or a system at most one switch away from the test system).

The timestamps the #ac("ESDM") generates for the interrupt events are extracted and
concatenated into a bit stream. The
#link("https://github.com/usnistgov/SP800-90B_EntropyAssessment/")[#ac("NIST", cap: true)
#ac("SP") 800-90B entropy analysis tool] processes this bit stream and yields
the entropy rate the table lists. The #ac("ESDM") used the 8 #ac("LSB")
of the timestamp and ignored the other bits, so the entropy rate applies to
those 8 data bits. The #ac("ESDM") assumes that each timestamp provides at
least 1/`ESDM_ES_OSR` bit of entropy, a third of a bit with the default
oversampling rate (section @sec:90b-3151). All values of table
@tab:measurements exceed this credit; the smallest is 1.9344 bits (ARMv7
rev 5). Section @sec:measurement-limits states the limits of these
measurements.

#figure(
  {
    show: small-table
    show table.cell: set align(center + top)
    show table.cell.where(x: 0): set align(left + top)
    table(
      columns: (2.7fr, 1.4fr, 0.8fr),
      table.header(
        [Test System], [Entropy of \ 1,000,000 Traces],
        [Sufficient \ Entropy],
        table.hline(stroke: 0.8pt),
      ),
      [AMD Ryzen 5950X – 64-bit #ac("KVM") environment], [4.531023], [Y],
      [AMD EPYC Milan 7713 2 sockets 128 cores 8-way #ac("NUMA")], [7.007947],
      [Y], [ARMv7 rev 5], [1.9344], [Y],
      [ARMv7 rev 5 \ (Freescale i.MX53)#footnote[USBArmory MK I]],
        [7.07088], [Y],
      [ARMv7 rev 5 \ (Freescale i.MX6 Ultralite)#footnote[USBArmory MK II]],
        [6.638399], [Y],
      [ARM 64 bit AppliedMicro X-Gene Mustang Board], [5.599128], [Y],
      [Intel Atom Z530 – using #ac("GUI")], [3.38584], [Y],
      [Intel i7 7500U Skylake – 64-bit #ac("KVM") environment], [3.452064], [Y],
      [Intel i7 8565U Whiskey Lake – 64-bit #ac("KVM") environment], [7.400136],
        [Y],
      [Intel i7 8565U Whiskey Lake – 32-bit #ac("KVM") environment], [7.405704],
        [Y],
      [Intel i7 8565U Whiskey Lake], [6.871], [Y],
      [Intel Xeon E7 4870 8 sockets 160 #ac("CPU", pl: true) 8-way #ac("NUMA")],
      [7.287790], [Y], [Intel Xeon Gold 6234], [4.434168], [Y],
      [IBM POWER 8 LE 8286-42A], [6.830712], [Y],
      [IBM POWER 7 BE 8202-E4C], [4.233912], [Y],
      [IBM System Z z13 (machine 2964)], [4.366368], [Y],
      [IBM System Z z15 (machine 8561)], [5.691832], [Y],
      [MIPS Atheros AR7241 rev 1#footnote[Ubiquiti Nanostation M5 (xm)]],
        [7.157064], [Y],
      [MIPS Lantiq 34Kc V5.6#footnote[AVM Fritz Box 7490]], [7.032740], [Y],
      [Qualcomm IPQ4019 ARMv7#footnote[AVM Fritz Box 7520]], [6.638405],
        [Y],
      [SiFive HiFive Unmatched RISC-V U74], [2.387470], [Y],
    )
  },
  caption: [#ac("ESDM", cap: true) Entropy Testing Results on Different
  Hardware],
) <tab:measurements>

Some of the tested systems are old or small embedded devices; on these,
too, the measured estimate lies above the credit under the load described
above. The statement holds for the systems measured and for the data of the
kernel module version measured; it is no assessment of another system
(section @sec:measurement-limits).

The authors seek test data from all kinds of systems. The less
common a system is, the more its data help to verify the entropy estimate
underlying the #ac("ESDM"). The test documented in
`tests/validation-helpers` and in section @sec:90b-reuse generates such
data.

The Intel Atom Z530 of table @tab:measurements demonstrates the effect of the
#ac("GCD"). The table gives its measurement without dividing the timestamps by
the #ac("GCD"). The #ac("GCD") measurement during boot detects that all
timestamps have a #ac("GCD") of 4, i.e. the low 2 bits are always unset.
Re-running
the entropy measurement on the timestamps divided by 4 yields an entropy rate
of 7.299 bits per 8 #ac("LSB") of the timestamp. After the division by the
#ac("GCD"), the 8 #ac("LSB") cover 2 additional bits, and these provide
additional entropy. The measured estimate thus lies above the credit with
and without the division by the #ac("GCD"). The 2 additional bits appear to
provide more than 2 bits of entropy: the rate before the division was 3.38,
so 2 bits with full entropy could raise it to at most 5.38. This apparent
inconsistency arises because a new test run collected new entropy data. Network congestion may have affected the ping flood
that triggered the interrupts and added delays to them.
