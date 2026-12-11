#import "../template.typ": *

= Glossary <sec:glossary>

This glossary defines the terms as this document uses them. The document uses
the term of the standard it discusses, and #ac("DRNG") and entropy source for
the #ac("ESDM") itself. The terms of the standards are those of #ac("SP")
800-90A @sp80090a, #ac("SP") 800-90B @sp80090b, #ac("SP") 800-90C @sp80090c
and #ac("AIS") 20/31 @ais2031\; table @tab:terminology pairs the terms of
#ac("NIST") and of the #ac("BSI").

/ Additional input: Data that a #ac("DRBG") receives with a seed or generate
  request without credited entropy. The #ac("ESDM") passes the data of
  entropy sources credited with zero bits as additional input $U_n$
  (section @sec:dp-seed-buffer).
/ Backtracking resistance: #ac("NIST"): the current state of a #ac("DRBG") does
  not reveal earlier output (#ac("SP") 800-90A section 8.8).
  #ac("AIS", cap: true) 20/31: enhanced backward secrecy (section 3.1,
  paragraph 69).
/ Chunk: The output of one generate operation of a #ac("DRNG"). On the
  prediction resistance path, a reseed precedes every chunk (section
  @sec:interface-classes).
/ Conditioning: A deterministic function that compresses entropy into a
  shorter bit string or distributes it. Internal when part of an entropy
  source (#ac("SP") 800-90B section 2.2.2), external when the #ac("RBG")
  applies it to the output of its entropy sources (#ac("SP") 800-90C section
  3.2).
  #ac("AIS", cap: true) 20/31: post-processing.
/ Credited entropy: The entropy that the #ac("ESDM") assigns to the data of
  an entropy source, given by its entropy rate (section @sec:physical-es).
/ DRBG, DRNG: Deterministic random bit generator (#ac("NIST")), deterministic
  random number generator (#ac("BSI")). This document uses #ac("DRBG") for the
  mechanisms of #ac("SP") 800-90A and #ac("DRNG") for the generators of the
  #ac("ESDM").
/ DRG.3, DRG.4, DRT.1, NTG.1, PTG.2, PTG.3: The functionality classes of
  #ac("AIS") 20/31 (section @sec:ais2031): #ac("DRNG", pl: true) with enhanced
  backward secrecy (DRG.3, requirement DRG.3.7), with enhanced forward
  secrecy in addition (DRG.4, requirement DRG.4.10), trees of
  #ac("DRNG", pl: true) (DRT.1), non-physical true
  #ac("RNG", pl: true), which start with the entropy of two different noise
  sources (NTG.1, requirement NTG.1.4), physical true #ac("RNG", pl: true)
  (PTG.2)
  and those with cryptographic post-processing (PTG.3). These are names of
  classes, not acronyms.
/ DRNG instance: A #ac("DRNG") with its own state: the initial #ac("DRNG"),
  the node #ac("DRNG", pl: true) and the #ac("DRNG") of the prediction
  resistance path (section @sec:numa).
/ DRNG tree: #ac("DRNG", pl: true) seeded by other #ac("DRNG", pl: true) from
  one initial randomness source: RBGC in #ac("SP") 800-90C, DRT.1 in #ac("AIS")
  20/31 (sections @sec:rbgc and @sec:drt1).
/ Entropy: Min-entropy in bits: $-log_2$ of the probability of the most
  likely value.
/ Entropy rate: Entropy per unit of data, e.g. bits per 256 bits of data for
  an entropy source of the #ac("ESDM") or bits per timestamp.
/ Entropy source: #ac("NIST"): a noise source, its health tests and an optional
  conditioning component within one security boundary (#ac("SP") 800-90B
  sections 2.2 and 3.2.1, requirement 4). The #ac("ESDM") uses the term for
  each source from which it seeds, e.g. the Jitter #acs("RNG").
/ Full entropy: #ac("NIST"): every bit holds at least $1 - epsilon$ bits of
  entropy, $epsilon <= 2^(-32)$ (#ac("SP") 800-90C section 2.1). Output of a
  #ac("DRBG") holds full entropy when the fresh entropy inserted exceeds
  the output length by at least 64 bits (#ac("SP") 800-90C section 2.6 item 11).
/ Fully seeded: A #ac("DRNG") seeded with at least 256 bits of entropy, 384 bits
  for the initial seed with the #ac("SP") 800-90C oversampling. With
  `es_jent_ntg1`, the initial seed instead requires 240 bits of entropy from
  the Jitter #acs("RNG") (section @sec:seed-levels).
/ Health tests: Tests of the noise source output that detect its failure:
  the repetition count test, the adaptive proportion test and the start-up
  test of #ac("SP") 800-90B sections 4.4.1, 4.4.2 and 4.3 (section
  @sec:health-tests). #ac("AIS", cap: true)
  20/31: online tests and total failure test.
/ Initial randomness source: The randomness source of the root of a #ac("DRNG")
  tree, here the #ac("ESDM").
/ Method 1, Method 2: The two methods of #ac("SP") 800-90C section 2.3 for
  counting the entropy of the physical entropy sources only or of all
  entropy sources.
/ Noise source: The component whose behavior is the origin of the entropy,
  e.g. the timing of interrupts.
/ Non-physical entropy source: An entropy source whose noise source is
  system data or human interaction, e.g. event timing (#ac("SP") 800-90C section
  2.3, table @tab:physical-es). #ac("AIS", cap: true) 20/31: #ac("NPTRNG").
/ Operational: The state of the #ac("ESDM") once its initial #ac("DRNG") is
  fully seeded.
/ Oversampling: Requesting more entropy than the output requires. With
  #ac("SP") 800-90C: 128 bits for the initial seed and 64 bits per output
  block of a conditioning component and per reseed of the prediction
  resistance path (section @sec:sp80090c). For a noise source: #ac("OSR")
  timestamps per bit of entropy.
/ Path: One of the four ways in which the #ac("ESDM") delivers output:
  full, plain, prediction resistance and seed (section
  @sec:interface-classes).
/ Physical entropy source: An entropy source whose noise source is dedicated
  hardware, e.g. ring oscillators (#ac("SP") 800-90C section 2.3).
  #ac("AIS", cap: true) 20/31: #ac("PTRNG").
/ Prediction resistance: #ac("NIST"): the #ac("DRBG") is reseeded with at
  least as many bits of fresh entropy as its security strength immediately
  before it generates output, so that a compromised earlier state does not
  reveal it (#ac("SP") 800-90C section 2.4.2). #ac("AIS", cap: true)
  20/31: enhanced forward secrecy (section 3.1, paragraph 69).
/ Raw entropy: The unprocessed output of a noise source, e.g. time deltas,
  which the #ac("SP") 800-90B tools assess (section @sec:90b-reuse).
  #ac("AIS", cap: true) 20/31: raw random numbers.
/ RBG constructions: The constructions of #ac("SP") 800-90C. RBG1 is seeded once
  from another #ac("RBG"). RBG2 has an entropy source, physical (P) or
  non-physical (NP). RBG3 has physical entropy sources and full-entropy output,
  by #ac("XOR") with entropy source output (#ac("XOR")) or by a reseed before
  every output (RS). RBGC is a #ac("DRBG") of a #ac("DRNG") tree (sections
  @sec:90c-constructions and @sec:rbgc).
/ Reseed: Inserting fresh entropy into an instantiated #ac("DRBG").
/ Root: The first #ac("DRBG") of a #ac("DRNG") tree, seeded by the initial
  randomness source.
/ Security strength: The work, in bits, required to break a mechanism;
  $s = 256$ bits for all #ac("DRNG", pl: true) of the #ac("ESDM").
/ Seed: Data with entropy that instantiates or reseeds a #ac("DRBG").
  #ac("SP", cap: true) 800-90C: seed material.
/ Start-up test: The health tests over the first 1,024 samples of an entropy
  source, before it delivers data (section @sec:health-tests); #ac("SP")
  800-90B section 4.3, requirement 4, requires at least 1,024 consecutive
  samples.
/ Successful reseed: A reseed that carries at least 256 bits of entropy. Only
  such a reseed resets the counters of the reseeding limits (section
  @sec:sp80090c).
/ Temporary seed buffer: The concatenated data of the entropy sources with
  which a #ac("DRNG") is seeded, $T_n$ (section @sec:dp-seed-buffer).
/ Timestamp, time delta: The value of the high-resolution timer at an
  event, divided by the #ac("GCD"), and the difference of two timestamps
  (section @sec:dp-sched-irq).

In table @tab:terminology, the pairs of the constructions and the
functionality classes are those of #ac("NIST") #ac("IR") 8446 @nistir8446,
section 3.3, table 1; that report calls the classes of a pair most similar,
not equal, and states per pair what a validation in one scheme requires
beyond the other (sections 3.3.2 to 3.3.6). The last column names the glossary
entry that defines the terms.

#figure(
  table(columns: (1.2fr, 1.4fr, 1fr),
    table.header([#ac("SP", cap: true) 800-90 (#ac("NIST"))],
    [#ac("AIS", cap: true) 20/31 (#ac("BSI"))], [Glossary entry]),
    [#ac("DRBG", cap: true)], [#ac("DRNG", cap: true)], [DRBG, DRNG],
    [entropy source: noise source, health tests, optional conditioning],
      [noise source with its digitization; raw random numbers],
      [Entropy source, noise source, raw entropy],
    [conditioning], [post-processing], [Conditioning],
    [backtracking resistance], [enhanced backward secrecy],
      [Backtracking resistance],
    [prediction resistance], [enhanced forward secrecy],
      [Prediction resistance],
    [full entropy: at most $2^(-32)$ short of one bit per bit],
      [min-entropy of up to $1 - 2^(-32)$ per output bit (NTG.1.5, PTG.3.5)],
      [Full entropy],
    [RBG1], [DRG.3], [RBG constructions; DRG.3],
    [RBG2(P)], [DRG.4], [RBG constructions; DRG.4],
    [RBG2(NP)], [NTG.1], [RBG constructions; NTG.1],
    [RBGC, #ac("DRBG") tree], [DRT.1], [DRNG tree],
    [RBG3(RS)], [PTG.3], [RBG constructions; PTG.3],
  ),
  caption: [#ac("NIST", cap: true) and #ac("BSI") terms],
) <tab:terminology>
