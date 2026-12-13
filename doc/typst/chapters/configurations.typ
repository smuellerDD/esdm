#import "../template.typ": *

= Compliant Configurations <sec:configurations>

This chapter addresses auditors and those who configure the #ac("ESDM") for a
regulated environment. It states which interface meets which class of
#ac("SP") 800-90C, #ac("FIPS") 140-3 and #ac("AIS") 20/31 under which build
options (section @sec:interface-classes). It gives each compliant
configuration with its compile-time settings, its runtime settings and its
verification. It presents worked examples (section @sec:examples) and states
what the #ac("ESDM") does not claim (section @sec:limits).

== Interfaces and Classes <sec:interface-classes>

The #ac("ESDM") serves random numbers along four paths (figure @fig:paths).
The class an interface meets follows from its path, from the build options and
from whether the output actually originates from the #ac("ESDM"): some
interfaces fall back to the kernel #ac("RNG").

/ Full: a node #ac("DRNG") or the initial #ac("DRNG") (section @sec:numa). The
  caller waits until the #ac("ESDM") is operational, i.e. until its initial
  #ac("DRNG") is fully seeded.

/ Plain: the same #ac("DRNG", pl: true), without waiting; before the #ac("ESDM")
  is operational, the request fails.

/ Prediction resistance: a dedicated #ac("DRNG") instance, reseeded before
  every chunk of output. A chunk holds no more bits than the fresh entropy of
  its reseed (section @sec:components gives the bound). The caller waits
  until the #ac("ESDM") is operational.

/ Seed: the conditioned data of the entropy sources, for the #ac("DRNG") of the
  caller. The response states the bits of entropy it carries, which may be
  fewer than requested.

#figure(
  image("../figures/paths.svg", width: 84%),
  placement: auto,
  caption: [The interfaces, their paths and the #ac("DRNG") instances behind
  them],
) <fig:paths>

#figure(
  table(columns: (auto, 1fr, 1fr, 1fr, 1.2fr, 1.2fr),
    align: (x, y) => (if x == 0 { left } else { center }) + horizon,
    table.header([Path], [DRG.3], [DRG.4], [NTG.1],
      [#ac("SP", cap: true) 800-90C], [Seeds a #ac("DRNG")]),
    [Full], [#yes[a]], [#yes[b]], [–], [#yes[c]], [–],
    [Plain], [#yes[a, d]], [#yes[b, d]], [–], [#yes[c, d]], [–],
    [Prediction resistance], [#yes[a]], [#yes[b]], [#yes[e]], [#yes[c]],
      [#yes[f]],
    [Seed], [–], [–], [–], [–], [#yes[g]],
  ),
  caption: [Classes of the four paths],
) <tab:path-classes>

#par(first-line-indent: 0pt)[The conditions of table @tab:path-classes:]

#[
#set enum(numbering: "(a)")
+ Built with `ais2031_drg3` or `ais2031_drg4`. All #ac("DRNG", pl: true) of the
  #ac("ESDM") implement DRG.3 (section @sec:ais2031); the options add the
  oversampling of the initial seed (section @sec:drg3-drg4).

+ Built with `ais2031_drg4` and only physical entropy sources credited
  (section @sec:physical-es).

+ Built with `sp80090c`, `fips140` or `ais2031_drg4` – not `ais2031_drg3` –
  and with the entropy sources of section @sec:90c-config credited.

+ Only for output that the #ac("ESDM") served: before the #ac("ESDM") is
  operational, the #ac("CUSE") `/dev/urandom` and `getrandom(2)` with
  `GRND_INSECURE` serve the kernel #ac("RNG") instead (table
  @tab:interfaces).

+ Built with `es_jent_ntg1` and no other entropy source credited, where the
  #ac("ESDM") becomes operational only after the Jitter #acs("RNG") in its
  NTG.1 mode has delivered 240 bits of entropy (section @sec:ntg1-2022). No
  chunk carries more bits than the entropy of its reseed.

+ The output may seed another #ac("DRBG"): as the initial randomness source of
  the root RBGC construction of #ac("SP") 800-90C section 7.1.2.1 (section
  @sec:rbgc), which #ac("FIPS") 140-3 #ac("IG") D.U resolution RBGC.2
  @fips1403ig adopts for a module in #ac("FIPS") mode, and as the initial
  randomness source of a DRT.1 tree (section @sec:drt1).

+ Entropy for the #ac("DRNG") of the caller, not itself output of an
  #ac("RNG") class: check the bits of entropy that the response states.
]

#par(first-line-indent: 0pt)[The columns are alternatives, not one
configuration: each holds in a build with its option and its credited entropy
sources. Conditions (b) and (e) exclude each other, as the Jitter #acs("RNG")
is non-physical (section @sec:physical-es): NTG.1 combines with DRG.3, not
with DRG.4.]

#par(first-line-indent: 0pt)[Table @tab:interfaces assigns every interface
to its path and states what it serves while the #ac("ESDM") server cannot be
reached. The output of an interface carries a claim of this chapter only when
the #ac("ESDM") served it.]

#figure(
  table(columns: (2fr, 1.1fr, 1.6fr),
    table.header([Interface], [Path],
      [#ac("ESDM", cap: true) server unreachable]),
    [#ac("CUSE", cap: true) `/dev/random`], [Full], [kernel `/dev/random`],
    [#ac("CUSE", cap: true) `/dev/urandom`],
      [Plain, then waits like Full while all #ac("DRNG", pl: true) reseed],
      [kernel `/dev/urandom`, also before the #ac("ESDM") is operational],
    [#ac("CUSE", cap: true) `/dev/random`, `/dev/urandom` with `O_SYNC`],
      [Prediction resistance], [kernel device],
    [`getrandom(2)` with flags 0, `getentropy(3)`], [Full],
      [kernel `getrandom(2)`],
    [`getrandom(2)` with `GRND_INSECURE`], [Plain],
      [kernel `getrandom(2)`, also before the #ac("ESDM") is operational],
    [`getrandom(2)` with `GRND_RANDOM`], [Prediction resistance],
      [kernel `getrandom(2)`],
    [`getrandom(2)` with `GRND_SEED`], [Seed], [fails],
    [`esdm_cdev` `/dev/esdm_random`], [Full], [waits],
    [`esdm_cdev` `/dev/esdm_urandom`],
      [Plain, waits before the #ac("ESDM") is operational], [fails],
    [`esdm_cdev` devices with `O_SYNC`, `/dev/esdm_pr`],
      [Prediction resistance], [waits; `/dev/esdm_urandom`: fails;
      `/dev/esdm_pr` with `O_NONBLOCK`: `EAGAIN`],
    [`esdm_rpcc_get_random_bytes_full`, `_noblock`, `_timeout`], [Full],
      [fails],
    [`esdm_rpcc_get_random_bytes`], [Plain], [fails],
    [`esdm_rpcc_get_random_bytes_pr`, `_noblock`],
      [Prediction resistance], [fails],
    [`esdm_rpcc_get_seed`], [Seed], [fails],
    [#ac("EGD", cap: true) commands 0x01, 0x02], [Full], [fails],
    [#ac("EGD", cap: true) 0xe0, 0xe1; 0x01, 0x02 on the prediction
      resistance socket], [Prediction resistance], [fails],
    [#ac("EGD", cap: true) 0xe2],
      [Plain, empty before the #ac("ESDM") is operational], [fails],
    [OpenSSL `libesdm-rng-provider.so`, `libesdm-seed-src-provider.so`],
      [Full; prediction resistance when OpenSSL requests it],
      [OpenSSL error],
    [OpenSSL `libesdm-rng-provider-pr.so`, `libesdm-egd-provider-pr.so`],
      [Prediction resistance], [OpenSSL error],
    [OpenSSL `libesdm-egd-provider.so`], [Full; refuses prediction
      resistance], [OpenSSL error],
  ),
  caption: [The path of each interface],
) <tab:interfaces>

#par(first-line-indent: 0pt)[The status of the #ac("ESDM") lists one flag per
class in the line "Standards compliance" of `esdm-tool --status`,
`esdm_rpcc_status`, `/proc/sys/kernel/random/esdm_type` and
`/proc/esdm/status`, and in the array
`standards_compliance` of their #ac("JSON") form; section @sec:examples shows
the line for each configuration. A flag reports the build and the mode, not
the class (table @tab:status-flags). The interfaces that deliver a class are
those of table @tab:path-classes.]

== SP 800-90C Compliance <sec:sp80090c>

#ac("SP", cap: true) 800-90C @sp80090c defines construction methods for
non-deterministic and deterministic #ac("RNG", pl: true). This section follows
its final version of September 2025. Its types of #ac("RNG", pl: true) map to
the #ac("ESDM") as follows:

- The #ac("ESDM") follows the RBG2(NP) construction. It concatenates the outputs
  of these entropy sources:

  - Auxiliary external entropy sources, such as a user space rngd, if
    available. If such a source alters the entropy estimator of the #ac("ESDM")
    via the `RNDADDENTROPY` #ac("IOCTL") or the `esdm_rpcc_rnd_add_entropy`
    #ac("RPC") #ac("API") call, the administrator must ensure that it complies
    with #ac("SP") 800-90B @sp80090b. Depending on the selected source, it may be a
    physical or non-physical entropy source. One conditioning chain – the
    input hash followed by the XDRBG-256 based on SHAKE256 (section
    @sec:aux-pool) – processes all credited data of the auxiliary pool,
    which is therefore one entropy source in the terms of #ac("SP") 800-90B.
    #ac("SP", cap: true) 800-90B section 3.1.6 credits the entropy of one
    noise source per entropy source, the primary noise source. In an #ac("SP")
    800-90C compliant configuration, at most one source therefore feeds data
    credited with entropy into the auxiliary pool. The #ac("ESDM") does not
    enforce this rule: it is the duty of the administrator. The input hash
    is a vetted conditioning function of #ac("SP") 800-90B section
    3.1.5.1.1. The XDRBG-256 is not in that list; the #ac("ESDM") treats it
    as a vetted one on the ground that section @sec:90b-3151 states, and
    every statement of this chapter that the output of an XDRBG-256 has full
    entropy is conditional on that ground. For the output of the auxiliary
    pool, the statement additionally rests on the assumption AS-AUX-FE
    (section @sec:aux-pool).

  - The interrupt and the scheduler entropy sources of the kernel module
    `esdm_es` are fully maintained as part of the #ac("ESDM"). They share one
    full entropy analysis following section @sec:sp80090b, and this document
    claims both to be compliant with #ac("SP") 800-90B, given the measurements
    of section @sec:90b-reuse on the target system. By default, the #ac("ESDM")
    credits the interrupt entropy source and not the scheduler entropy
    source, which the kernel module does not build unless configured
    (`BUILD_ES_SCHED`).

  - The #acs("eBPF")-based interrupt and scheduler entropy sources are fully
    maintained as part of the #ac("ESDM"). The administrator must determine
    their entropy rate for the deployment environment (chapter
    @sec:ebpf-assessment). Until then, the #ac("ESDM") credits them with no
    entropy, the default of the meson options `es_irq_ebpf_entropy_rate` and
    `es_sched_ebpf_entropy_rate`. At most one
    of the four interrupt and scheduler entropy sources –
    `es_irq`, `es_sched`, `es_irq_ebpf` and `es_sched_ebpf` – may be
    credited with entropy: the build refuses two non-zero rates, and a
    non-zero rate set at runtime sets the other three to zero.

  - The Jitter #acs("RNG") entropy source, a fully self-contained #ac("SP")
    800-90B entropy source. Its #ac("SP") 800-90B compliance must be assessed
    separately. If it cannot be demonstrated, the administrator must credit
    the Jitter #acs("RNG") with zero bits of entropy (section
    @sec:jent-entropy) or disable it completely by not selecting the meson
    option `es_jent`.

  - The kernel Jitter #acs("RNG") entropy source, if the meson option
    `es_jent_kernel` is selected. It obtains data from the Jitter #acs("RNG")
    of the kernel crypto #ac("API"). Its #ac("SP") 800-90B compliance must be
    assessed separately. If it cannot be demonstrated, the administrator must
    credit it with zero bits of entropy with `es_jent_kernel_entropy_rate=0`
    or disable it completely.

  - The #ac("CPU") entropy source, if available; on Intel, RDSEED. It is a
    fully self-contained #ac("SP") 800-90B entropy source. Its #ac("SP")
    800-90B compliance must be assessed separately. If it cannot be
    demonstrated, the administrator must credit it with zero bits of entropy
    (section @sec:cpu-entropy) or disable it completely by not selecting the
    meson option `es_cpu`.

  - The Linux kernel #ac("RNG") entropy source. As the kernel #ac("RNG") does
    not comply with #ac("SP") 800-90B, the #ac("ESDM") credits it with zero
    bits of entropy when operating in compliance with #ac("SP") 800-90C.

  - The Linux #ac("HWRAND") entropy source, if available. Its #ac("SP")
    800-90B compliance must be assessed separately. If it cannot be
    demonstrated, the administrator must credit it with zero bits of entropy
    with `es_hwrand_entropy_rate=0`, the default, or disable it completely by
    not selecting the meson option `es_hwrand`.

  - The #ac("TPM") 2.0 entropy source, if available. Its #ac("SP") 800-90B
    compliance must be assessed separately. If it cannot be demonstrated, the
    administrator must credit it with zero bits of entropy with
    `es_tpm2_entropy_rate=0`, the default, or disable it completely by not
    selecting the meson option `es_tpm2`.

  - The external entropy source (section @sec:ext-es), if a provider socket
    is configured with the meson option `es_ext_path` or the `esdm-server`
    option `--es_ext`. The provider is a separate process, such as
    `esdm-es-pkcs11` serving the random number generator of a #acs("PKCS")\#11
    token or `esdm-es-pcsc` serving a smart card. Its #ac("SP") 800-90B
    compliance must be assessed separately. If it cannot be demonstrated, the
    administrator must credit it with zero bits of entropy with the meson
    option `es_ext_entropy_rate=0` or the `esdm-server` option
    `--es_ext_entropy_rate 0`.

  Method 2 (non-physical inclusive) of #ac("SP") 800-90C section 2.3 adds the
  entropy of all entropy sources. The #ac("ESDM") applies it when it
  concatenates their output in the temporary seed buffer, as equation @eq:t
  shows (#ac("SP") 800-90C section 3.1 item 3). The data of the entropy sources
  credited with zero bits of entropy is not part of the seed: the #ac("ESDM")
  inserts it into the #ac("DRBG") as additional input, as #ac("SP") 800-90C
  section 2.6 item 2 allows for non-validated entropy sources. The #ac("ESDM")
  fetches this data into a dedicated buffer, separate from the seed, as
  #ac("SP") 800-90C section 3.1 item 1 requires. #ac("SP", cap: true) 800-90C
  section 3.1 item 2 requires every credited entropy source to be independent
  of all other entropy sources; section 2.6 item 1 regards entropy sources
  with non-overlapping security boundaries as independent. The #ac("ESDM")
  enforces this for the four interrupt and scheduler entropy sources only;
  for every other combination of credited entropy sources, independence is
  the duty of the administrator (section @sec:limits).

- When instantiating the #ac("DRBG"), the #ac("ESDM") attempts to seed it with
  at least (#ac("DRBG") security strength) + 128 bits = 384 bits of entropy.
  Only after the #ac("DRBG") has obtained this amount of entropy does the
  #ac("ESDM") consider it fully seeded and permit it to produce output.

  The #ac("DRNG") instance of the prediction resistance path is reseeded before
  every chunk of output. Section @sec:90c-constructions gives the
  construction each path meets, section @sec:rbgc the #ac("DRBG") trees the
  #ac("ESDM") seeds.

- Writing data into `/dev/random` while not all #ac("DRNG", pl: true) are fully
  seeded, or the `RNDRESEEDCRNG` #ac("IOCTL"), triggers a reseed of the
  #ac("DRBG"). A reseed requires at least $s$ bits of entropy, 256 bits for the
  #ac("ESDM") (#ac("SP") 800-90C section 5.3 item 8; #ac("SP") 800-90A
  @sp80090a section 10.1 table 2 for the Hash #ac("DRBG")). The #ac("ESDM")
  meets this requirement in two steps. First, it does not start an unforced
  reseed while the entropy sources report fewer than 256 bits available,
  unless an entropy source failed its last read (`esdm_get_seed_buffers`,
  section @sec:seeding-collection); it attempts the reseed again with the
  next generate operation. Second, an injection counts as a reseed, i.e.
  resets the counters of the limits below, only when it carried at least 256
  bits (`esdm_drng_inject`); while a #ac("DRNG") is brought up or has
  exhausted its output, it generates nothing, and consecutive collections
  accumulate up to that amount (`esdm_drng_seed_es`). Data injected with less
  entropy remains in the #ac("DRBG") but is not counted. This document terms
  a counted reseed a successful reseed.

  Section @sec:architecture states when a reseed is due, by generate
  operations, by time and by the reseed worker. In addition, an #ac("SP")
  800-90C compliant build applies the request size based limits stated there
  (#ac("SP") 800-90C section 5.3 item 6): a #ac("DRNG") starts no request
  after it has generated $2^17$ bits without a successful reseed and attempts
  a reseed at three quarters of that limit.

#par(first-line-indent: 0pt)[#ac("SP", cap: true) 800-90C section 5.3 sets
twelve requirements for an RBG2 construction. The #ac("ESDM") meets them as
follows; the numbering follows the items of that section. Where a
requirement is the duty of the administrator or is not shown by this
document, the item states this.]

+ _Approved and validated #ac("SP") 800-90A #ac("DRBG") of the targeted
  security strength._ The Hash #ac("DRBG") with SHA-512 of the default
  configuration is specified in #ac("SP") 800-90A @sp80090a section 10.1.1
  and supports the security strength of 256 bits, the only one the interfaces
  of the #ac("ESDM") offer; SHA-512 is not among the hash functions
  #ac("FIPS") 140-3 #ac("IG") D.T resolution DRBG.1 @fips1403ig excludes. The
  administrator must select an #ac("SP") 800-90A #ac("DRBG"): a build with a
  #ac("DRNG") that #ac("SP") 800-90A does not specify, such as the ChaCha20
  #ac("DRNG") or the #ac("XDRBG") as #ac("DRNG"), is not an RBG2 construction.
  The validation of the #ac("DRBG") implementation is the duty of the party
  claiming compliance; the #ac("DRBG") can be tested with #ac("ACVTS").

+ _Validation of the #ac("RBG") and its components._ Not shown by this
  document: the #ac("ESDM") as distributed holds no validation. The entropy
  sources must be validated pursuant to #ac("SP") 800-90B, as the list above
  outlines.

+ _Only validated entropy sources instantiate and reseed the #ac("DRBG")._
  The entropy estimate of an entropy source that is not validated must be set
  to zero, as the list above outlines; this is the duty of the administrator.
  Its data is then not part of the seed but additional input.

+ _Instantiation before first use._ The #ac("DRBG") provides output only once
  it is fully seeded (section @sec:output-gate).

+ _Reseed from the entropy sources used for the instantiation._ The
  #ac("ESDM") reseeds the #ac("DRBG") from the same entropy sources it
  instantiates it from; the list above describes the reseeding.

+ _Reseed before generating output once $2^17$ bits were produced._ An
  #ac("SP") 800-90C compliant build starts no generate request of a
  #ac("DRNG") after it has generated $2^17$ bits without a successful reseed (see
  the reseeding limits above): a #ac("DRNG") at the limit generates nothing.
  A node #ac("DRNG") completes a generate request started below the limit,
  with at most $2^19$ bits, and the reseed precedes the next one; the
  initial #ac("DRNG") stops at the limit. This document does not
  show that this exceedance meets the conditions under which #ac("FIPS")
  140-3 #ac("IG") D.T resolution RBG.2 permits one.

+ _#ac("CTR") #ac("DRBG") without a derivation function._ Not applicable: the
  #ac("ESDM") does not use a #ac("CTR") #ac("DRBG") without
  a derivation function. With the GnuTLS crypto backend, whose #ac("CTR")
  #ac("DRBG") has none, the #ac("ESDM") applies the block cipher derivation
  function of #ac("SP") 800-90A section 10.3.2 and provides the #ac("CTR")
  #ac("DRBG") with seed material of exactly its seed length.

+ _$3s \/ 2$ bits of entropy to instantiate, $s$ bits to reseed._ The
  #ac("ESDM") instantiates a #ac("DRBG") with $3s \/ 2 = 384$ bits of
  entropy; only then does the #ac("DRBG") become available. A successful
  reseed carries at least $s = 256$ bits, as described above. The seed
  material reaches the #ac("DRBG") directly from the entropy sources, without
  an external conditioning function, which the requirement permits.

+ _RBG2(P): Method 1._ See section @sec:rbg2p for the configuration in which
  only physical entropy sources are credited with entropy.

+ _RBG2(NP): Method 2._ The list above names the entropy sources. By
  concatenating their output, the #ac("ESDM") implements Method 2 of
  #ac("SP") 800-90C section 2.3: it adds the entropy of all credited entropy
  sources.

+ _No reuse of entropy source output._ The #ac("ESDM") wipes the seed buffer
  immediately after using it to (re)seed the #ac("DRBG") (`memset_secure` in
  `esdm_drng_seed_es`), which #ac("FIPS") 140-3 #ac("IG") D.T resolution
  RBG.3 counts among the intermediate values to destroy. Resolution ENT.2 of
  the same guidance additionally stipulates that a buffer of an entropy
  source cannot be read twice; this document does not assess the buffers of
  the entropy sources against it.

+ _Failures of an entropy source handled as in section 2.6 item 10._ An
  entropy source that detects a failure delivers no data and is credited
  with no entropy until it delivers again. An error in the interrupt entropy
  source triggers a reset of that entropy source (section
  @sec:health-tests). For the other entropy sources, #ac("SP") 800-90B
  section 4.3 requirement 2 mandates that they produce no output after a
  persistent failure. The #ac("ESDM") continues with the remaining entropy
  sources, as #ac("SP") 800-90C section 3.1 item 4 permits. When no credited
  entropy source delivers, no reseed is successful: the prediction resistance
  path stops at once, the other #ac("DRNG", pl: true) at the limits above. Two
  parts of section 3.1 item 4 are not met in the form in which the standard
  states them. First, the #ac("ESDM") reports the failure of an entropy
  source in its log and, for a failed self test, in its status, not through
  the interfaces that deliver random numbers. Second, it does not terminate
  at the moment the last credited entropy source fails but at the limits. A
  consuming application that has to react to the failure reads the status.

#par(first-line-indent: 0pt)[Three requirements of #ac("SP") 800-90C outside
of section 5.3 apply to every construction:]

- Section 2.7: the #ac("ESDM") wipes intermediate values before the function
  using them returns (section @sec:secrets); a generate request is completed
  before its output is delivered to the caller; the security strength is 256
  bits.

- Section 3.1 item 5: no output unless the bitstring holds sufficient
  entropy. The fully seeded level determines whether a #ac("DRBG") is seeded at
  all, and the seeding is atomic for the #ac("DRBG"), which produces no
  output while it is brought up.

- Section 8.1: health tests of the components at start-up and on demand.
  Before it is seeded, the #ac("DRBG") undergoes a self test. The #ac("ESDM")
  performs the self tests of section @sec:self-tests at start-up, in every
  mode, repeats them every 600 seconds and runs them on request. It provides
  random numbers only as long as the self tests of the cryptographic
  primitives pass; a failure ends all output (section 8.1.2.2, section
  @sec:output-gate).

=== Constructions of the Paths <sec:90c-constructions>

Figure @fig:90c-constructions shows the #ac("ESDM") in the terms of #ac("SP")
800-90C. Every entropy source is an #ac("SP") 800-90B entropy source with
its own security boundary: a noise source, its health tests and, where it has
one, a conditioning component (#ac("SP") 800-90B section 2.2.2), such as the
XDRBG-256 of the kernel module `esdm_es` or the SHAKE256 of the Jitter
#acs("RNG"). The #ac("ESDM") concatenates the output of the entropy sources
in the temporary seed buffer $T_n$ (equation @eq:t), the
Get_entropy_bitstring process of #ac("SP") 800-90C section 3.1, and seeds a
#ac("DRBG") with it. The #ac("ESDM") places no external conditioning
function of #ac("SP") 800-90C section 3.2 between the seed buffer and the
#ac("DRBG"): the standard permits seed material obtained directly from the
entropy sources (section 5.3 item 8, section 6.3 item 6), and its external
conditioning function would have to be one of the vetted functions of
section 3.2.1. The (re)seed function of the #ac("DRBG") distributes the
entropy of $T_n$ over the state. #ac("DRBG", cap: true) output holds full
entropy when, immediately before, the #ac("DRBG") received at least 64 bits
more fresh entropy than it outputs (#ac("SP") 800-90C section 2.6 item 11).

#figure(
  image("../figures/sp80090c-constructions.svg", width: 85%),
  placement: auto,
  caption: [The constructions of #ac("SP") 800-90C in the #ac("ESDM") and the
    RBGC tree it seeds],
) <fig:90c-constructions>

#par(first-line-indent: 0pt)[The construction a path meets depends on
the kind of the credited entropy sources (section @sec:physical-es):]

#figure(
  table(columns: (auto, 1fr, 1.3fr),
    table.header([Path], [Only physical sources credited (Method 1)],
      [Non-physical sources credited (Method 2)]),
    [Full, plain], [RBG2(P)], [RBG2(NP)],
    [Prediction resistance], [RBG3(RS)],
      [RBG2(NP) with prediction resistance],
    [Seed], [–: entropy source data for the #ac("DRBG") of the caller], [–],
  ),
  caption: [#ac("SP", cap: true) 800-90C constructions of the paths],
) <tab:90c-constructions>

Among the constructions with entropy sources, #ac("SP") 800-90C provides
full-entropy output only with RBG3 constructions, which count the entropy of
physical entropy sources alone (#ac("SP") 800-90C section 6.3 item 1). With
the default rates, the #ac("ESDM") credits mostly non-physical sources: its
prediction resistance path is then an RBG2(NP) construction whose output has
prediction resistance and claims no full entropy under #ac("SP") 800-90C. The
#ac("DRBG") is reseeded with at least $s$ bits of entropy immediately before
the output is generated (#ac("SP") 800-90C section 2.4.2); this holds for
every chunk, as no chunk follows a reseed that injected fewer than 256 bits
(see below). #ac("AIS", cap: true) 20/31 has no such restriction: section
@sec:ntg1-pr shows the same path as an NTG.1 #ac("RNG").

With only physical sources credited, the #ac("DRNG") instance of the prediction
resistance path meets the requirements of an RBG3(RS) construction of
#ac("SP") 800-90C sections 6.3 and 6.5.2 as table @tab:rbg3rs states, with two
reservations. First, the validation that section 6.3 items 2 and 3 require
is not shown by this document. Second, the reseed of a chunk differs in form
from step 3.1 of the function `RBG3(RS)_Generate` of section 6.5.1.2, which
reseeds with at least $s + 64$ bits of entropy and then generates $s$ bits.
The #ac("ESDM") requests $s + 64 = 320$ bits. When the entropy sources
deliver fewer, it shortens the chunk to the delivered entropy less 64 bits
instead of repeating the reseed (`esdm_drng_get`). Such a chunk retains the
64 bits of section 2.6 item 11.

The entropy sources deliver fewer bits in two
cases (section @sec:components). When they hold 256 to 319 bits, the reseed
injects these, which meets the amount of $s$ bits that section 6.3 item 6
sets for a reseed, and the chunk has 24 to 31 bytes. With fewer than
$s = 256$ bits, the reseed collects in three cases only: it is forced after
a failed seed operation of the #ac("DRBG"), the initial #ac("DRNG") is not
fully seeded or an entropy source failed its last read (section
@sec:seeding-collection). It then injects the available entropy, and no
chunk follows. A reseed that injected fewer than 256 bits does not meet the
amount of section 6.3 item 6, and `esdm_drng_get` ends the request after it,
as after a reseed that collected nothing (section @sec:components). Every
chunk thus follows a reseed of at least $s$ bits. The tests "ESDM PR request
with a reseed below the seed size" and "ESDM PR request with a forced reseed
below the seed size" show the three cases, reseeds of up to 255 bits
without output. The property `PRReseed` of the model of section
@sec:fv-reseed states the rule.

#figure(
  table(columns: (auto, 1.3fr, 1.7fr),
    table.header([Requirement], [Gist], [#ac("ESDM", cap: true)]),
    [6.3 item 1], [Physical entropy sources, Method 1],
      [Credit only physical sources (section @sec:rbg2p): the duty of the
      administrator],
    [6.3 items 2, 3], [Approved and validated #ac("DRBG"), validated
      construction],
      [An #ac("SP") 800-90A #ac("DRBG") as for RBG2 (section @sec:sp80090c);
      the validation is not shown by this document],
    [6.3 item 4],
      [#ac("DRBG", cap: true) at its highest security strength before first
      use],
      [256 bits, instantiated with $3s \/ 2 = 384$ bits of entropy before
      its first output],
    [6.3 item 5], [#ac("CTR") #ac("DRBG") without derivation function],
      [Not applicable, as for RBG2],
    [6.3 item 6], [$3s \/ 2$ bits to instantiate, $s$ bits to reseed],
      [384 bits; a reseed requests 320 bits, and no chunk follows a reseed
      that injected fewer than 256 bits],
    [6.3 item 7], [Entropy source output used once],
      [The #ac("ESDM") wipes the seed buffer after each seeding],
    [6.3 item 8], [Requirements of RBG2(P) for direct access to the
      #ac("DRBG")],
      [Not applicable: no interface accesses this #ac("DRBG") instance
      without the reseed],
    [6.3 item 9], [Failures handled as in section 2.6 item 10 and section
      3.1],
      [As for RBG2 (section @sec:sp80090c, item 12): without entropy from a
      physical source, the path delivers nothing],
    [6.5.2 item 1], [$s + 64$ bits of fresh entropy for $s$ bits of
      output], [The bound of a chunk (section @sec:components)],
    [6.5.2 item 2], [A request completes before the next starts],
      [One request at a time; a concurrent one receives `-EAGAIN`],
    [6.5.2 item 3], [Reseed before direct access to the #ac("DRBG")],
      [Not applicable: the #ac("DRBG") instance serves only this path],
    [6.5.2 item 4], [Reseeding as section 6.4.1.4 specifies: on request or
      on criteria of the implementation],
      [Before every chunk: the criterion of the implementation],
  ),
  caption: [RBG3(RS) requirements and the prediction resistance path],
) <tab:rbg3rs>

=== DRBG Trees: RBGC <sec:rbgc>

#ac("SP", cap: true) 800-90C section 7 specifies trees of #ac("DRBG", pl: true)
on one computing platform, the RBGC construction; the functionality class
DRT.1 of #ac("AIS") 20/31 covers such trees as well (section @sec:drt1). The
#ac("ESDM") serves as the initial randomness source of the root RBGC
construction, for which #ac("SP") 800-90C section 7.1.2.1 accepts a validated
full-entropy source or a validated RBG2(P), RBG2(NP), RBG3(#ac("XOR")) or
RBG3(RS) construction (figure @fig:90c-constructions). A tree may consist of
the root alone (#ac("FIPS") 140-3 #ac("IG") D.T resolution RBG.1
@fips1403ig). Roots are, for example:

- the #ac("DRNG") of a caller seeded with `esdm_rpcc_get_random_bytes_pr` or
  with `getrandom(2)` and `GRND_RANDOM`;

- OpenSSL's primary #ac("DRBG") behind `libesdm-seed-src-provider.so` (section
  @sec:integration-openssl), whose public and private #ac("DRBG", pl: true) are
  non-root RBGC constructions.

#par(first-line-indent: 0pt)[The root and the #ac("ESDM") meet the requirements
of #ac("SP") 800-90C section 7.3 as follows:]

- Seed the root from the prediction resistance path. It reseeds before every
  chunk, as section 7.3.2 requirement 3 recommends for an RBG2 construction
  serving as initial randomness source, and one #ac("DRBG") instance serves
  it. The full path is served by any free #ac("DRNG") instance (section
  @sec:numa), which reseeds on its own schedule; OpenSSL's primary
  #ac("DRBG") reads it unless OpenSSL requests prediction resistance.

- Instantiate the root with $3s \/ 2 = 384$ bits and reseed it with
  $s = 256$ bits (section 7.3.2 requirement 1), at a security strength of
  at most 256 bits, that of the #ac("ESDM") (requirement 6). A chunk of the
  prediction resistance path holds at most 256 bits (section
  @sec:components): the caller repeats the request until it has obtained the
  required bits.

- Keep the tree on one computing platform (section 7.3.1 requirements 8
  to 11): the root reads the #ac("ESDM") over its local sockets and devices,
  never over a network, and neither its seed nor its state leaves the platform.
  Section @sec:host-guest discusses a guest.

- Avoid seed loops (section 7.3.1 requirement 16): the output of a #ac("DRBG") of
  the tree never returns to the #ac("ESDM") as credited entropy, e.g. with
  `RNDADDENTROPY` or `esdm_rpcc_rnd_add_entropy`.

- Keep the seed material secret during its transfer (section 7.3.1
  requirement 6) and use it for nothing but the seeding of the root
  (requirement 15). The #ac("ESDM") delivers it over a local socket or device
  to the calling process alone and wipes its own copy (section @sec:secrets);
  its further use is the duty of the caller.

- Have the initial randomness source validated (section 7.3.2 requirement
  4). This document does not show a validation of the #ac("ESDM") (section
  @sec:sp80090c, item 2).

#par(first-line-indent: 0pt)[The requirements of section 7.3.1 on the
#ac("DRBG") of the root itself – items 1 to 5, 7, 12 and 13 –, requirement 2
of section 7.3.2 on a #ac("CTR") #ac("DRBG") without a derivation function
and those of section 7.3.3 on the other #ac("DRBG", pl: true) of the tree
concern the software of the caller. Requirement 14 of section 7.3.1, a
randomness source of at least the security strength of the root, is the
bound of 256 bits stated above. Requirement 5 of section 7.3.2 does not
apply: the prediction resistance path is an RBG2 or an RBG3(RS)
construction (table @tab:90c-constructions), not a full-entropy source. For
a module validation, #ac("FIPS") 140-3 #ac("IG") D.U
resolution RBGC.1 equates the computing platform with the tested operational
environment's physical perimeter (TOEPP) of a software module, which has to
encompass the entire RBGC construction.]

#par(first-line-indent: 0pt)[Table @tab:path-classes (condition (f)) states
when the output of the prediction resistance path may seed another #ac("DRBG")
in #ac("FIPS") mode.]

=== RBG2(P) Construction Method <sec:rbg2p>

The #ac("ESDM") can be configured as an RBG2(P) of #ac("SP") 800-90C. This
requires that only physical entropy sources are credited with entropy. In
addition to the general configuration of the next section, the administrator
must apply these settings:

- Credit the non-physical entropy sources with no entropy by compiling the
  #ac("ESDM") with the meson options below. With the value 0, an entropy
  source still collects data, but the #ac("ESDM") credits it with no entropy.
  To disable an entropy source completely, unset its compile-time option.

  - Interrupt entropy source: `es_irq_entropy_rate=0`; disabled without
    `es_irq`.

  - Scheduler entropy source: `es_sched_entropy_rate=0`, the default;
    disabled without `es_sched`.

  - #acs("eBPF")-based interrupt and scheduler entropy sources:
    `es_irq_ebpf_entropy_rate=0` and `es_sched_ebpf_entropy_rate=0`, the
    defaults; disabled without `es_irq_ebpf` and `es_sched_ebpf`, the
    defaults.

  - Jitter #acs("RNG") entropy source: `es_jent_entropy_rate=0`; disabled
    without `es_jent`.

  - Kernel #ac("RNG") entropy source: `es_kernel_entropy_rate=0`; disabled
    without `es_kernel`.

  - Kernel Jitter #acs("RNG") entropy source:
    `es_jent_kernel_entropy_rate=0`; disabled without `es_jent_kernel`, the
    default.

- Adjust the entropy rate of the #ac("CPU") entropy source as needed:
  `es_cpu_entropy_rate=256` when the #ac("CPU") entropy source is assumed to
  provide full entropy, in general any value between 0 and 256 if the default
  value is not appropriate. It is disabled without `es_cpu`.

- Adjust the entropy rate of the #ac("HWRAND") entropy source as needed:
  `es_hwrand_entropy_rate=256` when the configured #ac("HWRAND") entropy
  source is assumed to provide full entropy, in general any value between 0
  and 256 if the default value is not appropriate. Ensure that the intended
  #ac("HWRAND") entropy source is set in
  `/sys/devices/virtual/misc/hw_random/rng_current`. It is disabled without
  `es_hwrand`.

- Adjust the entropy rate of the #ac("TPM") 2.0 entropy source as needed:
  `es_tpm2_entropy_rate=256` when the #ac("TPM") 2.0 is assumed to provide
  full entropy, in general any value between 0 and 256 if the default value
  of 0 is not appropriate. It is disabled without `es_tpm2`.

- Adjust the entropy rate of the external entropy source as needed: the
  #ac("ESDM") credits each block with the entropy its provider claims, capped at
  a rate per 256 bits of data. The meson option `es_ext_entropy_rate` or the
  `esdm-server` option `--es_ext_entropy_rate` sets this cap. With the default
  of -1, the rate the provider declares is the cap, or 0 if it declares none.
  Only a provider serving a physical entropy source may be credited with
  entropy.

- If other hardware entropy sources are considered to deliver entropy, they
  may inject data into the #ac("ESDM") via the #ac("IOCTL") `RNDADDENTROPY`, the
  #ac("RPC") #ac("API") call `esdm_rpcc_rnd_add_entropy` or as an external
  entropy source. Only data of physical entropy sources may be credited with
  entropy. Any other data fed into the #ac("ESDM") via those interfaces must not
  be credited with entropy.

#paragraph[Sufficient entropy][The #ac("CPU") entropy source and
all other physical entropy sources together must provide sufficient entropy,
i.e. the security strength of the #ac("ESDM"): 256 bits, that of its
#ac("DRNG", pl: true). The XDRBG-256 based on SHAKE256 that conditions the
entropy does not lower it, as its narrowest internal width is 512 bits
(section @sec:90b-3151). As the #ac("SP") 800-90C
configuration oversamples the initial seed of a #ac("DRNG"), they must provide
384 bits for it (section @sec:90c-config).]

The hardware entropy sources credited with entropy must comply with
#ac("SP") 800-90B.

With the RBG2(P) configuration, the #ac("ESDM") meets requirement 9 of #ac("SP")
800-90C section 5.3: it counts only the physical entropy sources toward the
requested amount of entropy (Method 1 of #ac("SP") 800-90C section 2.3). In this
configuration, the #ac("DRNG") instance of the prediction resistance path
meets the requirements of the RBG3(RS) construction to the extent and with
the reservations section @sec:90c-constructions states.

#par(first-line-indent: 0pt)[To verify the RBG2(P) configuration, check in
addition to the verification of section @sec:90c-config that the status
reports an entropy rate other than 0 for physical entropy sources only: no
status flag distinguishes RBG2(P) from RBG2(NP) (table @tab:status-flags).]

=== SP 800-90C Compliant Configuration <sec:90c-config>

#ac("SP", cap: true) 800-90C compliance requires all settings of this section.

These compile-time settings must be observed:

- The meson configuration option `sp80090c` is set. With this option:

  - The conditioning of the auxiliary pool and of the #acs("eBPF")-based
    entropy sources requires 64 additional bits of entropy: the pool of an
    #acs("eBPF")-based entropy source for every output block when obtaining
    data for the temporary seed buffer, the auxiliary pool once for every
    block of 512 bits, at its input hash. The kernel module
    `esdm_es` requires 65 bits for the interrupt and scheduler entropy
    sources in a kernel booted with `fips=1`, one more for the update of its
    #ac("DRBG") (`kernel/esdm_es/esdm_definitions.h`).

    The requirement is
    #ac("FIPS") 140-3 #ac("IG") D.K resolution 19 @fips1403ig: a conditioning
    component delivers full entropy when it is vetted, receives at least
    $n_"out" + 64$ bits of entropy and outputs no more bits than its
    security strength. #ac("SP", cap: true) 800-90C section 2.6 item 11 and
    section 3.2.2.2 state the same 64 bits for a #ac("DRBG") and for an
    external conditioning function. The oversampling establishes the
    second of the three conditions. The first holds for the XDRBG-256 on the
    ground that section @sec:90b-3151 states. The third holds for the kernel
    module (section @sec:igdj-c3). It holds for the pools of the #ac("eBPF")
    entropy sources as well. They serve a request of 320 or 384 bits, which
    the oversampling issues, in two blocks, so that no generate operation
    emits more than the security strength of 256 bits of the XDRBG-256. Each
    block is credited with 64 bits less than collected for it (section
    @sec:ebpf-igdj).

    The auxiliary pool differs: it spends the 64 bits once
    per block of 512 bits at its input hash, a vetted function, and not a
    second time at its XDRBG-256. The XDRBG-256 generates chunks of at most
    256 bits, each after a reseed with as many bits of a block and credited
    with their entropy. That such a chunk has full entropy is the assumption
    AS-AUX-FE of the authors. Section @sec:aux-pool states its ground. Table
    @tab:aux-standards states which text of #ac("SP") 800-90C and of
    #ac("IG") D.K resolutions 5 and 19 the auxiliary pool meets literally
    and which by the assumption. This chapter claims full entropy of a
    conditioning component only where all three conditions hold, and for
    the output of the auxiliary pool under AS-AUX-FE.

  - The #ac("ESDM") attempts to seed the #ac("DRNG") initially with at least 384
    bits of entropy, the $3s \/ 2$ bits that requirement 8 of #ac("SP")
    800-90C section 5.3 requires for the initial seeding. The #ac("ESDM")
    applies no stepwise seeding during initialization: it obtains at least
    384 bits of entropy collectively from all entropy sources before it
    considers the #ac("DRNG") fully seeded. The #ac("ESDM") is operational
    and serves the interfaces of table @tab:path-classes only from then on.

  - The #ac("ESDM") applies the request size based reseeding limits of
    section @sec:sp80090c.

- The meson configuration option `ais2031_drg3` must not be set. It applies
  the oversampling of the entropy sources without the request size based
  reseeding limits and without claiming #ac("SP") 800-90C compliance.

- Enable `es_irq` or `es_sched` to use the interrupt or the scheduler
  entropy source compliant with #ac("SP") 800-90B (section @sec:90b-config),
  if that entropy source is considered compliant with #ac("SP") 800-90B by
  accepting the assessment in chapter @sec:kernel-es-assessment and by
  applying the testing of the entropy source of section @sec:90b-reuse on the
  target system. This also requires compiling the #ac("ESDM") Linux kernel
  module documented in `kernel/esdm_es/README.md`, for the scheduler entropy
  source with `BUILD_ES_SCHED=1`. Only one of the two entropy sources may be
  credited.

- The #ac("ESDM") must be compiled with the meson options
  `es_irq_ebpf_entropy_rate=0` and `es_sched_ebpf_entropy_rate=0`, the
  defaults, unless the #acs("eBPF")-based entropy source in question is
  considered compliant with #ac("SP") 800-90B by an assessment of the entropy
  source on the target system (chapter @sec:ebpf-assessment).

- Every other entropy source – the #ac("CPU") entropy source (e.g. RDSEED on
  Intel), the #ac("HWRAND"), the #ac("TPM") 2.0, the kernel Jitter
  #acs("RNG"), the external and the Jitter #acs("RNG") entropy source – must
  be credited with zero bits of entropy or be left out of the build, unless
  it is validated for conformance to #ac("SP") 800-90B, as #ac("SP") 800-90C
  section 2.6 item 2 requires of an entropy source that provides seed
  material#footnote[Whether the Jitter #acs("RNG") library or the Jitter
  #acs("RNG") of the kernel in the version in use holds such a validation is
  to be established for that version; this document makes no statement on
  it.]. The meson configuration options are
  `es_cpu_entropy_rate=0`, `es_hwrand_entropy_rate=0`,
  `es_tpm2_entropy_rate=0`, `es_jent_kernel_entropy_rate=0`,
  `es_ext_entropy_rate=0` and `es_jent_entropy_rate=0`; the list of section
  @sec:sp80090c gives the option that removes each entropy source and the
  setting at runtime, table @tab:physical-es the defaults.

Two requirements apply to the runtime configuration. A user space rngd may
supply the #ac("ESDM") with entropy via the #ac("IOCTL") `RNDADDENTROPY` or the
#ac("RPC") #ac("API") call `esdm_rpcc_rnd_add_entropy`. The caller may claim
entropy for the data, and thus increase the entropy estimate of the
#ac("ESDM"), only if the entropy source complies with #ac("SP") 800-90B with
its own entropy assessment, and only one such source may do so (section
@sec:sp80090c).

Where the interrupt or the scheduler entropy source of the kernel module
`esdm_es` is credited, the runtime settings of section @sec:90b-config apply
in addition: the kernel is booted with `fips=1`. After a permanent health
test failure, the entropy source delivers no entropy until the kernel module
is loaded again, as #ac("SP") 800-90B section 4.3 requirement 2 demands
(section @sec:90b-43-2); the module parameter
`esdm_panic_on_permanent_health_failure=1` additionally panics the kernel.

#par(first-line-indent: 0pt)[To verify the #ac("SP") 800-90C compliance, check
that the status lists "SP800-90C" (section @sec:examples). Table @tab:path-classes
gives the interfaces providing #ac("SP") 800-90C compliant random numbers; those
of the prediction resistance path may seed another #ac("DRBG") (section
@sec:components).]

=== FIPS 140 Compliant Configuration <sec:fips140-config>

The configuration for #ac("FIPS") 140-3 with its implementation guidance
@fips1403ig requires all settings of this section. It makes the #ac("ESDM")
usable as the #ac("RBG") of a cryptographic module; this document does not
claim that the #ac("ESDM") is a validated module. Two resolutions of the
implementation guidance determine how a module uses it. #ac("IG", cap: true)
D.U resolution RBG2/3.1 requires the cryptographic boundary of a module to
contain the entire RBG2 or RBG3 construction – the #ac("DRBG"), the entropy
sources and the health tests: such a module includes the #ac("ESDM") and its
credited entropy sources. Alternatively, a module contains the root RBGC
construction and refers to the #ac("ESDM") as its randomness source outside
of its boundary
(#ac("IG") D.U resolutions RBG2/3.1 and RBGC.2, section @sec:rbgc).
#ac("IG", cap: true) D.U resolution GenRBG.5 requires a module to enter its
error state when the #ac("RBG") terminates after entropy source failures or
when another health test of the #ac("RBG") fails; section @sec:sp80090c,
item 12, states to what extent the #ac("ESDM") reports these conditions.

One compile-time setting must be observed: the meson configuration option
`fips140` is set and `ais2031_drg3` is not, as the latter removes the
reseeding limits. `fips140` enables the option
`sp80090c` together with its request size based reseeding limits: the
#ac("ESDM") server applies the oversampling for the conditioning and the
initial seeding of the #ac("DRNG") in every mode.

One requirement applies to the runtime configuration. The #ac("ESDM") must
be operated in #ac("FIPS") mode: set the kernel command line option
`fips=1` or, for the #ac("ESDM") server alone, the environment variable
`ESDM_SERVER_FORCE_FIPS` when starting it. The kernel module `esdm_es`
follows the kernel alone: with the variable and without `fips=1`, its
entropy sources operate without their oversampling. In #ac("FIPS") mode, and
only then:

- The #ac("ESDM") performs an #acs("HMAC")-SHA256 known-answer test before it
  starts, in addition to the self tests of section @sec:self-tests, which run
  in every mode.

- A constructor of the #ac("ESDM") library verifies the integrity of the
  executable of every process that loads the library, `esdm-server` among
  them, and of the library itself with #ac("HMAC") reference values
  (`fips_post` in `esdm/fips.c`). A missing reference value is a failed
  integrity test, and the process exits: the server does not start.
  The #ac("ESDM") does not attest the Jitter #acs("RNG") and the crypto library
  of the backend. Write the reference values when installing the files as
  built, next to each file, under the name the loader resolves – the SONAME
  `libesdm.so.1`, not the versioned file behind it:

  ```sh
  esdm-tool --fips-targetfile /usr/bin/esdm-server \
            --fips-checkfile /usr/bin/.esdm-server.hmac
  esdm-tool --fips-targetfile /usr/lib64/libesdm.so.1 \
            --fips-checkfile /usr/lib64/.libesdm.so.1.hmac
  ```

  `esdm-tool` never overwrites a reference value: remove the old one when
  updating a file. For a library in a read-only location, the party
  installing that location provides the reference value.

- The kernel module `esdm_es` applies the oversampling for the
  conditioning of the scheduler and interrupt entropy sources and performs
  their #ac("SP") 800-90B health tests. A configuration that credits one of
  them loads the module with the module parameter
  `esdm_panic_on_permanent_health_failure=1`: the description of the
  parameter in `kernel/esdm_es/esdm_es_mgr.c` states the panic to be
  required where the #ac("ESDM") is part of a #ac("FIPS") 140-3 module.
  Without the parameter, a permanent failure stops the output of the entropy
  source and not the system (section @sec:90b-43-2).

#par(first-line-indent: 0pt)[To verify the #ac("FIPS") 140 configuration,
check that the status lists "FIPS 140" and "SP800-90C" (section
@sec:example-fips). The flag reports the build and the #ac("FIPS") mode, not
the entropy rates configured (table @tab:status-flags).]

== AIS 20/31 <sec:ais2031>

The German #ac("BSI") defines functionality classes of #ac("RNG", pl: true) in
#ac("AIS") 20/31 version 3.0 from 2024 @ais2031. The #ac("ESDM") provides
configurations for the classes NTG.1, DRG.3 and DRG.4. Appendix
@sec:ais2031-requirements maps every requirement of NTG.1, DRG.3, DRG.4 and
DRT.1 to the part of the #ac("ESDM") that meets it.

All #ac("DRNG", pl: true) of the #ac("ESDM") are characterized as
algorithmically compliant with DRG.3, since they all provide enhanced
backward secrecy (DRG.3.7) and use cryptographic primitives for the state
transition, a one-way function, and for the output generation (DRG.3.9): the
#ac("SP") 800-90A @sp80090a Hash #ac("DRBG") with a SHA-512 core of the
builtin crypto backend, the ChaCha20
#ac("DRNG") documented in section @sec:chacha20, the #ac("SP") 800-90A
#ac("DRBG", pl: true) of the OpenSSL, Botan and GnuTLS backends, the
#ac("XDRBG") with SHAKE256 of leancrypto and the ChaCha20 #ac("DRNG") of Botan
from Botan 3.14.0 on, which operates it with fast key erasure
(`esdm/esdm_botan.cpp`). The evidence differs by #ac("DRNG"). For the
Hash_DRBG and the HMAC_DRBG with the hash functions #ac("AIS") 20/31 permits,
SHA-512 among them, an applicant refers to the conformity proofs of
#ac("AIS") 20/31 sections 5.3.1 and 5.3.2 and needs no further proof of the
algorithmic requirements (par. 1005 and 1006). For the CTR_DRBG with AES-256
the applicant has to provide the proof (par. 1007), and #ac("AIS") 20/31
contains none for the #ac("XDRBG") and the ChaCha20 #ac("DRNG") either: this
document gives the design of these #ac("DRNG", pl: true) (section
@sec:crypto), not a conformity proof. Whether a function is considered
cryptographic is decided by the certification body (par. 215).

DRG.3.10 requires statistically inconspicuous internal random numbers. This
document assumes the property for the output functions named above, as they
are cryptographic; it names no evidence beyond the tests of the
implementations. The #ac("SP") 800-90A #ac("DRBG", pl: true)
pass the #ac("NIST") #ac("CAVP") test suite. The ChaCha20 #ac("DRNG") can be
tested with the
#link("https://www.chronox.de/chacha20_drng.html")[ChaCha20 #ac("DRNG") stand-alone
implementation] derived from the #ac("ESDM") implementation: both operate
identically, as the power-on self test of the stand-alone implementation is
identical to the self test of the #ac("ESDM") in
`esdm/esdm_builtin_chacha20.c`.

=== NTG.1 (AIS 20/31 3.0 2024) Compliant Configuration <sec:ntg1-2022>

NTG.1 compliant operation requires the configuration of this section. It
may be combined with the #ac("SP") 800-90B and #ac("SP") 800-90C configurations.
With `es_jent_ntg1`, however, the Jitter #acs("RNG") alone brings a
#ac("DRNG") to the fully seeded level once it has delivered 240 bits of
entropy, without the #ac("ESDM") checking the 384 bits the #ac("SP") 800-90C
configuration requires for the initial seed (`esdm_fully_seeded`). In
combination with the #ac("SP") 800-90C configuration, the entropy rate of the
Jitter #acs("RNG") must therefore allow it to deliver the full seed, which
its default rate does.

For #ac("AIS") 20/31 version 3.0 (2024), these compile-time settings must be
observed:

- The meson configuration option `es_jent_ntg1` must be enabled. It operates
  the Jitter #acs("RNG") in its own NTG.1 mode, which requires the Jitter
  #acs("RNG") library version 3.7.0 or later with support for secure memory.
  Such a Jitter #acs("RNG") is NTG.1 conformant on its own: it applies the
  start-up rule of two noise sources with 240 bits of entropy each internally.
  It is the only way to NTG.1 with the #ac("ESDM"). A DRG.3 can only be seeded from an NTG.1: no
  entropy source that is not an NTG.1, alone or combined with others,
  substitutes for one.

- The Jitter #acs("RNG") must deliver 240 bits of entropy for the initial
  seeding of a #ac("DRNG") (NTG.1.4); afterwards, any entropy source suffices
  (#ac("AIS") 20/31 par. 463). Its entropy adds up over the collections
  of that seeding, and one collection suffices: the
  build requires the meson configuration option `es_jent_entropy_rate` at
  its default of 256 with `es_jent_ntg1` (section @sec:seed-levels). Section
  @sec:jent-entropy gives the Jitter #acs("RNG") entropy rate.

- For an NTG.1 claim that rests on the Jitter #acs("RNG") alone, the entropy
  rate of every other entropy source must be 0 (section @sec:example-ntg1):
  the #ac("ESDM") applies the rule above to the initial seeding only and
  counts every credited entropy source afterwards (section @sec:ntg1-pr).

#par(first-line-indent: 0pt)[To verify the NTG.1 compliance, check that the
status lists "NTG.1(2024)" (section @sec:examples). Only the interfaces of the
prediction resistance path deliver NTG.1 output (table @tab:path-classes):
NTG.1.5 requires an estimated min-entropy per internal random number bit of
at least a value assigned from 0.98 to $1 - 2^(-32)$ @ais2031, and NTG.1.2
forbids generating more bits than the entropy counter indicates: only output
backed by an equal amount of fresh entropy meets both. The other paths
deliver #ac("DRNG") output seeded by the NTG.1 entropy sources.]

=== NTG.1 of the Prediction Resistance Path <sec:ntg1-pr>

With `es_jent_ntg1`, the Jitter #acs("RNG") is an NTG.1 #ac("RNG") by itself. The
prediction resistance path of the #ac("ESDM") adds a second conditioning stage
behind it and preserves every NTG.1 property (figure @fig:ntg1-pr):

+ The NTG.1 mode of the Jitter #acs("RNG") implies its #ac("FIPS") mode. Its two
  noise sources, the timing of memory accesses and of the SHA-3 hash loop, each
  deliver their start-up block alone before they operate together
  (NTG.1.4). Its health tests check every time delta with the cut-offs of
  NTG.1 (NTG.1.1). SHAKE256 absorbs $(256 + 65) dot "OSR"$ time deltas into
  the state of an XDRBG-256 for each 256-bit output block: 65 bits more
  entropy than output, the internal conditioning of #ac("SP") 800-90B and a
  post-processing with memory in #ac("AIS") 20/31 terms (NTG.1.2, NTG.1.3,
  NTG.1.5).

+ The #ac("ESDM") credits the Jitter #acs("RNG") at `es_jent_entropy_rate`, 256
  bits per 256 bits by default. Before every chunk of the prediction resistance
  path, it reseeds the #ac("DRNG") with fresh entropy and generates no more
  bits than the reseed provided (section @sec:components gives the bound;
  NTG.1.2, NTG.1.5). The #ac("DRNG") is a DRG.3 #ac("DRNG") (NTG.1.3).

#figure(
  image("../figures/ntg1-jitter-pr.svg", width: 55%),
  placement: auto,
  caption: [NTG.1 of the prediction resistance path with the Jitter
    #acs("RNG") in its NTG.1 mode, with the #ac("SP") 800-90C oversampling],
) <fig:ntg1-pr>

This second stage is a conditioning outside of the entropy source: it
compresses the entropy of the Jitter #acs("RNG") into output of no greater
length, and it adds a second post-processing stage with memory. It is not
the external conditioning function of #ac("SP") 800-90C section 3.2, which
is a vetted function ahead of the #ac("DRBG")\; in the terms of #ac("SP")
800-90C the stage is the #ac("DRBG") of the construction, reseeded from the
entropy source.
#ac("AIS", cap: true) 20/31 stipulates that an NTG.1 #ac("RNG") with several
entropy pools keeps their entropy counters consistent (par. 459 on NTG.1.2):
the Jitter #acs("RNG") outputs no more bits than its entropy, and the
#ac("ESDM") no more than it was credited. No NTG.1 requirement rests on the
#ac("ESDM") alone, and the #ac("ESDM") preserves each of them. The output of the
prediction resistance path is therefore NTG.1 output; the full and plain paths
generate more output than entropy and deliver DRG.3 output seeded by the NTG.1
#ac("RNG") (section @sec:drg3-drg4).

#paragraph[Other credited sources][The #ac("ESDM") counts the entropy of every
credited source. For an NTG.1 claim that rests on the Jitter #acs("RNG") alone,
credit no other source; otherwise each of them needs its own justification
and health tests (NTG.1.1, section @sec:ntg1-2022).]

#paragraph[SP 800-90C][The same chain is an RBG2(NP) construction with
prediction resistance, as the Jitter #acs("RNG") is a non-physical entropy source
(section @sec:90c-constructions): #ac("SP") 800-90C provides full entropy only
with RBG3 constructions, which count physical sources alone, while NTG.1 is
the class of non-physical true #ac("RNG", pl: true).]

=== Reaching NTG.1 with the Jitter RNG <sec:ntg1-jent-steps>

An NTG.1 claim with the Jitter #acs("RNG") rests on three parts: a
configuration, measurements on the platform and conditions of operation.
The statements about the library refer to its version 3.7.1, the one the
#ac("ESDM") is tested with, and to its documentation @jent.

#paragraph[Configuration][The build of the #ac("ESDM") sets:]

- `es_jent=enabled` and `es_jent_ntg1=enabled`, with a Jitter #acs("RNG")
  library of version 3.7.0 or later that reports secure memory
  (`jent_secure_memory_supported`). The #ac("ESDM") then allocates every
  collector with `JENT_NTG1` and `JENT_FORCE_FIPS` (`esdm_jent_flags` in
  `esdm/esdm_es_jent.c`). Without secure memory the mode is not entered,
  and the status does not list "NTG.1(2024)".
- `es_jent_entropy_rate` at its default of 256, which the build requires
  with `es_jent_ntg1`: one collection delivers the 240 bits of entropy of the
  start-up rule (section @sec:ntg1-2022).
- `es_jent_osr`: the #ac("OSR") that the measurements below justify; 3 by
  default, and at most 20, the largest value the library accepts.
- `es_jent_max_mem` and `es_jent_hash_loop_count`: the memory size and the
  hash loop count that the measurements justify; by default the library
  derives the memory size from the cache sizes. The memory must be at least
  four times the size of the L1 cache.

#par(first-line-indent: 0pt)[The library itself requires for NTG.1 that
`JENT_NTG1` is set and that neither `JENT_FORCE_INTERNAL_TIMER` nor
`JENT_DISABLE_MEMORY_ACCESS` is; the #ac("ESDM") passes neither of the two,
and the library refuses its internal timer – a counting thread in place of a
high-resolution clock – for a collector with `JENT_NTG1`.]

#paragraph[What the mode changes][Without `JENT_NTG1`, a time delta covers
the memory access loop and the hash loop together. With it, the first block
of a collector stems from the memory access loop alone and the second from
the hash loop alone, each judged by health tests initialized anew
(`jent_random_data` of the library); later blocks use both loops. These are
the two noise sources of NTG.1.4 with 240 bits of entropy each. The health
tests take
the cutoffs of the NTG.1 mode: the library then expects 8/#ac("OSR") bits of
entropy per time delta from each loop on its own instead of 1/#ac("OSR")
from both together, and its #ac("RCT") with memory applies an eightfold
safety margin.]

#paragraph[Measurements][The entropy rate is a property of the platform
and not of the #ac("ESDM"): this document contains no measurement of the
Jitter #acs("RNG"), and its default rate adopts the assessment of the library
(section @sec:jent-entropy). For an NTG.1 claim, the library demands
evidence from the target platform, gathered with the tools in
`tests/raw-entropy` of its source:]

+ Record the raw time deltas for the #ac("SP") 800-90B runtime and restart
  tests (`recording_userspace`), three times: for the hash loop alone, for
  the memory access loop alone and for the common behavior.
+ Evaluate them with `processdata_ntg1.sh` (`validation-runtime`,
  `validation-restart`). Each of the three must show a min-entropy per time
  delta above 8/#ac("OSR"), in the runtime and in the restart tests; for the
  restart tests the result is the minimum of the row-wise and the
  column-wise estimate and that bound.
+ If a rate is too low, search for a memory size and a hash loop count that
  raise it (`invoke_testing_memloop.sh`, `invoke_testing_hashloop.sh` and
  the corresponding `processdata` tools), or raise the #ac("OSR"), and set
  the options of the #ac("ESDM") above accordingly. A platform that needs an
  #ac("OSR") above 20 cannot be used.
+ Repeat the measurements in the environment of operation, in particular
  in a #ac("VM") (section @sec:90b-reuse): a hypervisor may trap and emulate
  the time stamp, which lowers the entropy.

#paragraph[Verification and operation][On the running system, check that
the status of the #ac("ESDM") lists "NTG.1(2024)" (section @sec:examples)
and that the status of the library, which `esdm-tool --jent-status` prints,
shows the NTG.1 mode
enabled, the internal timer disabled and a memory size of at least four
times the L1 cache. The library must not be used after a permanent health
test failure: the #ac("ESDM") then credits the Jitter #acs("RNG") with
nothing (section @sec:jent-entropy), and no further #ac("DRNG") becomes fully
seeded. A #ac("DRNG") that is fully seeded keeps serving within its reseeding
limits, and the status
still lists "NTG.1(2024)": the flag reports the build and not the state of
the Jitter #acs("RNG"). Only the interfaces of the prediction resistance path
deliver NTG.1 output, and only when no other entropy source is credited
(section @sec:ntg1-2022). The conditions of
operation are those of section @sec:ntg1-jent-431.]

=== Attack Paths and Security Boundary of the Jitter RNG <sec:ntg1-jent-431>

#ac("AIS") 20/31 names risks particular to non-physical true #ac("RNG",
pl: true) and demands a security boundary for them (par. 431 and 432
@ais2031). This section states how the Jitter #acs("RNG") inside the
#ac("ESDM") answers both. The statements on the entropy are those of the
assessment of the library @jent and of the measurements of section
@sec:ntg1-jent-steps; the certification body decides whether they suffice.

#requirement(title: [AIS 20/31 par. 431, example 1])[A software
implementation is not secure against an adversary with full system access,
in particular with read access to the internal state. An adversary with a
lower access level can try to monitor the noise sources, e.g. by coarse time
measurements, or to generate predictable raw random numbers, e.g. by running
an unprivileged process on the same #ac("CPU") core.]

- Full system access is outside the attacker model: the kernel, the
  hypervisor, root and the user of the daemons are trusted (AS-PLATFORM and
  AS-USER of section @sec:attacker-model).
- Monitoring: the raw random numbers are time deltas that the library
  measures around its own code and inserts into its hash state at once. They
  exist only in the process `esdm-server`, in memory that `JENT_NTG1`
  requires to be secure memory – wiped on release and, where the platform
  offers it, locked and excluded from core dumps. The #ac("ESDM") has no
  interface that returns them. An unprivileged process therefore observes at
  most when and how long the server collects, e.g. through the duration of a
  request. Such a measurement covers hundreds of time deltas at once and
  resolves none of them; that the single delta keeps its entropy against
  this observer is a claim of the assessment of the library, at the worst
  case rate of 8/#ac("OSR") bits that the measurements must confirm.
- Influence from the same core: an unprivileged process (AT-LOCAL of table
  @tab:attackers) can load the core and its caches and thereby shift the
  execution times, but it cannot set a time stamp. The health tests judge
  every time delta: the stuck test rejects a delta whose first, second or
  third difference is zero, and the #ac("RCT"), the #ac("APT") and the
  #ac("RCT") with memory count such events against cutoffs derived from the
  claimed rate. A collection that fails them delivers no block, and a
  permanent failure ends the credit. Load that makes the timing more regular
  without tripping the tests is the case the measurements have to cover:
  record them also under the load expected in operation.

#requirement(title: [AIS 20/31 par. 431, example 2])[An adversary may
connect a malicious device that generates predictable events, e.g. keyboard
and mouse events or network traffic.]

The Jitter #acs("RNG") uses no events of devices: its only input is the time
stamp taken around its own memory accesses and hash computations. A device
that raises interrupts shifts execution times as the process of example 1
does and is answered in the same way. The entropy sources of the
#ac("ESDM") that do use events – interrupts, scheduler – are not part of the
NTG.1 claim.

#requirement(title: [AIS 20/31 par. 431, example 3])[A software
implementation may be operated in an environment for which it was not
intended: on a #ac("CPU") where instructions behave differently, in a
#ac("VM"), or where none or only a subset of the noise sources is present.]

- Another #ac("CPU"): the library tests the platform at every start of the
  #ac("ESDM") (`jent_entropy_init_ex`). It fails when the clock is missing,
  too coarse to separate two successive measurements or not monotonic, when
  the time deltas share a common divisor that leaves too little variation
  (#ac("GCD") analysis), when more than 90 % of the deltas are stuck or when
  a health test fails. The #ac("ESDM") then does not use the entropy source,
  and an NTG.1 build never reaches the fully seeded level. A start-up test shows that the mechanism works, not the
  rate: a new platform needs the measurements of section
  @sec:ntg1-jent-steps.
- #ac("VM"): the same tests run in the guest, and the measurements must be
  repeated there (sections @sec:90b-reuse and @sec:vm-entropy). A hypervisor
  that emulates the time stamp is the known cause of a lower rate.
- Subset of the noise sources: the NTG.1 mode demands both of its noise
  sources separately (section @sec:ntg1-jent-steps), the #ac("ESDM") never
  disables the memory access, and the library refuses the internal timer in
  this mode. A build option cannot silently remove one of them: without
  `es_jent_ntg1` or without secure memory, the status does not list
  "NTG.1(2024)".

#requirement(title: [AIS 20/31 par. 432])[The security boundary must be
specified precisely, in order to determine the attack vectors and to state
the necessary operational conditions, e.g. the privileges of the adversary.
Non-physical true #ac("RNG", pl: true) usually have more and stronger
operational requirements than physical ones, and the attacker should not
have root privileges.]

#paragraph[Boundary][The Jitter #acs("RNG") is a library linked into
`esdm-server`. Its state, its raw random numbers and its output exist in the
address space of that process only, the security domain D-SERVER (section
@sec:security-domains); the output leaves it only as part of a seed, through
the conditioning and the #ac("DRNG") of the #ac("ESDM") (figure
@fig:ntg1-pr). The noise itself originates outside the process, in the
#ac("CPU"), its caches and memory and its clock, and under a hypervisor in
the virtual counterparts: these belong to the trusted platform. The measures
that keep the boundary are those of chapter @sec:hardening: secrets in
memory (section @sec:secrets), the privilege drop and the namespaces
(section @sec:isolation) and the systemd sandbox (section
@sec:systemd-sandbox).]

#paragraph[Operational conditions][The claim holds under these conditions,
which the operator has to meet:]

- The attacker has neither root privileges nor the user of the daemons; the
  daemons run as a user that nothing else uses (option `--username`, section
  @sec:usage-hardening). The default user `nobody` does not meet this.
- The kernel, the hardware and the hypervisor are trusted and no physical
  attack takes place (AS-PLATFORM, AS-PHYSICAL).
- The platform and the environment are those of the measurements: the same
  #ac("CPU") model, the same clock source, the same hypervisor and its
  configuration of the time stamp, and the load covered by them.
- The configuration is the one of section @sec:ntg1-jent-steps, and the
  status is checked after the installation and after every update of the
  library or the platform.
- A permanent health test failure is treated as a failure of the platform:
  the cause is investigated before the system is used again.

=== DRG.3 / DRG.4 (AIS 20/31 3.0 2024) Compliant Configuration <sec:drg3-drg4>

#ac("AIS", cap: true) 20/31 version 3.0 from 2024 defines the classes DRG.3 and
DRG.4, which apply to the deterministic part of the #ac("ESDM"). The #ac("ESDM")
provides two mutually exclusive compile-time options for them, which can be
combined with the NTG.1 configuration of section @sec:ntg1-2022:

- `ais2031_drg3`: The #ac("ESDM") applies the oversampling of the entropy
  sources of the `sp80090c` option – 128 additional bits of entropy for the
  initial seed of a #ac("DRNG") and 64 additional bits of entropy from the
  conditioning components – without the request size based reseeding limits,
  which belong to DRG.4. Such a build does not claim #ac("SP") 800-90C
  compliance.

- `ais2031_drg4`: DRG.4 includes the requirements of DRG.3 (#ac("AIS") 20/31
  par. 224), so the #ac("ESDM") applies the oversampling of the entropy
  sources of `ais2031_drg3`. In addition, the #ac("ESDM") caps the request
  size based reseeding limits to the values DRG.4.10 requires: a #ac("DRNG")
  instance starts no request after it has generated $2^17$ bits without a
  successful reseed – it completes a request started before, as par. 239
  permits, in generate operations of $2^19$ bits at most, the bound of
  DRG.4.2 – and attempts a reseed after three quarters of that limit. The
  #ac("ESDM") retains smaller values configured with the meson configuration
  options `drng_reseed_threshold_bits` and `drng_max_reseed_bits`. As such a
  build applies everything the `sp80090c` option does, it also claims
  #ac("SP") 800-90C compliance.

#par(first-line-indent: 0pt)[The #ac("DRNG") provides enhanced backward
secrecy (section @sec:ais2031). The classes differ in what they
require of the seed material @ais2031:]

- DRG.3.1 admits seed material of a PTG.2 or PTG.3 #ac("RNG"), of an NTG.1
  #ac("RNG"), of a physical or non-physical true #ac("RNG") with an assigned
  min-entropy per bit, or of a DRG.4 #ac("DRNG")\; DRG.3.4 requires an initial
  effective internal state of at least 240 bits of min-entropy after the
  seeding and after every reseeding. Built with `es_jent_ntg1` in addition,
  the entropy sources of the #ac("ESDM") form an NTG.1 seed source, for which
  #ac("AIS") 20/31 par. 1006 names conditions that are simple to check.
  Without this option, the selection is the true #ac("RNG") with an
  assigned min-entropy per bit: the applicant then provides the evidence for
  the entropy of every credited entropy source. The initial seed carries 384
  bits of entropy – with `es_jent_ntg1` 240 bits from the Jitter #acs("RNG")
  in its
  NTG.1 mode (section @sec:ntg1-2022) – and a successful reseed at least 256
  bits (section @sec:sp80090c).

- DRG.4.1 admits a PTG.2 or PTG.3 #ac("RNG") or another physical true
  #ac("RNG") with an assigned entropy per bit, and neither a non-physical true
  #ac("RNG") nor a #ac("DRNG") (par. 228): an `ais2031_drg4` build claims
  DRG.4 only when no entropy but that of physical sources is credited (section
  @sec:physical-es). DRG.4.4 and DRG.4.10 require the 240 bits of
  min-entropy of these sources after every seeding and reseeding. NTG.1 has
  nothing to do with DRG.4: `es_jent_ntg1` may be combined with
  `ais2031_drg4`, if desired, for the reseeding limits, but a DRG.4 cannot be
  reached with an NTG.1 seed.

#par(first-line-indent: 0pt)[To verify the DRG.3 or DRG.4 compliance,
check that the status lists DRG.3 and for DRG.4 also DRG.4 (section
@sec:examples) – the flag DRG.4 indicates that the reseeding limits are
applied, not which sources are credited.]

=== DRG.4 / PTG.3 Compliant Configuration <sec:drg4-ptg3>

The #ac("ESDM") allows a configuration for the requirements of DRG.4 and,
on its prediction resistance path, of PTG.3 of #ac("AIS") 20/31 version 3.0
@ais2031. This configuration credits no entropy source except one that
provides the data of a PTG.2 entropy source. For example, an rngd can access
a smart card that provides a PTG.2 entropy source, or the external entropy
source providers `esdm-es-pkcs11` or `esdm-es-pcsc` can serve such a smart
card. All other entropy sources are then credited with no entropy by the
compile-time configuration below; they may remain enabled.

PTG.3 is the class of hybrid physical #ac("RNG", pl: true): intermediate
random numbers of a PTG.2 #ac("RNG") (PTG.3.3) enter a cryptographic
post-processing that is algorithmically compliant with DRG.3 (PTG.3.2) and
does not expand its input (PTG.3.4). Only the prediction resistance path
meets PTG.3.4, as no chunk holds more bits than entropy went into its
reseed; the full and plain paths generate more output than input and
deliver DRG.4 output. The start-up, online and total failure tests of
PTG.3.6 to PTG.3.8 are those of the PTG.2 entropy source; the #ac("ESDM")
has no access to its raw random numbers and adds none. A PTG.3 can therefore
only be claimed if the PTG.2 entropy source is part of the validation;
otherwise, a DRG.4 must be claimed instead.

For such a compliance claim, this compile-time configuration must be
applied:

- The #ac("ESDM") compile-time option `ais2031_drg4` must be enabled to apply
  the reseeding limits of DRG.4 (section @sec:drg3-drg4).

- The #ac("ESDM") must be compiled with these options, which credit the
  entropy source with no entropy:

  - interrupt and scheduler entropy sources and #acs("eBPF")-based interrupt
    and scheduler entropy sources: `es_irq_entropy_rate=0`,
    `es_sched_entropy_rate=0`, `es_irq_ebpf_entropy_rate=0` and
    `es_sched_ebpf_entropy_rate=0`;

  - Jitter #acs("RNG") and kernel Jitter #acs("RNG") entropy sources:
    `es_jent_entropy_rate=0` and `es_jent_kernel_entropy_rate=0`;

  - #ac("CPU") and kernel #ac("RNG") entropy sources:
    `es_cpu_entropy_rate=0` and `es_kernel_entropy_rate=0`;

  - #ac("HWRAND") and #ac("TPM") 2.0 entropy sources:
    `es_hwrand_entropy_rate=0` and `es_tpm2_entropy_rate=0`, the defaults.

One requirement applies to the runtime configuration. The PTG.2 entropy
source delivers its entropy to the #ac("ESDM") via the
`esdm_rpcc_rnd_add_entropy` #ac("RPC") #ac("API") call, the `/dev/random`
#ac("IOCTL") `RNDADDENTROPY` or as the external entropy source.

#par(first-line-indent: 0pt)[To verify the configuration, check that the
status lists DRG.3 and DRG.4 (section @sec:drg3-drg4) and reports an entropy
rate of 0 for the entropy sources that this section credits with no entropy.
The status has no flag for PTG.3.]

=== Physical and Non-Physical Entropy Sources <sec:physical-es>

DRG.4.1 requires a physical true #ac("RNG") for seeding and reseeding, such
as a PTG.2 or PTG.3 #ac("RNG")\; a non-physical true #ac("RNG") does not qualify
(#ac("AIS") 20/31 par. 228 @ais2031). DRG.3.1, NTG.1 and the RBG2(NP)
construction of #ac("SP") 800-90C accept either kind; the RBG2(P) and RBG3
constructions count physical entropy sources only (section
@sec:90c-constructions). The entropy sources of the #ac("ESDM") are of the
following kinds; the rate is the default of the meson option, in bits of
entropy per 256 bits of data:

#figure(
  table(columns: (1.5fr, 1.7fr, 1.1fr, 1fr),
    table.header([Entropy source], [Noise source], [Kind], [Rate]),
    [Interrupts, scheduler events (`esdm_es`)], [timing of events],
      [non-physical], [256, 0],
    [Interrupts, scheduler events (#ac("eBPF"))], [timing of events],
      [non-physical], [0],
    [Jitter #acs("RNG"), kernel Jitter #acs("RNG")],
      [execution timing of the #ac("CPU")], [non-physical], [256],
    [#ac("CPU", cap: true): RDSEED or RDRAND, DARN, PRNO-#acs("TRNG"),
      RNDRRS, Zkr], [on-chip noise source], [physical], [8],
    [#ac("HWRAND", cap: true) (`/dev/hwrng`)],
      [the hardware #ac("RNG") behind it],
      [physical on bare metal; virtio-rng: from the host], [0],
    [#ac("TPM", cap: true) 2.0], [the #ac("RNG") of the #ac("TPM")],
      [physical; a vTPM is not], [0],
    [Kernel #ac("RNG")], [its own sources and #ac("DRNG")], [non-physical],
      [128, 0 with oversampling],
    [External (`es_ext`): #acs("PKCS")\#11, #ac("PC/SC") tokens, own providers],
      [that of the provider], [that of the provider, e.g. a PTG.2 smart
      card], [as the provider states],
    [Auxiliary pool], [data written by user space], [that of the writer],
      [privileged writers only],
  ),
  caption: [Kinds of the entropy sources],
) <tab:physical-es>

With the default rates, the #ac("ESDM") credits mostly non-physical sources –
the #ac("CPU") is credited with 8 bits per 256 bits of data.
An `ais2031_drg4` build claims
DRG.4 only when the entropy of every seed and reseed is credited to physical
sources alone: set the rates of all non-physical sources to 0, as section
@sec:drg4-ptg3 lists, and credit a physical source at the rate its
assessment gives. The non-physical sources may remain enabled: they
contribute data without being relied upon.

=== DRNG Trees: DRT.1 <sec:drt1>

The functionality class DRT.1 defines requirements for trees of
#ac("DRNG", pl: true) that are seeded by other #ac("DRNG", pl: true)
@ais2031:

- every #ac("DRNG") of the tree is algorithmically compliant with DRG.3
  (DRT.1.4, DRT.1.5, DRT.1.10 to DRT.1.15; par. 264); for Hash_DRBG and
  HMAC_DRBG, the conformity proofs of #ac("AIS") 20/31 sections 5.3.1 and
  5.3.2 serve as evidence (par. 1005);

- the root #ac("DRNG") is seeded by a PTG.2, PTG.3 or NTG.1 #ac("RNG"), by
  another true #ac("RNG") with an assigned min-entropy per bit, or by a
  DRG.4 #ac("DRNG") provided with enhanced forward secrecy immediately
  before (DRT.1.3, DRT.1.6);

- apart from the root, a #ac("DRNG") is seeded with at least 256 bits by a
  #ac("DRNG") of the tree (DRT.1.7) and reseeded only by the #ac("DRNG") that
  seeded it or by a sibling of that #ac("DRNG") (DRT.1.9);

- the initial randomness source and all #ac("DRNG", pl: true) of the tree are
  implemented and operated inside the same security boundary (DRT.1.2).

#par(first-line-indent: 0pt)[The #ac("ESDM") serves as the initial randomness
source of such trees: built with `es_jent_ntg1`, its prediction resistance
path delivers NTG.1 output. A #ac("DRNG") seeded from it
is the root of its tree and may be reseeded from it again, for example:]

- a #ac("DRNG") of the caller seeded with `getrandom(2)` and `GRND_RANDOM` or
  with `esdm_rpcc_get_random_bytes_pr`;

- the #ac("DRNG", pl: true) of OpenSSL seeded through
  `libesdm-rng-provider-pr.so` or `libesdm-egd-provider-pr.so`;

- the #ac("DRNG", pl: true) of a guest (section @sec:host-guest).

#par(first-line-indent: 0pt)[DRT.1.6 requires at least 240 bits of
min-entropy in the effective internal state of the root after its seeding.
Seed a root with at least 256 bits – 32 bytes – of that output, which carry
at least $256 dot 0.98 > 250$ bits of min-entropy by NTG.1.5, as in this
sketch of a #ac("DRNG") of the caller; with the #ac("RPC") client, no request
falls back to the kernel #ac("RNG") while the #ac("ESDM") server cannot be
reached:]

```c
#include <esdm/esdm_rpc_client.h>

/* Seed the root DRNG of a DRT.1 tree from the prediction resistance path */
static int seed_root(struct my_drng *drng)
{
	uint8_t seed[32];	/* 256 bits of NTG.1 output for DRT.1.6 */
	ssize_t ret;

	if (esdm_rpcc_init_unpriv_service(NULL))
		return -EIO;
	ret = esdm_rpcc_get_random_bytes_pr(seed, sizeof(seed));
	esdm_rpcc_fini_unpriv_service();
	if (ret != sizeof(seed))
		return -EIO;

	return my_drng_seed(drng, seed, sizeof(seed));
}
```

#par(first-line-indent: 0pt)[`getrandom(seed, sizeof(seed), GRND_RANDOM)`
through `libesdm-getrandom.so` serves the same path, but falls back to the
kernel #ac("RNG") while the #ac("ESDM") server cannot be reached. Appendix
@sec:ais2031-requirements maps all requirements of DRT.1.
`esdm-kernel-seeder` uses this path in an `es_jent_ntg1` build as well. The
full and plain paths do not serve as the seed source of a DRT.1 tree: they
are served by any free #ac("DRNG") instance of the #ac("ESDM") (section
@sec:numa). A #ac("DRNG") seeded from them would have one instance as its
seed predecessor and be reseeded from others, which DRT.1.9 does not admit:
they are not siblings of the seed predecessor, as each instance is seeded by
the entropy sources, not by a common #ac("DRNG").]

== Host and Guest <sec:host-guest>

In a virtual machine, the entropy sources of the #ac("ESDM") observe virtualized
hardware:

- The interrupt and scheduler timing and the Jitter #acs("RNG") measure
  virtualized timers and events. Their assessments do not carry over to a guest:
  assess them there (section @sec:90b-reuse). Sections @sec:kvm-measurements and
  @sec:ebpf-kvm show such assessments in a #ac("KVM") guest. An idle guest
  receives almost no device interrupts, so the interrupt entropy sources
  collect almost nothing while it idles (table @tab:vm-guidance).

- The #ac("CPU") instructions run on the physical #ac("CPU") unless the
  hypervisor traps them. The #ac("ESDM") does not detect a hypervisor.

- A vTPM is software of the host, not a physical source.

- virtio-rng appears in the guest as `/dev/hwrng`, which the #ac("HWRAND")
  entropy source reads, without credit by default.

=== Entropy in Virtual Machines <sec:vm-entropy>

A study of the #ac("BSI") analyzes how a hypervisor affects noise sources and
measures the Linux kernel #ac("RNG") as a guest of #ac("KVM"), VirtualBox,
Hyper-V and ESXi @bsi-vm-rng. Its measurements concern the kernel #ac("RNG")
of 2016 and do not transfer to the #ac("ESDM")\; its classification of noise
sources does, and it explains what to check in a guest:

- A noise source implemented in hardware below the hypervisor is not
  affected, but the interface through which the guest reads it can be. This
  is the case of the #ac("CPU") instructions and of a #ac("TPM").

- A noise source implemented in software that needs support from the
  hardware is affected most. The entropy sources that time events belong to
  this kind: they need a high-resolution timestamp, and the hypervisor
  decides whether the guest reads it from the hardware or receives an emulated
  one. The study finds that the changed timing of a guest does not by itself
  lower the entropy of such a source, as long as the timestamp keeps its
  resolution.

- One or two of the three noise sources of the kernel #ac("RNG") were found
  not to operate in a guest, and the guest received a strong seed much later
  after boot than a system without hypervisor.

- State that a hypervisor duplicates – by a snapshot, a clone, a backup that
  is restored or a migration that leaves two copies – loses its entropy: one
  copy predicts the other.

#par(first-line-indent: 0pt)[Table @tab:vm-guidance derives from this what the
operator of a guest with the #ac("ESDM") checks and configures. The appendix
of the study holds a questionnaire for a hypervisor it does not cover.]

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (0.8fr, 1.5fr, 1.6fr),
    table.header([Subject], [What to check or configure], [Why]),
    [Timestamp of the guest], [The guest reads the cycle counter of the
      #ac("CPU") without a trap into the hypervisor, and the clock source of
      the guest kernel is that counter
      (`/sys/devices/system/clocksource/clocksource0/current_clocksource`,
      e.g. `tsc`). Section @sec:kvm-measurements shows how to verify that
      reading the counter does not exit to the hypervisor], [The interrupt,
      scheduler and #ac("eBPF") entropy sources and the Jitter #acs("RNG")
      draw their entropy from the low bits of this timestamp. With an
      emulated or coarse timestamp they deliver little or nothing: the kernel
      module does not load without a high-resolution timer and credits no
      entropy when the greatest common divisor of its timestamps shows a
      coarse one; the #ac("eBPF") entropy sources are disabled without a
      high-resolution clock],
    [Entropy rate of the timing sources], [Measure the entropy source in the
      guest, in the load profile with the fewest events, before crediting it
      (sections @sec:90b-reuse and @sec:ebpf-config). Do not reuse the rate of
      another machine or of the host], [The assessment of a timing source
      holds for the system it was measured on (section
      @sec:measurement-limits)],
    [Idle and headless guests], [Do not rely on the interrupt or scheduler
      entropy source alone. Keep an entropy source that delivers on request
      credited: the Jitter #acs("RNG") or entropy of the host over
      virtio-rng], [An idle guest has few events: the guest of section
      @sec:kvm-measurements received 1.6 device interrupts per second, and
      256 bits of entropy take 768 timestamps with the default oversampling
      rate],
    [Health tests], [Boot the guest with `fips=1` if it credits the interrupt
      or scheduler entropy source of the kernel module], [Without it, only
      the stuck test guards the timestamps, and a timer that the hypervisor
      degrades at runtime remains undetected (section @sec:health-tests)],
    [#ac("CPU") instruction], [Credit it only if the hypervisor passes the
      instruction through to the physical #ac("CPU"), and then at the rate
      its assessment supports], [The #ac("ESDM") cannot distinguish a trapped
      and emulated instruction from the real one],
    [Entropy from the host], [Feed virtio-rng from the #ac("ESDM") of the
      host and credit the #ac("HWRAND") entropy source in the guest (below).
      Credit it only when host and guest have the same operator], [The
      hypervisor is trusted in any case (section @sec:attacker-model), so the
      host is the only place that holds entropy for a guest immediately after
      its boot],
    [Services at boot], [Order the services that need keys after
      `esdm-wait-until-fully-seeded.service` (section @sec:usage-boot-gate)],
      [A guest reaches the fully seeded level later than a system with
      devices; a service that starts earlier and reads through an interface
      that falls back receives output of the kernel #ac("RNG")],
    [Snapshots, clones, templates], [Take the image of a guest that is shut
      down. Where a running guest is cloned or restored, load the kernel
      module `esdm_es`, which reports the changed #ac("VM") generation to the
      #ac("ESDM"), or force a reseed in the procedure that resumes the guest
      (section @sec:vm-clone)], [The image of a running guest contains the
      state of every #ac("DRNG") instance and pool. Without the notification,
      two guests deliver the same random numbers until their next reseed],
    [Backups and migration], [Protect the image of a running guest like the
      keys it will generate. After a migration, ensure that only one copy
      continues], [The image holds the state from which the output can be
      predicted. A migration moves the state; two running copies are a clone],
  )
}
, caption: [Entropy in a virtual machine: what to check and to configure])
<tab:vm-guidance>

=== Compliance Claims Across Host and Guest <sec:host-guest-claims>

#paragraph[DRT.1 across host and guest][The #ac("ESDM") claims DRT.1 for a tree
spanning a host and its guests when one operator runs them within one
security boundary. The host #ac("ESDM") is the initial randomness source: its
NTG.1 output seeds the #ac("DRNG", pl: true) of the guest #ac("ESDM") over
virtio-rng, which are the roots of the tree; the consumers in the guest are
their children, seeded as section @sec:drt1 describes (figure
@fig:drt1-host-guest).]

- Host: build with `es_jent_ntg1` and feed virtio-rng
  from `/dev/esdm_pr` of `esdm_cdev`, which always serves the prediction
  resistance path and never falls back to the kernel #ac("RNG"). QEMU and Cloud
  Hypervisor read it directly:

  ```sh
  qemu-system-x86_64 ... \
    -object rng-random,id=rng0,filename=/dev/esdm_pr \
    -device virtio-rng-pci,rng=rng0
  cloud-hypervisor ... --rng src=/dev/esdm_pr
  ```

  QEMU opens the file with `O_NONBLOCK`, reads it whenever its descriptor is
  reported readable, and aborts on any error but `EAGAIN`
  (`backends/rng-random.c` @qemu-rng-random): `/dev/esdm_pr` answers such
  a read with data or `EAGAIN` only, also while the #ac("ESDM") server cannot be
  reached. QEMU also operates without `esdm_cdev`: its backend `rng-egd`
  uses the #ac("EGD") protocol on the prediction resistance socket (section
  @sec:usage-egd-pr).

  ```sh
  qemu-system-x86_64 ... \
    -chardev socket,id=esdm,path=/run/esdm-egd-pr.socket \
    -object rng-egd,id=rng0,chardev=esdm \
    -device virtio-rng-pci,rng=rng0
  ```

  `/dev/esdm_random`, `/dev/random` and Cloud Hypervisor's default
  `/dev/urandom` @cloud-hypervisor-device-model serve the full or plain path,
  which does not seed a DRT.1 tree.

- Guest: credit the #ac("HWRAND") entropy source with the entropy the host
  delivers, `es_hwrand_entropy_rate=256`, and no other source, so that only
  data of the host brings a guest #ac("DRNG") to the fully seeded level. The
  sources of the guest may remain enabled without credit.

// After the list and not before it: a float that lands inside a list item
// broken over two pages makes Typst 0.15 fail to close the PDF tags.
#figure(
  image("../figures/drt1-host-guest.svg", width: 60%), placement: auto,
  caption: [A DRT.1 tree across host and guest],
) <fig:drt1-host-guest>

#par(first-line-indent: 0pt)[#ac("SP", cap: true) 800-90C is ambiguous here: its
appendix A.3.3 accepts seed material that a #ac("DRBG") in a virtual machine
obtains from the hypervisor or the host of the same physical system, while
the definition of a computing platform in its glossary excludes components
that communicate with the operating system through a peripheral bus or a
network, physical or virtual – and virtio-rng is a device on a virtual bus.
The #ac("ESDM") therefore claims no #ac("SP") 800-90C #ac("DRBG") tree across
host and guest, and no #ac("FIPS") 140-3 or #ac("SP") 800-90C claim of the
host extends to the guest.]

#paragraph[DRG.4 in a guest][DRG.4 needs a physical source in the guest: a
#ac("CPU") instruction the hypervisor passes through, assessed and credited as
section @sec:physical-es describes. virtio-rng and a vTPM do not qualify.]

== Worked Examples <sec:examples>

Each example gives the build, the runtime settings, the line of
`esdm-tool --status` that proves the configuration and the interfaces that
then deliver the class. Figure @fig:options summarizes them. The status
lists the standards in the order #ac("FIPS") 140, DRG.3, DRG.4, SP800-90C,
NTG.1(2011), NTG.1(2024). "NTG.1(2011)" appears in every build. A flag
reports the build and the mode, not the class (table @tab:status-flags): the
entropy rates in the same status are part of the proof.

The checks `config_*` of the flake build these configurations and run the
test suite in them (table @tab:config-checks). A check sets the options of
its example, the entropy rates included. The checks `config_sp80090c` and
`config_fips140` set `sp80090c` or `fips140` and in addition the entropy
rates of section @sec:90c-config. The check `config_drg3` has no example: it
sets `ais2031_drg3` alone. Every other option that selects a #ac("DRNG") or
credits an entropy source keeps its default. Section @sec:test-gaps states
the limits of the checks, among them that no check compares the status
line.

#figure(
  image("../figures/compliance-options.svg", width: 85%),
  caption: [Build options, the classes they give and the paths delivering
    them],
) <fig:options>

A script checks the classes in the #ac("JSON") form of the status:

```console
$ esdm-tool --status-json | jq -c .standards_compliance   # drg4 + ntg1
["DRG.3","DRG.4","SP800-90C","NTG.1(2011)","NTG.1(2024)"]
```

The flags follow the build options: this build with `ais2031_drg4` and
`es_jent_ntg1` applies the reseeding limits of DRG.4 and is no DRG.4, as
its seed is that of an NTG.1 (section @sec:drg3-drg4).

=== NTG.1 <sec:example-ntg1>

The Jitter #acs("RNG") in its NTG.1 mode must deliver 240 bits of entropy at
start-up;
this mode requires the Jitter #acs("RNG") 3.7.0 or later with secure memory.
Every other entropy source whose default entropy rate is not 0 gets the
rate 0. The rule of the Jitter #acs("RNG") covers the initial seeding
only.
Afterwards the #ac("ESDM") counts every credited entropy source
(`esdm_fully_seeded` in `esdm/esdm_es_mgr.c`), so the NTG.1 claim
holds only when no other entropy source is credited:

```sh
meson setup build -Des_jent_ntg1=enabled \
  -Des_irq_entropy_rate=0 -Des_kernel_entropy_rate=0 \
  -Des_cpu_entropy_rate=0 -Des_jent_kernel_entropy_rate=0 \
  -Des_ext_entropy_rate=0
```

```console
Standards compliance: NTG.1(2011), NTG.1(2024)
```

The prediction resistance path delivers NTG.1 output; the full and plain
paths deliver #ac("DRNG") output seeded by it.

=== DRG.3 <sec:example-drg3>

This example is a DRG.3 seeded by an NTG.1 source, with the entropy rates
of section @sec:example-ntg1 and for the reason given there:

```sh
meson setup build -Dais2031_drg3=true -Des_jent_ntg1=enabled \
  -Des_irq_entropy_rate=0 -Des_kernel_entropy_rate=0 \
  -Des_cpu_entropy_rate=0 -Des_jent_kernel_entropy_rate=0 \
  -Des_ext_entropy_rate=0
```

```console
Standards compliance: DRG.3, NTG.1(2011), NTG.1(2024)
```

The full, plain and prediction resistance paths deliver DRG.3 output, the
last also NTG.1 output.

=== DRG.4 <sec:example-drg4>

Only a physical source is credited, here the #ac("CPU") at the rate its
assessment gives:

```sh
meson setup build -Dais2031_drg4=true \
  -Des_irq_entropy_rate=0 -Des_sched_entropy_rate=0 \
  -Des_irq_ebpf_entropy_rate=0 -Des_sched_ebpf_entropy_rate=0 \
  -Des_jent_entropy_rate=0 -Des_jent_kernel_entropy_rate=0 \
  -Des_kernel_entropy_rate=0 -Des_cpu_entropy_rate=256
```

```console
Standards compliance: DRG.3, DRG.4, SP800-90C, NTG.1(2011)
```

The full, plain and prediction resistance paths deliver DRG.4 output, as
the reseeding limits of DRG.4 apply to every #ac("DRNG") instance.

=== SP 800-90C and FIPS 140-3 <sec:example-fips>

```sh
meson setup build -Dfips140=true
```

Boot the kernel with `fips=1` – or start the #ac("ESDM") server with
`ESDM_SERVER_FORCE_FIPS` set – and write the integrity reference values
(section @sec:fips140-config). Credit only entropy sources with an
#ac("SP") 800-90B assessment (section @sec:90c-config).

```console
Standards compliance: FIPS 140, SP800-90C, NTG.1(2011)
```

Without #ac("FIPS") mode, the build still applies the #ac("SP") 800-90C settings
and the line reads `SP800-90C, NTG.1(2011)`. The full, plain and prediction
resistance paths deliver #ac("SP") 800-90C output; the prediction resistance
path may seed another #ac("DRBG").

=== DRT.1 <sec:example-drt1>

Build as in section @sec:example-ntg1 and seed the #ac("DRNG", pl: true) of the
tree from the prediction resistance path (section @sec:drt1); across host and
guest, as section @sec:host-guest describes. The status has no dedicated flag
for DRT.1.

== Limits <sec:limits>

This chapter does not claim the following:

- Output of the kernel #ac("RNG"). The #ac("CUSE") daemons and the
  `getrandom(2)` replacement serve the kernel #ac("RNG") while the #ac("ESDM")
  server cannot be reached, `/dev/urandom` and `GRND_INSECURE` also before the
  #ac("ESDM") is operational; process 1 and processes embedding the #ac("ESDM")
  library always use the kernel `getrandom(2)`. A local user can provoke
  the fallback (section @sec:attacker-model). Where this is relevant, use
  `esdm_cdev`, the #ac("RPC") or the #ac("EGD") interface, which do not fall
  back.

- A class by virtue of a status flag. The flags report the build and the
  mode, not the class (table @tab:status-flags). The status lists DRG.4 also
  with credited non-physical sources (section @sec:physical-es),
  "NTG.1(2024)" also for a build with `es_jent_ntg1` that credits another
  entropy source (section @sec:ntg1-2022) and "NTG.1(2011)" in every build,
  although #ac("AIS") 20/31 of 2011 is not claimed.

- Any compliance for the default build. Its entropy rates are not assessed,
  it credits the interrupt entropy source
  of the kernel module without the #ac("SP") 800-90B health tests unless the
  kernel is booted with `fips=1`, and without the oversampling an output
  block of the kernel module holds one bit less than it is credited with
  (sections @sec:es-overview, @sec:health-tests and @sec:90b-3151).

- Independence of entropy sources beyond the rules the #ac("ESDM") enforces:
  a configuration that credits two entropy sources sharing a noise source
  counts entropy twice (section @sec:es-overview).

- Distinct output of cloned or restored virtual machines before their first
  reseed without the kernel module `esdm_es` or the #ac("VM") generation
  device, and until the #ac("ESDM") has reacted to the #ac("VM") generation
  change otherwise (section @sec:vm-clone).

- PTG.3 without a validated PTG.2 source (section @sec:drg4-ptg3).

- #ac("FIPS", cap: true) 140-3 or #ac("SP") 800-90C in a guest by virtue of the
  host (section @sec:host-guest).

- Seed data as #ac("RNG") output: the seed path may deliver less entropy
  than requested.
