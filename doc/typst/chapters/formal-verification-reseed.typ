#import "../template.typ": *

=== DRNG Reseeding and Output <sec:fv-reseed>

`tests/tla/EsdmReseed.tla` models `esdm/esdm_drng_mgr.c` together with the
seeding state of `esdm/esdm_es_mgr.c` (sections @sec:seeding and
@sec:not-fully-seeded).

#paragraph[Purpose][The #ac("DRNG") manager holds several
#ac("DRNG", pl: true), seeds them from the entropy sources and serves the
requests for random bytes from them. Requests, the reseed worker with its
task threads, the #ac("ES") monitor and an administrator act on the same
#ac("DRNG", pl: true) at the same time. A seeding may collect too little
entropy or fail, and a reset may invalidate entropy that a thread has
already collected. Three failures are possible: a #ac("DRNG") serves output
without a sufficient seed, a thread waits forever or a #ac("DRNG") stays
without a seed although the entropy sources deliver. The model checks that
every chunk of output comes from a seed with the required entropy, that the
state flags agree with the #ac("DRNG", pl: true) and that requests
return.]

#paragraph[Terms][The section uses the following terms for the
#ac("DRNG", pl: true) and for their seeding.]

/ Initial #acs("DRNG"): The #ac("DRNG") of node 0. It serves a request when
  no per-node #ac("DRNG") can.
/ Per-node #acs("DRNG"): The #ac("DRNG") of a further node. Requests prefer
  one that is free, fully seeded and not spent.
/ #acs("PR") #acs("DRNG"): The #ac("DRNG") that serves the requests with
  #ac("PR"). It is reseeded before every chunk.
/ Chunk: The output of one generate operation of a #ac("DRNG").
/ Collection: One read of the entropy sources, which credits an amount of
  entropy per source.
/ Injection: The seed operation that passes one collection to a #ac("DRNG")
  (`esdm_drng_inject`).
/ Seeding rule: The entropy that a seed must have. It is the security
  strength for the reseed of a fully seeded #ac("DRNG") and the initial seed
  size for a #ac("DRNG") that is not fully seeded.
/ Fully seeded: The state of a #ac("DRNG") whose flag `fully_seeded` is
  set. The seeding sets the flag when the entropy it injected meets the
  seeding rule.
/ Operational: The state of the #ac("ESDM") while the initial #ac("DRNG")
  is fully seeded. Blocking requests wait for it.
/ Forced seeding: A seeding of a #ac("DRNG") whose flag `force_reseed` is
  set or which is not fully seeded.
/ Emergency reseeding: The loop of `esdm_drng_seed_es` in a forced seeding.
  It repeats the collection and the injection and adds up the entropy until
  the seeding rule is met or the sources stop delivering.
/ Bit limits: The build options `drng_reseed_threshold_bits` and
  `drng_max_reseed_bits`. A #ac("DRNG") is due for a reseed at the first
  limit and generates nothing at or beyond the second one.
/ Spent #acs("DRNG"): A #ac("DRNG") that has no output left before its next
  full seed. For the initial #ac("DRNG") the smaller of the two bit limits
  counts.
/ Bring-up: A task of the reseed worker that seeds a #ac("DRNG") which is
  not fully seeded.
/ Reset: The function `esdm_reset`. It resets the entropy sources and then
  every #ac("DRNG"), which is not fully seeded afterwards.
/ Ghost variable: A variable of the model without a counterpart in the
  code. It records what a property needs to know about the past.

#paragraph[Model][The model contains the initial #ac("DRNG"), one per-node
#ac("DRNG") and the #ac("PR") #ac("DRNG"). Each has its lock, its seed lock,
its flags `fully_seeded` and `force_reseed`, its count of resets and its
output since the last full seed. The following participants act on them.]

- The requesters call the five output functions. `esdm_get_random_bytes_full`
  waits for the operational state and returns the full amount.
  `esdm_get_random_bytes_full_noblock` and `esdm_get_random_bytes` do not
  wait. `esdm_get_random_bytes_pr` and `esdm_get_random_bytes_pr_noblock`
  use the #ac("PR") #ac("DRNG"), one request at a time. A requester may stop
  after any call.
- The reseed worker runs `esdm_drng_reseed_pass`. A pass starts the reseeds
  that are due, that of the initial #ac("DRNG") last, and then the
  bring-ups, each on a free task thread.
- The task threads run `esdm_drng_reseed_task`. Each carries out one reseed
  or one bring-up and is free again. There is one task thread per collector
  of the Jitter #acs("RNG").
- The #ac("ES") monitor seeds through `esdm_drng_seed_work_try` while not
  all #ac("DRNG", pl: true) are fully seeded.
- The administrator calls `esdm_drng_force_reseed` and the reset at any
  time. The reset is followed by `esdm_force_fully_seeded_all_drbgs`, as in
  the thread of `esdm/esdm_es_events.c` after a change of the #ac("VM")
  generation (section @sec:vm-clone).
- The environment lets reseeds fall due and decides what a collection
  credits and whether a seed operation fails (paragraph "Modes and
  sources").

#paragraph[Modes and sources][A configuration selects the mode of the build
and the behavior of the entropy sources.]

- Wait retry: where no reseed worker is on duty, a blocking request that
  waits for the operational state seeds again by itself, with or without
  the #ac("ES") monitor (`esdm_drng_wait_retry`).
- Reseed interval of zero seconds: every request reseeds its #ac("DRNG")
  first. A request takes no chunk when it cannot reseed without waiting or
  when its seed operation failed (`QuickPerRequest`, `QuickPerRequestNb`,
  `QuickPerRequestFail`, `PerRequest`).
- Bit limits: all configurations have both bit limits except `Unbudgeted`,
  `QuickNtg1`, `Ntg1JentBounded` and `QuickPRNtg1`. A build with
  `ais2031_drg4` has both limits for requirement DRG.4.10 of #ac("AIS")
  20/31 version 3.0 @ais2031 (section @sec:drg3-drg4).
- Amount credited: a configuration fixes the amounts that a source may
  credit in one collection, nothing among them. In most configurations a
  source credits nothing or one amount: the security strength, or 240 bits
  in `QuickNtg1` and `Ntg1JentBounded`. Further amounts below the amount
  requested occur in `QuickReset`, `QuickResetPR`, `Ntg1ResetBounded`,
  `Drg4`, `NoWorker`, `Unbudgeted`, `PR`, `Osr` and `Ntg1Jent`.
- Failing seed operation: the seed operation of a #ac("DRNG") may fail in
  `QuickPR`, `NoWorker`, `Unbudgeted` and `PR`.

#par(first-line-indent: 0pt)[A Jitter #acs("RNG") as the only source that
fails or delivers too little at any time is therefore one of the behaviors
checked.]

#paragraph[NTG.1][A build with the option `es_jent_ntg1` (section
@sec:ntg1-2022) reaches NTG.1 of #ac("AIS") 20/31 version 3.0 @ais2031 only
through the Jitter #acs("RNG") in its NTG.1 mode. This Jitter #acs("RNG")
has the two noise sources of requirement NTG.1.4 internally. The seed of a
#ac("DRNG") that is not fully seeded is 256 bits of material, which the
Jitter #acs("RNG") credits with at least 240 bits of entropy. The model has
two entropy sources in the NTG.1 configurations, the Jitter #acs("RNG") and
one other source. It applies the rule of the function `esdm_fully_seeded`: a
#ac("DRNG") that is not fully seeded becomes fully seeded only with 240 bits
of entropy from the Jitter #acs("RNG"). For this #ac("DRNG"), the
emergency reseeding continues only while the Jitter #acs("RNG") delivers
(function `esdm_fully_seeded_progress`, operator `Progress` of the model).
The function uses the rule that applies when the collection is injected.]

#paragraph[Bound of the emergency reseeding][The property `SeedingBounded`
states that the emergency reseeding returns. With the constant
`CountPasses`, a ghost variable counts the collections that one emergency
reseeding adds up. The bound is the number of collections that reaches the
full seed when every collection credits the smallest amount a source may
credit. A seeding that does not return is a cycle of the state graph and
violates no other property. The liveness properties do not detect it either,
because they assume that every source eventually delivers.]

#paragraph[Reset][The reset invalidates the entropy collected before it,
because a clone of the #ac("VM") holds the same entropy. The model treats
this entropy as follows.]

- The ghost counters of the entropy injected since the last output are reset
  together with each #ac("DRNG").
- A collection made before the entropy sources were reset counts as no
  entropy once the #ac("DRNG") into which it is injected has been reset.
- A #ac("DRNG") counts its resets. Two seedings collect without the lock of
  the #ac("DRNG"): the reseed of a fully seeded #ac("DRNG") and the forced
  reseed of a spent one. They read the count before the collection and again
  under the lock. A collection made before a reset is injected without
  credit.

#par(first-line-indent: 0pt)[The properties `CreditSinceOutput`,
`OutputFromSeeded` and `PROutput` thereby also state that no #ac("DRNG") is
fully seeded with entropy collected before a reset and that none serves
with it.]

#paragraph[Abstractions][The model simplifies the code as follows.]

- The model counts the entropy of the seeds, not the length of the seed
  material, which is the larger of the two (the assumption on the entropy
  sources in section @sec:fv-assumptions).
- Entropy is counted in the largest unit in which the thresholds of a
  configuration are whole numbers. The unit is 128 bits in most
  configurations, with a threshold of 256 bits, or of 256 and 384 bits where
  the initial seed is larger than a reseed. It is 64 bits in `Osr`, the
  configuration with the #ac("SP") 800-90C @sp80090c oversampling (section
  @sec:90c-config), with 256, 320 and 384 bits. It is 16 bits in the NTG.1
  configurations `QuickNtg1`, `Ntg1JentBounded`, `Ntg1Jent` and
  `QuickPRNtg1`, with 240 and 256 bits.
- `Ntg1ResetBounded` applies the NTG.1 rule in units of 128 bits. The
  minimum of the Jitter #acs("RNG") there equals the security strength, and
  the initial seed is larger than a reseed.
- Output is counted in units of $2^15$ bits, in which the limits of $2^17$
  bits and three quarters of it are whole numbers as well.
- The reseed interval and the request counter are one flag, which the
  environment raises. The interval is read once per request where the code
  reads it twice, and it does not change within a configuration.
- A pass of the reseed worker is one step, without its waits and retry
  back-offs. A pass that would start nothing is no step.
- The seeding that a waiting request repeats at the interval of the
  #ac("ES") monitor is a step that the request may take whenever it waits.
- The #ac("ES") monitor of the model seeds whenever a #ac("DRNG") is not
  fully seeded. The monitor of the code seeds only when one of the sources
  it polls delivers.
- A collection and the injection that follows it are one step. For the two
  seedings that collect without the lock of the #ac("DRNG"), the model
  records when the collection began.
- A request to a per-node #ac("DRNG") is one chunk. A request to the initial
  #ac("DRNG") is split only where its bit limit ends a chunk. The split of a
  request at `ESDM_DRNG_MAX_REQSIZE` is not modeled.
- The model omits the limit of $2^30$ generate operations, `esdm_get_seed`,
  the shutdown, the allocation of the #ac("DRNG", pl: true), the lock of the
  node array and the self test gate, which section @sec:fv-selftest covers.

#paragraph[Deadlock and liveness][The environment is bounded. Every
requester may stop after any of its calls. Time lets a reseed fall due at
most once, in some configurations not at all. In `QuickPR`, `QuickNtg1`,
`Ntg1JentBounded`, `NoWorker`, `Unbudgeted`, `PR`, `Ntg1Jent`, `Noblock` and
`LiveStarved` a reseed falls due any number of times until time stops. Once
all of this has stopped, the model comes to rest in the state `Quiet`: the
requesters and the administrator are done, and the worker, its tasks and the
monitor wait for work. Only a stuttering step of the environment is left
there. TLC checks every configuration for deadlocks and reports any other
state without a step. Examples are a thread that waits for a lock that no
thread releases and a blocking request that waits for a seeding that no
thread attempts. The deadlock check does not detect a thread that waits
while others keep running. The liveness properties cover that case.]

The liveness properties are checked with the specification `LiveSpec` of the
module, under the following assumptions.

- Fairness: every requester, the worker, every task thread, the monitor and
  the administrator are weakly fair, each over all its steps including the
  procedures it calls. The environment has no fairness.
- Weak instead of strong fairness: the specification that the translator
  generates states strong fairness per procedure. TLC cannot handle that
  many conditions in a liveness check, and weak fairness suffices in every
  configuration that checks liveness.
- One requester: the liveness configurations have at most one requester.
  Requesters that take a lock from each other indefinitely, which a fair
  lock excludes, are not covered.
- Sources: the entropy sources eventually deliver permanently. Every
  collection then credits the amount requested, no seed operation fails and
  a collector of the Jitter #acs("RNG") is free.
- Time: eventually no further reseed falls due by time.
- `AllEventuallySeeded` and `SpentReseeded` assume in addition a task thread
  per #ac("DRNG") or requests that eventually stop. The paragraph "Limits"
  gives the reason.

#figure(
  table(columns: (0.8fr, 2fr),
    table.header([Property], [Statement]),
    [`OutputFromSeeded`], [Every chunk of the initial or of a per-node
      #ac("DRNG") comes from a seed that met the seeding rule. The entropy
      of this seed was injected after the previous output and after the
      last reset of that #ac("DRNG"). An #ac("ESDM") whose sources fail or
      deliver too little therefore outputs nothing.],
    [`CreditSinceOutput`], [A #ac("DRNG") is marked fully seeded only when
      the entropy injected since its last output and its last reset meets
      the seeding rule. No output splits an emergency reseeding that adds
      up collections. With `es_jent_ntg1`, `Ntg1Seed` states the rule for a
      #ac("DRNG") that is not fully seeded.],
    [`Ntg1Seed`], [With `es_jent_ntg1`, a #ac("DRNG") that is not fully
      seeded becomes fully seeded only with 240 bits of entropy from the
      NTG.1 Jitter #acs("RNG") since its last output.],
    [`PROutput`], [A chunk of the #ac("PR") #ac("DRNG") is no larger than
      the entropy injected for it, less the oversampling.],
    [`PRReseed`], [A chunk of the #ac("PR") #ac("DRNG") is served only
      after at least the security strength was injected since its previous
      chunk and its last reset.],
    [`PRFromSeeded`], [The #ac("PR") #ac("DRNG") serves a chunk only after
      its initial seed met the seeding rule. Until then, a request returns
      without a chunk.],
    [`FullComplete`], [A call of `esdm_get_random_bytes_full` ends only with
      the full amount requested or, at a reseed interval of zero seconds,
      after a failed seed operation.],
    [`ReseedPerRequest`], [With a reseed interval of zero seconds, a seed
      operation of the initial or per-node #ac("DRNG") succeeds between the
      request for a chunk and that chunk. The seeding may collect too
      little.],
    [`OperationalSound`], [Whenever the lock of the initial #ac("DRNG") is
      free, the #ac("ESDM") is operational only while the initial
      #ac("DRNG") is fully seeded.],
    [`OperationalComplete`], [A fully seeded initial #ac("DRNG") makes the
      #ac("ESDM") operational, except within a seeding that takes the lock
      for each injection.],
    [`AllSeededSound`], [While the flag that all #ac("DRNG", pl: true) are
      fully seeded is set, every #ac("DRNG") of a node is fully seeded. The
      exceptions are the windows of `esdm_unset_fully_seeded`,
      `esdm_drngs_note_all_seeded` and `esdm_reset`. The property does not
      state that the flag is set once all are fully seeded.],
    [`SeedingBounded`], [An emergency reseeding adds up no more collections
      than reach the full seed with the smallest amount a source credits.
      It returns when the sources that deliver cannot reach the full
      seed.],
    [`LocksReleased`], [No thread returns from a call, waits for work or
      ends while it holds a lock of a #ac("DRNG"), a seed lock or the lock
      of the #ac("PR") requests.],
    [`TaskAccounting`], [The counters of the reseed worker equal the number
      of its running tasks, of its bring-ups and the reseeds marked as
      running.],
    [Deadlock freedom], [Every state without a step is the final state.],
    [`EventuallyOperational`], [Liveness: the #ac("ESDM") becomes
      operational and remains so.],
    [`RequestsReturn`], [Liveness: every call for random bytes returns.],
    [`AllEventuallySeeded`], [Liveness, with a task thread per #ac("DRNG")
      or once the requests stop: all #ac("DRNG", pl: true) of the nodes are
      noted as fully seeded again and again.],
    [`SpentReseeded`], [Liveness, with a task thread per #ac("DRNG") or once
      the requests stop: a spent #ac("DRNG") is reseeded or leaves the fully
      seeded state.],
    [`SeededUnderLoad`], [Not delivered by the code with fewer task threads
      than #ac("DRNG", pl: true): all #ac("DRNG", pl: true) of the nodes are
      noted as fully seeded again and again while requests continue.],
    [`BringupNotStarved`], [Not delivered by the code with fewer task
      threads than #ac("DRNG", pl: true): the #ac("ESDM") becomes operational
      and remains so while reseeds fall due without end.],
  ),
  caption: [Properties of the reseeding and output model. The liveness
    properties hold once the entropy sources deliver and no further reseed
    falls due by time.],
) <tab:fv-reseed-properties>

#figure(
  table(columns: (auto, 1fr, auto, auto),
    table.header([Configuration], [Checks], [Result], [States]),
    [`QuickDrg4`], [Small scope: DRG.4 bit limits, the reseed worker, `esdm_get_random_bytes_full` and `esdm_get_random_bytes`], [holds], [2,182,383],
    [`QuickNoblock`], [Small scope: `esdm_get_random_bytes_full_noblock` and the reseed worker], [holds], [965,563],
    [`QuickPR`], [Small scope: prediction resistance requests, failing seed operations], [holds], [695,388],
    [`QuickPRInit`], [Small scope: prediction resistance requests with an initial seed larger than a reseed; a request that collects the security strength only obtains no chunk], [holds], [21,680],
    [`QuickPRNtg1`], [Small scope: prediction resistance requests with NTG.1; a request whose entropy comes from the other source only obtains no chunk], [holds], [32,532],
    [`QuickNtg1`], [Small scope: NTG.1, no bit limits], [holds], [182,056],
    [`Ntg1JentBounded`], [The emergency reseeding returns: an NTG.1 Jitter #acs("RNG") and one other source, the collections counted], [holds], [182,056],
    [`Ntg1ResetBounded`], [The emergency reseeding returns: NTG.1 with bit limits, `esdm_reset` during the reseed of the spent initial #ac("DRNG"), the collections counted], [holds], [392,339],
    [`QuickPerRequest`], [Small scope: a reseed interval of zero seconds, blocking requests], [holds], [967,688],
    [`QuickPerRequestNb`], [Small scope: a reseed interval of zero seconds, non-blocking requests], [holds], [702,076],
    [`QuickPerRequestFail`], [Small scope: a reseed interval of zero seconds, failing seed operations, no worker], [holds], [142,268],
    [`QuickReset`], [Small scope: `esdm_reset` and the seeding after it next to a request that reseeds the spent initial #ac("DRNG")\; initial seed larger than a reseed], [holds], [154,290],
    [`QuickResetTwo`], [Small scope: `esdm_reset` and the seeding after it with a per-node #ac("DRNG") next to a request, no reseed worker], [holds], [932,547],
    [`QuickResetPR`], [Small scope: `esdm_reset` next to non-blocking prediction resistance requests], [holds], [67,776],
    [`QuickResetFull`], [Small scope: `esdm_reset` next to a blocking request and the reseed worker], [holds], [2,797,039],
    [`QuickNoWorker`], [Small scope: no reseed worker, two requesters take the initial #ac("DRNG") out of the fully seeded state under each other; initial seed larger than a reseed], [holds], [778,709],
    [`LiveWorker`], [Liveness: a blocking requester, the initial #ac("DRNG"), the reseed worker], [holds], [59,678],
    [`LiveMonitor`], [Liveness: a blocking requester, the initial #ac("DRNG"), the #ac("ES") monitor, no reseed worker], [holds], [7,536],
    [`WaitRetry`], [Neither reseed worker nor #ac("ES") monitor: a blocking request that waits itself seeds again, a source short at any time], [holds], [5,164],
    [`LiveWaitRetry`], [Liveness: neither reseed worker nor #ac("ES") monitor, a blocking request returns once the entropy sources deliver], [holds], [10,328],
    [`LiveNode`], [Liveness: a non-blocking requester uses up the per-node #ac("DRNG"), the reseed worker], [holds], [43,464],
    [`LivePR`], [Liveness: prediction resistance requests, the reseed worker], [holds], [22,216],
    [`LiveReset`], [Liveness: after `esdm_reset` the reseed worker seeds both #ac("DRNG", pl: true) again; no requester], [holds], [12,560],
    [`Drg4` \ (slow)], [DRG.4 bit limits, the reseed worker, both calls, a source short at any time, both request sizes], [holds], [14,701,046],
    [`NoWorker` \ (slow)], [No reseed worker: requests and the #ac("ES") monitor seed, failing seed operations], [holds], [32,597,230],
    [`NoWorkerTwo` \ (slow)], [No reseed worker: two requesters take the per-node #ac("DRNG") out of the fully seeded state under each other], [holds], [52,118,531],
    [`Unbudgeted` \ (slow)], [No bit limits (default build): reseeds by interval and `esdm_drng_force_reseed`], [holds], [9,196,324],
    [`Admin` \ (slow)], [`esdm_reset` with the seeding after it and `esdm_drng_force_reseed` at any time, the reseed worker. With a source short at any time and failing seed operations in addition, the check did not complete and found no violation], [holds], [94,182,361],
    [`ResetWorker` \ (slow)], [`esdm_reset` next to the reseed of a spent per-node #ac("DRNG")\; initial seed larger than a reseed], [holds], [25,361,865],
    [`ResetPR` \ (slow)], [`esdm_reset` next to prediction resistance requests, blocking and not, and the reseed worker], [holds], [15,441,031],
    [`TwoReq` \ (slow)], [Two blocking requesters on the per-node and the initial #ac("DRNG")], [holds], [105,996,577],
    [`PR` \ (slow)], [Prediction resistance requests, blocking and not, failing seed operations], [holds], [2,730,424],
    [`Osr` \ (slow)], [#ac("SP") 800-90C oversampling: initial seed and the RBG3(RS) prediction resistance #ac("DRNG")], [holds], [40,213,952],
    [`Ntg1Jent` \ (slow)], [NTG.1: the Jitter #acs("RNG") delivers 240 bits of entropy], [holds], [26,494,080],
    [`ThreshMaxFixed` \ (slow)], [`drng_reseed_threshold_bits` equal to `drng_max_reseed_bits`: two blocking requests and the initial #ac("DRNG") that stops the #ac("ESDM")], [holds], [22,364,518],
    [`PerRequest` \ (slow)], [A reseed interval of zero seconds, blocking and non-blocking requests], [holds], [8,627,176],
    [`Noblock` \ (slow)], [Both non-blocking calls for random bytes], [holds], [4,823,980],
    [`Liveness` \ (slow)], [Liveness: blocking and non-blocking requests on the per-node and the initial #ac("DRNG"), the reseed worker], [holds], [522,232],
    [`LiveTwoTasks` \ (slow)], [Liveness: a task thread per #ac("DRNG"), a non-blocking requester uses up both without end; `SeededUnderLoad` holds as well], [holds], [852,526],
    [`LiveStarved`], [One task thread, two #ac("DRNG", pl: true), reseeds falling due without end], [finds \ `BringupNotStarved`], [≈ 140,000],
    [`LiveLoad`], [One task thread, two #ac("DRNG", pl: true), requests using up the initial #ac("DRNG") without end], [finds \ `SeededUnderLoad`], [≈ 43,000],
  ),
  caption: [Configurations of the reseeding and output model and their
    results],
) <tab:fv-reseed-results>

#finding[The properties of table @tab:fv-reseed-properties hold in the
configurations of table @tab:fv-reseed-results, except the two that the code
does not deliver. Seven defects of version 1.2.3 are fixed, and the model
follows the code after each fix. The following results hold.

- Output only from a full seed: no #ac("DRNG") is marked fully seeded
  without the entropy of the seeding rule, and none serves a chunk otherwise
  (`CreditSinceOutput`, `Ntg1Seed`, `OutputFromSeeded`).
- Prediction resistance: every chunk of the #ac("PR") #ac("DRNG") follows
  fresh entropy of at least the security strength and is no larger than this
  entropy (`PRReseed`, `PROutput`, `PRFromSeeded`).
- State flags: the operational state and the flag of all fully seeded
  #ac("DRNG", pl: true) agree with the #ac("DRNG", pl: true)
  (`OperationalSound`, `OperationalComplete`, `AllSeededSound`).
- Locks and tasks: no lock is kept, the counters of the worker are correct
  and no deadlock is reached (`LocksReleased`, `TaskAccounting`).
- Returning calls: a blocking request ends with its full amount, and the
  emergency reseeding returns (`FullComplete`, `SeedingBounded`).
- Liveness: once the sources deliver, the #ac("ESDM") becomes operational,
  requests return and the #ac("DRNG", pl: true) are seeded again
  (`EventuallyOperational`, `RequestsReturn`, `AllEventuallySeeded`,
  `SpentReseeded`).

Model checking found the first, second, fourth and fifth defect of the
following list. Reviews found the other three.

- Failed injection counted: `esdm_drng_seed_es` adds a collection to the
  entropy it counts towards the fully seeded level before `esdm_drng_inject`
  passes it to the seed callback of the #ac("DRNG"). When the callback
  failed, the next injection of the emergency reseeding counted entropy that
  the #ac("DRNG") never received. A #ac("DRNG") with 128 bits collected and
  lost and 128 bits injected was marked fully seeded and served output. The
  defect required a failing seed callback. `esdm_drng_seed_es` now reverts
  the counts of a failed injection and ends the seeding (`OutputFromSeeded`
  in `QuickPR`, `NoWorker`, `Unbudgeted`, `PR`).
- #ac("PR") output before the initial seed: the #ac("PR") #ac("DRNG") served
  a chunk from the entropy collected for a request even before its initial
  seed met the seeding rule. In an NTG.1 build the chunk did not wait for
  the entropy that the NTG.1 rule requires of the initial seed. The chunk
  was never larger than the fresh entropy. The #ac("PR") #ac("DRNG") now serves only once its
  initial seed is complete, and each request until then attempts this seed
  again (`PRFromSeeded` in `QuickPRInit`, `QuickPRNtg1`).
- Blocking request failed: a blocking request failed with `-EOPNOTSUPP` when
  the initial #ac("DRNG") stopped the #ac("ESDM") between the wait of the
  request for the operational state and its generation. The initial
  #ac("DRNG") does so with `drng_reseed_threshold_bits` equal to
  `drng_max_reseed_bits` or on `esdm_reset`. `esdm_get_random_bytes_full`
  now waits again (`FullComplete` in `QuickResetFull`, `ThreshMaxFixed`).
- Order of the reset: `esdm_reset` reset the #ac("DRNG", pl: true) before
  the entropy sources. A seeding between the two steps collected what the
  sources still credited, for example the content of the auxiliary pool
  from before the clone, and marked an already reset #ac("DRNG") as fully
  seeded with it. In version 1.2.3 this seeding was that of a request. In
  the current code it could also be that of the #ac("ES") monitor or of a
  bring-up. `esdm_reset` now resets the entropy sources first
  (`CreditSinceOutput` in the configurations with `esdm_reset`).
- Waiting request without a seeding: without a reseed worker and without
  the #ac("ES") monitor, a blocking request seeded once and then waited for
  the operational state. This is the case of a process that uses the library
  without `esdm_init_monitor`. When that seeding collected too little,
  nothing seeded again until another request arrived, and the request
  continued to wait after the sources had recovered. A waiting request now
  repeats the seeding itself while no reseed worker is on duty, at the
  interval of the #ac("ES") monitor of $2^29$ ns and one waiting request at
  a time (function `esdm_drng_wait_retry`). It returns once the sources
  deliver (`RequestsReturn` in `LiveWaitRetry`, deadlock freedom in
  `WaitRetry`).
- #ac("PR") output after a short reseed: the #ac("PR") #ac("DRNG") served a
  chunk as large as the entropy its reseed injected, even when the reseed
  injected less than the security strength. A reseed collects so little
  when it reads the entropy sources although they hold less than 256 bits.
  This happens when the reseed is forced after a failed seed operation,
  when the initial #ac("DRNG") is not fully seeded or when an entropy source
  failed its last read (section @sec:seeding-collection). The chunk was no
  larger than the fresh entropy, but its reseed did not have the entropy a
  reseed requires. Version 1.2.3 also did not deduct the oversampling from
  the chunk. The review of the design document against #ac("SP") 800-90C
  section 6.3 requirement 6 found the defect, which the model had allowed
  without a property against it. `esdm_drng_get` now ends the request after
  a reseed below the security strength and deducts the oversampling
  (`PRReseed` in `QuickResetPR` and `PR`, `PROutput` in `Osr`).
- Emergency reseeding after a failed seed operation: the emergency
  reseeding of `esdm_drng_seed_es` continued after a failed seed operation
  of the #ac("DRNG"). A seed callback that fails permanently kept a forced
  seeding collecting while the entropy sources delivered. The seeding is
  forced for a #ac("DRNG") that is not fully seeded and after the first
  failure. Every collection was taken from the sources and lost, and the
  seeding did not return, also in `esdm_init` at the start of the server.
  The review of the loop found the defect. A failed injection now ends the
  seeding, in the model as in the code. The #ac("DRNG") remains unchanged,
  and its next reseed is forced. No property of the model detects the loop,
  which is a cycle of the state graph and violates no invariant (test "ESDM
  seeding with a seed operation that fails").
]

#paragraph[Limits][The results have the following limits.]

- Starvation of a bring-up: the reseed worker starts the reseeds that are
  due before the bring-ups, the reseed of the initial #ac("DRNG") last. The
  task threads are the collectors of the Jitter #acs("RNG"). With fewer task
  threads than #ac("DRNG", pl: true), reseeds that fall due again and again
  take every free thread. The initial #ac("DRNG") is not brought up while
  reseeds of the per-node #ac("DRNG", pl: true) fall due faster than they
  complete (`LiveStarved`). A per-node #ac("DRNG") is not brought up while
  requests use up the initial #ac("DRNG") again and again (`LiveLoad`). This
  behavior of the code is unchanged. `AllEventuallySeeded` and
  `SpentReseeded` therefore assume a task thread per #ac("DRNG") or requests
  that stop.
- Retry back-offs: the model omits the retry back-offs of the worker. They
  delay the next reseed of a #ac("DRNG") that is still due when its reseed
  ends, not of one that falls due after that. The liveness properties
  therefore assume that reseeds stop falling due by time.
- Wait of a blocking request: `FullComplete` states that a blocking request
  that ends has its full amount, not that it ends. `RequestsReturn` is
  checked in no configuration with `esdm_reset`, with equal bit limits or
  with two requesters. No liveness configuration therefore covers the loop
  in which `esdm_get_random_bytes_full` waits again after a reset.
- `FullComplete` can be violated only where the #ac("ESDM") can stop between
  the wait and the generation of a request. Among the quick configurations
  with blocking requests, only `QuickResetFull` has a reset beside the
  request (paragraph "Sensitivity").
- `esdm_get_seed`: this function waits in
  `esdm_drng_sleep_while_not_all_nodes_seeded`, which has the same shape as
  the wait of a blocking request and received the same retry. The model does
  not contain that call. The test `esdm_wait_retry_test` covers both waits.
- Seed material: the model counts entropy only. That the seed of `Ntg1Seed`
  is 256 bits of material is not checked by the model.
- Combination of build options: a build with `ais2031_drg4` also has the
  oversampling. Only `Osr` combines the bit limits with the oversampling.
- Adding up collections: no emergency reseeding adds up a second
  collection in the configurations in which a source credits nothing or one
  amount and the initial seed equals a reseed. All liveness configurations
  and `Ntg1JentBounded` are among them. `SeedingBounded` shows there only
  that the loop does not continue on the other source (paragraph
  "Sensitivity"). `Ntg1ResetBounded` adds up collections.
- `PRFromSeeded` can be violated only where the initial seed of the
  #ac("PR") #ac("DRNG") requires more than a reseed: in `QuickPRInit`,
  `QuickPRNtg1` and `Osr`. In the other configurations with #ac("PR")
  requests, a reseed with the security strength completes the initial seed.
- `PRReseed` can be violated only where a source may credit less than the
  security strength: in `QuickResetPR`, `PR` and `Osr`. Its ghost variable
  sums all injections since the previous chunk. It does not show that one
  reseed alone injected the security strength.
- Chunks: a request to a per-node #ac("DRNG") is one chunk of the model.
  The check of the fully seeded state before each further chunk of this
  request is therefore not exercised.

#paragraph[Consistency checks][Three properties hold by the construction of
the model (section @sec:fv-models) and show nothing about the code beyond
the reading of one step.]

- `ChunkBound`: no generate operation of a per-node #ac("DRNG") starts at or
  beyond `drng_max_reseed_bits`, and the initial #ac("DRNG") stops at its
  limit. The step that generates a chunk computes its size from the same
  limit in the same step.
- `OutputBound`: the output of a per-node #ac("DRNG") since its last seed
  that met the seeding rule stays below `drng_max_reseed_bits` plus one
  chunk, in a ghost variable and in the counter of the code. The bound
  follows from `ChunkBound`, and the ghost variable differs from the counter
  only after a violation of `CreditSinceOutput` or `Ntg1Seed`.
- `QuietSeeded`: in the final state no lock is held and, with a reseed
  worker, every #ac("DRNG") of a node is fully seeded, not spent and not due
  for a reseed, and the #ac("ESDM") is operational. The final state is
  defined as one in which a pass of the worker starts nothing, and a pass
  starts a reseed or a bring-up for exactly the #ac("DRNG", pl: true) that
  the property excludes.

#par(first-line-indent: 0pt)[`OutputFromSeeded` can be violated only
together with `CreditSinceOutput` or `Ntg1Seed`, or by a chunk from a
#ac("DRNG") that is not marked fully seeded. The model checks the mark and
generates the chunk in one step, as the code does under the lock of the
#ac("DRNG").]

#paragraph[Sensitivity][Each of the following guards was removed from a
copy of the model, one at a time. A configuration of the default run then
fails, which shows that the configurations exercise the guard.]

- Without the fully seeded state read again under the lock by the forced
  reseed of a spent #ac("DRNG") (`do_full_init` in `esdm_drng_seed_es`),
  `QuickReset` violates `CreditSinceOutput`.
- Without the same read in the reseed that collects without the lock
  (`esdm_drng_reseed_seed_locked`), `QuickNoWorker` violates
  `CreditSinceOutput`.
- Without the check of the fully seeded state under the lock before every
  chunk (`esdm_drng_get`), `QuickReset` violates `OutputFromSeeded`.
- With the collections made before a reset kept in the sum of the forced
  reseed, `QuickReset` violates `CreditSinceOutput`. The #ac("DRNG") is then
  marked fully seeded with entropy that a clone holds as well.
- Without the seeding that a waiting request repeats without a reseed
  worker, `WaitRetry` and `LiveWaitRetry` reach a deadlock. With the
  deadlock check off, `RequestsReturn` fails.
- Without the flag of all fully seeded #ac("DRNG", pl: true) cleared at the
  end of `esdm_reset`, `QuickResetTwo` violates `AllSeededSound`.
- With a reseed left to the worker at a reseed interval of zero seconds,
  `QuickPerRequest` violates `ReseedPerRequest`.
- With a non-blocking request that takes a chunk although it could not
  reseed at a reseed interval of zero seconds, `QuickPerRequestNb` violates
  `ReseedPerRequest`.
- With a request that takes a chunk after its seed operation failed at a
  reseed interval of zero seconds, `QuickPerRequestFail` violates
  `ReseedPerRequest`.
- Without the reseed of a spent #ac("DRNG") by the worker at a reseed
  interval of zero seconds, `QuickPerRequest` violates `QuietSeeded`.
- Without the bring-ups of the worker, `QuickNoblock` violates `QuietSeeded`
  and `LiveWorker` reaches a deadlock.
- Without the release of the seed lock in `esdm_drng_get_reseed`,
  `QuickReset` violates `LocksReleased`.
- Without the release of the seed lock in `esdm_drng_reseed_one`,
  `QuickNoblock` violates `LocksReleased`.
- Without the release of the lock of the #ac("DRNG") in `esdm_drng_seed`,
  `QuickReset` violates `LocksReleased`.
- Without the release of the lock of the #ac("PR") requests, `QuickPR`
  violates `LocksReleased`.
- Without the decrement of the count of running tasks, `QuickNoblock`
  violates `TaskAccounting`.
- With a #ac("PR") #ac("DRNG") that serves before its initial seed is
  complete, `QuickPRInit` and `QuickPRNtg1` violate `PRFromSeeded`.
  `QuickPR` and `QuickResetPR` still pass.
- With a #ac("PR") #ac("DRNG") that serves after a reseed below the
  security strength, `QuickResetPR` violates `PRReseed`. `QuickPR` and
  `QuickPRInit` still pass.
- With a blocking request that gives up when the #ac("ESDM") stopped since
  its wait, `QuickResetFull` violates `FullComplete`. `WaitRetry`,
  `QuickPerRequest` and `QuickDrg4` still pass.
- With an emergency reseeding that continues while any source delivers,
  `Ntg1JentBounded` and `Ntg1ResetBounded` violate `SeedingBounded`. The
  seeding then does not return where the Jitter #acs("RNG"), which alone
  meets the rule of NTG.1, delivers nothing.

#par(first-line-indent: 0pt)[The ghost notes of `PRFromSeeded` and
`FullComplete` add no state: with both properties listed, the quick
configurations pass with the state counts of table @tab:fv-reseed-results.
One removal passes every configuration. Without the `esdm_force_fully_seeded_all_drbgs` that
follows `esdm_reset`, the reseed worker, the #ac("ES") monitor and the next
request nevertheless seed the #ac("DRNG", pl: true). No property requires
that the thread handling the event seeds them itself, and with too little
entropy at that moment it does not.]
