#import "../template.typ": *

=== Self Test Gate <sec:fv-selftest>

`tests/tla/EsdmSelftest.tla` models `esdm/esdm_selftest.c` and its callers
(section @sec:self-tests).

#paragraph[Purpose][The #ac("ESDM") runs self tests of its crypto
implementations at its start and repeats them periodically. Their result
decides whether the #ac("ESDM") may output random bytes and seeds. The
result is one atomic variable, which any self test run writes without a
lock while requests, seedings and the shutdown read it. A request could
therefore return output that was generated after a failure, a passing run
could overwrite a failure or a thread could wait forever for an
#ac("ESDM") that a failure stopped. The model checks that nothing generated
or collected without a passed result is returned, that a failure is kept and
that every thread finishes.]

#paragraph[Terms][The section uses the following terms.]

/ Verdict: The result of the crypto self tests, the atomic variable
  `esdm_selftest_result`. It is undone, passed or failed.
/ Recorded failure: A verdict that the function `esdm_selftest_record` has
  set to failed.
/ Gate: A check of the verdict that lets a thread continue only while the
  verdict is passed.
/ Pass: One run of all self tests by `esdm_selftest_run`.
/ Periodic worker: The thread that repeats a pass at the interval of the
  periodic self tests.
/ Thread slot: The one place of the thread pool that holds the periodic
  worker. `thread_start` waits while it is in use.
/ On duty: The state of the periodic worker while it holds the thread slot.
/ Stop request: The flag `esdm_selftest_worker_terminate`, which `esdm_fini`
  sets to make the periodic worker leave.
/ Termination flag: The flag `esdm_drng_mgr_terminate` of the #ac("DRNG")
  manager, which `esdm_fini` sets after it joined the threads.
/ Chunk: The output of one generate operation of a #ac("DRNG").
/ Collection: One read of the entropy sources for a seed.
/ Injection: The seed operation that passes a collection to a #ac("DRNG").

#paragraph[Model][The model covers the verdict of the crypto self tests,
the periodic self test worker and the gate `esdm_selftest_crypto_passed` in
`esdm_drng_get` and `esdm_get_seed`. It also covers the checks of the
verdict in the seedings and the wait of the blocking callers. The model has
the following participants.]

- The initialization `esdm_init` runs the self tests in the #ac("DRNG")
  manager, seeds where the entropy sources deliver and runs the initial
  pass. With `esdm_init_monitor` it starts the periodic worker.
- The requests call `esdm_drng_get`. Its entry starts the periodic worker,
  and it generates chunks under the #ac("DRNG") lock. A blocking request
  (`esdm_get_random_bytes_full`) first waits in
  `esdm_drng_sleep_while_nonoperational` for the #ac("ESDM") to become
  operational.
- The callers of `esdm_get_seed` collect a seed and return it.
- The privileged #ac("RPC") self test runs `esdm_selftest_run`.
- The reseed worker and the waiting requests seed under the #ac("DRNG")
  lock.
- The reinitialization `esdm_reinit` reruns the tests and replaces the
  #ac("XOF") contexts of the auxiliary pool.
- The shutdown `esdm_fini` sets the stop request, joins the periodic worker,
  sets the termination flag and releases the #ac("DRNG", pl: true).
- The periodic worker runs a pass whenever one is due. It leaves after a
  failure or on the stop request.
- The environment lets the interval of the periodic self tests pass and lets
  entropy for a full seed arrive once. It may break the crypto
  implementations once at any time, after which every self test of them
  fails.

#par(first-line-indent: 0pt)[The output calls check the termination flag
with the function `esdm_drng_mgr_check_finalized`: at their entry, and
before and after their wait. `esdm_get_seed` checks it again after its
collection.]

#paragraph[Steps][The verdict is an atomic variable that
`esdm_selftest_record` writes under no lock. Every reader therefore checks
it in one step and acts on it in a later one, as the code does in separate
statements. A failure can be recorded between any two of these steps.]

- A chunk takes four steps: the check before it, its generation, the check
  after it and its return.
- A seeding takes four steps: its entry check, its collection, the check
  before the injection and the injection.
- The ghost variables that record a violation are set in a step other than
  the one that makes the check. A ghost variable is a variable of the model
  without a counterpart in the code.

#paragraph[Abstractions][The model simplifies the code as follows.]

- One #ac("DRNG") lock stands for the lock of whichever #ac("DRNG") a
  thread takes. The node cleanup lock is reader-preferring.
- The generation of a chunk and a collection are one step each, at the
  moment they end.
- The #ac("ESDM") becomes operational in `esdm_init` or with the first
  injection after entropy arrived. Entropy arrives once at an arbitrary
  time, and the #ac("ESDM") stays operational.
- The model marks the #ac("DRNG") manager as available after the first
  crypto self test passed. The code sets `esdm_avail` before it runs this
  self test. A seeding within this window of the code is not modeled.
- `thread_wait_event` polls its condition every 100 ms. The model has one
  step that the condition enables. `esdm_drng_sleep_while_not_all_nodes_seeded`
  has the shape of the modeled wait and is not modeled separately.
- The waits of the periodic worker are one wait until a pass is due or the
  stop request is set.
- The periodic worker has one thread slot, for which `thread_start` waits.
  `thread_start` may fail where the configuration says so (`ThreadFail`).
- Of the self tests of the entropy sources only `esdm_aux_selftest` is
  modeled.
- `esdm_fini` releases the #ac("DRNG") state under the #ac("DRNG") lock in a
  step after the one that sets the termination flag. `esdm_drng_get` checks
  for the state under that lock.
- The shutdown of the entropy sources precedes both steps and is not a
  separate step. Whatever a call begun after the termination flag was set
  collects, it collects from sources that are shut down.
- The crypto callbacks are set when a #ac("DRNG") is allocated and never
  replaced at run time. `esdm_crypto_cb_update` is the lock of
  `esdm_drngs_node_alloc`.
- Of the values that the calls return, the model has only the
  `-EOPNOTSUPP` of a request to an #ac("ESDM") that is not operational,
  after which `esdm_get_random_bytes_full` waits again. Otherwise it records
  what a call generates, collects and hands out.
- The implementations break only in the configurations that say so. They do
  not break in `EsLocked`, `Fini`, `FiniCalls`, `FiniCallsSeeded`,
  `Periodic`, `RequestStarts`, `WaitFini` and `StartAfterJoin`.
- The model omits the seeding state beyond the operational state, the
  request and reseed logic of section @sec:fv-reseed, the stop request of
  the reseed worker, the status in shared memory and the log messages.

#paragraph[Deadlock and liveness][The deadlock check is enabled in every
configuration. Every thread but the periodic worker is bounded, and the
environment acts a bounded number of times unless a worker is on duty. Once
every bounded thread has returned and no worker is on duty, the environment
idles. This is the only state without a further step that the model admits.
While a worker is on duty the model keeps stepping, so that a thread that
hangs then is not a deadlock for the model checker. A thread that hangs
violates `Progress`, which every configuration whose properties hold lists.
All processes are weakly fair.]

#figure(
  table(columns: (0.8fr, 2fr),
    table.header([Property], [Statement]),
    [`OutputGated`], [Every chunk and every seed returned was generated or
      collected while the verdict stood passed: neither before the self
      tests ran nor after a failure was recorded.],
    [`GenerateGated`], [No chunk is generated once a failure was recorded
      before the request took the #ac("DRNG") lock for it.],
    [`EntryGated`], [A request that found a recorded failure when it took
      the #ac("DRNG") instances starts no worker and takes no #ac("DRNG")
      lock. A call of `esdm_get_seed` that found one collects nothing.],
    [`VerdictFinal`], [The verdict moves from undone to passed or failed and
      from passed to failed only.],
    [`FailureKept`], [A recorded failure is never lost to a concurrent
      passing run.],
    [`WorkerMarked`], [A periodic worker is marked active until it leaves, so
      that at most one runs.],
    [`StartWaitsForLeaving`], [A request waits in `thread_start` only for a
      periodic worker that is leaving.],
    [`LateWorkerIdle`], [A periodic worker that starts after the stop
      request runs no pass.],
    [`NoCryptoAfterFailure`], [No seeding collects once a failure was
      recorded before it took the #ac("DRNG") lock. None injects once a
      failure was recorded before its collection ended. The reseed worker
      starts none once a failure was recorded before its previous seeding
      ended.],
    [`WaitGated`], [A blocking request that found a recorded failure when it
      began or ended its wait returns without a seeding and without a
      request.],
    [`FiniGated`], [A call that began after `esdm_fini` set the termination
      flag generates no chunk and collects nothing from the entropy
      sources, neither for a seed it returns nor for a seeding.],
    [`EsVerdictSound`], [A self test of an entropy source fails only for a
      broken source.],
    [`Progress`], [Every thread but the periodic worker finishes. No
      deadlock arises between the #ac("DRNG") lock, the node cleanup lock,
      the thread slot and the join in `esdm_fini`. No blocking request is
      left waiting for an #ac("ESDM") that a failure or `esdm_fini` keeps
      from becoming operational.],
    [`PeriodicRuns`], [A periodic worker on duty repeats the pass as long as
      nothing breaks and no stop request is set.],
    [`WorkerOnDuty`], [In a process with a thread pool, a request that
      passed the gate leaves a periodic worker on duty, as long as nothing
      breaks and no stop request is set.],
    [`FailureStopsWorker`], [After a recorded failure the periodic worker
      leaves permanently.],
    [`StopLeaves`], [After the stop request the periodic worker leaves
      permanently.],
    [`NoOutputAfterFailure`], [Not delivered by the code and expected to
      fail: no chunk or seed is returned at a moment after a failure was
      recorded.],
    [`NoInjectAfterFailure`], [Not delivered by the code and expected to
      fail: no injection is made at a moment after a failure was
      recorded.],
    [`NoStartAfterJoin`], [Not delivered by the code and expected to fail:
      no periodic worker starts after the join in `esdm_fini`.],
  ),
  caption: [Properties of the self test gate model],
) <tab:fv-selftest-properties>

#figure(
  table(columns: (auto, 1fr, auto, auto),
    table.header([Configuration], [Checks], [Result], [States]),
    [`GateEachChunk`], [The verdict checked before and after every chunk and before a seed is returned, the implementations breaking], [holds], [83,214],
    [`GateSeeding`], [Seedings and the reseed worker stopping on a recorded failure], [holds], [31,562],
    [`Periodic`], [The periodic self tests, one worker repeating its passes], [holds], [46,959],
    [`RequestStarts`], [As `Periodic`, without `esdm_init_monitor`: the first request that passes the gate starts the worker, which stays on duty], [holds], [36,782],
    [`ThreadFail`], [`thread_start` failing, requests restarting the worker], [holds], [10,447],
    [`Fini`], [`esdm_fini` with the worker, a request and the reseed worker; a worker started after the join], [holds], [21,134],
    [`FiniCalls`], [Two blocking requests and `esdm_get_seed` around `esdm_fini`, without entropy at `esdm_init`], [holds], [84,080],
    [`FiniCallsSeeded`], [As `FiniCalls`, with requests that do not wait and an #ac("ESDM") that `esdm_init` seeded], [holds], [49,098],
    [`EsLocked`], [`esdm_reinit` next to the self tests: the auxiliary pool self test reading under the pool lock], [holds], [303],
    [`Wait`], [A blocking request waiting for the first seed, a failure recorded meanwhile], [holds], [51,890],
    [`WaitWorker`], [As `Wait`, the failure recorded by the periodic worker], [holds], [44,732],
    [`WaitFini`], [A blocking request waiting for a seed that never comes, `esdm_fini` ending the wait], [holds], [5,790],
    [`TwoRequests` \ (slow)], [Two requests of two chunks and the #ac("RPC") self test, the implementations breaking], [holds], [287,713],
    [`HandoutWindow`], [A failure recorded after the check that follows the generation], [finds \ `NoOutputAfterFailure`], [≈ 6,000],
    [`InjectWindow`], [A failure recorded after the check before the injection], [finds \ `NoInjectAfterFailure`], [≈ 1,000],
    [`StartAfterJoin`], [A request starting the worker after the join in `esdm_fini`], [finds \ `NoStartAfterJoin`], [≈ 790],
  ),
  caption: [Configurations of the self test gate model and their results],
) <tab:fv-selftest-results>

#finding[The properties of table @tab:fv-selftest-properties hold in the
configurations of table @tab:fv-selftest-results, except the three that the
code does not deliver. The following results hold.

- Verdict: the verdict is final, and no failure is lost (`VerdictFinal`,
  `FailureKept`).
- Gate: nothing generated or collected before the first pass or after a
  recorded failure is returned (`OutputGated`, `GenerateGated`,
  `EntryGated`, `NoCryptoAfterFailure`).
- Periodic worker: at most one periodic worker runs. It repeats its passes
  and leaves after a failure or on the stop request (`WorkerMarked`,
  `PeriodicRuns`, `WorkerOnDuty`, `FailureStopsWorker`, `StopLeaves`).
- Progress: a blocking request returns after a failure, and no thread
  deadlocks (`WaitGated`, `Progress`).

One defect of version 1.2.3 is fixed. An output call made after `esdm_fini`
was not refused for that reason. Three calls first collected from the entropy
sources that `esdm_fini` had shut down: a blocking request in an #ac("ESDM")
that was not operational, every request for prediction resistance and
`esdm_get_seed`. `esdm_get_seed` returned the result. The output calls now
check the termination flag at their entry and around their waits and return
`-EOPNOTSUPP` (`FiniGated` in `FiniCalls` and `FiniCallsSeeded`).
]

#paragraph[Limits][Three configurations expect a violation and state what
the gate does not deliver. Further limits concern the model.]

- Output after a late failure: the verdict is read from an atomic variable.
  A failure recorded after the last check of a chunk or a seed does not
  withhold it. The output was produced before the failure was recorded but
  may be returned after it (`HandoutWindow`).
- Injection after a late failure: the same holds for an injection that
  passed its check. The #ac("DRNG") it seeds outputs nothing generated after
  the failure was recorded (`InjectWindow`).
- Worker started after the join: a request that read the stop request
  before `esdm_fini` set it starts the periodic worker after `esdm_fini`
  joined the threads. That worker finds the stop request before its first
  wait and runs no pass, and it uses nothing that `esdm_fini` releases
  (`StartAfterJoin`, `LateWorkerIdle`).
- Time to detection: between the moment an implementation breaks and the
  moment a self test records the failure, the gate withholds nothing. The
  interval of the periodic self tests bounds that time.
- Prediction resistance: the model has no request for prediction
  resistance. The test `esdm_fini_output_test` covers that call after
  `esdm_fini`.
- Return values: the model does not contain the value `-EOPNOTSUPP` that a
  call refused after `esdm_fini` returns. `FiniGated` states only what this
  call neither generates nor collects.
- `WorkerOnDuty` has no content in `Periodic`: `esdm_init_monitor` starts
  the worker there before any request does. `RequestStarts` has no
  `esdm_init_monitor`, so that the start at the entry of a request decides.

#paragraph[Sensitivity][Each of the following checks and guards was removed
in turn in a copy of the model. A configuration of table
@tab:fv-selftest-results then fails.]

- Without the check of the verdict under the #ac("DRNG") lock,
  `GateEachChunk` violates `GenerateGated`.
- Without the check after the generation or the one before a seed is
  returned, `GateEachChunk` violates `OutputGated`.
- Without the entry checks of `esdm_drng_get` and `esdm_get_seed`,
  `GateEachChunk` violates `EntryGated`.
- Without one of the three checks of a seeding and of the reseed worker,
  `GateSeeding` violates `NoCryptoAfterFailure`.
- Without the checks before and after the wait, `Wait` violates
  `WaitGated`.
- Without the failure or the termination in the condition of the wait,
  `Wait`, `WaitWorker` and `WaitFini` each reach a deadlock.
- Without the stop request in the loop of the periodic worker, `Fini`
  violates `LateWorkerIdle`.
- Without the leaving of the periodic worker after a failure, `ThreadFail`
  violates a liveness property.
- Without the compare and exchange of a passing verdict, `GateEachChunk`
  violates `FailureKept`.
- Without the pool lock in `esdm_aux_selftest`, `EsLocked` violates
  `EsVerdictSound`. Under this lock `esdm_aux_init` replaces the #ac("XOF")
  context in `esdm_reinit`.
- Without the check of the termination flag at the entry of the wait,
  `FiniCalls` violates `FiniGated`. Without the check in
  `esdm_drng_get_sleep`, `FiniCallsSeeded` does. Without the check in
  `esdm_get_seed`, both do.
- Without the idle step of the environment, `GateEachChunk` reports a
  deadlock, which shows that the deadlock check is effective there.
- Without the start of the periodic worker at the entry of a request,
  `RequestStarts` violates `WorkerOnDuty`. `Periodic` still passes.

#par(first-line-indent: 0pt)[The checks of the termination flag after the
wait and after the collection of `esdm_get_seed` concern a call in progress,
about which `FiniGated` states nothing.]
