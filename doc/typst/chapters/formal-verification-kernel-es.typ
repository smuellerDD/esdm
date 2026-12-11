#import "../template.typ": *

=== Entropy Buffer of the Kernel Module esdm_es <sec:fv-kernel-es>

`tests/tla/EsdmKernelEs.tla` models the event rings of
`kernel/esdm_es/esdm_es_ring.c`, the #ac("SP") 800-90B health tests of
`esdm_health.c` (section @sec:health-tests) and the extraction of
`esdm_es_drbg.c`.

#paragraph[Purpose][The kernel module `esdm_es` collects the time stamps of
interrupts and of scheduler events as entropy. A hook takes a time stamp on
each of these events, passes it to the health tests and stores it in a ring
of its #ac("CPU"). A reader in user space fetches the entropy by #ac("IOCTL"): the
module hashes the stored time stamps and reports the entropy they carry. The
hooks run on every #ac("CPU") while a reader extracts, and a health test
failure or a notifier may discard the stored time stamps at any moment. A
time stamp could then be counted twice, or the module could report entropy
for time stamps that a failed health test has invalidated. The model checks
that neither happens, that no context waits forever and that no hook writes a
ring after module exit has freed it.]

#paragraph[Terms][The section uses the following terms.]

/ Sample: A time stamp that a hook takes when it starts.
/ Event: A sample that its hook has stored in the ring of its #ac("CPU").
/ Credit: The entropy that a request reports for the events it hashed. A
  request is credited in full or returns nothing.
/ Reset: A call of the function `esdm_es_ring_reset`. It discards the events
  of all rings under the ring lock and increments the generation.
/ Generation: The number of resets so far. A request compares the generation
  at its start with the generation at its end.
/ Start-up counter: The variable `sp80090b_startup_blocks`. It holds the
  number of #ac("APT") windows that the entropy source has to complete
  before the start-up test has passed. At zero the start-up test has passed.
/ Failure window: The #ac("APT") window in which a health test failure
  occurred. Until it ends, the start-up counter is one above
  `ESDM_SP80090B_STARTUP_BLOCKS`.
/ Change in progress: A change of the start-up counter whose reset of the
  rings has not finished. The variable `sp80090b_resetting` counts the changes
  in progress.
/ Health test gate: The check of the function
  `esdm_sp80090b_startup_complete_es`. It passes only while the start-up
  counter is zero, no change is in progress and no permanent failure has
  occurred.
/ Permanent failure: A health test failure that reaches the permanent cutoff.
  It sets the flag `permanent_failure` of the entropy source, which is never
  cleared.
/ Survivor: An event that a ring holds after a reset although its sample was
  taken before that reset. Its hook stored it after the reset had run. The
  hook may run on another #ac("CPU"), or it may be the hook that performed
  the reset itself.

#paragraph[Model][The model has five kinds of contexts and an environment.]

- An interrupt producer per #ac("CPU") is a hook in hard interrupt context.
  It runs `esdm_time_process`: it takes a sample, passes it to
  `esdm_health_test` and stores it with `esdm_es_ring_add`, which takes no
  lock.
- A scheduler producer is the hook `esdm_sched_randomness` in task context,
  which `try_to_wake_up` calls. It disables interrupts and then runs
  `esdm_time_process`. One configuration has a scheduler producer
  (`Sched`). The interrupt producer of the same #ac("CPU") then stands for
  the scheduler hook that a wakeup from an interrupt calls, since both write
  the same ring.
- A reader is a caller of the #ac("IOCTL") that fetches entropy. It holds the
  mutex `esdm_cdev_lock` and runs `esdm_es_drbg_pool_extract`. The reader
  reads the generation, passes the health test gate and checks the available
  events. For each block it collects events, hashes them and releases them.
  At the end it passes the health test gate again and compares the
  generation.
- The notifier stands for the reboot, power management and #ac("VM")
  generation notifiers. It performs a reset at any time.
- Module exit runs `esdm_es_irq_module_exit` once the device is closed. It
  unregisters the hook, waits with `synchronize_rcu` and frees the rings.
- The health tests and the #ac("DRBG") are the environment. Any sample may
  fail the #ac("APT") or the #ac("RCT") and may end an #ac("APT") window,
  and a failure may be permanent. A seed or generate operation of the
  #ac("DRBG") of a reader may fail.

#paragraph[Health tests][A health test failure calls
`esdm_sp80090b_startup_restart`. This function sets the start-up counter to
one above `ESDM_SP80090B_STARTUP_BLOCKS` and performs a reset, unless the
counter already had this value. The end of an #ac("APT") window calls
`esdm_sp80090b_startup`, which decrements the start-up counter and performs a
reset when the failure window ends. While the counter reads zero,
`esdm_sp80090b_startup` returns at once. A permanent failure first sets its
flag in `esdm_sp80090b_permanent_failure` and then restarts the start-up test
like any failure. A sample that finds the flag set is dropped before the
health tests. Each access to the start-up counter and to the count of changes
in progress is one step of the model. Where a permanent failure can occur,
the health test gate reads the flag first, in a step of its own. The start-up
counter starts at one of three values: zero for a start-up test that passed
before, `ESDM_SP80090B_STARTUP_BLOCKS` as in the code or one above it for a
failure window.]

#paragraph[Contexts][The model follows the contexts as far as the locking
relies on them. An interrupt starts only while interrupts are enabled on its
#ac("CPU"). A task context does not step while an interrupt runs on its
#ac("CPU"). The ring lock disables interrupts and preemption on the
#ac("CPU") of its holder. The reader holds the ring lock on the last
#ac("CPU"), the notifier and module exit on the first one.]

#paragraph[Abstractions][The model simplifies the code as follows.]

- The model has the rings and the health state of one entropy source. In the
  code, the interrupt source and the scheduler source share the ring code and
  the health code, and each has rings and a health state of its own.
- A slot of a ring holds no time stamp. It holds a ghost record: whether the
  slot is unused and when its sample was taken relative to the failures and
  the resets.
- The oversampling arithmetic is reduced to a count. A block is credited when
  it has collected the number of events it needs.
- One or two readers stand for the descriptors of the device, which the mutex
  `esdm_cdev_lock` serializes.
- `ESDM_SP80090B_STARTUP_BLOCKS` is 2 in the code. It is 1 in every
  configuration except `Blocks2`.
- Within one sample, the failure precedes the end of the window, as in the
  #ac("APT"). The #ac("RCT") failure of a sample that ended a window is the
  failure of the next sample of that #ac("CPU").
- A failing sample is stored or dropped. A passing sample is always stored
  unless its ring is full: the stuck test and the #ac("RCT") reset of a
  passing sample are omitted.
- The reset that a reader requests by #ac("IOCTL") is no step of its own.
  The resets of the notifier, which occur at any time, include it.
- The model omits #ac("CPU") hotplug, the timer #ac("GCD"), the time stamp
  of the previous event (`last_timestamp`), the registration work of the
  #ac("DRBG") and the testing interfaces. It also omits the panic, the
  deferred messages, the restart of the #ac("RCT") and of the #ac("APT")
  window by a permanent failure and the reset that module exit performs
  before it frees the rings.

#paragraph[Deadlock and liveness][Every context is bounded: a producer takes
a number of samples, a reader issues a number of requests and all of them
end. Every configuration checks for deadlocks. `Termination` is checked in
addition by `Failure`, `Permanent`, `Sticky`, `WindowEnd`, `Blocks2`,
`Idle`, `Boot`, `Resets`, `Sched` and `Unload`. It is omitted from the larger
configurations because of their run time and from the configurations with a
state constraint, which truncates behaviors. As every context is bounded and
no step repeats, the deadlock check finds a context that waits forever in
these configurations as well.]

#figure(
  table(columns: (0.8fr, 2fr),
    table.header([Property], [Statement]),
    [`NoOverrun`], [No producer writes a slot that holds an event which was
      not consumed. Two producers that interleave on one #ac("CPU") would do
      so.],
    [`NoStaleCredit`], [Every event that a credited block hashed was in its
      ring and had not been delivered or discarded before. No event is
      credited twice when producers, reader and resets race.],
    [`HashIntact`], [No slot of a credited block was overwritten between its
      collection and its hash.],
    [`CreditBound`], [The number of events credited never exceeds the number
      of events that the producers stored.],
    [`NoEventLost`], [Every stored event stays in its ring until a block that
      hashed it is released or a reset discards it. By design, a sample that
      finds its ring full is not stored. The events of a released block are
      consumed also when the #ac("DRBG") or the request fails afterwards.],
    [`NoPreResetCredit`], [No credited event was sampled before a reset that
      completed before the request compared the generation at its end. The
      reset may have run before the request or during it. Survivors are
      exempt.],
    [`NoPreFailureCredit`], [No credited event was sampled before a health
      test failure that preceded the last pass of the request through the
      health test gate. Survivors are exempt.],
    [`NoWindowCredit`], [No credited event was sampled within a failure
      window. Survivors are exempt.],
    [`NoWindowCreditStrict`], [No credited event was sampled within a failure
      window, survivors included. The code does not deliver this
      (`Survivor`).],
    [`FailureDiscards`], [Once `esdm_sp80090b_startup_restart` has performed
      the reset of the first failure of a window, no ring holds an event
      sampled before that failure. Survivors are exempt.],
    [`WindowDiscards`], [Once `esdm_sp80090b_startup` has performed the reset
      at the end of a failure window, no ring holds an event sampled within
      that window. Survivors are exempt.],
    [`StartupGate`], [No request is credited before the start-up test has
      passed for the first time.],
    [`NoStartupCredit`], [No request is credited while the start-up counter
      is not zero, also after a failure has restarted the start-up test. A
      request is exempt if a failure set the counter after the last pass of
      the request through the health test gate.],
    [`NoPermanentCredit`], [No request that begins after a permanent failure
      was detected is credited.],
    [`NoPermanentStore`], [No sample that enters `esdm_health_test` after the
      flag of a permanent failure was set is stored. The sample that set the
      flag may be stored.],
    [`NoIdleChange`], [While the start-up test has passed and no failure has
      begun, no change is in progress. An #ac("APT") window that ends at run
      time therefore fails no request.],
    [`SurvivorBound`], [After a reset, each ring holds at most one survivor
      per producer of its #ac("CPU").],
    [`NoSelfDeadlock`], [No interrupt waits for the ring lock while a task
      context of its own #ac("CPU") holds it.],
    [`NoUseAfterFree`], [No hook writes a ring after module exit has freed
      it.],
    [Deadlock freedom], [No state is reached in which a context waits and no
      other context can step. As every context is bounded, a context that
      waits forever for a lock, the mutex or the hooks ends in a state of
      this kind.],
    [`Termination`], [Under weak fairness, every context finishes: no
      request, hook, notifier or module exit waits forever.],
  ),
  caption: [Properties of the `esdm_es` buffer model],
) <tab:fv-kernel-es-properties>

#figure(
  table(columns: (auto, 1fr, auto, auto),
    table.header([Configuration], [Checks], [Result], [States]),
    [`Health` \ (slow)], [A failure, its window and the start-up test], [holds], [8,786,931],
    [`Failure`], [A failure while a request runs], [holds], [377,853],
    [`Permanent`], [A permanent failure while a request runs: the flag, the restart and the dropped samples], [holds], [684,721],
    [`Sticky`], [One #ac("CPU"): after a permanent failure the source stores no further sample, and a request that begins afterwards is credited nothing], [holds], [51,712],
    [`WindowEnd`], [The end of a failure window and the last window of the start-up test, starting within the failure window], [holds], [173,895],
    [`Blocks2`], [The same with the start-up counter of the code: a window between the two that neither resets nor passes], [holds], [198,736],
    [`SecondFailure`], [A further failure within a failure window], [holds], [4,818,379],
    [`ThreeCpus`], [Three #ac("CPU", pl: true), two resets outstanding at once, under the state constraint `TwoStalled`], [holds], [2,748,602],
    [`ThreeCpusWide` \ (slow)], [Three #ac("CPU", pl: true), the order free, under the state constraint `FewSamples`], [holds], [17,753,096],
    [`ThreeCpusFull` \ (slow)], [Three #ac("CPU", pl: true) without constraint, one sample each and one event per block], [holds], [112,970,609],
    [`Boot`], [The start-up test from the initial value of the counter, no failure], [holds], [22,171],
    [`Startup` \ (slow)], [The same with a failure during or after it, its window and the start-up test again], [holds], [8,729,147],
    [`Idle`], [Windows that end at run time, without a failure], [holds], [19,914],
    [`Resets`], [A notifier reset, failing seeds, two blocks of one event], [holds], [198,048],
    [`Discard`], [A collection that finds too few events after a reset, then a second request], [holds], [1,947,508],
    [`TwoReaders`], [Two readers serialized by the #ac("IOCTL") mutex, a notifier reset], [holds], [717,762],
    [`Sched`], [The scheduler hook in task context and in interrupt context on one #ac("CPU"), interrupts off in the hook], [holds], [18,100],
    [`Unload`], [Module exit: the hooks unregistered, `synchronize_rcu`, the rings freed], [holds], [5,435],
    [`Survivor`], [The last sample of a failure window, a survivor of the reset of its own hook (documented)], [finds \ `NoWindowCreditStrict`], [≈ 120,000],
  ),
  caption: [Configurations of the `esdm_es` buffer model and their results],
) <tab:fv-kernel-es-results>

#finding[The buffering and the health test gate hold in the configurations
of table @tab:fv-kernel-es-results whose result is "holds". Two defects of
version 1.2.3 are fixed. Four results hold.

- Buffering: the rings lose no event and deliver none twice, also with
  resets at any point of an extraction (`NoEventLost`, `NoStaleCredit`,
  `HashIntact`, `Resets`, `Discard`). Two readers under the #ac("IOCTL")
  mutex credit no event twice (`TwoReaders`).
- First start-up test: no request is credited before the start-up test has
  passed for the first time (`StartupGate`, `Boot`, `Startup`). This is the
  rule of #ac("SP") 800-90B section 4.2 @sp80090b that the samples drawn
  during the start-up tests are not available for normal operations until
  the tests are completed.
- Interrupts: the scheduler hook disables interrupts, so that a scheduler
  hook called from an interrupt does not interleave with it (`NoOverrun`,
  `Sched`). The ring lock disables interrupts, so that no interrupt waits
  for a lock that its own #ac("CPU") holds (`NoSelfDeadlock`, `Failure`).
- Module exit: `esdm_es_irq_module_exit` waits for the running hooks with
  `synchronize_rcu` before it frees the rings (`NoUseAfterFree`, `Unload`).

The two defects of version 1.2.3 are the following.

- Health test gate (low severity). In version 1.2.3 a request passed the
  health test gate once, at its entry. A health test failure after that
  discarded the events and restarted the start-up test, while the request
  continued. The request then credited events that were sampled after the
  failure, during the start-up test. Version 1.2.4 closes the gate with the
  five measures listed below (`NoWindowCredit`, `NoPreFailureCredit`,
  `NoStartupCredit`, `Health`, `Failure`, `WindowEnd`, `SecondFailure`).
- Permanent failure. In version 1.2.3 a permanent failure restarted the
  start-up test like any other failure, so that the entropy source delivered
  again once the test had passed. #ac("SP") 800-90B section 4.3 requirement 2
  @sp80090b requires it to produce no outputs (section @sec:90b-43-2). The
  assessment of the entropy sources stated this defect as a deviation, and
  the model did not find it. In version 1.2.4 the permanent failure sets a
  flag that is never cleared. The flag closes the health test gate and makes
  `esdm_health_test` drop every later sample (`NoPermanentCredit`,
  `NoPermanentStore`, `Permanent`, `Sticky`).

The health test gate of version 1.2.4 rests on five measures.

- Second pass: `esdm_es_drbg_pool_extract` passes the health test gate again
  at its end, before it compares the generation.
- Changes in progress: `esdm_sp80090b_startup_restart` and
  `esdm_sp80090b_startup` count a change in progress from before they change
  the start-up counter until after their reset. The health test gate is
  closed while a change is in progress.
- Early return: `esdm_sp80090b_startup` returns while the start-up counter
  reads zero, before it counts a change in progress. A window that ends
  after the start-up test therefore fails no concurrent request
  (`NoIdleChange`, `Idle`).
- Reset at the failure: the first failure of a window performs a reset. No
  event from before the failure remains in a ring once
  `esdm_sp80090b_startup_restart` has returned (`FailureDiscards`). A further
  failure within the failure window performs no reset (`SecondFailure`).
- Reset at the end of the failure window: `esdm_sp80090b_startup` performs a
  second reset there (`WindowDiscards`).

The count of changes in progress is needed when a #ac("CPU") is delayed
between its change of the start-up counter and its reset. A hypervisor that
deschedules a virtual #ac("CPU") can cause this delay. The other
#ac("CPU", pl: true) may then complete the remaining windows, so that the
counter reads zero while the events of the failure window are still in the
rings. Three configurations check this case with three
#ac("CPU", pl: true).

- `ThreeCpus`: the first #ac("CPU") stalls in the failure before its reset
  and the second at the end of the failure window before its reset. The
  third passes the start-up test while the generation is unchanged. A state
  constraint selects this scenario: only the first #ac("CPU") fails, and the
  others sample after that failure, which follows the start of the request.
- `ThreeCpusWide`: the roles of the three #ac("CPU", pl: true) are kept and
  the order is free. The third #ac("CPU") takes two samples, and a block
  needs two events.
- `ThreeCpusFull`: no constraint, one sample per #ac("CPU") and one event
  per block.

With a permanent failure, the other properties of the health test gate hold
as for any failure (`Permanent`). The flag is set before the start-up
counter is changed. A request that does not see the flag therefore overlaps
the failure, and the change of the counter and its reset fail this request.
]

#paragraph[Limits][The results have the following limits.]

- Survivors are credited: a survivor stays in its ring and is credited
  later, also after a failure and the start-up test (`Survivor`).
  `SurvivorBound` limits their number. The comment of `esdm_es_ring_reset`
  states the survivor that a hook stores concurrently with the reset.
- A survivor needs no race. The hook that ends a failure window performs the
  reset and stores its own sample afterwards. The last sample of every
  failure window is therefore a survivor. The same holds for a sample that
  fails the #ac("APT") and ends its window.
- `Sticky` does not check the flag in the health test gate. The dropped
  samples keep the start-up counter above zero there, so that the gate stays
  closed without the flag. `Permanent` checks the flag in the gate.
- No configuration combines a scheduler producer with the health tests. A
  scheduler hook that performs a reset is not checked.
- `Blocks2` is the only configuration with the start-up counter of the code.
  It starts within a failure window and has no failure of its own.
- The properties about failures and the start-up test have no content in
  `Discard`, `Resets`, `Sched`, `TwoReaders` and `Unload`, which run without
  the health tests.
- `NoOverrun` can be violated only in `Sched`, the configuration with two
  producers on one #ac("CPU").
- `NoSelfDeadlock` has no content in `Boot` and `Idle` either, where no
  producer performs a reset.
- `StartupGate` has content only in `Blocks2`, `Boot`, `SecondFailure`,
  `Startup` and `WindowEnd`, where the start-up test has not passed at the
  start.
- `NoIdleChange` has content only in `Health`, `Idle`, `Sticky` and the
  three configurations with three #ac("CPU", pl: true).
- The model is sequentially consistent. The code obtains the order it relies
  on from fully ordered atomic operations, from `smp_mb__after_atomic` and
  `smp_mb__before_atomic` around the count of changes in progress and from
  acquire reads in `esdm_sp80090b_startup_complete_es`. The model assumes
  this order and does not check it against the memory model of the kernel.
- Three #ac("CPU", pl: true) with two samples each and no constraint are not
  among the configurations: a run did not end within the time allowed.

#paragraph[Sensitivity][Guards were removed one at a time in a copy of the
model. The unchanged model passes its quick configurations with the state
counts of table @tab:fv-kernel-es-results. With each of the following guards
removed, a quick configuration fails.]

- The test for a full ring in `esdm_es_ring_add`: `NoEventLost` fails
  (`Sched`). `NoOverrun` holds in this copy.
- The disabling of interrupts in the scheduler hook: `NoOverrun` fails
  (`Sched`). `NoStaleCredit`, `HashIntact` and `CreditBound` fail in this
  copy as well when each is listed alone.
- The disabling of interrupts by the ring lock: `NoSelfDeadlock` fails
  (`Failure`).
- The comparison of the generation in `esdm_es_ring_release`: `NoEventLost`
  fails (`Resets`).
- The comparison of the generation at the end of the request:
  `NoPreResetCredit` fails (`Resets`).
- The reset of one of the rings: `NoEventLost` fails (`Failure`), and
  `SurvivorBound` fails when it is listed alone.
- The clearing of the pending mask in `esdm_es_ring_discard`: `NoEventLost`
  fails (`Discard`).
- The wait of module exit in `synchronize_rcu`: `NoUseAfterFree` fails
  (`Unload`).
- The reset at the first failure of a window: `FailureDiscards` fails
  (`Failure`).
- The reset at the end of the failure window: `WindowDiscards` fails
  (`WindowEnd`). `NoPreFailureCredit` fails when it is listed alone
  (`SecondFailure`).
- The second pass through the health test gate: `NoWindowCredit` fails
  (`Failure`).
- The start-up counter in the health test gate: `StartupGate` fails
  (`Boot`), and `NoWindowCredit` fails (`Failure`, `WindowEnd`).
  `NoStartupCredit` fails when it is listed alone (`Blocks2`).
- The start-up counter in the health test gate outside the failure window:
  `NoStartupCredit` fails (`ThreeCpus`). Without `NoStartupCredit`,
  `ThreeCpus` holds in this copy. No other property covers a credit during
  the start-up test that follows the failure window.
- The count of changes in progress in the health test gate: `NoWindowCredit`
  fails (`WindowEnd`, `ThreeCpus`).
- The early return of `esdm_sp80090b_startup`: `NoIdleChange` fails
  (`Idle`).
- The drop of the samples after a permanent failure: `NoPermanentStore`
  fails (`Sticky`, `Permanent`).
- The flag of the permanent failure in the health test gate:
  `NoPermanentCredit` fails (`Permanent`). `Sticky` holds in this copy.

#par(first-line-indent: 0pt)[One further run changed a property and no
guard. With the exemption of survivors restricted to the hooks that do not
perform the reset, `NoPreResetCredit` fails (`WindowEnd`). The survivor that
needs no race therefore occurs. `Termination` was not shown to fail on its
own.]
