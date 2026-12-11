#import "../template.typ": *

=== Status in Shared Memory <sec:fv-shm-status>

`tests/tla/EsdmShmStatus.tla` models `esdm/esdm_shm_status.c` together with
its readers, the poll checkers of the #ac("CUSE") daemons
(`frontends/cuse/cuse_device.c`) and the aux client
(`frontends/aux-client/esdm_aux_need_entropy.c`).

#paragraph[Purpose][The server publishes its status for other processes in a
System V shared memory segment under a fixed `ftok` key. The #ac("CUSE")
daemons and the aux clients read the segment and sleep on #ac("POSIX") named
semaphores, which the server posts after a change. Several threads of the
server and a signal handler change the status concurrently, and the server
and its readers start, exit and restart independently of each other. A
reader could therefore miss a change and sleep on, read a state that no
server holds any more or attach a segment to which no server writes. The
model checks that no change is lost on its way to a reader and that the
segment shows the state of the server once its threads are idle. It also
checks that the semaphores keep the values the protocol intends.]

#paragraph[Terms][The section uses the following terms for the segment and
for its readers.]

/ Status: The four fields of the segment that the readers follow: the
  version, the operational state, the need for entropy and the suspend
  generation.
/ Ready version: The value of the version field that declares the other
  fields valid (`ESDM_SHM_STATUS_VERSION`, 2). The server withdraws it, by
  storing 0, when it attaches the segment at its start and when it exits.
/ Need for entropy: The level of the auxiliary pool is below the write wakeup
  threshold (`esdm_need_entropy`).
/ Suspend notification: The request of the server that every reader looks at
  the status again. The server sends it on `SIGUSR1`, on a suspend or
  shutdown event of the kernel module and at its exit.
/ Suspend generation: The counter in the segment that the server increments
  for each suspend notification.
/ Owed post: A call of `sem_post`, a post for short, that a writer has yet
  to make for a change it has stored.
/ Level-triggered semaphore: The semaphore of the aux clients. The server
  posts it in every call of `esdm_shm_status_set_need_entropy` that finds
  entropy needed, not only when the need begins.
/ Poll checker: The thread of a #ac("CUSE") daemon that waits on the
  semaphore of the daemon and reads the status after each post, on behalf of
  the threads that wait in `poll` (the pollers).
/ Pass: One round of a poll checker: it reads the status and then waits on
  its semaphore.
/ Aux client: A process that waits in
  `esdm_aux_timedwait_for_need_entropy` until the #ac("ESDM") needs entropy.
/ Leftover segment: A segment, with its semaphores, that an earlier server
  left behind.

#paragraph[Model][The model has the following processes. One step of a
process is one access to an atomic variable or one system call.]

- The server starts, exits and restarts. Its start sets the disposition of
  `SIGUSR1`, creates the #ac("PID") file, attaches or creates the segment and
  the semaphores and runs `esdm_shm_status_init`. Its exit runs with or
  without the cleanup of the #ac("IPC") objects.
- The #ac("DRNG") thread holds the lock of the initial #ac("DRNG"). It
  changes the operational state and publishes it with
  `esdm_shm_status_set_operational`.
- The pool threads change the auxiliary pool and then call
  `esdm_shm_status_set_need_entropy`.
- The threshold thread changes the write wakeup threshold in
  `esdm_set_write_wakeup_bits` and then calls the same function.
- The handler of `SIGUSR1` and the thread of the event interface
  (`esdm_es_events.c`) both raise the suspend generation and post every
  semaphore.
- One or both #ac("CUSE") daemons start, and the poll checker of each makes
  its passes. A pass reads the suspend generation, the version, the
  operational state and the need for entropy in separate steps.
- The aux clients call `esdm_aux_timedwait_for_need_entropy`.
- The environment is the bounded behavior of these processes. A
  configuration fixes the number of restarts, of changes per thread, of
  suspend notifications and of calls per aux client.

#paragraph[Identities][Segments and semaphores have identities in the model.
`IPC_RMID` removes a segment from the key while the attached processes
retain it. `sem_unlink` removes a semaphore from its name while its holders
retain it. A process can therefore use a segment or a semaphore that no
other process can find any more.]

#paragraph[Abstractions][The model simplifies the code as follows.]

- All processes run under one user, so that the ownership checks are
  omitted.
- The poll checker reads the status in every pass as if a poller were
  registered. The registrations are the subject of section @sec:fv-cuse.
- The poller of a pass is assumed to have waited since the end of the pass
  that woke its predecessor. This is the earliest time at which the poller
  can have registered.
- The signal handler is one step. This is exact for the thread it interrupts
  and omits the concurrent steps of the other threads. The notification from
  the thread of the event interface runs the same code step by step and
  covers them.
- A `SIGUSR1` under the default disposition ends the server. The model
  records this outcome and does not follow that server further.
- An aux client makes a bounded number of calls. Where a configuration
  specifies it, a call may time out at any time. An aux client has no
  start-up in the model: it uses the first segment and the level-triggered
  semaphore from the beginning.
- The need for entropy changes only in the pool threads and in the threshold
  thread, each of which then publishes it. The code has a further cause,
  which the limits below state.
- In every configuration but `CuseEvictsFix`, the steps of the server from
  `shmget` to `shmat` and the start of a #ac("CUSE") daemon exclude each
  other. The limits below state what the systemd units guarantee.
- The model omits the status text with its length, the count of
  unprivileged threads and the shutdown of the readers. It omits the removal
  of a segment of another user and the recreation of a segment that is too
  small. It omits `esdm_reinit` except in `ReinitLocked`.

#paragraph[Deadlock and liveness][Every process of the environment is
bounded, and the model names its one legitimate final state.]

- The server runs, and every budget of the environment is spent.
- Every poll checker waits on its semaphore and has seen the published
  status and every suspend notification.
- Every aux client is done or waits while no entropy is needed.

#par(first-line-indent: 0pt)[A process that stutters in this state alone
makes every other state without successor a deadlock. The deadlock check of
TLC is therefore enabled in all configurations. It reports a permanently
lost wakeup even where a configuration lists no invariant. The liveness
properties assume weak fairness of every process.]

#figure(
  table(columns: (0.8fr, 2fr),
    table.header([Property], [Statement]),
    [`NoLostWakeup`], [A poll checker waits on its semaphore only after it
      has seen what its poll mask follows, or while a writer that stored a
      change has yet to post. Its three parts are `NoLostVersion` for the
      ready version, `NoLostStatus` for the operational state and the need
      for entropy and `NoLostSuspend` for the suspend notification owed to
      the poller.],
    [`OpFresh`], [Once the #ac("DRNG") thread is idle, the segment of a
      running server shows the operational state of that server.],
    [`NeedFresh`], [Once the pool threads and the threshold thread are idle,
      the segment of a running server shows the need for entropy of that
      server.],
    [`StatusFresh`], [A segment that shows the ready version shows the state
      of the attached server once its threads are idle, regardless of what
      a predecessor left in the segment.],
    [`Connected`], [A running server and a running #ac("CUSE") daemon use the
      same segment and the same semaphore.],
    [`SemBinary`], [The semaphore of a #ac("CUSE") daemon toggles between 0
      and 1.],
    [`LevelSemBinary`], [The level-triggered semaphore toggles between 0
      and 1. This statement does not hold (limits below).],
    [`SignalSurvived`], [No `SIGUSR1` ends the server. While the #ac("PID")
      file names the server, the signal is ignored or handled.],
    [`AuxNoLostWakeup`], [An aux client sleeps on the level-triggered
      semaphore only while no entropy is needed or while a post is owed.],
    [`AuxSpurious`], [An aux client is told to deliver entropy only if the
      segment showed the need during its call.],
    [Deadlock freedom], [No state but the final state is without successor.],
    [`Settles`], [Liveness: the system reaches the final state and stays in
      it.],
    [`SuspendReaches`], [Liveness: a suspend notification reaches the poller
      of every #ac("CUSE") daemon.],
    [`AuxWoken`], [Liveness: while the need for entropy lasts, a waiting aux
      client returns.],
  ),
  caption: [Properties of the shared memory status model],
) <tab:fv-shm-properties>

#figure(
  table(columns: (auto, 1fr, auto, auto),
    table.header([Configuration], [Checks], [Result], [States]),
    [`Writers`], [Two pool threads, the #ac("DRNG") thread and a suspend signal on a running server], [holds], [1,073,132],
    [`WritersWide` \ (slow)], [As `Writers`, two changes of the operational state], [holds], [2,699,830],
    [`WritersThread` \ (slow)], [As `Writers`, the suspend notification from a thread instead of the signal], [holds], [2,904,036],
    [`ThreadSuspend`], [The suspend notification from a thread, step by step, next to a pool thread and the #ac("DRNG") thread], [holds], [283,318],
    [`Thresh`], [Changes of the write wakeup threshold next to a pool thread and the #ac("DRNG") thread], [holds], [255,686],
    [`Restart`], [Restarts with `--keep_ipc` over a leftover segment, the #ac("CUSE") daemon starting before, between or after them], [holds], [180,808],
    [`SuspendRestart`], [Two suspend signals around a restart over a leftover segment], [holds], [71,823],
    [`TwoCuse`], [Both #ac("CUSE") daemons, the #ac("DRNG") thread and a suspend signal], [holds], [373,432],
    [`TwoCuseWriters`], [Both #ac("CUSE") daemons, a pool thread and a suspend signal], [holds], [423,300],
    [`TwoCuseRestart` \ (slow)], [Both #ac("CUSE") daemons over a restart with a leftover segment], [holds], [1,744,848],
    [`Aux`], [An aux client while the need for entropy changes twice], [holds], [18,540],
    [`Aux3`], [An aux client and three changes of the need, `Settles` and `AuxWoken`], [holds], [43,546],
    [`AuxRestart`], [An aux client over a restart with `--keep_ipc` and a leftover segment while the need changes twice], [holds], [774,017],
    [`TwoAuxFix`], [Two aux clients passing the wakeup on while the need lasts], [holds], [283,980],
    [`AuxTimeout`], [Two aux clients whose calls may time out at any time], [holds], [452,466],
    [`ReinitLocked`], [The snapshot of the initialization under the lock of the initial #ac("DRNG")], [holds], [21,676],
    [`CuseEvictsFix`], [A #ac("CUSE") daemon starting with the server, removing no segment], [holds], [1,893],
    [`EarlySignalFix`], [A suspend signal ignored from before the #ac("PID") file until its handler is installed], [holds], [5,193],
    [`Liveness`], [`Settles` over a restart with a pool thread and the #ac("DRNG") thread], [holds], [66,803],
    [`SuspendLiveness`], [`Settles` and `SuspendReaches` with a suspend signal around a restart], [holds], [26,327],
    [`TwoCuseLiveness`], [`Settles` and `SuspendReaches` with both #ac("CUSE") daemons and a suspend notification from a thread], [holds], [15,894],
    [`ThreadSuspendLiveness`], [`Settles` and `SuspendReaches` with a suspend notification from a thread and the #ac("DRNG") thread], [holds], [9,784],
    [`ThreshLiveness`], [`Settles` with changes of the threshold next to a pool thread], [holds], [9,970],
    [`TwoAuxLiveness`], [`Settles` and `AuxWoken` with two aux clients], [holds], [43,632],
    [`AuxTimeoutLiveness`], [`Settles` with an aux client whose calls may time out], [holds], [25,158],
    [`AuxLevelSem`], [The level-triggered semaphore with three changes of the need; harmless], [finds \ `LevelSemBinary`], [≈ 29,000],
    [`CleanupRace`], [Open: the cleanup at the exit without `--keep_ipc` and a starting #ac("CUSE") daemon], [finds \ `Connected`], [≈ 4,600],
  ),
  caption: [Configurations of the shared memory status model and their
    results],
) <tab:fv-shm-results>

#finding[Model checking found ten defects. Nine of them are defects of
version 1.2.3. They are fixed, and the model verifies the fixed code. The
tenth is open and is stated under the limits. Three results hold in the
configurations of table @tab:fv-shm-results.

- No lost wakeup: a writer stores its change before it reads the value of
  the semaphore. A post that the writer skips is therefore one that the
  poll checker has yet to consume (`NoLostWakeup`, `Settles`).
- Restart: after a restart of the server with `--keep_ipc`, the poll checker
  of a #ac("CUSE") daemon sees the status of the new server. This holds for
  a daemon that starts before, between or after the restarts (`Restart`,
  `Liveness`).
- Aux clients: a waiting aux client returns while entropy is needed, and it
  is told to deliver entropy only if the segment showed the need (`Aux3`,
  `TwoAuxLiveness`). The second part also holds across a restart with
  `--keep_ipc` (`AuxRestart`).

The nine defects of version 1.2.3 and their fixes are the following.

- Unlocked publication of the need: `esdm_shm_status_set_need_entropy`
  loaded the published flag, evaluated the need and stored it without a
  lock, although its callers run concurrently. The older evaluation could
  be stored last, and the segment then reported a need for entropy, or none,
  until the next call. A lock now covers the three steps (`Writers`,
  `NeedFresh`).
- Semaphore above 1: the test of the value and `sem_post` were two steps,
  and a restarting server posted every existing semaphore. A semaphore
  therefore rose above 1. Posts are now combined: a caller that finds
  another caller posting leaves its notification to that caller, which
  checks again after its post. The handler of `SIGUSR1` takes part, as no
  step blocks. A restarting server posts only a semaphore at 0. The result
  holds for the semaphores of the #ac("CUSE") daemons, which only the server
  posts (`Writers`, `Restart`, `SemBinary`).
- Stale post for the aux clients: the level-triggered semaphore kept its
  post when the need ended. The next call of
  `esdm_aux_timedwait_for_need_entropy` then returned 0 although no entropy
  was needed. With two aux clients, one post woke only one of them. A woken
  client now returns only while the need lasts and passes the wakeup on to
  the next waiter. Otherwise it continues to wait (`TwoAuxFix`,
  `TwoAuxLiveness`, `AuxSpurious`, `AuxNoLostWakeup`).
- Version published too early: `esdm_shm_status_init` published the ready
  version before it refreshed the operational state and the need for
  entropy. Over the segment of an operational predecessor, a reader saw the
  #ac("ESDM") as operational although it was not. The version is now
  published last, and the semaphores of the #ac("CUSE") daemons are posted
  once more after it. The post is needed because the poll mask of a daemon
  follows the version. Without it, a poll checker could make its pass while
  the version was withdrawn and find it published before waiting. The
  checker would then wait without having seen the status of the new server,
  and no post would be owed (`Restart`, `StatusFresh`, `NoLostVersion`).
- Snapshot outside the lock: `esdm_shm_status_init` took its snapshot of the
  operational state outside the lock of the initial #ac("DRNG"). A newer
  state that a seeding thread published in the meantime was overwritten
  permanently. Only `esdm_reinit` of the library reached this case. The
  snapshot is now taken under the lock (`ReinitLocked`, `OpFresh`).
- Segment removed by a reader: a #ac("CUSE") daemon or an aux client removed
  a segment without attachment as stale. When it started while the server
  attached, it removed the segment that the server then used and created its
  own, to which no process wrote. Readers now leave a segment in place: they use
  one that root or their own user created with at least the size of the
  status and fail on any other. The leftover of a crashed server is trusted
  until the server takes it over. This fix is the absence of code: no reader of the model has a step
  that removes a segment, and no configuration can detect a return of the
  removal. One configuration runs the start of a daemon across the start of
  the server and checks the other properties there (`CuseEvictsFix`).
- Early signal: a `SIGUSR1` between the creation of the #ac("PID") file and
  the initialization terminated a server without #ac("PID") namespace. The
  server now ignores the signal from before the #ac("PID") file names it
  until the handler is installed. In the model, a signal that arrives under
  the default disposition ends the server, and the property states that none
  does (`EarlySignalFix`, `SignalSurvived`).
- One-shot suspend trigger: the suspend notification was a one-shot trigger
  in the segment. A daemon cleared the trigger when it read it in
  `esdm_cuse_get_pollmask`, which the poll handler called for every poll and
  the poll checker in a pass with a registered handle. Both #ac("CUSE")
  daemons attach the same segment. The daemon that read the trigger first
  cleared it, and the checker of the other daemon, woken by its own
  semaphore, found none and left its pollers asleep. A starting server
  cleared the trigger as well, and with it the notification of the exit of
  its predecessor for a checker that had not yet run. With one daemon, one
  open file and no restart the trigger was sufficient. The segment now holds
  a generation counter that only the server writes, by incrementing it, and
  that a server taking over a segment retains. Each daemon compares the
  counter with the generation it has acted on, which it sets to the
  generation loaded at the start of a pass. The layout of the segment
  changed accordingly, hence version 2 (`TwoCuse`, `TwoCuseLiveness`,
  `SuspendRestart`, `NoLostSuspend`).
- Threshold change not published: a change of the write wakeup threshold
  changes the need for entropy without a change of the auxiliary pool. This
  change was not published, and the segment kept the old need until the next
  change of the pool. `esdm_set_write_wakeup_bits` now publishes it
  (`Thresh`, `ThreshLiveness`, `NeedFresh`).
]

#paragraph[Limits][The results have the following limits.]

- One defect is open. Without `--keep_ipc`, the cleanup at the exit tests
  for attachments and removes in two steps. A #ac("CUSE") daemon that starts
  in between keeps a removed segment and an unlinked semaphore
  (`CleanupRace`). System V offers no removal conditional on attachments, so
  that a fix needs readers that validate and reattach. The systemd units
  pass `--keep_ipc`, so that the cleanup does not run there. The race
  requires a server started without `--keep_ipc` that exits while a
  #ac("CUSE") daemon starts.
- The residual risk of the open defect concerns the status only. A daemon
  affected by the race reads a status that is no longer updated, so that its
  `poll` and its blocking reads follow a stale state until it is restarted.
  Random numbers are not affected, as they are obtained over the #ac("RPC")
  interface.
- The level-triggered semaphore is not binary. An aux client that passes a
  wakeup on posts it too, with its own test of the value and its own post.
  The semaphore reaches 2 with three changes of the need (`AuxLevelSem`,
  `LevelSemBinary`). The only cost is one additional wakeup, as a woken
  client checks the flag (`Aux3`).
- `Connected` cannot be violated in the 13 configurations that list it with
  the result "holds". All of them pass `--keep_ipc`, and the model then has
  no step that removes a segment from the key or a semaphore from its name.
  The property has content only in `CleanupRace`.
- `NeedFresh` holds in the code only up to the next round of the #ac("ES")
  monitor. Entropy of the auxiliary pool becomes outdated by time alone, and
  every reader of the pool level retires outdated entropy in
  `esdm_aux_avail_entropy`. The need for entropy then changes without a
  publication. The segment shows the old need until `esdm_aux_monitor` or the
  next operation on the pool publishes it.
- The aux clients are checked across a restart in one configuration, for the
  safety properties only (`AuxRestart`). The same configuration with a
  suspend signal was run once and did not complete within six minutes, with
  no violation in about four million states. Its liveness variant did not
  complete within eight minutes. No configuration combines an aux client
  with a suspend notification or with the start of a client.
- The model assumes an order of the starts that the systemd units do not
  enforce. The units of the #ac("CUSE") daemons name the server unit in
  `After=`, and the server unit has no `Type=` that reports the end of the
  initialization. A daemon can therefore start while the server attaches the
  segment, with or without `--keep_ipc`. Only `CuseEvictsFix` has this overlap. Six further configurations
  were run once with the overlap and hold as well (`Restart`, `Liveness`,
  `SuspendRestart`, `SuspendLiveness`, `EarlySignalFix`, `ReinitLocked`).

#paragraph[Consistency checks][One property holds by the construction of
the model (section @sec:fv-models) and shows nothing about the code beyond
the reading of one step. `NoOwedIdle` states that a writer that is idle owes
no post, so that every store is followed by its posts. The model notes an
owed post at each store and clears the note on every return of the post
function `_esdm_shm_status_up`, whether or not the function posted. The
property therefore fails only when a call of the post function is removed
from the model, which is how the sensitivity runs below use it.]

#paragraph[Sensitivity][The model has no switches. Each guard below was
removed in a scratch copy of the model, and the suite was run against the
copy once, not as part of the suite.]

- Without the post after the version, `Restart` and `CuseEvictsFix` violate
  `NoLostWakeup`, and `Liveness` reaches a deadlock.
- Without the refresh of the need for entropy in `esdm_shm_status_init`,
  `Restart` and `CuseEvictsFix` violate `StatusFresh`.
- Without the refresh of the operational state, `Restart` violates
  `StatusFresh`.
- Without the posts after a store of the operational state, `CuseEvictsFix`
  and `Thresh` violate `NoOwedIdle`, and `Liveness` reaches a deadlock.
- Without the post of the second #ac("CUSE") semaphore, `TwoCuse` violates
  `NoOwedIdle`, and `TwoCuseLiveness` reaches a deadlock.
- With the generation that the checker marks as seen taken at the end of its
  pass instead of at the start, `SuspendRestart` and `ThreadSuspend` violate
  `NoLostWakeup`, and `TwoCuseLiveness` reaches a deadlock.
- With the generation reset by a starting server, `SuspendRestart` violates
  `NoLostWakeup`.
- Without the notification at the exit, `Restart` violates `NoLostWakeup`.
- Without the post of the level-triggered semaphore, `Aux` and `TwoAuxFix`
  violate `NoOwedIdle`.
- Without the wakeup that an aux client passes on, `TwoAuxFix` violates
  `AuxNoLostWakeup`, and `TwoAuxLiveness` reaches a deadlock.
- With a re-check of the aux client that ignores the flag, `Aux` and
  `TwoAuxFix` violate `AuxSpurious`.
- Without the lock of `esdm_shm_status_set_need_entropy`, `Writers`
  violates `NeedFresh`.
- With posts that are not combined, `Writers` and `Restart` violate
  `SemBinary`.
- With the snapshot of the operational state taken outside the lock of the
  initial #ac("DRNG"), `ReinitLocked` violates `StatusFresh`.
- Without the step that ignores `SIGUSR1` before the #ac("PID") file,
  `EarlySignalFix` violates `SignalSurvived`. With the step, the quick
  configurations pass with the state counts of table @tab:fv-shm-results.

#par(first-line-indent: 0pt)[Two guards are not required for any property of
this model. The first is the post that re-synchronizes an existing semaphore
at the start. The post after the version reaches the same checker later, and
the re-synchronization only shortens the time for which the checker shows
the status of the predecessor. The second is the withdrawal of the version
at the exit, which serves the `poll` of the #ac("CUSE") daemons (section
@sec:fv-cuse). The publication after a change of the write wakeup threshold
was not removed in a copy of the model.]
