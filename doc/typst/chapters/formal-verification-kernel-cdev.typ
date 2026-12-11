#import "../template.typ": *

=== Character Devices of the Kernel Module esdm_cdev <sec:fv-kernel-cdev>

`tests/tla/EsdmKernelCdev.tla` models the function `esdm_cdev_read` and the
poll functions of `kernel/esdm_cdev/esdm_cdev_main.c`.

#paragraph[Purpose][The kernel module `esdm_cdev` provides the devices
`/dev/esdm_random`, `/dev/esdm_urandom` and `/dev/esdm_pr`, which serve
random numbers of the #ac("ESDM") running in user space. Each read sends a
request to the #ac("ESDM") and learns from the answer whether the
#ac("ESDM") is operational. A blocking read of `/dev/esdm_random` waits until
the #ac("ESDM") is operational, and a work item queries the #ac("ESDM")
meanwhile and wakes the waiting readers. `/dev/esdm_pr` serves readers such
as QEMU, which read whenever `poll` reports the device readable and abort on
an unexpected error. Readers, pollers and work items run concurrently. A
wakeup could be lost, so that a reader sleeps forever, or a reader of
`/dev/esdm_pr` could spin on a device that has no data. The model checks
that every waiting reader and poller is woken and that `poll` of
`/dev/esdm_pr` does not report the device readable too early.]

#paragraph[Terms][The section uses the following terms.]

/ Operational flag: The variable `esdm_cdev_operational`. It states whether
  the #ac("ESDM") is operational as far as the module knows. The reads and
  the watcher set it from the answers of the #ac("ESDM").
/ Waiter: A reader that sleeps in the function `esdm_cdev_wait_operational`
  until the operational flag is set. The variable `esdm_cdev_waiters` counts
  the waiters.
/ Watcher: The delayed work item `esdm_cdev_watch`. While a waiter or a
  poller waits, it queries the state of the #ac("ESDM"), sets the operational
  flag and wakes the sleepers.
/ Prediction resistant read: A read of `/dev/esdm_pr`, or a read of
  `/dev/esdm_random` through a file opened with `O_SYNC`. The prediction
  resistance #ac("DRNG") serves it and delivers no more than its entropy
  sources have just provided.
/ Empty read: A prediction resistant read that found nothing. Its request
  returned no data or failed, or the read is one of `/dev/esdm_pr` with
  `O_NONBLOCK` that obtained no memory.
/ Back-off: The 50 ms (`ESDM_CDEV_PR_RETRY_MS`) after an empty read during
  which `poll` of `/dev/esdm_pr` reports the device not readable. An empty
  read begins the back-off if none is running. Further empty reads do not
  prolong it. A prediction resistant read that obtains data ends it.
/ Wake work: The delayed work item `esdm_cdev_pr_wake`. It wakes the pollers
  of `/dev/esdm_pr` after the back-off.
/ Good environment: The state of the environment from which on the
  #ac("ESDM") is reachable, operational and delivers prediction resistant
  data, and nothing changes any more.

#paragraph[Model][The model has four kinds of participants and an
environment.]

- A reader runs `esdm_cdev_read` on `/dev/esdm_random`, `/dev/esdm_urandom`
  or `/dev/esdm_pr`, blocking or with `O_NONBLOCK`. A reader of
  `/dev/esdm_random` may have opened it with `O_SYNC`. The allocation of a
  read may fail.
- A poller calls `poll` on `/dev/esdm_random` (`esdm_cdev_poll`) or on
  `/dev/esdm_pr` (`esdm_cdev_pr_poll`) and waits until the device is
  readable.
- The watcher runs when a reader or a poller has queued it.
- The wake work runs when an empty read has queued it.
- The #ac("ESDM"), the signals and the time are the environment. Until the
  environment turns good, the #ac("ESDM") stops, restarts, turns operational
  or not and runs out of prediction resistant data at any time. Every
  request may fail or return nothing, and signals arrive. The environment
  may turn good at any time and need never do so.

#paragraph[Wait queues][The wait queues follow the kernel. A waiter is
queued before it checks the operational flag, unless a signal is pending. A
wakeup removes the waiter from the queue. A poller stays queued until its
`poll` returns.]

#paragraph[Back-off][The function `esdm_cdev_pr_result` handles the result of
a prediction resistant read. For the empty read that begins the back-off, it
records the end of the back-off and queues the wake work with a delay of
50 ms. For an empty read that finds the back-off running, it changes nothing
and queues nothing. A wake work that runs while a back-off is running queues
itself again for the rest of the back-off. Otherwise it wakes the pollers.
The pollers are therefore woken only after the back-off. A blocking
prediction resistant read sleeps 50 ms after an empty answer and then
continues its loop, which ends the read when a signal is pending.]

#paragraph[Abstractions][The model simplifies the code as follows.]

- A request to the #ac("ESDM") is one step with the contract of
  `esdm_cdev.h`: data, nothing, an error or `-ERESTARTSYS` with a signal
  pending. The reader acts on the answer in later steps. The model of
  section @sec:fv-kernel-cdev-conn checks the connections behind a request.
- Time is a flag for the 50 ms. One step of time ends the back-off and the
  50 ms of every earlier empty read.
- A wake work that runs within a back-off only queues itself again. The
  model therefore keeps the wake work queued until no back-off is running.
  The delay of the wake work beyond the back-off is omitted.
- `esdm_cdev_pr_result` looks at the back-off and begins it in one step. In
  the code two reads may both find no back-off. They then begin the same
  back-off, and the second queueing changes nothing.
- The wake work looks at the back-off and wakes the pollers in one step.
- The 50 ms sleep of a blocking prediction resistant read takes no step. The
  read continues its loop at any time, as after an early wakeup.
- The delays of the watcher are omitted.
- A read requests one chunk, and `copy_to_user` succeeds.
- A `poll` waits for readability without timeout or signal and leaves the
  wait queues when it returns.
- The model omits the writes, the #ac("IOCTL", pl: true), `/proc/esdm`,
  module unload, a failing `copy_to_user`, `/dev/esdm_urandom` opened with
  `O_SYNC` and epoll, whose entry stays on the wait queue while it watches.

#paragraph[Deadlock and liveness][Every configuration is checked for
deadlocks. A good environment with every read and `poll` returned idles in
an explicit step, and every other state without a successor is reported. The
environment can always step before it turns good. Turning good is one of
these steps and leaves the module unchanged, so that a module that hangs
before that step is in a deadlock after it. The liveness properties assume
weak fairness of every reader, poller and work item and of the passing of
the 50 ms.]

#figure(
  table(columns: (0.8fr, 2fr),
    table.header([Property], [Statement]),
    [`PrBackoff`], [After an empty read with `O_NONBLOCK` has returned
      `EAGAIN`, the poll function of `/dev/esdm_pr` does not report the
      device readable during the back-off that the read began or found
      running. The obligation ends when a read obtains data. The model
      records the obligation when the read returns and checks it when the
      poll function decides.],
    [`WaitersCount`], [The count of waiters equals the number of readers in
      `esdm_cdev_wait_operational`.],
    [`WaitQueue`], [A reader on the wait queue is in its wait, and a poller
      on a wait queue is in its `poll`.],
    [`NoLostWakeup`], [Once the environment is good, no waiter sleeps while
      nothing but time can happen.],
    [`ReadsReturn`], [Once the environment stays good, every read returns.],
    [`PollsReturn`], [Once the environment stays good, every `poll` returns
      readable.],
    [`SignalEnds`], [A read with a signal pending returns, regardless of the
      state of the #ac("ESDM").],
    [`WatcherStops`], [Once every read and `poll` has returned, the watcher
      stops querying the #ac("ESDM"), regardless of its state.],
    [`SyncBackoff`], [`PrBackoff` for the poll function of
      `/dev/esdm_random` on a file opened with `O_SYNC`. The code does not
      deliver this, and only `SyncPoll` lists the property.],
  ),
  caption: [Properties of the `esdm_cdev` device model],
) <tab:fv-kernel-cdev-properties>

#figure(
  table(columns: (auto, 1fr, auto, auto),
    table.header([Configuration], [Checks], [Result], [States]),
    [`Kick` \ (slow)], [A blocking and a non-blocking reader of `/dev/esdm_random`, liveness], [holds], [639,303],
    [`KickSafety`], [As `Kick`, invariants and deadlock only], [holds], [639,303],
    [`WaitSignal`], [A blocking reader of `/dev/esdm_random`, a signal ends its wait, liveness], [holds], [49,014],
    [`WaitSignalKick` \ (slow)], [As `Kick` with a signal, liveness], [holds], [2,336,957],
    [`Poll`], [A poller of `/dev/esdm_random` next to a non-blocking reader, liveness], [holds], [54,509],
    [`Pr`], [`/dev/esdm_pr` polled and read with `O_NONBLOCK`, as QEMU does, a signal, liveness], [holds], [149,842],
    [`PrAlloc`], [As `Pr` without signal, the read may obtain no memory, liveness], [holds], [88,816],
    [`PrTwice`], [As `Pr` without signal, two reads: the second finds the back-off of the first running or begins one, or a read with data ends it, liveness], [holds], [241,794],
    [`PrBlock` \ (slow)], [Blocking and non-blocking readers of `/dev/esdm_pr`, a signal, liveness], [holds], [392,938],
    [`PrBlockSafety`], [As `PrBlock`, invariants and deadlock only], [holds], [392,938],
    [`PrSleep`], [A blocking reader of `/dev/esdm_pr` that continues after its sleep, a signal, no memory, liveness], [holds], [10,556],
    [`Sync`], [A non-blocking reader of `/dev/esdm_random` with `O_SYNC`, a poller of `/dev/esdm_pr`, a signal, liveness], [holds], [149,842],
    [`SyncBlock` \ (slow)], [Blocking and non-blocking readers of `/dev/esdm_random` with `O_SYNC`, a signal, liveness], [holds], [392,938],
    [`Urandom` \ (slow)], [Blocking and non-blocking readers of `/dev/esdm_urandom`, liveness], [holds], [345,002],
    [`UrandomSafety`], [As `Urandom`, invariants and deadlock only], [holds], [345,002],
    [`SyncPoll`], [`poll` of `/dev/esdm_random` with `O_SYNC` after an empty read], [finds \ `SyncBackoff`], [≈ 14,000],
  ),
  caption: [Configurations of the `esdm_cdev` device model and their results],
) <tab:fv-kernel-cdev-results>

#finding[The properties hold in the configurations of table
@tab:fv-kernel-cdev-results whose result is "holds". The module is new in
version 1.2.4, so that the results include no defect of a release. One
behavior is open and is stated under the limits. Three results depend on
measures of the code.

- Trigger of the watcher: every read that is not prediction resistant sets
  the operational flag from its own answer. A non-blocking read may have
  received an empty answer before the #ac("ESDM") turned operational. This
  read may clear the flag after the watcher has set it and stopped. The
  function `esdm_cdev_set_operational` therefore triggers the watcher when
  it clears the flag while a waiter or a poller waits. A waiter that then
  checks the flag is woken (`NoLostWakeup`, `ReadsReturn`, `Kick`,
  `WaitSignalKick`).
- Back-off without memory: a read of `/dev/esdm_pr` with `O_NONBLOCK` that
  obtains no memory is an empty read. It begins the back-off, or finds it
  running, before it returns `EAGAIN` (`PrBackoff`, `PrAlloc`).
- Wakeup after the back-off: an empty read that finds the back-off running
  queues nothing. The wake work of the read that began the back-off queues
  itself again while a back-off is running, and it stays queued when a read
  with data ends the back-off. The poller is therefore woken once the
  back-off is over (`PollsReturn`, `Pr`, `PrTwice`).

The `cdev` virtual machine test reaches neither the read without memory nor
a sleep of a blocking prediction resistant read that ends early.
]

#paragraph[Limits][The results have the following limits.]

- The back-off applies to `/dev/esdm_pr` only. A read of `/dev/esdm_random`
  with `O_SYNC` begins and ends the back-off as a read of `/dev/esdm_pr`
  does (`Sync`). The function `esdm_cdev_poll` does not evaluate the file
  flags. A caller that polls `/dev/esdm_random` through a file opened with
  `O_SYNC | O_NONBLOCK` and reads whenever it is readable is therefore not
  delayed after an empty read (`SyncPoll`). `/dev/esdm_urandom` has no poll
  function. The code is left unchanged, since this caller can use
  `/dev/esdm_pr`.
- The model cannot distinguish a back-off that begins with the first empty
  read from one that every empty read prolongs. Time is one flag, and one
  step of time ends the 50 ms of every earlier empty read. That further
  empty reads do not prolong the back-off is taken from the code.
- `PrBackoff` can be violated only in `Pr`, `PrAlloc`, `PrTwice` and `Sync`,
  the configurations with a poller of `/dev/esdm_pr`. It has no content in
  the other configurations that list it.
- A read of `/dev/esdm_pr` with `O_NONBLOCK` returns `-EFAULT` when
  `copy_to_user` fails. The model has no failing `copy_to_user`.
- `WatcherStops` covers `poll` only. The wait queue entry of epoll stays
  while epoll watches the descriptor, and the watcher then continues while
  the #ac("ESDM") is not operational.
- The early end of the 50 ms sleep of a blocking prediction resistant read is
  no step of the model. `PrSleep` shows that the read returns and that a
  signal ends it, not what an early wakeup does.

#paragraph[Consistency checks][Two properties hold by the construction of
the model (section @sec:fv-models) and show nothing about the code beyond
the reading of one step.]

- `ReadResult`: a read returns data, `ERESTARTSYS` or `ENOMEM`, `EAGAIN`
  only with `O_NONBLOCK` and the error of the request only from
  `/dev/esdm_urandom`. A read of `/dev/esdm_pr` with `O_NONBLOCK` returns
  data or `EAGAIN` only. The step that returns builds its value by the
  mapping that the property allows.
- `RestartSignal`: a read returns `ERESTARTSYS` only with a signal pending.
  Every step of the model that chooses this value does so under a pending
  signal, and only the return clears the signal.

#paragraph[Sensitivity][Guards of the code were removed one at a time in
copies of the model. The unchanged model passes its quick configurations
with the state counts of table @tab:fv-kernel-cdev-results.]

- The trigger of the watcher when a read clears the operational flag:
  `NoLostWakeup` fails (`KickSafety`).
- The same trigger in `esdm_cdev_wait_operational` or in the watcher:
  `KickSafety` holds. `esdm_cdev_wait_operational` triggers the watcher
  unconditionally afterwards, and the watcher queues itself again while a
  reader waits. Of the three callers of `esdm_cdev_set_operational`, only
  the read requires the trigger.
- The back-off in the poll function of `/dev/esdm_pr`: `PrBackoff` fails
  (`Pr`, `Sync`, `PrTwice`).
- The beginning of the back-off by an empty read: `PrBackoff` fails (`Pr`,
  `Sync`).
- The beginning of the back-off by a read without memory: `PrBackoff` fails
  (`PrAlloc`).
- The queueing of the wake work: the poller ends in a deadlock (`Pr`,
  `PrAlloc`).
- The wake work queueing itself again within a back-off: the poller ends in
  a deadlock (`Pr`, `PrTwice`). The wake work then wakes the poller within
  the back-off, and nothing wakes it afterwards.
- The wake work staying queued when a read obtains data: the poller ends in
  a deadlock (`PrTwice`). `Pr` holds in this copy, since it has one read.
- The end of the back-off by a read that obtains data: nothing fails
  (`PrTwice`, `Sync`). The device then becomes readable up to 50 ms late.
- The decrement of the count of waiters when a signal ends the wait:
  `WaitersCount` fails (`WaitSignal`).
- The removal of the queue entry when a signal ends the wait: `WaitQueue`
  fails (`WaitSignal`).
- The look of the wait at the signal: `SignalEnds` fails (`WaitSignal`).
- The condition that the watcher queues itself only while somebody waits:
  `WatcherStops` fails (`WaitSignal`, `Poll`).

#par(first-line-indent: 0pt)[`ReadsReturn` and `PollsReturn` were not shown
to fail on their own: the changes that leave a read or a `poll` waiting end
in a deadlock or in `NoLostWakeup`.]
