#import "../template.typ": *

=== CUSE Frontends <sec:fv-cuse>

`tests/tla/EsdmCuse.tla` models the #ac("CUSE") daemons behind `/dev/random`
and `/dev/urandom` (`frontends/cuse/cuse_device.c`, `cuse_random.c`,
`cuse_urandom.c`) together with the kernel side of #ac("FUSE") poll and
interrupts.

#paragraph[Purpose][A #ac("CUSE") daemon provides `/dev/random` or
`/dev/urandom` as a character device in user space. The kernel forwards each
`read`, `poll` and #ac("IOCTL") of a user process as a request to a worker
thread of the daemon. The daemon obtains random numbers from the server and
learns the state of the server from the status segment of section
@sec:fv-shm-status, which it reads without a lock. While the #ac("ESDM") is
not operational, a blocking read waits in its worker thread, and a thread in
`poll` sleeps until the daemon notifies the kernel. A thread could therefore
sleep in `poll` through the event it waits for, a read could wait although
it must not and waiting reads could occupy every worker thread. The model
checks that no thread in `poll` misses its event and that reads, polls and
#ac("IOCTL", pl: true) return when they should. It checks both also while
the server exits, is killed and starts.]

#paragraph[Terms][The section uses the following terms for `poll` and for
the threads of the daemon.]

/ Poller: A thread of a user process that waits in `poll` on the device, for
  `POLLIN` or for `POLLOUT`.
/ Probe: A `poll` that does not wait, because another descriptor of the same
  call was ready. It issues one request.
/ Poll handle: The token that the kernel sends with a poll request while a
  thread waits on the file. A notification on the handle wakes every poller
  of the file. A request without a waiting thread carries no handle.
/ Registration: The entry in which the daemon keeps the poll handle of a
  file together with the events its pollers wait for.
/ Poll mask: The events that the daemon derives from the status in
  `esdm_cuse_get_pollmask`: `POLLIN` while the #ac("ESDM") is operational
  and `POLLOUT` while it needs entropy. Without the ready version the poll
  mask follows the kernel device. It shows every event while a suspend
  notification is pending.
/ Poll checker: The thread of the daemon that waits on the status semaphore.
  After each post it makes a pass over the registrations and notifies the
  handles whose events the poll mask shows.
/ Re-check: The second reading of the poll mask in `esdm_cuse_poll`, after
  the registration and under the poll lock.
/ Worker: A #ac("FUSE") worker thread of libfuse. It serves one request at a
  time.
/ Kernel device: The device `/dev/random` or `/dev/urandom` of the kernel. A
  read of the daemon uses it when the server does not answer.
/ Ready version: The value of the version field by which a server declares
  the status segment valid. The exit of the server withdraws it.
/ Suspend generation: The counter of the status segment that the server
  increments for each suspend notification (section @sec:fv-shm-status). The
  daemon keeps the generation it has acted on in `esdm_cuse_suspend_seen`.

#paragraph[Model][The model has the following participants.]

- The user threads call `poll`, `read` with and without `O_NONBLOCK` and a
  privileged #ac("IOCTL") on one open file. A reading thread may receive a
  signal.
- The kernel puts a polling thread on the poll wait queue of the file and
  requests a notification only while a thread waits there. It queues the
  requests and hands an interrupt to the workers before any other request.
- The workers form a bounded pool. A worker runs `esdm_cuse_poll`, which
  replies, registers the poll handle and makes the re-check. It runs
  `esdm_cuse_read_internal`, which calls the server under the reader side of
  the privilege lock and repeats the call while the answer is `-EAGAIN`. It
  runs the privileged #ac("IOCTL") under the writer side of that lock.
- The poll checker makes a pass after each post of the status semaphore, and
  every second while no server publishes its status.
- The server is the environment. It changes its state and publishes it,
  increments the suspend generation, exits, is killed and starts. The
  #acs("RNG") of the kernel is ready from the start or becomes ready during
  the run.

#paragraph[Reads of the status][The daemon reads the status segment without
a lock, and the server may change any field between two reads. In
`esdm_cuse_poll` the model therefore reads five values in separate steps.
The first three are the version, the operational flag or the state of the
kernel device and the need for entropy. The last two are the suspend
generation of the segment and the generation the daemon has acted on. The poll checker reads the two generations in one
step, because only the checker writes the generation acted on. In a
configuration without a poller for `POLLOUT`, the model skips the read of
the need for entropy, which no thread uses there. The pass of the checker,
its marking of the suspend generation as acted on, its inspection of the
version and its wait on the semaphore are separate steps. The exit and the
start of the server follow `esdm_rpc_server_fini`, `esdm_shm_status_exit`
and `esdm_shm_status_init` statement by statement, as the daemon observes
every intermediate state of the segment.]

#paragraph[Abstractions][The model simplifies the code as follows.]

- A call to the server under the reader lock is one step. After an
  #ac("RPC") error the read goes to the kernel device, where it blocks until
  the #acs("RNG") of the kernel is ready.
- A store to the status segment and the post that follows it are one step.
  The protocol of the posts is the subject of section @sec:fv-shm-status.
- A lock operation shares its step with the adjoining access where it
  commutes with the steps of the other threads.
- All threads share one file and hence one registration.
- Time is not modeled. The waits of `esdm_cuse_poll_wait` and of the poll
  checker are steps.
- The environment is one sequential process, which completes a change before
  it begins the next one. A suspend notification, or the #acs("RNG") of the
  kernel turning ready, therefore never falls inside an exit or a start of
  the server. Neither falls between a change of the operational state and
  its publication.
- The model has one daemon. Section @sec:fv-shm-status covers the second
  daemon that reads the same suspend generation.
- The model omits `O_SYNC`, `write` (it never waits), the information
  #ac("IOCTL", pl: true), `release`, the initialization handshake, the
  shutdown, a timeout of `poll` and a failed allocation of the registration.
  It omits `esdm_reinit`, which the server does not call.

#paragraph[Deadlock and liveness][Every thread is weakly fair. Strong
fairness is assumed in one place only: where `esdm_cuse_poll` takes the poll
lock, which the poll checker takes and releases repeatedly while no server
publishes. With weak fairness there, `ServerDownFix`, `KernelLater` and
`StartRaceInFix` fail. The environment is not obliged to begin a change,
only to complete one it began. Every liveness property therefore also covers
the runs in which the server remains as it is, in particular remains down.
Deadlock checking is enabled in every configuration. The model rests when
every call has returned, apart from a `poll` whose event the status does not
show while a read would wait. A stuttering step is enabled in exactly these
states, and TLC reports every other state without a successor as a deadlock.
Two situations keep the model stepping and hide a hang from the deadlock
check. The first is the pass of the poll checker every second while no
server publishes, and the second is a read that waits by repeating its call.
The liveness properties cover both.]

#figure(
  table(columns: (0.8fr, 2fr),
    table.header([Property], [Statement]),
    [`WaiterCovered`], [A thread asleep in `poll` is covered by a registered
      poll handle for its events or by a poll request still under way.],
    [`PollReadable`], [`poll` reports `POLLIN` only if, at one of the reads of
      the status its answer comes from, a read would not have waited or the
      status showed the #ac("ESDM") operational.],
    [`NonblockNeverWaits`], [A read with `O_NONBLOCK` never waits. It neither
      repeats its call after `-EAGAIN` nor reads the kernel device before the
      #acs("RNG") of the kernel is ready.],
    [`PollNotStuck`], [No state without further steps leaves a poller asleep
      although the status shows its event or a read would not wait. The
      property names what the deadlock check reports.],
    [`InterruptNotStuck`], [Once the server changes nothing any more and a
      read would wait, no interrupt stays unread while every worker waits in
      a read.],
    [`PollWakes`], [A poller wakes once the status shows its event
      permanently.],
    [`PollLive`], [A poller for `POLLIN` wakes once a read would permanently
      not wait.],
    [`SuspendWakes`], [A suspend notification that the daemon has not acted
      on wakes the pollers registered meanwhile.],
    [`SuspendReaches`], [A suspend notification that the daemon has not acted
      on wakes every thread asleep in `poll`, whether registered yet or
      not.],
    [`ReadsReturn`], [A read returns once it would permanently not wait.],
    [`InterruptHonored`], [A read whose thread received a signal returns.
      The limits below state where this does not hold.],
    [`IoctlsReturn`], [A privileged #ac("IOCTL") returns.],
    [`ProbesReturn`], [A probe is answered.],
  ),
  caption: [Properties of the #ac("CUSE") frontend model],
) <tab:fv-cuse-properties>

#figure(
  table(columns: (auto, 1fr, auto, auto),
    table.header([Configuration], [Checks], [Result], [States]),
    [`Poll`], [Pollers for `POLLIN` and `POLLOUT`, two workers, while the status changes], [holds], [2,407,603],
    [`PollWide` \ (slow)], [As `Poll`, with a second change of the need for entropy], [holds], [6,009,495],
    [`TwoPollers`], [Two pollers for `POLLIN`, two workers: one registration serves both], [holds], [119,516],
    [`PollLiveness`], [Pollers wake once their event holds permanently], [holds], [63,737],
    [`NullHandleFix`], [A poll without handle leaving the registration alone], [holds], [90,440],
    [`NonblockFix`], [A read with `O_NONBLOCK` returning `-EAGAIN`], [holds], [8,660],
    [`ExhaustFix`], [More workers than blocking reads: an interrupt is read], [holds], [7,465],
    [`Interrupt`], [A blocking read interrupted while a worker is free], [holds], [395],
    [`Reads`], [Reads and a privileged #ac("IOCTL") while the server exits, starts and turns operational], [holds], [93,460],
    [`ReadsKernelLater`], [The server gone before the kernel #acs("RNG") is ready: a blocking read returns once it is], [holds], [732],
    [`ServerDownFix`], [The server gone, permanently or until a new one starts: poll follows the kernel device], [holds], [9,363],
    [`KernelLater`], [The server gone before the kernel #acs("RNG") is ready: the pass every second wakes the poller], [holds], [3,879],
    [`UrandomPollFix`], [`/dev/urandom` before the #ac("ESDM") is operational: poll follows the kernel device], [holds], [360],
    [`UrandomWaitFix`], [`/dev/urandom` reading the kernel device once the #ac("ESDM") stopped], [holds], [1,745],
    [`StartRaceFix`], [Exit and start, the post after the version: a poller for `POLLOUT` wakes], [holds], [10,104],
    [`StartRaceInFix`], [Exit and start of a server that is operational at once: a poller for `POLLIN` wakes], [holds], [23,341],
    [`KilledRestart`], [A killed server and its successor: a poller for `POLLOUT` wakes], [holds], [6,587],
    [`RestartPoll` \ (slow)], [Pollers for `POLLIN` and `POLLOUT` over an exit and a start in any state], [holds], [669,973],
    [`RestartTwice` \ (slow)], [Pollers for `POLLIN` and `POLLOUT` over two exits and starts], [holds], [5,375,108],
    [`SuspendPoll`], [Suspend notifications and a poller: each wakes it, no wakeup is lost], [holds], [12,030],
    [`SuspendPollWide` \ (slow)], [Suspend notifications, pollers for `POLLIN` and `POLLOUT`, status changes], [holds], [1,325,164],
    [`SuspendRaceFix`], [A suspend notification between the answer to a poll and its registration: the re-check notifies], [holds], [930],
    [`SuspendRestart`], [The suspend notification of an exit, kept over the start of a server], [holds], [21,821],
    [`Exhaust`], [The remaining limit: as many blocking reads as workers, 1024 now], [finds \ `InterruptNotStuck`], [≈ 590],
    [`Killed`], [The remaining limit: a killed server, poll following its status], [finds \ `PollNotStuck`], [≈ 300],
    [`KernelNotReady`], [The remaining limit: no server, the kernel #acs("RNG") not ready, a non-blocking read waiting], [finds \ `NonblockNeverWaits`], [≈ 350],
    [`Suspend`], [By design: the suspend notification], [finds \ `PollReadable`], [≈ 190],
  ),
  caption: [Configurations of the #ac("CUSE") frontend model and their
    results],
) <tab:fv-cuse-results>

#finding[Seven defects of version 1.2.3 are fixed in the code that the model
verifies, one of them only by a bound. One of the seven is shared with the
model of section @sec:fv-shm-status. Four results hold in the configurations
of table @tab:fv-cuse-results.

- No lost wakeup: when every poll carries a handle, the registration and the
  poll checker lose no wakeup of the status (`Poll`, `PollLiveness`,
  `TwoPollers`, `WaiterCovered`). This also holds while the server exits, is
  killed and starts (`StartRaceFix`, `StartRaceInFix`, `KilledRestart`,
  `RestartPoll`).
- No deadlock: neither the poll lock nor the privilege lock deadlocks
  (`Reads`).
- Suspend: a suspend notification wakes every thread asleep in `poll`
  (`SuspendPoll`, `SuspendRaceFix`, `SuspendRestart`, `SuspendReaches`).
- Fallback of `/dev/urandom`: a read of `/dev/urandom` that waits for a
  reseed keeps its getter. The answer of the getter directs the read to the
  kernel device when the #ac("ESDM") ceases to be operational
  (`UrandomWaitFix`).

The seven defects of version 1.2.3 and their fixes are the following.

- Poll without a handle: `esdm_cuse_poll` replaced the registration of the
  file also for a poll that carried no handle, which the kernel sends when
  no thread waited on the file at that moment. When the poll of a waiting
  thread registered between the reply and the registration of the poll
  without a handle, its handle was destroyed. The thread then slept through
  every change of the status. A poll without a handle is now only answered
  (`NullHandleFix`, `WaiterCovered`).
- `O_NONBLOCK` ignored: `esdm_cuse_read_internal` ignored `O_NONBLOCK`.
  Before the #ac("ESDM") was operational, a non-blocking read of
  `/dev/random` waited like a blocking read, whereas the kernel returns
  `-EAGAIN`. The read now returns `-EAGAIN` or the data read so far. The
  model records a non-blocking read that repeats its call as a violation
  (`NonblockFix`, `NonblockNeverWaits`).
- Workers exhausted: a read waits in its worker. libfuse from version 3.12
  on runs at most 10 workers by default (`FUSE_LOOP_MT_DEF_MAX_THREADS` in
  its `lib/fuse_loop_mt.c`), and version 1.2.3 used this default. Ten
  blocking reads before the #ac("ESDM") was operational occupied all workers. No
  worker then read the interrupt of a signaled reader, which could not be
  interrupted. The daemon now sets the limit to 1024 with
  `ESDM_CUSE_MAX_THREADS`. With more workers than blocking reads, the
  interrupt is read and the read returns (`ExhaustFix`, `InterruptHonored`).
  The limit that remains is stated below.
- Readability from the status alone: `poll` derived readability from the
  published status alone, but a read falls back to the kernel device. After
  an exit of the server before the #ac("ESDM") was operational, and on
  `/dev/urandom` before it was, reads returned data while `poll` never
  reported `POLLIN`. The exit now withdraws the ready version. Without the
  ready version, and on `/dev/urandom` while the #ac("ESDM") is not
  operational, `poll` follows the kernel device. The poll checker then makes
  a pass every second, which wakes a poller when the #acs("RNG") of the
  kernel becomes ready with no server running (`ServerDownFix`,
  `UrandomPollFix`, `KernelLater`, `PollLive`).
- One-shot suspend trigger: the suspend notification was a one-shot trigger
  in the status segment. `esdm_cuse_get_pollmask` cleared the trigger when
  it read it, in `esdm_cuse_poll` for every poll and in a pass of the poll
  checker with a registration. A starting server reset the trigger as well.
  A server that started before the poll checker had passed thereby revoked
  the notification of the exit of its predecessor, and a registered poller
  remained asleep. Section @sec:fv-shm-status describes the second daemon
  that lost the trigger to the first. The notification is now a generation
  that only the server increments and that a starting server retains. The
  daemon compares it with the generation it has acted on, which only the
  poll checker sets (`SuspendRestart`, `SuspendWakes`).
- No check after the registration: `esdm_cuse_poll` read the status, replied
  and then registered the handle, without reading the status again. A change
  of the status or a suspend notification between the reading and the
  registration reached no thread. The poll checker found no registration,
  and the poller slept until the next change of the status. `esdm_cuse_poll`
  now makes the re-check. It notifies the handle when the poll mask shows an
  event of the registration, and also when the suspend generation is newer
  than the generation the poll was answered with. The second test is needed
  because the poll checker may have acted on the notification while the poll
  was not yet registered (`PollLiveness`, `SuspendRaceFix`, `SuspendPoll`,
  `SuspendReaches`).
- Events of the last poll only: a registration held the events of the last
  poll on the file and dropped those of an earlier poll. The kernel has one
  poll handle per file. With two threads in `poll` on one file for different
  events, the poll checker tested the events of the later thread only, and
  the earlier thread slept through its event. `esdm_cuse_poll` now keeps the
  events of the registration it replaces. It notifies the new handle at once
  when the poll mask shows one of them (`Poll`, `PollLiveness`,
  `WaiterCovered`).
]

#paragraph[Limits][Four limits of the code remain, each shown by a
configuration. The further items state what the configurations do not
check.]

- A suspend notification reports `POLLIN` before the #ac("ESDM") is
  operational, by design (`Suspend`, `PollReadable`). The exit of the server
  is a suspend notification as well, and it remains pending until the poll
  checker has acted on it. `PollReadable` is therefore not claimed where the server
  exits while the #acs("RNG") of the kernel is not ready, nor where a server
  starts after an exit.
- A server that is killed withdraws nothing. Reads use the kernel device
  while `poll` keeps following the status that the dead server left, until a
  new server starts (`Killed`, `PollNotStuck`, `KilledRestart`).
- The daemon reads the kernel device through a blocking descriptor. With no
  server running and the #acs("RNG") of the kernel not yet ready, a read of
  `/dev/random` waits there regardless of its flags, so that a read with
  `O_NONBLOCK` waits (`KernelNotReady`, `NonblockNeverWaits`). The read
  returns once the #acs("RNG") of the kernel is ready (`ReadsKernelLater`).
  In the model a signal does not end this wait, and no configuration has a
  signal there.
- As many blocking readers as workers still occupy every worker, and the
  interrupt of a signaled reader then stays unread (`Exhaust`,
  `InterruptNotStuck`). Polls and #ac("IOCTL", pl: true) wait as well, as no
  worker is free for any request. `Exhaust` has neither and shows the
  interrupt only. libfuse before 3.12 has no limit and starts a worker
  whenever none is idle: the device stays responsive there, and every
  blocked reader holds a thread.
- The residual risk of the worker limit concerns availability only. While
  the #ac("ESDM") is not operational, 1024 blocked readers of `/dev/random`
  make the device unresponsive to signals, polls and #ac("IOCTL", pl: true)
  until it becomes operational. Starting consumers after
  `esdm-wait-until-fully-seeded.service` (section @sec:usage-boot-gate) or
  reading with `O_NONBLOCK` avoids this. A fix requires reads that wait
  without holding a worker.
- `PollReadable` cannot be violated in the 14 configurations that list it
  with the result "holds". Eight of them have no poll for `POLLIN`
  (`ExhaustFix`, `Interrupt`, `KilledRestart`, `NonblockFix`, `Reads`,
  `ReadsKernelLater`, `StartRaceFix`, `UrandomWaitFix`). In the other six
  the server neither exits nor starts nor sends a suspend notification. The
  step of the model that puts `POLLIN` into the poll mask there also reads
  the state that justifies it (`Poll`, `PollWide`, `PollLiveness`,
  `TwoPollers`, `NullHandleFix`, `UrandomPollFix`).
- Three further properties have content in few of the configurations that
  list them. `NonblockNeverWaits` has content only in `NonblockFix` and
  `KernelNotReady`, the two configurations with a non-blocking read.
  `InterruptNotStuck` can be violated only in `Exhaust`: `ExhaustFix` and
  `Interrupt` have more workers than reads, and the other configurations
  have no signal. `PollWakes` has no content in `ServerDownFix` and
  `SuspendRestart`, where the status never shows the event of the poller.

#paragraph[Sensitivity][The model has no switches. Each guard below was
removed in a copy of the model, and a configuration of the default run then
fails.]

- The post after the version: a starting server posts after it has published
  the ready version (section @sec:fv-shm-status). Without that post,
  `StartRaceFix`, `StartRaceInFix` and `KilledRestart` reach a deadlock. A
  poll checker that took the last post of the start while the version was
  still withdrawn evaluates the kernel device instead of the status. An
  `esdm_cuse_poll` that makes its re-check in that window does the same. The
  checker
  then finds the version and waits on the semaphore with no post owed. A
  poller whose event the new server published before the version sleeps
  until the next change of the status.
- Without the fallback mask, `ServerDownFix` fails.
- Without the pass every second, `KernelLater` fails.
- Without the re-check, `PollLiveness` reaches a deadlock.
- With the events of the replaced registration dropped instead of kept,
  `PollLiveness` violates `WaiterCovered`.
- Without the notification that `esdm_cuse_poll` sends when the poll mask
  shows an event of the registration it replaces, `PollLiveness` violates
  `WaiterCovered`.
- Without the capture of the suspend generation at the start of a pass,
  `SuspendPoll` fails.
- Without the bit of the suspend generation in the poll mask, `SuspendPoll`
  fails.
- Without the post of the exit, `ServerDownFix` fails.
- Without the writer preference of the privilege lock, `Reads` fails.
- With a read with `O_NONBLOCK` that repeats its call after `-EAGAIN` like a
  blocking read, `NonblockFix` violates `NonblockNeverWaits`. With the test
  of `O_NONBLOCK`, the quick configurations pass with the state counts of
  table @tab:fv-cuse-results.

#par(first-line-indent: 0pt)[No configuration depends on the post with which
a starting server re-synchronizes the semaphore, given the post after the
version. No configuration depends on the kernel delivering interrupts before
other requests.]
