#import "../template.typ": *

=== Server Supervisor <sec:fv-supervisor>

`tests/tla/EsdmSupervisor.tla` models the #ac("PID") namespace supervisor of
`linux_isolate_namespace_prefork` (`common/linux_support.c`) with its two
callers, `esdm-server` and the #ac("CUSE") daemons, both started with
`--pid_namespace`.

#paragraph[Purpose][With the option `--pid_namespace`, the function
`linux_isolate_namespace_prefork` creates a #ac("PID") namespace and forks.
The child continues as the daemon and is the init process of the namespace.
The parent remains as the supervisor: it passes signals on to the daemon,
waits for its end and exits as the daemon did. Signals reach the supervisor
at any time, also during the fork and while it collects the ended daemon. A
signal could then be lost, could go to a process that has received the
#ac("PID") of the daemon in the meantime, or could end the supervisor and
leave the daemon running without it. The model checks that none of this
happens for the signals a handler can catch. It also checks that the daemon
stops when the supervisor is killed.]

#paragraph[Terms][Beside the supervisor and the daemon, the section uses the
following terms.]

/ Forwarder: A signal handler of the supervisor that sends the signal it
  received to the daemon with `kill`. The functions are
  `linux_pidns_forward_signal` and `linux_pidns_forward_sent`.
/ Forwarded signals: The signals for which the supervisor installs a
  forwarder: those of `linux_term_signals` and of `linux_pidns_sent_signals`.
/ Termination signal: A signal on which the daemon shuts down by its
  handler. For the server these are `SIGHUP`, `SIGINT`, `SIGQUIT` and
  `SIGTERM`, for a #ac("CUSE") daemon all signals of `linux_term_signals`.
/ Owed signal: A signal sent to the supervisor that must reach a handler of
  the daemon. A termination signal is owed once the supervisor has blocked
  the forwarded signals for the fork. The `SIGUSR1` of the server is owed
  once the daemon has installed its suspend handler. No signal is owed after
  the daemon ended.
/ Reap: The call of `waitpid` with which the supervisor collects the ended
  daemon. From then on the kernel may assign the #ac("PID") of the daemon to
  another process.
/ Parent-death signal: The signal that the kernel sends to a process when
  its parent ends. The daemon sets it to `SIGTERM` with `prctl`.
/ Lifeline: A pipe whose read end the daemon holds and whose write end only
  the supervisor holds. A `poll` of the read end shows whether the supervisor
  ended.

#paragraph[Model][The model has two processes and an environment.]

- The supervisor runs `linux_isolate_namespace_prefork` from its first
  `sigprocmask` onward. It blocks the forwarded signals, resets `SIGCHLD`,
  forks, stores the #ac("PID") of the daemon in the variable
  `linux_pidns_child`, installs the forwarders and unblocks the signals. It
  then waits for the end of the daemon with `waitid`, blocks the forwarded
  signals, clears the stored #ac("PID") and reaps the daemon. For the server
  it calls `supervisor_exit`. At last it exits with the exit status of the
  daemon or raises the signal that ended the daemon.
- The daemon restores its signal mask, sets the parent-death signal, polls
  the lifeline, installs its handlers, drops its privileges and serves. It
  exits with 0 after a termination signal. At any time it may also exit with
  1 or end by a fault or by `SIGKILL`.
- The environment consists of other processes and the kernel. Other
  processes send signals to the supervisor at any time. In two
  configurations `SIGKILL` ends the supervisor at any step of the daemon.
  The kernel may assign the #ac("PID") of a reaped daemon again.

#paragraph[Signals][Each process has a signal mask, a set of pending signals
and a disposition per signal. The model follows the kernel in the following
points.]

- A pending signal that is not blocked is delivered before the next step of
  its process. This includes the blocking calls `waitid` and `waitpid`, which
  `SA_RESTART` resumes.
- A handler runs on top of the interrupted code. The forwarded signals are
  blocked meanwhile, as the `sa_mask` of the forwarders states.
- `fork` passes the mask and the dispositions on, but no pending signal.
- The daemon is the init process of its namespace. It receives from the
  supervisor only the signals that it blocks or has a handler for. It
  terminates only by `SIGKILL` or by a fault.
- With `SIGCHLD` ignored, the kernel reaps the daemon itself.
- A reaped #ac("PID") may be assigned again.
- When the supervisor ends, the daemon receives `SIGTERM` if its parent-death
  signal is set. A `prctl` sets the parent-death signal, and the privilege
  drop clears it. A supervisor that ended before the `prctl` sends nothing.

#paragraph[Lifeline][A `poll` of the lifeline shows whether the supervisor
ended, regardless of the user #ac("ID") of the daemon. A daemon that finds
the supervisor ended sends `SIGTERM` to itself. The two daemons use the
lifeline differently.]

- The server polls after each `prctl` and calls `prctl` again after its
  privilege drop.
- A #ac("CUSE") daemon changes its effective user #ac("ID") again for every
  privileged #ac("IOCTL"). It keeps a thread blocked in `poll` from before
  its privilege drop onward.

#paragraph[Abstractions][The model simplifies the code as follows.]

- Four signal classes stand for the signals a handler can catch. The first
  is `SIGHUP`, `SIGINT`, `SIGQUIT` and `SIGTERM`, which both frontends treat
  alike. The second is `SIGUSR1`. The third is the other signals of
  `linux_term_signals`, which end a #ac("CUSE") daemon and which the server
  does not handle. The fourth is the remaining signals that terminate a
  process and that no daemon handles: `SIGABRT`, `SIGPIPE` and the fault
  signals, sent with `kill`.
- Every configuration but `ServerUsr1` can send signals of all four classes.
  A configuration bounds the number of signals sent, to between one and
  four.
- `SIGKILL` sent to the supervisor also stands for the other causes that end
  it and that no handler prevents: the real-time signals the C library
  reserves and a fault of the supervisor.
- A signal that is owed when `SIGKILL` ends the supervisor is owed no
  longer. Nothing forwards it any more.
- The daemon is reduced to the steps that change its signal handling.
- The `kill` of a forwarder and its return are one step.
- The signal mask of the caller is empty. No signal is ignored except
  `SIGCHLD` in one configuration and the `SIGUSR1` of the server until its
  suspend handler is installed.
- The model omits failures of `unshare` and `fork`, stop signals, signals
  sent to the daemon directly and the threads of the daemon except the one
  at the lifeline. It omits the branch of `linux_pidns_forward_sent` for a
  fault of the supervisor itself. It omits the privileged
  #ac("IOCTL", pl: true) of a #ac("CUSE") daemon, which change nothing once
  the privilege drop cleared the parent-death signal.

#paragraph[Deadlock and liveness][The deadlock check of TLC is enabled in
every configuration. The model ends by an explicit step in one of its final
states, so that TLC reports any other state without a successor. The model
has four final states.]

- Both processes ended.
- The supervisor waits for a daemon that serves.
- The supervisor ended and the daemon was never forked.
- The supervisor ended and the daemon serves on, with no parent-death signal
  set and no thread at the lifeline. The model admits this state, and
  `OrphanStops` excludes it.

#par(first-line-indent: 0pt)[The environment can step in most states. The
deadlock check alone would therefore not show a hang of the two processes,
and `NoHang` shows it. The liveness properties assume weak fairness of the
supervisor and of the daemon. The environment is not fair.]

#figure(
  table(columns: (0.8fr, 2fr),
    table.header([Property], [Statement]),
    [`NoLostSignal`], [An owed signal reaches a handler of the daemon unless
      the daemon ends first. No handler of the supervisor takes the signal,
      it does not end the supervisor and the kernel does not discard it at
      the daemon.],
    [`NoKillAfterReap`, `NoKillRecycled`], [No signal goes to the #ac("PID")
      of the daemon after the supervisor reaped it, nor to the process the
      #ac("PID") was assigned to next.],
    [`ExitMirrors`], [A supervisor that ends by its own `exit` or `raise`
      ends with the exit status of the daemon or by the signal that ended
      the daemon.],
    [`CleanupOnce`], [`supervisor_exit` runs once, after the daemon ended, on
      every exit path the supervisor takes itself.],
    [`NoUnforwardedKill`, `NoOrphan`], [No signal the daemon handles, and no
      other signal a handler can catch, ends the supervisor before it reaped
      the daemon. `SIGKILL` is not covered, and `OrphanStops` is its
      property.],
    [`NoHang`], [Outside the final states, the supervisor or the daemon can
      take a step, regardless of the environment.],
    [`SupervisorExits`], [Liveness: the supervisor ends once the daemon
      ended.],
    [`OwedReaches`], [Liveness: an owed signal reaches the handler of the
      daemon, or the daemon ends.],
    [`StopEndsBoth`], [Liveness: a termination signal sent to the supervisor
      once the fork began ends the daemon and the supervisor.],
    [`OrphanStops`], [Liveness: a daemon that outlives its supervisor ends,
      at whichever step of the daemon the supervisor is killed.],
  ),
  caption: [Properties of the supervisor model],
) <tab:fv-supervisor-properties>

#figure(
  table(columns: (auto, 1fr, auto, auto),
    table.header([Configuration], [Checks], [Result], [States]),
    [`Server`], [The server, three signals sent: all safety and liveness properties but `OrphanStops`], [holds], [98,708],
    [`Liveness`], [The server, four signals sent: the same], [holds], [239,648],
    [`ChldIgnFixed`], [The server with `SIGCHLD` inherited as ignored and reset across the fork, three signals sent: the same], [holds], [98,708],
    [`CuseFixed`], [The #ac("CUSE") daemon, three signals sent: its set, its handler before the fork, its latch; the same properties], [holds], [93,054],
    [`CuseLiveness`], [The #ac("CUSE") daemon, four signals sent: the same], [holds], [232,938],
    [`ServerKill`], [The server, two signals sent: `SIGKILL` to the supervisor at any step of the daemon; all properties], [holds], [47,461],
    [`CuseKill`], [The #ac("CUSE") daemon: the same], [holds], [49,753],
    [`ServerUsr1`], [One `SIGUSR1` before the suspend handler (by design)], [finds \ `NoLostSignal`], [≈ 610],
  ),
  caption: [Configurations of the supervisor model and their results],
) <tab:fv-supervisor-results>

#finding[The supervisor meets every property for both daemons. Version 1.2.3
had no supervisor: the fork of `linux_isolate_namespace_prefork` was compiled
out. The results therefore include no defect of a release. Two results hold
in the configurations of table @tab:fv-supervisor-results.

- Signals: no signal a handler can catch is lost, goes to a reaped
  #ac("PID") or ends the supervisor before the daemon (`Server`, `Liveness`,
  `ChldIgnFixed`, `CuseFixed`, `CuseLiveness`).
- Killed supervisor: the daemon stops when `SIGKILL` ends the supervisor, at
  any step of the daemon (`ServerKill`, `CuseKill`, `OrphanStops`).

These results depend on six measures of the code, which the model follows.

- Block across the fork: the supervisor blocks the forwarded signals from
  before the fork until the forwarders are installed. A signal that arrives
  in the meantime remains pending and is forwarded (`NoLostSignal`).
- Order of the reap: the supervisor waits for the daemon with `WNOWAIT`,
  blocks the forwarded signals and clears the stored #ac("PID") before the
  reap. A signal can still arrive during `esdm_rpc_server_cleanup` or the
  re-raise. It does not go to the reaped #ac("PID"), which may belong to
  another process by then (`NoKillAfterReap`, `NoKillRecycled`).
- Reset of `SIGCHLD`: the supervisor resets `SIGCHLD` across the fork. If
  the supervisor inherited it as ignored, `waitid` would fail. The supervisor
  would then exit with `EXIT_FAILURE`, without the cleanup and whatever the
  status of the daemon (`ChldIgnFixed`, `CleanupOnce`, `ExitMirrors`).
- Forwarded set: both supervisors forward the signals of
  `linux_term_signals` and the remaining signals that a handler can catch
  and that terminate a process. These are `SIGABRT`, `SIGPIPE` and the fault
  signals sent with `kill`. The daemon, as init process of the namespace,
  discards those it has no handler for. No signal of this kind, a stray
  `SIGUSR2` included, ends the supervisor and leaves the daemon unsupervised
  (`NoOrphan`, `NoUnforwardedKill`). A fault that the kernel raises for the
  supervisor itself keeps its default action.
- Early handler of the #ac("CUSE") daemon: the #ac("CUSE") daemon installs
  `esdm_cuse_install_sig_handler` before the fork and records a signal until
  `esdm_cuse_session` exists. A stop during the start-up is therefore not
  lost, and neither is the parent-death signal (`CuseFixed`, `NoLostSignal`,
  `CuseKill`, `OrphanStops`).
- Lifeline: the daemon holds the lifeline and polls it after the `prctl`.
  The server sets the parent-death signal again after its privilege drop, in
  its main thread, because the setting ends with the thread that made it. In
  a #ac("CUSE") daemon every privileged #ac("IOCTL") clears the setting in
  all threads, and a thread waits at the lifeline instead. The daemon then
  shuts down as on a forwarded `SIGTERM` when the supervisor ends by
  `SIGKILL` or by another cause that no handler prevents (`ServerKill`,
  `CuseKill`, `OrphanStops`). The parent-death signal alone would stop the
  daemon only if the supervisor ended between the `prctl` of the daemon and
  its privilege drop. Before that `prctl` the kernel sends nothing, and the
  change of the user #ac("ID") clears the setting.
]

#paragraph[Limits][The results have the following limits.]

- One loss remains by design. A `SIGUSR1` that arrives before the server
  installs its suspend handler is discarded (`ServerUsr1`). Once the handler
  is installed, the signal reaches it (`NoLostSignal`, `OwedReaches`).
- A killed supervisor can no longer perform its actions. The exit status of
  the daemon is not mirrored and `supervisor_exit` does not run. The
  sockets, the status segment, the semaphores and the #ac("PID") file of the
  server therefore remain, as they do after a server started without
  `--pid_namespace`. The daemon has no privileges to remove them. A
  #ac("CUSE") daemon removes its bind mount itself.
- A signal that is owed when `SIGKILL` ends the supervisor is not followed
  further. `NoLostSignal` and `OwedReaches` state nothing about it. For a
  killed supervisor the model checks only that the daemon stops
  (`OrphanStops`).

#paragraph[Consistency checks][One property holds by the construction of
the model (section @sec:fv-models) and shows nothing about the code beyond
the reading of one step. Three further properties hold in part or follow
from another property.]

- `OwedInFlight`: an owed signal is pending at the supervisor, held by a
  forwarder or pending at the daemon. Every step of the model that drops a
  signal also ends its being owed, so that a loss appears in `NoLostSignal`
  and not here.
- `CleanupOnce`: that `supervisor_exit` runs at most once and only after the
  daemon ended cannot fail, because the model reaches the call only after the
  reap. The property checks that the call is made on every exit path.
- `NoKillRecycled` and `NoUnforwardedKill`: each is a special case of the
  property that shares its row in table @tab:fv-supervisor-properties. The
  model records its violation only together with that of `NoKillAfterReap`
  or of `NoOrphan`.

#paragraph[Sensitivity][Measures of the code were removed in turn in copies
of the model.]

- Without the block across the fork, `Server` violates `NoLostSignal`.
- With a forwarder that finds no stored #ac("PID"), `Server` violates
  `NoLostSignal`. `OwedInFlight` still holds in this copy.
- Without the block before the reap, `Server` passes. Without the clearing
  of the stored #ac("PID"), `Server` passes as well. With both removed,
  `Server` violates `NoKillAfterReap`. Either measure suffices, because a
  handler of the single-threaded supervisor runs to its end before the main
  code continues.
- Without the reset of `SIGCHLD`, `ChldIgnFixed` violates `ExitMirrors` and
  `CleanupOnce`.
- With the fourth signal class not forwarded, `Server` violates `NoOrphan`.
- Without the `poll` of the lifeline, `ServerKill` violates `NoHang`.
  `CuseKill` passes, because the thread at the lifeline also finds a
  supervisor that ended before the `prctl`.

#par(first-line-indent: 0pt)[The early handler of the #ac("CUSE") daemon and
the second `prctl` of the server were not removed in a copy of the model.]
