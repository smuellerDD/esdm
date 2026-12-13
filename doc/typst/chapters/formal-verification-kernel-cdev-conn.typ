#import "../template.typ": *

=== Connections of the Kernel Module esdm_cdev <sec:fv-kernel-cdev-conn>

`tests/tla/EsdmKernelCdevConn.tla` models the function `esdm_cdev_invoke` of
`kernel/esdm_cdev/esdm_cdev_egd.c` with the pool of connections to the
#ac("ESDM").

#paragraph[Purpose][The kernel module `esdm_cdev` sends its requests to the
#ac("ESDM") over a pool of four stream connections that speak the #ac("EGD")
protocol. A task that serves a read or an #ac("IOCTL") takes a free
connection, connects it if necessary, sends one request and reads the
answer. A task that finds no free connection sleeps until another task
releases one. The #ac("ESDM") may restart or close a connection at any time,
and signals and timeouts end the waits of the tasks. The protocol has no
tags, so that a task could read the answer to the request of another task. A
command that changes the #ac("ESDM") could be carried out twice, an entropy
credit could reach an #ac("ESDM") that did not receive its data, a socket
could be left behind or a task could sleep although a connection is free.
The model checks that none of this happens.]

#paragraph[Terms][The section uses the following terms.]

/ Connection: One of the `ESDM_CDEV_CONNS` entries of the pool. A connection
  has a mutex and a socket to the #ac("ESDM"), which exists once a connect
  has succeeded.
/ Task: A thread that runs `esdm_cdev_invoke` for one call. A call is one
  request and its answer, or the two requests of an insertion with credit.
/ Read: A request that changes nothing in the #ac("ESDM"): the bulk read,
  the state and the status.
/ Privileged command: A request that changes the #ac("ESDM"). The caller
  marks it with the parameter `changes` of `esdm_cdev_invoke`.
/ Insertion with credit: The last insertion of the #ac("IOCTL")
  `RNDADDENTROPY` and its entropy credit, which one call sends on one
  connection. The insertion changes nothing that must not happen twice. The
  credit is a privileged command. The call marks it in the state of the
  transfer once the insertion is answered.
/ Waiter: A task that sleeps in the function `esdm_cdev_conn_get` on the
  exclusive wait queue `esdm_cdev_conn_wait` until a connection is free.
/ Taken wakeup: A wakeup that removed the entry of a waiter from the wait
  queue. A wakeup of the exclusive wait queue wakes one waiter and removes
  its entry.
/ Connect work: A work item on the workqueue that runs
  `esdm_cdev_connect_work` and establishes a socket. The task waits for its
  completion. The task and the work item each hold a reference to it.
/ Back-off: The time after a failed connect or a failed request in which
  `esdm_cdev_conn_connect` returns `ENOTCONN` without a connect.
/ Fault: A stop of the #ac("ESDM"), the close of a single connection by the
  #ac("ESDM") or the timeout of a wait.
/ Good environment: The state of the environment from which on the
  #ac("ESDM") runs, answers every request and closes nothing, and no wait
  times out and no signal arrives.

#paragraph[Model][The model has three kinds of processes and an
environment.]

- A task makes a number of calls of one kind: reads, privileged commands or
  insertions with credit.
  For each call it takes a connection with `esdm_cdev_conn_get`, connects it
  through a connect work if it has no socket, sends the request, reads the
  answer and releases the connection with `esdm_cdev_conn_put`. A task
  repeats a call that failed, as a blocking read does. It does not repeat a
  call that a signal ended.
- A connect work connects to the #ac("ESDM") and completes. The connect
  fails while the #ac("ESDM") is down.
- The #ac("ESDM") reads a request, carries it out and answers it.
- The faults, the signals and the time are the environment. Until the
  environment turns good, the #ac("ESDM") stops and restarts, refuses
  connects while it is down and closes single connections. Every wait may
  time out, and signals arrive.

#paragraph[Requests][A request carries the task and a bit that the task
flips with every request. The #ac("ESDM") echoes both, so that the model can
compare an answer with the request of its reader. A failed request drops the
socket. The task sends it once more on a new socket if the #ac("ESDM") had
closed the connection, unless the request is a privileged command that was
sent. It sends an insertion with credit once more as a whole, unless the
credit was sent.]

#paragraph[Privileged commands][A task waits for the answer to a privileged
command despite signals. A signal may end the call of a privileged command
before the command is sent. The call then returns to user space, or the
kernel restarts it, and the restarted call is the same command to the
#ac("ESDM"). The #ac("ESDM") may close a connection after it has carried out
the command that it read. A privileged command that the #ac("ESDM") has not
read when the module closes the connection remains with the #ac("ESDM"),
which may still carry it out. The same holds for the credit of an
insertion.]

#paragraph[Scan][The function `esdm_cdev_conn_try` scans the connections for
a free one. The model takes one `mutex_trylock` per step. With several
connections, another task can therefore release a connection that the scan
of a task has already passed.]

#paragraph[Abstractions][The model simplifies the code as follows.]

- A socket is the state of one connection. `sock_release` discards the
  answers and the reads that the #ac("ESDM") has not yet taken.
- Sockets are counted: one more with each connect that succeeds and one less
  with each `sock_release`. The pointers to the sockets are flags.
- The #ac("ESDM") reads and answers a request in one step.
- The model records for each socket the tasks whose insertion the
  #ac("ESDM") read on it. A close, a restart of the #ac("ESDM") and a new
  socket clear the record.
- The connect of a connect work and its completion are one step.
- The back-off is a flag that time clears.
- The faults and the signals are bounded in number.
- A connect work is one of a bounded number of slots. Its allocation fails
  only when no slot is free.
- A scan for a free connection starts at any connection. The counter
  `esdm_cdev_conn_next` is omitted.
- A request is sent in one piece.
- The model omits answers that do not fit the protocol, an insertion that
  the #ac("ESDM") refuses, partial sends, fatal signals and module unload.

#paragraph[Deadlock and liveness][The model ends when every task has made
its calls. The environment then idles in a separate step, the only state
from which nothing else can happen. The faults, the signals, the restarts
and the passing of the back-off are bounded. No step of the environment
therefore hides a task that hangs, and a task that sleeps forever is a
deadlock. Every configuration checks for deadlocks. The liveness properties
assume weak fairness of every process. `Pool`, `Pool2Live`, `Timeout`,
`Fault`, `Restart`, `PrivLive` and `CredLive` check them.]

#figure(
  table(columns: (0.8fr, 2fr),
    table.header([Property], [Statement]),
    [`ResponseMatch`], [Every answer that a request reads is the answer to
      that request. A reader never receives the data of another reader,
      whatever was interrupted, timed out or restarted before.],
    [`SentOnce`], [The #ac("ESDM") carries out a privileged command and the
      credit of an insertion at most once. The count includes what the
      #ac("ESDM") carries out of connections that the module has closed.
      Neither `esdm_cdev_invoke` nor a restart of the system call sends a
      command again that was sent. The property is listed only in
      configurations with a privileged task or an insertion with credit.],
    [`CreditWithData`], [The #ac("ESDM") carries out the credit of an
      insertion only on a socket on which it read that insertion before. An
      #ac("ESDM") that restarts between the two receives both or no credit.
      The property is listed only in configurations with an insertion with
      credit.],
    [`ExclusiveUse`], [A connection serves one request at a time. What is in
      transit on a connection, in either direction, is the one request of
      the task that holds the connection, or the answer to it.],
    [`NoSockLeak`], [The sockets that exist are those of the connections and
      those of the connects that no waiter has taken yet. No socket is left
      behind and none is released twice. The reference count of a connect is
      the number of its users, and the connect is freed with the last
      reference.],
    [`NoStaleEntry`], [Every entry of the wait queue belongs to a task in
      `esdm_cdev_conn_get`, and a task has at most one entry. An entry
      resides on the stack of that function.],
    [`NoStrandedWaiter`], [Once the environment is good, no task sleeps for
      a connection while nothing but time can happen.],
    [`NoSleeperByIdlePool`], [No task sleeps for a connection while all
      connections are free. Exempt are the states in which a wakeup is in
      transit or a task is about to search for a connection. While tasks
      sleep, a connection is therefore in use, and its release wakes one of
      them.],
    [`NoSleeperByFreeConn`], [No task sleeps for a connection while any
      connection is free, with the same exemption. With several connections
      this depends on the wakeup that a waiter leaving with a connection
      gives the next waiter. Every configuration that lists
      `NoSleeperByIdlePool` lists this property.],
    [`CallsReturn`], [Once the environment stays good, every call returns.],
    [`CallsSucceed`], [Once the environment stays good, every task completes
      its calls: each call obtains its answer or is ended by a signal. The
      module re-establishes the connections that a restart closed, and the
      back-off ends.],
  ),
  caption: [Properties of the `esdm_cdev` connection model],
) <tab:fv-kernel-cdev-conn-properties>

#figure(
  table(columns: (auto, 1fr, auto, auto),
    table.header([Configuration], [Checks], [Result], [States]),
    [`Pool`], [Three tasks on one connection that is connected, a signal, liveness], [holds], [89,298],
    [`Pool2`], [Four tasks on two connections, two of them waiting, a signal (S)], [holds], [846,314],
    [`Pool2Live`], [Three tasks on two connections, liveness], [holds], [36,412],
    [`Pool3`], [Four tasks on three connections, a signal (S)], [holds], [1,075,798],
    [`Wait3` \ (slow)], [Five tasks on three connections, two of them waiting, neither a signal nor a fault (S)], [holds], [2,995,080],
    [`Pool4` \ (slow)], [Five tasks on four connections, the number of the code (S)], [holds], [2,358,400],
    [`Pool4Signal` \ (slow)], [The same with a signal (S, 50 minutes)], [holds], [23,951,232],
    [`Timeout` \ (slow)], [Three tasks on one connection, two of them waiting: a fault, among them the wait for a connection that times out, liveness (32 minutes)], [holds], [1,300,541],
    [`Signals`], [Two readers on one connection: a fault and a signal], [holds], [992,899],
    [`Fault`], [Two readers on one connection with one connect work: a fault, an allocation that fails, liveness], [holds], [61,995],
    [`Restart`], [Two readers on one connection with two connect works: a fault, liveness], [holds], [164,327],
    [`Restart2`], [Two readers on two connections: a fault (S)], [holds], [1,186,254],
    [`Signals2` \ (slow)], [Two readers on two connections: a fault and a signal], [holds], [11,744,716],
    [`Contend2` \ (slow)], [Three readers on two connections that are connected: a fault (S)], [holds], [6,911,936],
    [`Connect2` \ (slow)], [Three readers on two connections with two connect works: a fault (S, 42 minutes)], [holds], [61,155,842],
    [`PrivQuick`], [A privileged command next to a reader: a fault and a signal], [holds], [1,348,370],
    [`PrivLive`], [A privileged command alone: a fault and a signal, liveness], [holds], [4,531],
    [`Priv` \ (slow)], [A privileged command next to a reader: two faults and a signal], [holds], [10,475,145],
    [`Cred` \ (slow)], [An insertion with credit next to a reader: two faults and a signal], [holds], [14,824,711],
    [`CredQuick`], [An insertion with credit next to a reader: a fault and a signal], [holds], [1,860,770],
    [`CredLive`], [An insertion with credit alone: a fault and a signal, liveness], [holds], [7,583],
  ),
  caption: [Configurations of the `esdm_cdev` connection model and their
    results. S: the tasks are a symmetry set, and the count refers to the
    reduced state space. A configuration lists all safety properties that
    apply to it, and the liveness properties where stated],
) <tab:fv-kernel-cdev-conn-results>

#finding[All properties hold in the configurations of table
@tab:fv-kernel-cdev-conn-results. The module is new in version 1.2.4, so
that the results include no defect of a release. The properties about
waiting depend on two measures of `esdm_cdev_conn_get`.

- Passing on a taken wakeup: a waiter that leaves `esdm_cdev_conn_get`
  passes on a wakeup that it took. A release may wake a
  waiter after its last scan, while it leaves on a signal. Without the
  measure this waiter would consume the wakeup, and another task would sleep
  next to the free connection until its timeout. With one connection this
  measure suffices (`NoSleeperByFreeConn`, `NoSleeperByIdlePool`,
  `NoStrandedWaiter`, `CallsReturn`, `CallsSucceed`, `Pool`, `Timeout`).
- Waking the next waiter: a waiter that leaves `esdm_cdev_conn_get` with a
  connection wakes the next waiter. It does so under the lock of the wait
  queue, after it has removed its own entry. With several connections this
  measure is needed in addition (`NoSleeperByFreeConn`, `Pool2`, `Wait3`).

With several connections, passing on a taken wakeup does not suffice,
because the scan examines the connections one after the other. The
following steps leave a waiter asleep next to a free connection.

+ Waiter A finds the first connection busy.
+ A task releases the first connection. The wakeup of this release goes to
  waiter B, which is queued ahead of A.
+ B takes the second connection, which was released earlier and which A is
  about to examine.
+ A finds the second connection busy and would sleep, although the first
  connection is free.

No wakeup was lost in these steps. B obtained a connection with the wakeup
that it took and therefore has none to pass on. The second measure covers
this case: B wakes A when it leaves with its connection.

The second measure takes effect only where two tasks wait. With it,
`NoSleeperByFreeConn` holds for four tasks on two connections with a signal
and for five tasks on three connections (`Pool2`, `Wait3`). Its cost is a
second wakeup for each release while tasks wait. The task that this wakeup wakes in vain moves to the end of the
queue and wakes no other task. The configurations with signals and timeouts
hold with the measure, with their deadlock checks (`Pool`, `Timeout`). With
one and two connections, the liveness properties hold as well (`Pool`,
`Timeout`, `Pool2Live`).
]

#paragraph[Limits][The results have the following limits.]

- The wakeup of the next waiter is not checked with the four connections of
  the code. Two waiters on four connections require six tasks, which exceeds
  what TLC explores in the time given.
- Four tasks on two connections with a fault instead of a signal did not
  finish within 50 minutes and are not among the configurations. Timeouts of
  waiters next to the second measure are checked with one connection only
  (`Timeout`).
- The liveness properties are checked with one and two connections only.
- A call that a signal ended counts as made in `CallsSucceed`. In `Pool`,
  `PrivLive` and `CredLive`, the configurations that check liveness with a
  signal, a task may therefore complete without an answer to that call.
- No variable of the model counts the wakeups. That the wakeups are bounded
  by the releases and the calls follows from the reading of the code: only a
  waiter that leaves with a connection or with a taken wakeup wakes another
  one. No property checks this bound.
- The model has the back-off, but no property states that no connect is
  made while it lasts. `CallsSucceed` shows that the back-off ends.

#paragraph[Consistency checks][One part of a property holds by the
construction of the model (section @sec:fv-models) and shows nothing about
the code beyond the reading of one step. `ExclusiveUse` also states that no
two tasks hold the same connection. The step of `mutex_trylock` records the
lock and its holder together and only for a free connection, and the step of
the unlock clears both.]

#paragraph[Sensitivity][The properties do not depend on the step that guards
them. The model counts the commands where the #ac("ESDM") carries them out
and the sockets where they are created and released, and it compares the
content of a connection with its holder. The following changes were made one
at a time in a copy of the model, and a quick configuration fails with each.]

- `esdm_cdev_invoke` sends a privileged command again that was sent:
  `SentOnce` fails (`PrivQuick`).
- A privileged command that failed keeps its connection: `ExclusiveUse`
  fails (`PrivQuick`).
- The credit of an insertion is a call of its own, which takes any
  connection: `CreditWithData` fails (`CredQuick`). `SentOnce` holds with
  this change.
- `esdm_cdev_invoke` decides by its parameter `changes` alone whether a
  request may be sent again: `SentOnce` fails for the credit (`CredQuick`).
- A read that a signal ended keeps its socket: `ResponseMatch` fails when
  it is listed alone (`Signals`).
- No second scan for a connection after `prepare_to_wait_exclusive`:
  `NoSleeperByIdlePool` fails (`Pool`).
- A release without its wakeup: `NoSleeperByIdlePool` fails (`Pool`).
- The wakeup of a release before the unlock: `NoSleeperByIdlePool` fails
  (`Pool`).
- A waiter that examines only the first connection of its scan after
  `prepare_to_wait_exclusive`: `NoSleeperByFreeConn` fails (`Pool2`,
  `Pool2Live`). This is the property that requires the full scan.
- A waiter that leaves without removing its entry from the wait queue:
  `NoStaleEntry` fails (`Pool`).
- A waiter that gives up its connect without dropping its reference:
  `NoSockLeak` fails (`Signals`).
- A socket taken without clearing the pointer of the connect: `NoSockLeak`
  fails (`Signals`).
- A connect work that keeps its reference: `NoSockLeak` fails (`Signals`).
- A path that returns without unlocking: `NoStrandedWaiter` fails
  (`Signals`, `Fault`).

#par(first-line-indent: 0pt)[The configurations reach the paths on which the
properties depend: the allocation that fails (`Fault`), a privileged command
that the #ac("ESDM") carries out after the module closed its connection and
a restarted call (`PrivQuick`). `CallsReturn` and `CallsSucceed` were not
shown to fail on their own.]
