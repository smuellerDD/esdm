#import "../template.typ": *

=== RPC Server <sec:fv-rpc-server>

`tests/tla/EsdmRpcServer.tla` models `service-rpc/server/esdm_rpc_server.c`
with the thread pool of `common/threading_support.c` that runs its threads.

#paragraph[Purpose][The #ac("RPC") server answers the requests of the clients
on two sockets, one for clients with #ac("UID") 0 and one for all clients.
The main thread and a second thread start the two sockets, and worker
threads of the thread pool accept the connections and answer the requests.
A worker that accepted a connection hands it to another worker of its
interface that has fewer connections.
Clients connect, send and close at any time. A termination signal may arrive
at any time, and steps of the start-up may fail. A worker could then use
memory that a failed start-up has freed, a shutdown could wait without end
or a request could be dropped without a cause. A connection handed over
could remain with no worker, or with a worker that has left. A client could
also receive the answer to another request. The model checks the start-up,
the service and the shutdown against these errors.]

#paragraph[Terms][The section uses the following terms.]

/ Interface: One of the two listening sockets together with its workers. The
  privileged interface admits clients with #ac("UID") 0 and has one worker.
  The unprivileged interface has one worker per online node.
/ Worker: A thread of the thread pool that runs `esdm_rpcs_handler`. It
  waits in `epoll_wait` for its interface, for the connections it serves and
  for the connections handed to it.
/ Listener: The listening socket of an interface as an entry of the epoll set
  of a worker. A worker is woken for new clients only while its listener is
  armed.
/ Backlog: The clients that have connected to an interface and are not yet
  accepted.
/ Load: The number of connections of a worker: those it serves, those
  queued for it and the one it has accepted and not yet kept or handed over.
/ Connection cap: The largest load of a worker.
/ Hand-over: The accepting worker queues a connection for another worker of
  its interface under the lock of that worker and writes the hand-over
  eventfd of that worker, which then takes the connection into its epoll
  set.
/ Exit flag: The variable `server_exit`. A termination signal, a failure or
  `esdm_rpc_server_fini` sets it.
/ Eventfd: A descriptor per worker. The thread that started the worker
  writes it after the exit flag is set, which wakes the worker from
  `epoll_wait`.
/ Idle pass: The work of a worker when its idle timer fires. The worker
  closes the connections that were not read for an interval.
/ Pipelining: A client sends further requests before it has read the
  responses to the earlier ones. The #ac("ESDM") client does not pipeline.
/ Invalid request: A request that is too short, too long, names an unknown
  method or cannot be unpacked.
/ Lost reply: A reply that the worker could not deliver. Either the client
  has closed, or it left responses unread until the write timed out.

#paragraph[Model][The model has the following participants.]

- The main thread waits until the #ac("ES") monitor reports the privileged
  initialization complete and opens the privileged socket. It starts the
  thread of the unprivileged interface and waits for its socket. It then
  drops its privileges permanently and serves the privileged interface. The
  shutdown runs `esdm_rpc_server_fini`, which joins the workers, and
  `esdm_fini`, which joins every thread of the pool once more.
- The thread of the unprivileged interface runs `esdm_rpcs_unpriv_init`. It
  opens the unprivileged socket, waits for the privilege drop and serves the
  unprivileged interface.
- Both threads serve their interface with `esdm_rpcs_workerloop`. This
  function creates the eventfds and the lock of every worker, starts the
  workers, waits for the exit flag, writes the eventfds and waits for the
  workers.
- Each worker holds the listener of its interface in its own level-triggered
  epoll set and disarms it at its connection cap. It accepts a connection
  together with the slot for it under its own lock. It then keeps the
  connection or hands it to another worker of its interface, which takes it
  when its hand-over eventfd is written. A worker that leaves ends its
  serving under its lock and closes the connections queued for it, then its
  own.
- The #ac("ES") monitor reports the privileged initialization complete.
- The clients connect with #ac("UID") 0 or with another #ac("UID") and send
  requests. They pipeline in some configurations and send invalid requests
  in one. They match the responses by order, close at any time and, in some
  configurations, connect again.
- The environment sends a termination signal at any time and lets calls
  fail. Opening the unprivileged socket, the privilege drop, `eventfd` and
  `thread_start` may fail. `accept4` may fail for want of descriptors, and
  an accepted connection may be released for want of memory, by the worker
  that keeps it or by the worker that takes it. The set-up of the epoll set
  of a worker, `epoll_wait` and the registration of a connection accepted or
  taken may fail.

#paragraph[Unanswered requests][The server closes a connection with a
request unanswered in five cases only. A close with a request unread for any
other reason violates a property (`ClosedForCause`).]

- The request is invalid. The worker closes the connection without a reply.
- The reply is lost.
- The client hung up.
- `accept4` succeeded, but memory or the epoll set had no room for the
  connection.
- The server shuts down.

#par(first-line-indent: 0pt)[The hand-over is not among these cases: a
worker that cannot hand a connection over keeps it. A connection without a
request is closed in these cases and by the idle pass only
(`ConnClosedForCause`). The idle pass is not among the five cases. Before
a worker closes a connection that was not read for an interval, it shuts
down the receiving side of the connection. From then on a `write` of the
client fails with `EPIPE`. The client then closes its end and connects
again. A request that the client wrote earlier is read and answered before
the worker closes the connection.]

#paragraph[Abstractions][The model simplifies the code as follows.]

- A request is one message. A valid request is served in two steps: the
  handler up to its authorization, and its effect together with the reply.
- Every handler replies exactly once and none blocks. The handlers for
  random bytes call `esdm_get_random_bytes_full_noblock`,
  `esdm_get_random_bytes_pr_noblock` and `esdm_get_random_bytes`, which
  return `-EAGAIN` instead of waiting.
- Every handler of the privileged interface first calls the function
  `esdm_rpc_client_is_privileged`, which reads the #ac("UID") of the peer
  with `SO_PEERCRED`. The model stores this #ac("UID") with the connection
  when the client connects. It evaluates it once per request, keeps the
  answer in a variable of the worker and records the calls that took effect.
- A write delivers, fails because the client closed or times out while the
  client leaves responses unread. The retries of a write are part of this
  wait.
- In some configurations the idle timer fires at any time while its worker
  holds a connection or the exit flag is set. In the others it never fires.
  Without the idle timer, a worker blocked in `epoll_wait` learns of
  a shutdown from its eventfd only.
- An idle pass takes the connections that fell due in any order. It closes
  each as the function `esdm_rpcs_close_idle_conn` does: it shuts down the
  receiving side, reads until nothing is left and closes. Each request read
  is served like any other. The shutdown and the first read are one step.
  Every further read and the close are separate steps.
- `epoll_wait` returns every ready descriptor, and the worker handles them in
  any order. The worker notices a hang-up when it handles the connection.
- The accepting worker chooses the worker for a hand-over by loads that it
  reads without a lock (`esdm_rpcs_handoff`). The model lets it choose any
  other worker of its interface or none, which includes every outcome of
  this choice. The critical section under the lock of the chosen worker,
  the return of the slot of the accepting worker and the write of the
  eventfd are one step each.
- A connection that the accepting worker keeps enters its epoll set in the
  step of the accept, or of the hand-over that the chosen worker refused.
  Only the accepting worker knows the connection until then.
- A worker takes each queued connection in one step, which comprises the
  critical section and the registration in its epoll set. In the
  configurations with the idle timer, a connection taken is either new to
  the idle timer of its worker or due at its next pass, because a pass may
  fall between the accept and the take.
- A worker reads its load to arm or disarm its listener before it blocks.
  This read is a step of its own for a worker whose interface has other
  workers, which raise its load. A worker without them changes its load
  alone, and the read is part of the step before.
- Each worker has a slot of the thread pool to itself.
- The #ac("ES") monitor reports once. Its further rounds are omitted.
- The model omits the #ac("EGD") server, socket activation, the error
  `EINTR` and the turn that the #ac("PR") call reserves for privileged
  clients. It omits a failing `epoll_ctl` that arms or disarms the listener.
  It omits the exit of the process, which ends threads that still run after
  `main` returned.

#paragraph[Deadlock and liveness][The deadlock check of TLC is enabled in
every configuration. The model ends explicitly. Once `main` has returned, a
`connect` fails, a pool thread that was never used ends and the source of
the signal ends last. The final state is therefore the one in which every
process has ended. A server that is not shut down idles. The source of the
signal stutters in exactly the idle states: both interfaces serve, every
client is done and no connection is open or queued. TLC reports every other
state without a step. Examples are a client that waits for an answer or in
the backlog, and a start-up or a shutdown that does not proceed. The
liveness properties assume weak fairness of every thread and client. They
are not checked where `accept4` may fail. Nothing bounds the time for which
the descriptors remain exhausted, and a queued client waits for that time.]

#figure(
  table(columns: (0.8fr, 2fr),
    table.header([Property], [Statement]),
    [`CountsConsistent`], [The load of a worker equals the number of
      connections in its list and in its queue, plus the one it accepted and
      has not yet kept or handed over, and stays within the connection
      cap.],
    [`NoConnLeak`], [A worker that ended has no connection left, and no
      connection is queued for a worker that does not serve.],
    [`ConnClosedForCause`], [The server closes a connection, with or without
      a request, only for a cause: those of `ClosedForCause`, or the idle
      pass shut the connection. The hand-over is no cause.],
    [`ClosedForCause`], [The server closes a connection with a request unread
      only for a cause. The causes are: the client closed the connection, an
      earlier request was invalid, an earlier reply was lost, the connection
      was released at accept or the server shuts down. The idle pass is no
      cause.],
    [`ShutIsClosed`], [A connection that an idle pass has shut for reading
      and that is still open is the one its worker is handling. The worker
      turns to no other connection before it has closed this one.],
    [`InStep`], [A client that matches responses by order receives the answer
      to its own request.],
    [`NoUseAfterFree`], [No worker uses a freed connection, the freed thread
      array of `esdm_rpcs_workerloop`, in which it reads its own entry and
      those of the workers it hands connections to, or the `struct
      esdm_rpcs` of a function that returned.],
    [`PromptShutdown`], [Once the exit flag is set, a worker blocked in
      `epoll_wait` has its eventfd written, or the thread that started it is
      yet to write it.],
    [`NoCircularWait`], [The join of `esdm_fini` never waits for the thread of
      the unprivileged interface while that thread waits for a worker slot
      that the join holds.],
    [`NoAcceptSpin`], [A worker is not woken twice in a row for a backlog it
      does not accept from. This holds at its connection cap. It also holds
      after an `accept4` that failed for want of descriptors, until the retry
      is due or one of its connections closed. A worker is woken once when
      another worker handed it its last slot while its listener was
      armed.],
    [`PrivAtCall`], [A privileged call takes effect only for a client that
      has #ac("UID") 0 at the time of the call. The code does not satisfy
      this property, as documented (`PrivDrop`).],
    [`ServeAfterDrop`], [No request is served before the permanent privilege
      drop.],
    [`DropAfterPrivInit`], [The privilege drop follows the privileged
      initialization.],
    [`NoServeAfterFini`], [No request is served after `esdm_fini`.],
    [Deadlock freedom], [Every state without a step is the final one or an
      idle one.],
    [`ShutdownTerminates`, `WorkersTerminate`], [A shutdown ends `main` and
      every worker job.],
    [`FailureEnds`], [A failure of the unprivileged interface while serving
      ends `main`.],
    [`WorkerFailureEnds`], [A worker that left its loop on a failure ends
      `main`.],
    [`RequestsAnswered`], [Every request is answered, or its connection is
      closed or refused. `ClosedForCause` restricts the causes of a close.],
    [`CleanedUp`], [A connection that the client closed is freed.],
    [`AcceptedOrRefused`], [A queued connection is accepted or reset.],
    [`HandedOverTaken`], [Every open connection comes to a worker that
      serves it: a connection handed over is taken from the queue or closed
      with its worker.],
  ),
  caption: [Properties of the #ac("RPC") server model],
) <tab:fv-rpc-server-properties>

#figure(
  table(columns: (auto, 1fr, auto, auto),
    table.header([Configuration], [Checks], [Result], [States]),
    [`Accept`], [Accept races of two workers for two clients, each connection kept or handed over, hang-up, EOF], [holds], [2,235,784],
    [`AcceptRetry`], [A failing `accept4` retried after an interval or a closed connection; a connection released at accept], [holds], [109,062],
    [`Priv`], [Privileged calls of clients with and without #ac("UID") 0], [holds], [349,606],
    [`PrivTwoConn`], [A root and a non-root connection on the privileged worker], [holds], [85,622],
    [`EfdFix`], [Every eventfd created before the first worker, a failing start ending the server], [holds], [621,345],
    [`EfdEnds`], [A failing eventfd or start ends the server, no client; liveness], [holds], [13,561],
    [`Cap`], [The connection cap, the listener disarmed; liveness], [holds], [42,294],
    [`Idle`], [Two workers, a client closing at any time, its connection kept or handed over, idle passes], [holds], [818,804],
    [`IdleLive`], [One worker, a client closing at any time, idle passes; liveness], [holds], [30,978],
    [`IdlePipe`], [One worker, a client that pipelines two requests and connects again, idle passes: a pass that finds a second request behind the first], [holds], [228,122],
    [`IdleShutdown`], [One worker, a client closing at any time, idle passes and a termination signal at any time; liveness], [holds], [228,846],
    [`Liveness` \ (slow)], [Two workers, a client closing at any time, idle passes; liveness], [holds], [818,804],
    [`LostReplyFix`], [A lost reply closing the connection; liveness], [holds], [9,150],
    [`BadReq`], [Invalid requests closing the connection, the client connecting again; liveness], [holds], [70,386],
    [`TwoConn`], [Two connections on one worker; liveness], [holds], [51,862],
    [`TwoConnClose`], [Two connections on one worker, closing at any time], [holds], [439,018],
    [`TwoConnIdle` \ (slow)], [Two connections on one worker, idle passes, pipelining], [holds], [17,676,542],
    [`Reconnect`], [A client that closes and connects again; liveness], [holds], [56,414],
    [`ReconnectIdle`], [A reconnecting client with idle passes], [holds], [417,034],
    [`ReconnectCap`], [Two reconnecting clients at the connection cap], [holds], [110,518],
    [`WorkerExitFix`], [A worker leaving on an epoll failure ends the server; liveness], [holds], [73,320],
    [`WorkerExitPriv`], [The privileged worker leaving on an epoll failure; liveness], [holds], [78,007],
    [`WorkerExitTwo` \ (slow)], [One of two workers leaving on an epoll failure; liveness], [holds], [4,285,494],
    [`JoinFix`], [The shutdown waiting for the unprivileged interface thread, no client; liveness], [holds], [15,500],
    [`Startup`], [Start-up with failures and a termination signal; liveness], [holds], [25,151],
    [`Shutdown` \ (slow)], [A termination signal at any point of the start-up and of the service; two unprivileged workers with one client and the privileged worker with one client, no idle timer], [holds], [13,742,832],
    [`Terminate` \ (slow)], [The shutdown ends `main` and every worker, also one that was handed a connection; liveness], [holds], [1,007,377],
    [`Handoff`], [Two workers and one client: the connection kept or handed over, taken and answered; liveness], [holds], [101,000],
    [`HandoffCap` \ (slow)], [Two workers and two clients at a connection cap of one: a worker at its cap is handed no connection; liveness], [holds], [2,235,784],
    [`HandoffTwo` \ (slow)], [Two workers and two clients below the connection cap: both connections may be queued for one worker; liveness], [holds], [3,966,084],
    [`HandoffFull`], [Two workers, a failing `accept4`, connections released by the worker that accepted them or by the one that took them], [holds], [2,639,276],
    [`PrivDrop`], [A client dropping its privileges after connecting (documented)], [finds \ `PrivAtCall`], [≈ 3,200],
  ),
  caption: [Configurations of the #ac("RPC") server model and their results.
    A configuration whose checks end in "liveness" checks liveness
    properties],
) <tab:fv-rpc-server-results>

#finding[Model checking found four defects of version 1.2.3, and the review
of the model found a fifth. The model stated a sixth, the idle timer, as a
behavior of the code before it was classified as a defect. All six are
fixed. The model also confirms a documented limitation, which is stated
under the limits. Five results hold in the configurations of table
@tab:fv-rpc-server-results.

- Requests: the server closes no connection with a request unread without a
  cause, and a client that matches responses by order receives its own
  answer (`ClosedForCause`, `InStep`, `RequestsAnswered`).
- Start-up and shutdown: a termination signal or a failure ends `main` and
  every worker, and no worker uses freed memory (`ShutdownTerminates`,
  `WorkersTerminate`, `FailureEnds`, `WorkerFailureEnds`, `NoUseAfterFree`).
- Accept: no worker spins on its backlog, and a queued connection is
  accepted or reset (`NoAcceptSpin`, `CountsConsistent`,
  `AcceptedOrRefused`).
- Hand-over: a connection handed to another worker is taken by it or closed
  with it, and the server closes no connection because of a hand-over. No
  connection is queued for a worker that does not serve, and the load of a
  worker stays within the connection cap (`HandedOverTaken`,
  `ConnClosedForCause`, `NoConnLeak`, `CountsConsistent`).
- Privileges: no request is served before the permanent privilege drop or
  after `esdm_fini` (`ServeAfterDrop`, `DropAfterPrivInit`,
  `NoServeAfterFini`).

Version 1.2.3 had the following six defects.

- Workers on freed memory: when `eventfd` failed for a worker after the
  first, `esdm_rpcs_workerloop` freed the array that holds the arguments of
  the workers already started and returned. `esdm_rpcs_unpriv_init` then
  returned with the `struct esdm_rpcs` of the interface on its stack. The
  running workers read their arguments from the freed array and dereferenced
  the returned frame with every request. Nothing wrote their eventfds, so
  that a shutdown waited for their idle timers. The start-up had already
  passed the unprivileged initialization and was not informed of the
  failure. The privileged interface, with its single worker, was not
  affected. `esdm_rpcs_workerloop` now creates every eventfd before the
  first worker starts. A failed `thread_start` ends the server once the
  workers already started are joined. A failure of the unprivileged
  interface while serving ends the server with its error (`EfdFix`,
  `EfdEnds`, `NoUseAfterFree`, `PromptShutdown`, `FailureEnds`).
- Lost reply on an open connection: `esdm_rpcs_write_data` marked a
  connection broken only when `write` failed with `EPIPE`. It reported a
  timed out wait for room in the socket as the `EAGAIN` of the failed write.
  When a client left responses unread, a response was dropped and the
  connection stayed open. A client that pipelines and matches responses by
  order then mistook the next answer for the dropped one. The #ac("ESDM")
  client sends one request at a time and was not affected. Every reply that
  is not delivered now marks the connection broken, which closes it. A
  timeout is reported as `-ETIMEDOUT` (`LostReplyFix`, `InStep`).
- Shutdown during the start: `esdm_fini` joins every thread of the pool
  through `esdm_es_mgr_finalize`, the thread of the unprivileged interface
  among them. It holds the worker slots flagged for shutdown meanwhile. A
  termination signal during the start of the unprivileged workers left that
  thread waiting for a flagged slot while the join waited for the thread.
  The shutdown did not end. `esdm_rpc_server_fini` now waits for the thread
  of the unprivileged interface before the first join (`JoinFix`, `Startup`,
  `Terminate`, `NoCircularWait`, `ShutdownTerminates`).
- Busy loop after a failed accept: an `accept4` that failed for want of
  descriptors or memory left the level-triggered listener armed and
  readable. The worker accepted again at once, in a busy loop. A local
  client that holds connections up to the descriptor limit could cause this.
  The worker now disarms the listener for 250 milliseconds or until one of
  its connections closes (`AcceptRetry`, `NoAcceptSpin`). The listener is
  disarmed at the connection cap for the same reason (`Cap`).
- Worker that left its loop: a worker left its loop when `epoll_wait` failed
  or when the set-up of its epoll set or timer failed. It also left when the
  registration of an accepted connection failed with an error other than
  `ENOMEM` and `ENOSPC`. Nothing ended the server. The interface kept
  listening with fewer workers. The privileged interface, which has a single
  worker, kept listening with none, and its clients waited in the backlog.
  The model had no exit of this kind before the review. The worker now
  signals the exit and returns its error. This ends the server, as a worker
  that fails to start does (`WorkerExitFix`, `WorkerExitPriv`,
  `WorkerExitTwo`, `WorkerFailureEnds`).
- Request dropped by the idle pass: the idle pass closed every connection
  whose last request was an interval old, together with any data the
  connection held. A request that the client wrote after `epoll_wait` had
  returned and before the `close` was dropped with its connection. The call
  of the client failed. The #ac("ESDM") client connects again when it has
  not used a connection for half the interval. It met this window only if
  its write was delayed by more than the other half. No inspection of the socket before the `close` removes the window, because
  the client may write up to the `close`. `esdm_rpcs_close_idle_conn`
  therefore shuts down the receiving side first, reads until nothing is left
  and closes. A request either reached the connection before the shutdown
  and is served, or its `write` fails with `EPIPE` and the client connects
  again (`Idle`, `IdleLive`, `IdlePipe`, `ReconnectIdle`, `TwoConnIdle`,
  `ClosedForCause`, `ShutIsClosed`).

One further correction has no counterpart in the model. In the set-up of the
idle timer, the result of `timerfd_create` was not checked. The worker left
with the `EBADF` of the `timerfd_settime` that followed. It now leaves with
the error of `timerfd_create`. The model does not distinguish the two,
because both are the failing set-up of the timer.
]

#paragraph[Limits][The results have the following limits.]

- A privileged call is authorized by the #ac("UID") the client had when it
  connected (`SO_PEERCRED`). A client that drops its privileges keeps a
  privileged connection, as `esdm_rpc_server.h` documents for the
  #ac("CUSE") daemons (`PrivDrop`, `PrivAtCall`).
- The model evaluates the stored #ac("UID") in one step per request. That
  every handler of the privileged interface calls
  `esdm_rpc_client_is_privileged` is taken from the code and is not checked.
  `Priv` and `PrivTwoConn` therefore exercise the privileged worker under
  the general properties only.
- For a client that pipelines, the model checks that the server closes no
  connection with a request unread. It does not show that the client
  receives every answer. The client of the model closes its end when a
  `write` fails with `EPIPE`, and the replies to its earlier requests are
  then lost.
- A shutdown meets the idle pass in `IdleShutdown` only, with one worker per
  interface and one client. No configuration combines a termination signal
  with pipelining, invalid requests, a failing `accept4`, a client that
  connects again or two connections on one worker. No configuration combines
  a failure of the start-up or of a worker with the idle pass or with a
  client that closes at any time.
- The liveness properties are not checked where `accept4` may fail
  (`AcceptRetry`).
- A failing `epoll_ctl` that arms or disarms the listener is omitted. The
  code then leaves the listener as it is and tries again before the next
  `epoll_wait`. A listener that cannot be disarmed wakes the worker again,
  and `NoAcceptSpin` does not cover this case.
- `InStep` can be violated only where a client pipelines: in `BadReq`,
  `IdlePipe`, `LostReplyFix` and `TwoConnIdle`.
- The model does not check that the connections are distributed evenly. The
  accepting worker of the model chooses any worker of its interface, whereas
  the code chooses the one with the smallest load. The test "RPC server
  robustness" checks the distribution.
- The hand-over is checked with two unprivileged workers, with two
  connections at most and with a queue of two connections at most
  (`HandoffTwo`). No configuration with two unprivileged workers has
  pipelining or invalid requests.

#paragraph[Consistency checks][Six properties hold by the construction of
the model (section @sec:fv-models) and show nothing about the code beyond
the reading of one step.]

- `ConnOwned`: a connection is open exactly while one worker has it: in its
  epoll set and list, in its queue, or accepted and not yet kept or handed
  over. Every step of the model that opens, moves or closes a connection
  changes these together.
- `ExactlyOnce`: the responses written on a connection are as many as its
  requests answered, and each of these was sent. The model serves one
  request per worker at a time, and its handlers reply once.
- `RepliedOrBroken`: a request that a worker read is answered, unless it is
  invalid or its reply is lost. The model has no other outcome for a request
  that was read.
- `AnsweredOrClosed`: the connection of an invalid request or of a lost
  reply is closed. The model closes the connection in the step that finds
  the request invalid or the reply lost.
- `WorkersServe`: a worker that left on a failure has ended the server. The
  step in which a worker leaves on a failure sets the exit flag.
- `PrivAuthorized`: a privileged call takes effect only on the privileged
  interface and for a client that had #ac("UID") 0 when it connected, also
  on a privileged socket open to all. The property repeats the condition of
  the step that lets the call take effect.

#par(first-line-indent: 0pt)[Other properties carry the statements about
the code that correspond to three of them. `InStep` shows the consequence of
a lost reply, `ClosedForCause` the causes of a close and `WorkerFailureEnds`
the end of the server after a worker left.]

#paragraph[Sensitivity][Guards were removed in turn in copies of the model.]

- With the eventfds created in the loop that starts the workers, `EfdFix`
  and `EfdEnds` violate `NoUseAfterFree`.
- With a connection left open after a reply that timed out, `LostReplyFix`
  violates `AnsweredOrClosed`. With this property unlisted it violates
  `InStep`.
- Without the wait of `esdm_rpc_server_fini` for the thread of the
  unprivileged interface, `JoinFix` violates `NoCircularWait`.
- With the listener left armed after a failed `accept4`, `AcceptRetry`
  violates `NoAcceptSpin`. With the listener left armed at the connection
  cap, `Cap` violates `NoAcceptSpin`.
- With a worker that leaves on a failure without setting the exit flag,
  `WorkerExitFix` violates `WorkersServe`. With `WorkerFailureEnds` as the
  only property listed, TLC reports a deadlock.
- With an idle pass that closes without reading, `IdleLive` and `IdlePipe`
  violate `ClosedForCause`.
- Without the write of the eventfds, `IdleShutdown` and `JoinFix` violate
  `PromptShutdown`. With only the liveness properties listed, `IdleShutdown`
  passes, because the idle timer wakes the workers. `JoinFix`, which has no
  idle timer, then ends in a deadlock.
- Without the write of the hand-over eventfd, `Handoff` ends in a deadlock:
  the worker that was handed the connection is not woken. With
  `HandedOverTaken` as the only property listed and the deadlock check off,
  `Handoff` violates this property.
- Without the check that the chosen worker serves, `Handoff` violates
  `NoConnLeak`. With a worker that leaves without closing its queue,
  `Terminate` violates `NoConnLeak`.
- Without the check of the connection cap under the lock of the chosen
  worker, `Accept` violates `CountsConsistent`. With the cap checked only
  before the worker blocks, and not together with `accept4`, `Accept`
  violates `CountsConsistent` as well. Both violate `TypeOK` first while it
  is listed.
- With a refused hand-over that closes the connection instead of keeping it,
  `Accept` violates `ConnClosedForCause`.

#par(first-line-indent: 0pt)[In a further copy, a probe showed that
`IdleShutdown` reaches states in which the exit flag is set while a worker
is within an idle pass. Two more probes showed that `HandoffTwo` reaches a
queue of two connections and that `Accept` reaches a hand-over refused at
the connection cap. The order of the privilege drop and the service was
not changed in a copy of the model.]
