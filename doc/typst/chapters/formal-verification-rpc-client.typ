#import "../template.typ": *

=== RPC Client <sec:fv-rpc-client>

`tests/tla/EsdmRpcClient.tla` models the #ac("RPC") client library of
`service-rpc/client/`: the connection pool, `esdm_client_invoke` with its
connect, write and read paths and the calls for random bytes.

#paragraph[Purpose][The #ac("RPC") client library sends the requests of an
application to the #ac("ESDM") server. It keeps a pool of connections, which
the threads of the application share. A thread takes a connection from the
pool, sends one request and waits for the answer. The server may answer
late, lose an answer, close the connection or restart. The caller may
interrupt a call or give it a deadline. Two threads could then use one
socket, a call could receive the answer to another request, a request with a
lasting effect could run twice or a call could wait without end. The model
checks that none of this happens.]

#paragraph[Terms][The section uses the following terms.]

/ Call: One call of a function of the library by a thread, for example
  `esdm_rpcc_get_random_bytes_full`. A call sends one or several requests.
/ Invoke: One run of the function `esdm_client_invoke`. It writes one
  request and reads its answer, and it may send the request again.
/ Check out: A thread takes a connection of the pool for its own use by
  locking the mutex `ref_cnt` of the connection.
/ Home connection: The connection with which a thread starts a call: the
  one it checked out last, and before it checked one out the one of the node
  on which it runs. A thread waits for it when its pass over the pool hands
  it no connection.
/ Request in flight: A request that the client has written and whose answer
  it has not read.
/ Request that must not run twice: A request whose effect adds up, for
  example a credit of entropy. The code names six of them in
  `esdm_rpcc_resendable`.
/ Call that waits for seeding: A call that repeats its request while the
  server answers `-EAGAIN`. These are `esdm_rpcc_get_random_bytes_full`,
  `esdm_rpcc_get_random_bytes_pr` and
  `esdm_rpcc_get_random_bytes_full_timeout`.
/ Receive timeout: The time for which one `read` waits for an answer.
/ Receive budget: The number of receive timeouts after which the read of one
  request gives up.
/ Bound of an invoke: The time after which `esdm_client_invoke` sends its
  request no more.
/ Interrupt function: A function of the caller that the client asks before
  it writes or reads. A sticky one reports until the call returns, a
  one-shot one reports once.
/ Server that answers permanently: From some point on, the server answers
  every request with data within the receive timeout and closes nothing.

#paragraph[Model][The model has three kinds of participants.]

- The client threads make calls of five kinds, which the next paragraph
  lists. A thread checks a connection out in two stages. It first makes one
  pass over the pool with a trylock, from its home connection on, and leaves
  out a connection that another thread waits for. It then waits for its home
  connection, counted in the field `waiters` and without the read lock of
  the pool. The thread holds the mutex `lock` of the connection across one
  request.
- The server acts per connection. It answers with data or with `-EAGAIN`,
  loses an answer, closes with or without a request unread, restarts and
  refuses connects.
- The environment raises the interrupt function of a call, sticky or
  one-shot, and lets the deadline of
  `esdm_rpcc_get_random_bytes_full_timeout` pass. A thread may be canceled
  in `read`. Another caller may keep the only connection past any deadline.
  `esdm_rpcc_fini_unpriv_service` may tear the pool down while threads use
  it and wait for it.

#paragraph[Calls][The threads call five kinds of functions.]

- `esdm_rpcc_get_random_bytes` returns what the server delivers at once.
- `esdm_rpcc_get_random_bytes_full` waits for seeding.
  `esdm_rpcc_get_random_bytes_pr` shares its client logic.
- `esdm_rpcc_get_random_bytes_full_noblock` sends a single request.
  `esdm_rpcc_get_random_bytes_pr_noblock` shares its client logic.
- `esdm_rpcc_get_random_bytes_full_timeout` waits for seeding up to a
  deadline.
- `esdm_rpcc_rnd_add_entropy` stands for the requests that must not run
  twice.

#paragraph[Sockets and pool][The socket of a connection consists of the
requests the server has not answered, the responses the client has not read
and a pending `ECONNRESET`. Closing the client end discards all of them, so
that a late answer reaches a dead socket. A thread reaches the wait for its
home connection with three threads on a pool of two connections (`Pool3`,
`LivePool3`), and with two threads whose calls wait for seeding (`Pool`):
such a call checks a connection out anew for each request, and the pass of
the other thread, which tries one connection per step, may find each of
them taken in turn. With two threads whose calls do not wait for seeding,
the pass always finds a free connection (`PoolQuick`, `LivePool`); this was
shown with an invariant that excludes the wait, in copies of the four
configurations.]

#paragraph[Request identifier][A request carries a tag that names its thread
and its write, and the server echoes the tag. The tag stands for two fields
of the header, the request identifier and the method index.
`esdm_rpc_client_pack` numbers the requests of a connection, and the server
echoes both fields. `esdm_rpc_client_read_handler` accepts the next message
of a socket as the answer only if it repeats both. A response that repeats
other values is not decoded. `esdm_client_invoke` then closes the socket and
sends the request again on a new one. The same bounds apply as after a
connection that the server closed. A request that must not run twice is not
sent again and fails with `-EPROTO`. A call therefore accepts the response
to its own request or none. The server of the model writes at most one
response per request it read, in the order of the requests, as the server
code does. In `ExtraAnswerChecked` and `ExtraAnswerOnce` it writes an answer
twice. Because the model omits time, one statement about time is required
here. The bound of an invoke does not pass at the first re-send after a
response that was refused without a receive timeout before it. That response
was read at once.]

#paragraph[Abstractions][The model simplifies the code as follows.]

- Time is omitted. A `read` that finds nothing is one receive timeout. The
  bound of an invoke may pass at every re-send.
- An invoke sends its request again at most once in every configuration.
- The receive budget is one receive timeout, and two in `Interrupt`.
- The connect loop is one step, which succeeds if the server listens. The
  write loop connects again once after `EPIPE`.
- The server reads a request and answers it in one step.
- The home connection of a call is any connection of the pool. The model
  keeps no connection per thread; the choice of the code is among those of
  the model, so that no result depends on it.
- A request asks for one or two chunks, and an answer carries one.
- An interrupt function is a flag that the environment raises during a
  call.
- Once the server answers permanently, the environment raises no interrupt
  and lets no deadline pass.
- A thread is canceled only in `read`. The robust mutexes hand a lock whose
  owner was canceled to the next thread that locks it.
- A thread takes the lock of a connection and connects in one step. It holds
  the read lock of the pool from the load of the pool pointer to the check
  out.
- The model omits the size negotiation, the fork handlers, the privileged
  service, whose code is identical, and the buffers per thread. It omits a
  second pair of initialization and teardown and the last served time of the
  connect loop. It omits a `write` that finds no room within the send
  timeout. It omits the reconnect after half the idle timeout of the server,
  which closes only a socket with no request in flight.

#paragraph[Deadlock and liveness][The threads make a bounded number of calls
and end, and the server and the environment end with them. Every other state
without a successor is a hang, which the deadlock check of every
configuration reports. In `Endless`, `Fair` and `Starve` the threads call
without end. Every step is weakly fair. The wait for the `ref_cnt` mutex of
a busy connection is strongly fair: a waiting thread obtains the mutex
although other threads repeatedly take it in the meantime. #ac("POSIX") does
not guarantee this for `pthread_mutex_lock`. `CallsReturn` and
`CallsProgress` both depend on this assumption. With threads that call
without end, `Starve` drops the assumption and violates `CallsReturn`. With
one call per thread, `CallsProgress` fails without it as well: a call that
waits for seeding returns the connection and takes it again for each
request, and a second thread waits permanently. This was shown in a copy of
`Progress` with weak fairness only.]

#figure(
  table(columns: (0.8fr, 2fr),
    table.header([Property], [Statement]),
    [`ExclusiveUse`], [A socket is used by one thread at a time, the one that
      checked the connection out and holds its lock.],
    [`NoUseAfterClose`], [`read` and `write` act on open sockets only.],
    [`NoLockLeak`], [Between calls a thread holds no connection and no
      lock.],
    [`NoUseAfterFini`], [No connection is used or waited for once
      `esdm_rpcc_release_conns` tore it down, and no thread reads the pool
      once it is freed.],
    [`SentOnce`], [A request that must not run twice is written once per
      call, repetitions by `esdm_invoke` included.],
    [`RanOnce`], [The server runs a request that must not run twice at most
      once per call, repetitions by `esdm_invoke` included.],
    [`GoodCallsSucceed`], [A call made once the server answers permanently
      succeeds. This holds regardless of the sockets left behind by earlier
      lost answers, closes, restarts and answers written twice. A request
      that must not run twice is the exception on a socket that holds an
      answer written twice (`ExtraAnswerOnce`).],
    [`CallsReturn`], [Once the server answers permanently, every call
      returns. With threads that call without end, this is freedom from
      starvation. The property holds only under the assumed strong fairness
      of the wait for `ref_cnt`.],
    [`CallsProgress`], [Whatever the server does, a call returns or keeps
      sending requests. It is never left waiting permanently for a lock, a
      connection or an answer. Only the calls that wait for seeding send
      requests without end, while the server answers `-EAGAIN`. The property
      holds only under the assumed strong fairness of the wait for
      `ref_cnt`.],
    [`DeadlineReturns`], [A call of
      `esdm_rpcc_get_random_bytes_full_timeout` returns once its deadline has
      passed, whatever the server does and however long other callers keep
      the connections.],
    [Deadlock freedom], [No state other than the final one, in which all
      calls have returned, lacks a successor. Checked in every
      configuration.],
  ),
  caption: [Properties of the #ac("RPC") client model],
) <tab:fv-rpc-client-properties>

#figure(
  table(columns: (auto, 1fr, auto, auto),
    table.header([Configuration], [Checks], [Result], [States]),
    [`Shared`], [Two threads on one connection, lost answers, closes, a restart, sticky interrupts], [holds], [2,324,205],
    [`Endless`], [Any number of calls per thread on one connection, lost answers, closes, a restart], [holds], [1,163,516],
    [`PoolQuick`], [Two threads, two connections, requests of one and two chunks, closes], [holds], [2,345,628],
    [`Pool3`], [Three threads, two connections: the wait for the home connection], [holds], [1,308,102],
    [`Pool` \ (slow)], [Two threads, two connections, calls that wait for seeding, closes, a restart], [holds], [7,007,093],
    [`Interrupt` \ (slow)], [One-shot interrupts, the deadline of the timeout call], [holds], [5,297,558],
    [`Deaths`], [A thread canceled in `read`, `EOWNERDEAD`], [holds], [332,098],
    [`Fini`], [Teardown while the connection is used and waited for], [holds], [104,857],
    [`OnceFixed`], [An interrupt after the write reported as unknown outcome], [holds], [1,469,982],
    [`OnceSticky`], [A sticky interrupt with `esdm_invoke`], [holds], [538,150],
    [`ReadErrFixed`], [The socket closed on every failed read], [holds], [580,914],
    [`HogFixed`], [A caller keeping the only connection, the deadline bounding the wait; `DeadlineReturns`], [holds], [341],
    [`Deadline` \ (slow)], [`DeadlineReturns` while the server answers `-EAGAIN`, loses answers and closes], [holds], [244,168],
    [`LiveChunks`], [`CallsReturn`, `CallsProgress`: requests of two chunks by calls that wait for seeding, one connection], [holds], [31,074],
    [`LivePool`], [`CallsReturn`, `CallsProgress`: two connections, requests of two chunks], [holds], [69,335],
    [`LivePool3` \ (slow)], [`CallsReturn`, `CallsProgress`: three threads, two connections], [holds], [1,308,102],
    [`Progress`], [`CallsProgress` with a server that loses answers, closes and never recovers], [holds], [59,055],
    [`Fair`], [`CallsReturn`, `CallsProgress`: two threads calling without end, strongly fair `ref_cnt`], [holds], [60,304],
    [`Liveness` \ (slow)], [`CallsReturn` after lost answers, closes and a restart], [holds], [309,485],
    [`Starve`], [Assumption dropped: `ref_cnt` only weakly fair, threads calling without end], [finds \ `CallsReturn`], [≈ 60,000],
    [`ExtraAnswerChecked`], [The server writes an answer twice, loses answers and closes, then answers permanently: the second answer refused, the request sent again], [holds], [2,808,638],
    [`ExtraAnswerOnce`], [A request that must not run twice meets an answer written twice and fails], [finds \ `GoodCallsSucceed`], [≈ 83,000],
  ),
  caption: [Configurations of the #ac("RPC") client model and their results],
) <tab:fv-rpc-client-results>

#finding[The client meets the properties of table
@tab:fv-rpc-client-properties. The liveness properties hold under the
fairness assumption stated above. Version 1.2.3 had six defects, and all are
fixed. Four results hold in the configurations of table
@tab:fv-rpc-client-results.

- One user per socket: a socket is used only by the thread that checked its
  connection out, and never after it was closed or torn down
  (`ExclusiveUse`, `NoUseAfterClose`, `NoLockLeak`, `NoUseAfterFini`).
- Own answer or none: every path that abandons a request in flight closes
  the socket. These paths are an interrupt in the read, a spent receive
  budget, a connection closed by the server and `EOWNERDEAD` on the lock of
  a canceled owner. A call made once the server answers permanently
  therefore succeeds (`GoodCallsSucceed`).
- At most once: a request that must not run twice is written and run once
  per call (`SentOnce`, `RanOnce`).
- Return: every call returns or keeps sending requests, and a call with a
  deadline returns once the deadline has passed (`CallsReturn`,
  `CallsProgress`, `DeadlineReturns`).

Model checking found the second and the fifth of the following defects. The
review of the code found the fourth, which the model showed as well. The
sixth was a statement that held only under an assumption on the server. The
third is the consequence of the second in a caller of the client, which the
model does not contain. The first follows from the comparison of the code
with version 1.2.3.

- Request repeated on its socket: after each receive timeout, 268
  milliseconds by default, `esdm_client_invoke` sent the request again on
  the same socket. It did so for every request and for as long as no answer
  came. An interrupt in the read returned with the request in flight and
  kept the socket. In both cases an answer could remain in the socket, and
  the next call on the connection then took it for its own. A request that
  must not run twice was run again with every re-send. Every path that
  abandons a request in flight now closes the socket. A re-send uses a new
  socket and is bounded. The six requests that must not run twice are not
  sent again. They fail with `-ETIMEDOUT` when no answer came (`Shared`,
  `Endless`, `OnceFixed`, `GoodCallsSucceed`, `SentOnce`, `RanOnce`).
- Interrupted request repeated by the caller: an interrupt in the read
  reported `-EINTR` for every call. The documentation and `esdm_invoke`
  repeat a call on `-EINTR`. The request had reached the server, which may
  have run it. With an interrupt function that reports once, `esdm_invoke`
  sent `esdm_rpcc_rnd_add_entropy` again, and the entropy was credited
  twice. For the six requests that must not run twice, `esdm_client_invoke`
  now reports an interrupt after the write as `-ETIMEDOUT`. The outcome is
  unknown, as it is for a lost answer. The documentation of these requests
  states that they must not be repeated in that case (`OnceFixed`,
  `OnceSticky`, `RanOnce`).
- Unknown outcome credited twice by the #ac("CUSE") daemons: for the
  #ac("IOCTL", pl: true) `RNDADDTOENTCNT` and `RNDADDENTROPY`,
  `esdm_cuse_ioctl` passed the request on to the kernel device whenever the
  call to the #ac("ESDM") returned an error. This included `-ETIMEDOUT`,
  with which the client reports a request that may have reached the server.
  The entropy could then be credited by the #ac("ESDM") and by the kernel
  #acs("RNG"). `esdm_cuse_ioctl` now omits the kernel device after
  `-ETIMEDOUT`, `-ECONNRESET`, `-EPROTO`, `-EOVERFLOW` and `-EFAULT` and
  returns the error (section @sec:if-cuse, paragraph "IF-CUSE-RANDOM.5 and
  IF-CUSE-RANDOM.6, fallback"). No model contains the fallback. The model of
  this section ends at the return value of the call, and the model of
  section @sec:fv-cuse treats a privileged #ac("IOCTL") as one step.
- Socket kept after a failed read: `esdm_rpc_client_read_handler` kept the
  socket when `read` failed with an errno other than `EAGAIN`, `EINTR` and
  `ECONNRESET`, with the request in flight. Had the failure been transient,
  the next call on the connection would have received that answer. Linux
  reports no errno of this kind on a connected socket of this type, so that
  the defect was latent. A failed read now closes the socket and is
  reported as `-EPROTO`, one of the errors of an unknown outcome
  (`ReadErrFixed`, `GoodCallsSucceed`).
- Wait for a connection past the deadline:
  `esdm_rpcc_get_random_bytes_full_timeout` waited for a connection of the
  pool without bound when all were checked out. The wait lasted past the
  deadline, for as long as another caller kept a connection. The wait now
  ends at the deadline, with `mutex_w_timedlock` (`HogFixed`,
  `DeadlineReturns`).
- Request identifier not compared: the client sent the request identifier 0
  and compared neither the identifier nor the method index of a response
  with those of its request. Had a server written an answer twice, the
  client would have accepted the second one as the answer to its next
  request on that socket, without detecting it. The server code writes one
  response per request and closes the connection when the write fails.
  Client and server together therefore showed no defect, but the match of
  request and response was not checked end to end. The client now numbers
  its requests and refuses a response that repeats another identifier or
  method index. It closes the socket and sends the request again on a new
  one, so that a call made once the server answers permanently succeeds
  (`ExtraAnswerChecked`). A request that must not run twice is not sent
  again and fails with `-EPROTO`, because its outcome is unknown as after a
  lost answer (`ExtraAnswerOnce`, `GoodCallsSucceed`). The wire format is
  unchanged: the header already had the field, and the server echoed it.
]

#paragraph[Limits][The results have the following limits.]

- Freedom from starvation holds under an assumption only. With threads that
  call without end, a thread that waits for the `ref_cnt` mutex of its home
  connection can wait permanently when the mutex is only weakly fair. The
  other thread returns the connection, leaves it to the waiting thread in
  its pass, waits for it as well and obtains the mutex each time (`Starve`,
  `CallsReturn`). Freedom from starvation therefore depends on the
  implementation of the mutex and is not a property of the client code
  (`Fair`).
- No property of the model depends on the rule that leaves a connection to
  the threads waiting for it. A copy of the model without the rule gives the
  same result in every configuration but `LivePool3`, which was not repeated
  with it; `Starve` finds its violation with and without the rule. The test
  "RPC client connection choice" checks the rule (section @sec:rpc).
- `CallsProgress` depends on the same assumption, also with one call per
  thread. In the code, `esdm_rpcc_get_random_bytes_full` sleeps for at least one
  millisecond between returning the connection and taking it again. The
  model omits time and gives no credit for this sleep.
- An invoke sends its request again at most once in every configuration.
  The limit of the code on re-sends after closed connections,
  `ESDM_CLIENT_RESET_RETRIES`, is therefore never reached in the model.
- Once the server answers permanently, no call is interrupted and no
  deadline passes. `GoodCallsSucceed` states nothing about a call that is
  interrupted at that time.
- `CallsReturn` and `CallsProgress` are checked for
  `esdm_rpcc_get_random_bytes` and `esdm_rpcc_get_random_bytes_full` only.
  Their configurations contain no other kind of call, no interrupt, no
  failed read, no canceled thread and no answer written twice.
- The teardown, the caller that keeps the connection, the deadline, the
  interrupts, the canceled thread, the failed read, the lost answers and the
  answers written twice are checked with a pool of one connection only. The configurations with two connections
  contain one kind of call each and a server that at most closes and
  restarts.
- `GoodCallsSucceed` cannot be violated in `Fini`, where the server never
  answers permanently.
- No model contains the fallback of the #ac("CUSE") daemons to the kernel
  device. The model does not distinguish the error values of a failed call
  and therefore does not show that each of them is among the five that
  `esdm_cuse_ioctl` treats as an unknown outcome.

#paragraph[Consistency checks][Three properties hold by the construction of
the model (section @sec:fv-models) and show nothing about the code beyond
the reading of one step.]

- `BlockingNoEagain`: a call that waits for seeding never returns `-EAGAIN`.
  The step of the model that receives `-EAGAIN` lets a call of this kind
  wait and ask again.
- `NoblockNoWait`: only the calls that wait for seeding wait between
  requests. The same step lets every other call return.
- `DeadlineNoWait`: a call of `esdm_rpcc_get_random_bytes_full_timeout` past
  its deadline is never left waiting for a connection that another caller
  keeps. The step of the wait has a branch for exactly this case.
  `DeadlineReturns` states the effect on the call.

#paragraph[Sensitivity][Guards were removed in turn in copies of the model.]

- With the socket kept after an interrupt in the read, `Shared`, `OnceFixed`
  and `OnceSticky` violate `GoodCallsSucceed`. The same property fails with
  the socket kept after a spent receive budget (`Shared`, `Endless`), after
  a failed read (`ReadErrFixed`) and after `EOWNERDEAD` (`Deaths`).
- With a request that must not run twice sent again after a missing answer,
  `OnceFixed` and `OnceSticky` violate `RanOnce`.
- With an interrupt after the write reported as `-EINTR` for every request,
  `OnceFixed` violates `RanOnce`. `OnceSticky` passes, because a sticky
  interrupt also stops the repeated call before its write.
- Without the comparison of the tag, `ExtraAnswerChecked` violates
  `GoodCallsSucceed`. `Shared`, in which no answer is written twice, passes.
- Without the deadline in the wait for a connection, `HogFixed` violates
  `DeadlineNoWait`. With only `DeadlineReturns` listed, TLC reports a
  deadlock, and with the deadlock check disabled it reports
  `DeadlineReturns`.
- With weak fairness only, `Progress` violates `CallsProgress`.

#par(first-line-indent: 0pt)[A re-send on the same socket, as in version
1.2.3, was not shown to violate a property that names its outcome. In a copy
with this change, `Shared` and `OnceFixed` exceed the bound of the model on
the messages of a socket, and `Endless` passes.]
