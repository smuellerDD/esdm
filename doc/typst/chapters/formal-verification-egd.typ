#import "../template.typ": *

=== EGD Server <sec:fv-egd>

`tests/tla/EsdmEgd.tla` models the event loop of
`service-egd/server/esdm_egd_server.c`.

#paragraph[Purpose][The #ac("EGD") server has one worker thread, which
serves every client of the regular and of the #ac("PR") #ac("EGD") socket
in turn. A client may request more random bytes than the #ac("ESDM") can
deliver at that moment, may stop reading its responses and may disconnect at
any time. If the worker waited for one such client, every other client would
wait with it. The model checks three properties: the worker never waits for a
single client, each client still receives complete responses in the order of
its requests and nothing a client wrote is lost when it disconnects.]

#paragraph[Terms][The section uses the following terms for the requests and
for the state of a connection.]

/ Blocking read: A request that is answered only with the full amount
  requested (commands 0x02 and 0xe1).
/ Non-blocking read: A request that is answered with what is available at
  once, which may be nothing (commands 0x01, 0xe0, 0xe2 and 0xeb).
/ Deferred request: A blocking read that could not be served in full. The
  worker keeps what it has collected and continues the request in a later
  round.
/ Parked read: A non-blocking read that obtained nothing while the
  #ac("ESDM") is operational and a reseed is awaited. The worker leaves it
  at the head of the input and tries again later.
/ Pending response: A response that the worker could not send because the
  socket of the client is full. It is sent once the socket is writable.
/ Retry walk: The pass at the end of each round of the worker over the
  connections that hold a deferred request, a parked read or a pending
  response.
/ Command with an effect: A write of data or a privileged command. It
  changes the state of the #ac("ESDM") whether or not it is answered.

#paragraph[Model][The model has three kinds of participants.]

- The worker runs `esdm_egd_handler`. In each round it waits in
  `epoll_wait`, accepts clients and then reads and processes their commands in
  `esdm_egd_read` and `esdm_egd_process`. It then closes each connection or
  arms it for its next event with `esdm_egd_conn_arm`. The retry walk ends
  the round.
- The clients connect to either socket. They send several requests without
  waiting for the responses, read the responses, shut down their sending
  side and close at any time. A streaming client sends write requests
  without end.
- The generators are the environment. Until the environment turns good, a
  non-blocking generation yields any amount up to the request, nothing or
  an error, and a non-blocking read that obtained nothing is parked or not.
  Afterwards every generation yields the full amount requested.

#paragraph[Waiting calls][The worker could wait in three calls: `recv`,
`send` and the generation of a blocking read. In the model these calls
return, as they do in the code. The sockets are created non-blocking
(`SOCK_NONBLOCK` at `socket` and `accept4`, `set_fd_nonblocking` for a socket
of systemd). The worker generates with `esdm_get_random_bytes_full_noblock`,
`esdm_get_random_bytes_pr_noblock` and `esdm_get_random_bytes`. That these
calls return is taken from the code and is not checked by this model. The
same holds for the handlers of the write, the privileged and the status
commands, which also call into the #ac("ESDM"). The locks taken inside these
calls are the subject of the models of sections @sec:fv-reseed and
@sec:fv-aux.]

#paragraph[Abstractions][The model simplifies the code as follows.]

- A request is a whole command of one of five classes: answered from the
  state, non-blocking read, blocking read, write without response and
  privileged command.
- A response is sent whole or remains pending.
- Processing a command is one step, which includes its generation and its
  first `send`.
- epoll is level-triggered. It returns at most `ESDM_EGD_MAX_EVENTS` of the
  ready descriptors, in any order.
- The poll timeouts and the park time are omitted. The retry time of a
  failed `accept4` passes in an `epoll_wait` that times out.
- The input buffer holds two commands in most configurations. It holds one
  in `BufOne`, `BufOneLive` and `HangupBufOne`, where a `recv` leaves
  requests in the socket, and three in `HangupBehind`.
- The #ac("UID") of the peer is a field of the connection, which the worker
  sets at `accept4`.
- The model omits the shutdown, the bulk insertion, unknown commands,
  commands split across two `recv` calls and failures of `calloc`,
  `getsockopt` and `epoll_ctl`.

#paragraph[Deadlock and liveness][The deadlock check of TLC is enabled in
every configuration. The server does not terminate, and the timeout of
`epoll_wait` always allows the worker to continue, so that no deadlock is
reached. A worker that stops serving a client is therefore detected by the
liveness properties. `Served` and `CleanedUp` assume that the generators
eventually deliver; `Reclaimed` holds without this assumption. All three
hold under weak fairness of the worker and of the clients. No fairness of
`epoll_wait` among the ready descriptors is assumed: the configurations with
liveness properties have no streaming client or return every ready
descriptor.]

#figure(
  table(columns: (0.8fr, 2fr),
    table.header([Property], [Statement]),
    [`ArmedRight`], [At every `epoll_wait`, each connection waits for the
      event on which it can make progress: for `EPOLLOUT` while a response
      is pending, for no event while a request is deferred or parked and
      for `EPOLLIN` otherwise.],
    [`NoSpin`], [The worker does not spin. No event is handled without a
      change while its descriptor stays ready. A listener whose event
      accepted no client, after a failed `accept4` or at the connection
      limit, is not ready at the next `epoll_wait` unless a connection was
      closed in the meantime.],
    [`DeferredState`], [A request is deferred only while less was collected
      than it requested, and nothing is kept collected without a deferred
      request. A deferred request excludes a pending response and a parked
      read. After the client hung up, the connection has none of the
      three.],
    [`InOrder`], [Each response reaches the client once, in the order of the
      requests.],
    [`FullAnswer`], [A blocking read is answered with the full amount
      requested, however many rounds it is deferred. The response of the
      model carries the amount collected, which the client compares with
      its request.],
    [`NoBypass`], [No command is carried out while an earlier one of its
      connection is deferred or parked.],
    [`OneResponse`], [The worker starts no response while the previous one
      of the connection is pending: `esdm_egd_write` never finds a response
      in flight.],
    [`NoLoss`], [When the server closes a connection because the input of
      the client has ended, a client that is still connected has received
      every response to its requests.],
    [`NoDrop`], [When the server closes a connection for the end of its input
      or for a hang-up, every command with an effect that the client sent
      has reached its handler.],
    [`PrivOnlyRoot`], [A privileged command is carried out only for a peer
      with #ac("UID") 0, answered or not, and is refused with `-EPERM`
      otherwise.],
    [`WithinCap`], [At most `ESDM_EGD_MAX_CONNECTIONS` connections are served.],
    [`Served`], [Once the generators deliver, every request of a client that
      does not stream is answered.],
    [`CleanedUp`], [Once the generators deliver, the connection of every
      disconnected client is released.],
    [`Reclaimed`], [The connection of every disconnected client is released,
      regardless of the behavior of the generators.],
  ),
  caption: [Properties of the #ac("EGD") server model],
) <tab:fv-egd-properties>

#figure(
  table(columns: (auto, 1fr, auto, auto),
    table.header([Configuration], [Checks], [Result], [States]),
    [`Deferred`], [A deferred blocking read with a request behind it, a privileged command, half-close, close at any time; `Reclaimed`], [holds], [263,195],
    [`BufOne`], [The same with an input buffer of one command; `Reclaimed`], [holds], [225,001],
    [`Park`], [A parked non-blocking read, the #ac("PR") socket, generation errors, the write timeout], [holds], [365,476],
    [`ParkLive` \ (slow)], [The same with `Reclaimed`], [holds], [365,476],
    [`Walk`], [Three clients, one event per round, hang-ups during the retry walk], [holds], [1,898,812],
    [`WalkLive` \ (slow)], [The same with `Reclaimed`], [holds], [1,898,812],
    [`Hangup`], [Writes and privileged commands of clients that close at once; `Reclaimed`], [holds], [124,490],
    [`HangupBufOne`], [The same with an input buffer of one command; `Reclaimed`], [holds], [111,542],
    [`HangupBehind`], [Clients that close with a write behind a deferred read and a privileged command behind an undelivered response; three responses for a socket that holds one], [holds], [877,961],
    [`Liveness`], [Requests answered, connections released], [holds], [92,710],
    [`LivenessPark`], [The same with parked reads], [holds], [120,152],
    [`BufOneLive`], [The same with an input buffer of one command and clients that half-close], [holds], [77,318],
    [`StarveFixed`], [A streaming client beside a waiting one, one `recv` per event], [holds], [3,512],
    [`AcceptFixed`], [A failing `accept4`, the listeners disarmed], [holds], [4,952],
    [`CapFixed`], [Both listeners at the connection limit, checked at each listener event], [holds], [6,482],
  ),
  caption: [Configurations of the #ac("EGD") server model and their results],
) <tab:fv-egd-results>

#finding[The #ac("EGD") server is new in version 1.2.4, so that the results
include no defect of a release. Three results hold in the configurations of
table @tab:fv-egd-results.

- Deferral: a blocking read that cannot be served at once is completed
  exactly once, in order and in full (`InOrder`, `FullAnswer`).
- No spin: a connection with a deferred request, a parked read or a pending
  response does not make the worker spin (`NoSpin`, `ArmedRight`).
- No lost write: a write has no response, so that a client delivers its data
  by sending it and closing. The model records the commands with an effect
  that reach their handler and compares them, at the close of the
  connection, with those the client sent (`NoDrop`). The code processes the
  input to its end in `esdm_egd_hangup`. This also holds when a write waits
  in the input buffer behind a deferred read, when a privileged command
  waits behind an undelivered response (`HangupBehind`) and when the input
  takes several events (`HangupBufOne`).

These results depend on four measures of the code.

- One receive per event: `esdm_egd_read` receives once per event, and the
  level-triggered epoll returns to the client in the next round. A client
  that sends faster than the worker processes therefore does not starve the
  other clients (`StarveFixed`, `Served`). Requests may then remain unread
  in the socket. For this reason `EPOLLRDHUP` does not close a connection;
  only the end of the input does (`BufOne`, `BufOneLive`, `NoLoss`).
- Back-off after a failed accept: after a failing `accept4` the listeners
  are disarmed until a poll interval has passed or a connection is closed,
  because the listening socket stays readable with the client queued
  (`AcceptFixed`, `NoSpin`).
- Limit at each listener event: the connection limit is checked at each
  listener event, because both listeners can arrive in one batch
  (`CapFixed`, `WithinCap`).
- Input before close: a hang-up, reported as `EPOLLHUP` or by a `send`
  failing with `EPIPE`, does not close the connection at once. The input is
  processed first (`Hangup`, `NoDrop`).
]

#paragraph[Limits][The results have the following limits.]

- Two closes abandon a connection together with its unprocessed input and
  its undelivered responses, and `NoDrop` and `NoLoss` exempt both. The
  first is a generation that fails with an error other than `-EAGAIN`,
  which closes the connection of a blocking read. It also applies to a
  client that has disconnected when the failure precedes the event that
  reports its hang-up. The second is the write timeout, which closes a
  connection whose response stayed pending.
- Two properties cannot be violated in some of the configurations that list
  them. `NoLoss` has no content in `AcceptFixed` and `StarveFixed`, where
  the clients close only once they are done. `NoDrop` has none in
  `AcceptFixed`, `CapFixed`, `StarveFixed`, `Walk` and `WalkLive`, where
  the clients that do not stream send no command with an effect.
- That `recv`, `send` and the calls into the #ac("ESDM") return is an
  assumption of the model (paragraph "Waiting calls").

#paragraph[Consistency checks][Three properties hold by the construction of
the model (section @sec:fv-models) and show nothing about the code beyond
the reading of one step.]

- `WorkerNeverBlocks`: the worker has a step in every state. The model has
  no step in which the worker waits, since the three waiting calls return.
- `NoUseAfterFree`: no connection is used after `esdm_egd_release_conn`. The
  step that releases a connection has already taken it out of the events
  and out of the retry walk.
- `ContentOK`: every response has the content the protocol states for its
  request. The model builds each response in the branch of its own command.

#par(first-line-indent: 0pt)[In `PrivOnlyRoot`, the #ac("UID") stored at
`accept4` cannot differ from that of the peer, because the model stores the
true value and never changes it. The property checks that the stored
#ac("UID") decides.]

#paragraph[Sensitivity][Four guards were removed in turn in a copy of the
model, and a configuration of table @tab:fv-egd-results then fails.]

- A blocking read answered after its first generation violates `FullAnswer`
  in `Deferred`.
- Without the back-off after a failing `accept4`, `AcceptFixed` violates
  `NoSpin`.
- Without the check of the connection limit at the listener event,
  `CapFixed` exceeds the limit. TLC reports `TypeOK`, which contains the
  bound of `WithinCap`.
- A hang-up that closes the connection at once violates `NoDrop` in
  `Hangup`.

#par(first-line-indent: 0pt)[The single receive per event was not removed
in a copy of the model.]
