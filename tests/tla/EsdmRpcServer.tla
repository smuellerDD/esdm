---------------------------- MODULE EsdmRpcServer ----------------------------
(***************************************************************************)
(* Request handling and lifecycle of the ESDM RPC server:                  *)
(* service-rpc/server/esdm_rpc_server.c with the thread pool of            *)
(* common/threading_support.c it runs on. One step is one atomic variable  *)
(* access, one system call or one critical section; the labels name the C  *)
(* functions they come from.                                               *)
(*                                                                         *)
(* Abstractions:                                                           *)
(* - Every worker has the shared listening socket of its interface in its  *)
(*   own epoll set, level-triggered. epoll_wait() returns every ready      *)
(*   descriptor, the loop serves them in any order.                        *)
(* - esdm_rpcs_accept() takes the cap, accept4() and the slot in one       *)
(*   critical section of the worker's handoff_lock. The worker keeps the   *)
(*   connection or hands it to another worker of its interface:            *)
(*   esdm_rpcs_handoff() chooses that worker by loads it reads without a   *)
(*   lock, a hint - the model lets it choose any of them, or none. The     *)
(*   critical section of the other worker's handoff_lock (it serves and    *)
(*   has a free slot: queued, its slot taken), the slot the accepting      *)
(*   worker returns and the write() to the handoff_fd are a step each.     *)
(*   Kept, the connection comes into the epoll set in the step of the      *)
(*   accept or of the hand-over refused: until then only the accepting     *)
(*   worker knows it.                                                      *)
(* - esdm_rpcs_take_handoff() reads the handoff_fd in one step and takes   *)
(*   the queued connections in one step each: the critical section and     *)
(*   esdm_rpcs_add_conn(). With Idle, a connection taken is new to the     *)
(*   idle timer of its worker or not: a pass may have fallen between its   *)
(*   accept and its take.                                                  *)
(* - The listener is armed by the load the worker read before it blocks:   *)
(*   a step of its own for a worker with others on its interface, which    *)
(*   raise its load meanwhile.                                             *)
(* - A request is one SOCK_SEQPACKET message, numbered per connection.     *)
(*   With BadReq a client may send an invalid one (short, oversized, an    *)
(*   unknown method, not unpackable): esdm_rpcs_process() fails and        *)
(*   esdm_rpcs_conn_event() closes the connection without a reply. A valid *)
(*   request is served in two steps, the handler up to its authorization   *)
(*   (hsP) and its effect with the reply (hsT): all handlers call          *)
(*   esdm_get_random_bytes*() without blocking and reply exactly once.     *)
(* - Every handler of the privileged interface asks                        *)
(*   esdm_rpc_client_is_privileged() first; the worker keeps the answer    *)
(*   (auth) and the call takes effect (applied) only with it. The          *)
(*   unprivileged interface has no such call.                              *)
(* - The server closes a connection with a request unanswered in these     *)
(*   cases only: the request is invalid; its reply cannot be delivered     *)
(*   (below); the client hung up; accept4() succeeded but memory or the    *)
(*   epoll set had no room for the connection; the server shuts down. A    *)
(*   connection without a request is closed for these causes and by the    *)
(*   idle pass. The hand-over is no cause.                                 *)
(* - A write either delivers, fails with EPIPE (the client closed), or,    *)
(*   with SndBuf unread responses queued, waits for the client or times    *)
(*   out. Write retries are part of that wait.                             *)
(* - With Idle, the idle timer fires whenever a worker holds connections   *)
(*   or the exit flag is set; a pass closes the connections not read since *)
(*   the previous pass. Without Idle it never fires, so that a worker      *)
(*   blocked in epoll_wait() learns of a shutdown from its eventfd only.   *)
(* - esdm_rpcs_close_idle_conn() closes such a connection in three steps:  *)
(*   shutdown(SHUT_RD), after which a write() of the client fails with     *)
(*   EPIPE - it closes its end and connects anew - while the requests it   *)
(*   wrote before stay readable; esdm_rpcs_read() until nothing is left,   *)
(*   each request served as any other; the close, a step of its own after  *)
(*   the read that found nothing. The shutdown and the first read are one  *)
(*   step. A pass takes the connections in any order.                      *)
(* - With FdFull, accept4() may fail for want of descriptors while a       *)
(*   client is queued; a pending accept retry falls due at any time. The   *)
(*   connection may also be accepted and released: calloc() failed, or     *)
(*   epoll_ctl(ADD) reported ENOMEM or ENOSPC to the worker that kept or   *)
(*   took it.                                                              *)
(* - With FailEpoll, the set-up of a worker's epoll set and timer,         *)
(*   epoll_wait() and the epoll_ctl(ADD) of a connection accepted or taken *)
(*   may fail: the worker leaves its loop, and ends the server.            *)
(* - The listener of a worker is disarmed at its connection cap; a worker  *)
(*   woken for the listener at the cap does not accept. The cap counts the *)
(*   connections a worker serves and those handed to it.                   *)
(* - A worker that leaves closes the connections handed to it in the       *)
(*   critical section that ends its serving (esdm_rpcs_handoff_stop()),    *)
(*   then its own.                                                         *)
(* - A hang-up is seen when the connection is served, not when             *)
(*   epoll_wait() returned: both end in esdm_rpcs_close_conn().            *)
(* - Each worker has a pool slot of its own: thread_start() takes it       *)
(*   unless thread_wait_all() has flagged it for shutdown; the special     *)
(*   slot of esdm_rpcs_unpriv_init() is held until it returns. The         *)
(*   shutdown runs thread_wait_all(false) in esdm_rpc_server_fini() and    *)
(*   thread_wait_all(true) in esdm_fini(). Freed memory is the threads     *)
(*   array of esdm_rpcs_workerloop() (targs), which a worker reads for     *)
(*   itself and for the workers it hands connections to, the frame holding *)
(*   the interface's struct esdm_rpcs (frame), and connections.            *)
(* - The model ends or idles explicitly, so that TLC's deadlock check      *)
(*   reports every other state without a step: after main() returned every *)
(*   process ends (a client's connect() fails, a pool thread never used    *)
(*   ends, the signal source ends last); while the server runs, the signal *)
(*   source stutters in the states of Idling, in which both interfaces     *)
(*   serve, every client is done and no connection is open or queued.      *)
(* - Not modelled: the ES monitor's rounds (it reports the privileged      *)
(*   initialization once), the EGD server, systemd socket activation, a    *)
(*   failing epoll_ctl(MOD) of the listener, EINTR, the PR reservation of  *)
(*   esdm_rpc_get_random_bytes_pr(), and the process exit killing threads  *)
(*   still running after main() returned.                                  *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    PW,           \* the privileged worker, esdm_rpcs_workerloop() starts one
    UW,           \* unprivileged workers, one per online node
    Clients,
    PrivClients,  \* clients of the privileged socket, the others unprivileged
    Root,         \* clients with UID 0
    DropUid,      \* root clients that drop their privileges once connected
    PrivSockOpen, \* the privileged socket admits all (systemd SocketMode=)
    MaxConn,      \* connections each client opens
    MaxReq,       \* requests per connection
    Pipe,         \* requests a client has in flight; 1 is the ESDM client
    SndBuf,       \* unread responses a connection holds before write() blocks
    Cap,          \* ESDM_RPCS_MAX_CONN_PER_WORKER
    ClientClose,  \* clients close at any time (timeout, exit), not only done
    Idle,         \* the idle timer fires
    Signal,       \* a termination signal arrives
    FailUnpriv,   \* the unprivileged socket set-up may fail
    FailDrop,     \* drop_privileges_permanent() may fail
    FailEfd,      \* eventfd() may fail in esdm_rpcs_workerloop()
    FailStart,    \* thread_start() may fail there
    FdFull,       \* accept4() may fail for want of descriptors
    BadReq,       \* clients may send invalid requests
    FailEpoll     \* a worker's epoll set-up, epoll_wait() or epoll_ctl(ADD)
                  \* of a connection may fail

Socks == {"priv", "unpriv"}
Workers == PW \cup UW
NoW == "none"
NoConn == <<"none", 0>>
\* the other descriptors in an epoll set, shaped like connections
Listen == <<"listen", 0>>
Efd == <<"efd", 0>>
Hfd == <<"hfd", 0>>
Timer == <<"timer", 0>>
ConnIds == Clients \X (1..MaxConn)
Enum(S) == CHOOSE s \in [1..Cardinality(S) -> S] :
               \A i, j \in DOMAIN s : i # j => s[i] # s[j]
PSeq == Enum(PW)
USeq == Enum(UW)
\* esdm_rpcs_workerloop() starts them in this order
WSeq(m) == IF m = "priv" THEN PSeq ELSE USeq
\* thread_wait_all() walks the slots in this order
WAll == PSeq \o USeq
Mine(m) == IF m = "priv" THEN PW ELSE UW
Sock(w) == IF w \in PW THEN "priv" ELSE "unpriv"
\* the other workers of the interface, to hand a connection to
Peers(w) == Mine(Sock(w)) \ {w}
Target(c) == IF c \in PrivClients THEN "priv" ELSE "unpriv"
Client(k) == k[1]

(* --algorithm EsdmRpcServer {
variables
    initState = "uninit",               \* esdm_rpc_init_state
    serverExit = 0,                     \* server_exit
    unpStarted = FALSE,                 \* esdm_rpcs_unpriv_init() started
    unpDone = FALSE,                    \* ... and returned
    dropped = FALSE,                    \* privileges dropped
    fin = FALSE,                        \* esdm_fini() ran
    exited = FALSE,                     \* main() returned
    lsock = [s \in Socks |-> "none"],   \* server_listening_fd
    backlog = [s \in Socks |-> <<>>],
    frame = [s \in Socks |-> "none"],   \* priv_proto, unpriv_proto
    targs = [s \in Socks |-> "none"],   \* threads of esdm_rpcs_workerloop()
    efd = [w \in Workers |-> "none"],   \* esdm_rpc_thread.eventfd
    hfd = [w \in Workers |-> "none"],   \* esdm_rpc_thread.handoff_fd
    hq = [w \in Workers |-> <<>>],      \* esdm_rpc_thread.handoff
    serving = [w \in Workers |-> FALSE], \* esdm_rpc_thread.serving
    thr = [w \in Workers |-> "none"],   \* the worker's pool thread
    shut = [w \in Workers |-> FALSE],   \* thread_ctx.shutdown
    joinMe = [w \in Workers |-> FALSE], \* thread_wait_all(): join_me
    load = [w \in Workers |-> 0],       \* esdm_rpc_thread.load
    owner = [k \in ConnIds |-> NoW],    \* whose epoll set and list hold it
    srv = [k \in ConnIds |-> "none"],   \* backlog, open, closed or refused
    fresh = [k \in ConnIds |-> FALSE],  \* read since the last idle pass
    peerRoot = [k \in ConnIds |-> FALSE], \* SO_PEERCRED: UID 0 at connect()
    cclosed = [k \in ConnIds |-> FALSE],  \* the client closed its end
    inq = [k \in ConnIds |-> <<>>],     \* requests queued at the server
    rdshut = [k \in ConnIds |-> FALSE], \* shutdown(SHUT_RD) by the idle pass
    outq = [k \in ConnIds |-> <<>>],    \* responses queued at the client
    rootNow = [c \in Clients |-> c \in Root],
    rv = [p \in {"main", "unp"} |-> 0],
    wfailed = [w \in Workers |-> FALSE], \* the worker left on a failure
    \* ghosts: the ES monitor reported, the unprivileged worker loop failed,
    \* wakeups for the listener without an accept since the worker last
    \* accepted, closed or released a connection or retried an accept, and
    \* the properties violated
    monDone = FALSE,
    unpFailed = FALSE,
    spins = [w \in Workers |-> 0],
    viol = {},
    \* ghosts of the requests: sent, sent invalid, read by a worker, answered,
    \* reply not delivered, privileged call carried out; the responses
    \* written per connection; the connections released at accept
    asked = {},
    bad = {},
    taken = {},
    answered = {},
    undeliv = {},
    applied = {},
    sent = [k \in ConnIds |-> 0],
    rejected = {};

define {
    Owned(w) == {k \in ConnIds : owner[k] = w}
    \* handed to the worker and not yet taken
    Queued(w) == {hq[w][i] : i \in DOMAIN hq[w]}
    Gone(k) == srv[k] \in {"closed", "refused"} \/ exited
    Permitted(c) == Target(c) = "unpriv" \/ rootNow[c] \/ PrivSockOpen
    \* what epoll_wait() reports, the listener if it is armed
    Ready(w, arm) ==
        (IF arm /\ lsock[Sock(w)] = "listen" /\ backlog[Sock(w)] # <<>>
         THEN {Listen} ELSE {})
        \cup (IF efd[w] = "set" THEN {Efd} ELSE {})
        \cup (IF hfd[w] = "set" THEN {Hfd} ELSE {})
        \cup {k \in Owned(w) : inq[k] # <<>> \/ cclosed[k]}
    UAF(b) == IF b THEN {"UseAfterFree"} ELSE {}
    ArgsGone(w) == targs[Sock(w)] # "alloc"
    ProtoGone(w) == frame[Sock(w)] # "live"
    \* the server runs and has nothing to do: both interfaces serve, every
    \* client is done, no connection is open or queued
    Idling ==
        /\ serverExit = 0
        /\ pc["main"] = "wl3"
        /\ pc["unp"] \in {"wl3", "Done"}
        /\ \A c \in Clients : pc[c] = "Done"
        /\ \A k \in ConnIds : srv[k] \notin {"backlog", "open"}
    \* main() returned and every other process ended
    Finished ==
        /\ exited
        /\ \A p \in {"main", "unp", "mon"} \cup Workers \cup Clients :
               pc[p] = "Done"
}

\* esdm_rpcs_close_conn(): out of the epoll set and the list, freed
macro closeConn(kk) {
    owner[kk] := NoW;
    srv[kk] := "closed";
    inq[kk] := <<>>;
    load[self] := load[self] - 1;
    \* a descriptor became free
    retry := FALSE;
    spins[self] := 0;
}

\* esdm_rpcs_add_conn(): into the epoll set and the list of the worker, new to
\* its idle timer if ff. Or released: no memory or the epoll set is full
\* (ENOMEM, ENOSPC); with another failure of epoll_ctl(ADD) the worker leaves
macro addConn(kk, ff) {
    either {
        owner[kk] := self;
        fresh[kk] := ff;
    } or {
        await FdFull \/ FailEpoll;
        srv[kk] := "closed";
        inq[kk] := <<>>;
        rejected := rejected \cup {kk};
        load[self] := load[self] - 1;
        \* a slot became free
        spins[self] := 0;
        either { await FdFull; }
        or { await FailEpoll; wfailed[self] := TRUE; };
    };
}

\* eesdm_rpcs_stop(): the queued connections are reset
macro stopSock(s) {
    if (lsock[s] = "listen") {
        lsock[s] := "closed";
        srv := [k \in ConnIds |->
                IF \E j \in DOMAIN backlog[s] : backlog[s][j] = k
                THEN "refused" ELSE srv[k]];
        backlog[s] := <<>>;
    };
}

\* esdm_rpcs_workerloop(): the eventfds and the lock of each worker, one pool
\* job per worker, then wait for the exit flag, wake the workers and wait for
\* them
procedure workerloop(ifc)
    variables t = 1, startErr = FALSE;
{
wl0: targs[ifc] := "alloc";
wlF: while (t <= Len(WSeq(ifc))) {
         either {
             efd[WSeq(ifc)[t]] := "open";
             hfd[WSeq(ifc)[t]] := "open";
             t := t + 1;
         }
         or { await FailEfd; goto wlE; };
     };
     t := 1;
wl1: while (t <= Len(WSeq(ifc))) {
         \* thread_start(): retried while thread_wait_all() holds the slot
wl2:     either {
             await ~shut[WSeq(ifc)[t]];
             thr[WSeq(ifc)[t]] := "sched";
             t := t + 1;
         } or {
             await FailStart;
             \* the server ends, the started workers are waited for
             serverExit := 1;
             startErr := TRUE;
             goto wl3;
         };
     };
     \* thread_wait_event(), then the eventfds written
wl3: await serverExit # 0;
     efd := [w \in Workers |->
             IF w \in Mine(ifc) /\ efd[w] = "open" THEN "set" ELSE efd[w]];
     \* thread_wait(true): the jobs of this thread
wl4: await \A w \in Mine(ifc) : thr[w] \notin {"sched", "run"};
     efd := [w \in Workers |-> IF w \in Mine(ifc) THEN "closed" ELSE efd[w]];
     hfd := [w \in Workers |-> IF w \in Mine(ifc) THEN "closed" ELSE hfd[w]];
     targs[ifc] := "freed";
     \* thread_wait() collects the results of the jobs
     rv[self] := IF startErr \/ (\E w \in Mine(ifc) : wfailed[w])
                 THEN -1 ELSE 0;
     return;
     \* out: on a failed eventfd()
wlE: targs[ifc] := "freed";
     rv[self] := -1;
     return;
}

\* esdm_rpc_server_init(), esdm_rpcs_interfaces_init() serving the
\* privileged interface, then esdm_rpc_server_fini() and esdm_fini()
fair process (pmain = "main")
    variables wi = 1;
{
ma0: if (serverExit # 0) goto maF;
     \* thread_wait_event() for the ES monitor, then the root-only socket
ma1: await initState = "privdone" \/ serverExit # 0;
     frame["priv"] := "live";
     lsock["priv"] := "listen";
ma2: unpStarted := TRUE;
     if (serverExit # 0) goto maS;
ma3: await initState \in {"unpdone", "unpfail"} \/ serverExit # 0;
     if (initState = "unpfail" \/ serverExit # 0) goto maS;
     \* drop_privileges_permanent()
ma4: either { dropped := TRUE; } or { await FailDrop; goto maS; };
ma5: initState := "dropped";
     call workerloop("priv");
ma6: if (rv["main"] # 0) goto maS else goto maR;
maS: stopSock("priv");
maR: frame["priv"] := "dead";
     rv["main"] := 0;
     \* esdm_rpc_server_fini()
maF: serverExit := 1;
     \* wait for esdm_rpcs_unpriv_init() to return first
maW: await ~unpStarted \/ unpDone;
     \* thread_wait_all(false): flag every slot under its inuse lock, which a
     \* running job holds, then join the threads that existed
maA: while (wi <= Len(WAll)) {
         await thr[WAll[wi]] # "run";
         joinMe[WAll[wi]] := thr[WAll[wi]] # "none";
         shut[WAll[wi]] := TRUE;
         wi := wi + 1;
     };
     wi := 1;
maJ: while (wi <= Len(WAll)) {
         if (joinMe[WAll[wi]]) {
             await thr[WAll[wi]] = "exit";
             thr[WAll[wi]] := "none";
             joinMe[WAll[wi]] := FALSE;
         };
         wi := wi + 1;
     };
     shut := [w \in Workers |-> FALSE];
     wi := 1;
     \* esdm_fini(): esdm_es_mgr_finalize() runs thread_wait_all(true), the
     \* worker slots again and then the special slots, among them that of
     \* esdm_rpcs_unpriv_init(), whose inuse lock is held until it returns
maB: while (wi <= Len(WAll)) {
         await thr[WAll[wi]] # "run";
         joinMe[WAll[wi]] := thr[WAll[wi]] # "none";
         shut[WAll[wi]] := TRUE;
         wi := wi + 1;
     };
     wi := 1;
maU: await ~unpStarted \/ unpDone;
maK: while (wi <= Len(WAll)) {
         if (joinMe[WAll[wi]]) {
             await thr[WAll[wi]] = "exit";
             thr[WAll[wi]] := "none";
             joinMe[WAll[wi]] := FALSE;
         };
         wi := wi + 1;
     };
     shut := [w \in Workers |-> FALSE];
     wi := 1;
     \* the entropy sources and the DRNGs are released
maZ: fin := TRUE;
maX: exited := TRUE;
}

\* esdm_rpcs_unpriv_init()
fair process (punp = "unp")
{
un0: await unpStarted \/ exited;
     \* never started
     if (~unpStarted) goto Done;
un4: frame["unpriv"] := "live";
     either { lsock["unpriv"] := "listen"; }
     or { await FailUnpriv; goto unF; };
un1: initState := "unpdone";
     if (serverExit # 0) goto unS;
un2: await initState = "dropped" \/ serverExit # 0;
     if (serverExit # 0) {
         goto unS;
     } else {
         call workerloop("unpriv");
     };
un3: if (rv["unp"] # 0) {
         \* failed while serving: the server ends
         unpFailed := TRUE;
         serverExit := 1;
     };
     goto unS;
     \* out: a failure is reported only before unpriv_init
unF: if (initState \in {"uninit", "privdone"}) initState := "unpfail";
     goto unR;
unS: stopSock("unpriv");
unR: frame["unpriv"] := "dead";
     rv["unp"] := 0;
     unpDone := TRUE;
}

\* esdm_rpc_priv_init_complete(), called once by the ES monitor
fair process (pmon = "mon")
{
mo1: if (initState # "uninit") goto Done;
mo2: initState := "privdone";
     monDone := TRUE;
}

\* esdm_rpc_server_signal_exit_safe() from the signal handler
fair process (penv = "env")
{
en0: if (Signal) serverExit := 1;
     \* nothing more to come: the server idles, or everything ended
enI: while (~Finished) {
         await Idling;
         skip;
     };
}

\* thread_worker() running esdm_rpcs_handler()
fair process (wk \in Workers)
    variables batch = {}, reap = FALSE, cur = NoConn, rq = 0, retry = FALSE,
              auth = FALSE, due = {}, armed = FALSE, held = NoConn,
              tgt = NoW, taking = FALSE;
{
hs0: await thr[self] = "sched" \/ exited;
     if (thr[self] # "sched") {
         \* a pool thread never used
         goto Done;
     } else if (shut[self]) {
         \* the shutdown flag comes before the job
         thr[self] := "exit";
         goto Done;
     } else {
         thr[self] := "run";
     };
     \* epoll set: the listener, thread->eventfd, thread->handoff_fd;
     \* thread->proto kept; the other workers may hand over from now on
hs1: viol := viol \cup UAF(ArgsGone(self) \/ ProtoGone(self));
     if (lsock[Sock(self)] # "listen") {
         \* epoll_ctl(ADD) of a closed listener fails
         goto hsF;
     } else {
         \* epoll_create1(), the timer or an epoll_ctl(ADD) may fail
         either { serving[self] := TRUE; } or { await FailEpoll; goto hsF; };
     };
hsL: while (serverExit = 0) {
         \* the listener armed below the cap, unless an accept is retried:
         \* by the load read now. The other workers of the interface raise
         \* it; a worker without them reads what only it changes
         if (Peers(self) = {}) {
             armed := load[self] < Cap /\ ~retry;
         } else {
hsM:         armed := load[self] < Cap /\ ~retry;
         };
         \* epoll_wait(): blocked until a descriptor is ready, server_exit
         \* alone does not wake it
hsW:     with (rdy = Ready(self, armed)) {
             either { await rdy # {}; batch := rdy; armed := FALSE; }
             or {
                 \* epoll_wait() fails
                 await FailEpoll;
                 armed := FALSE;
                 goto hsF;
             } or {
                 await Idle /\ (Owned(self) # {} \/ serverExit # 0);
                 batch := rdy \cup {Timer};
                 armed := FALSE;
             } or {
                 \* the accept retry is due: the timeout of epoll_wait()
                 await retry;
                 retry := FALSE;
                 spins[self] := 0;
                 batch := rdy;
                 armed := FALSE;
             };
         };
hsE:     while (batch # {}) {
             with (x \in batch) {
                 if (x = Timer) {
                     reap := TRUE;
                     batch := batch \ {x};
                 } else if (x = Efd) {
                     \* termination event: read(thread->eventfd), break
                     viol := viol \cup UAF(ArgsGone(self));
                     efd[self] := "open";
                     batch := {};
                 } else if (x = Hfd) {
                     \* connections handed over: read(thread->handoff_fd)
                     viol := viol \cup UAF(ArgsGone(self));
                     hfd[self] := "open";
                     taking := TRUE;
                     batch := batch \ {x};
                 } else if (x = Listen) {
                     \* esdm_rpcs_accept(): under the handoff_lock of the
                     \* worker the cap, accept4() and its slot; EAGAIN if
                     \* another worker was faster
                     viol := viol \cup UAF(ProtoGone(self) \/ ArgsGone(self));
                     if (load[self] >= Cap) {
                         \* at the cap: not accepted, the client stays queued
                         spins[self] := IF spins[self] < 2
                                        THEN spins[self] + 1 ELSE 2;
                     } else if (backlog[Sock(self)] # <<>>) {
                         either {
                             \* kept: esdm_rpcs_handoff() chose no other
                             \* worker, esdm_rpcs_add_conn()
                             with (kk = Head(backlog[Sock(self)])) {
                                 backlog[Sock(self)] :=
                                     Tail(backlog[Sock(self)]);
                                 owner[kk] := self;
                                 srv[kk] := "open";
                                 fresh[kk] := TRUE;
                             };
                             load[self] := load[self] + 1;
                             spins[self] := 0;
                         } or {
                             \* esdm_rpcs_handoff() chose another worker of
                             \* the interface
                             with (kk = Head(backlog[Sock(self)]),
                                   ww \in Peers(self)) {
                                 backlog[Sock(self)] :=
                                     Tail(backlog[Sock(self)]);
                                 srv[kk] := "open";
                                 fresh[kk] := TRUE;
                                 held := kk;
                                 tgt := ww;
                             };
                             load[self] := load[self] + 1;
                             spins[self] := 0;
                         } or {
                             \* EMFILE: the client stays queued
                             await FdFull;
                             spins[self] := IF spins[self] < 2
                                            THEN spins[self] + 1 ELSE 2;
                             retry := TRUE;
                         } or {
                             \* accepted and released: no memory, or the
                             \* epoll set is full (ENOMEM, ENOSPC); with
                             \* another failure of epoll_ctl(ADD) the
                             \* worker leaves
                             await FdFull \/ FailEpoll;
                             with (kk = Head(backlog[Sock(self)])) {
                                 backlog[Sock(self)] :=
                                     Tail(backlog[Sock(self)]);
                                 srv[kk] := "closed";
                                 inq[kk] := <<>>;
                                 rejected := rejected \cup {kk};
                             };
                             either { await FdFull; }
                             or { await FailEpoll; wfailed[self] := TRUE; };
                         };
                     };
                     batch := batch \ {x};
                 } else if (cclosed[x] \/ inq[x] = <<>>) {
                     \* esdm_rpcs_conn_event(): EPOLLRDHUP, or read() gave 0
                     viol := viol \cup UAF(owner[x] # self);
                     closeConn(x);
                     batch := batch \ {x};
                 } else {
                     \* esdm_rpcs_read(): one message, the worker's buffer
                     viol := viol \cup UAF(owner[x] # self);
                     rq := Head(inq[x]);
                     taken := taken \cup {<<x, Head(inq[x])>>};
                     inq[x] := Tail(inq[x]);
                     fresh[x] := TRUE;
                     cur := x;
                     batch := batch \ {x};
                 };
             };
             if (wfailed[self]) {
                 goto hsF;
             } else if (tgt # NoW) {
                 \* esdm_rpcs_handoff(), under the handoff_lock of the other
                 \* worker: it serves and has a free slot
hsQ:             viol := viol \cup UAF(ArgsGone(self));
                 if (serving[tgt] /\ load[tgt] < Cap) {
                     \* queued there, its slot taken: no longer this
                     \* worker's
                     hq[tgt] := Append(hq[tgt], held);
                     load[tgt] := load[tgt] + 1;
                     held := NoConn;
                     \* the slot of this worker returned
hsS:                 load[self] := load[self] - 1;
                     \* write(handoff_fd): the other worker is woken
hsV:                 viol := viol \cup UAF(ArgsGone(self));
                     hfd[tgt] := "set";
                     tgt := NoW;
                 } else {
                     \* refused: kept, esdm_rpcs_add_conn()
                     with (kk = held) {
                         held := NoConn;
                         tgt := NoW;
                         addConn(kk, TRUE);
                     };
                     if (wfailed[self]) goto hsF;
                 };
             } else if (taking) {
                 \* esdm_rpcs_take_handoff(): under handoff_lock the first
                 \* connection queued, then esdm_rpcs_add_conn()
hsG:             while (taking) {
                     viol := viol \cup UAF(ArgsGone(self));
                     if (hq[self] = <<>>) {
                         taking := FALSE;
                     } else {
                         with (kk = Head(hq[self]),
                               ff \in IF Idle THEN BOOLEAN ELSE {TRUE}) {
                             hq[self] := Tail(hq[self]);
                             addConn(kk, ff);
                         };
                         \* what is still queued is closed at hsY
                         if (wfailed[self]) taking := FALSE;
                     };
                 };
                 if (wfailed[self]) goto hsF;
             } else if (cur # NoConn) {
                 \* esdm_rpcs_process(), esdm_rpcs_unpack():
                 \* rpc_conn->proto->service invoked
hsP:             viol := viol
                     \cup UAF(ProtoGone(self) \/ owner[cur] # self)
                     \cup (IF ~dropped THEN {"ServedPrivileged"} ELSE {})
                     \cup (IF fin THEN {"ServedAfterFini"} ELSE {});
                 if (<<cur, rq>> \in bad) {
                     \* -EINVAL, -ENOMEM: closed "on error", no reply
                     closeConn(cur);
                     cur := NoConn;
                     rq := 0;
                 } else {
                     \* a handler of the privileged interface:
                     \* esdm_rpc_client_is_privileged() reads SO_PEERCRED
                     auth := Sock(self) = "priv" /\ peerRoot[cur];
                     \* the call takes effect, then esdm_rpcs_pack() and
                     \* esdm_rpcs_write_data()
hsT:                 if (auth) {
                         applied := applied \cup {<<cur, rq>>};
                         viol := viol \cup (IF ~rootNow[Client(cur)]
                                            THEN {"PrivAtCall"} ELSE {});
                     };
                     auth := FALSE;
                     either {
                         await cclosed[cur] \/ Len(outq[cur]) < SndBuf;
                         if (cclosed[cur]) {
                             \* EPIPE: broken, the event loop closes it
                             undeliv := undeliv \cup {<<cur, rq>>};
                             closeConn(cur);
                         } else {
                             outq[cur] := Append(outq[cur], rq);
                             answered := answered \cup {<<cur, rq>>};
                             sent[cur] := sent[cur] + 1;
                         };
                     } or {
                         \* the client does not read: ppoll() times out
                         await ~cclosed[cur] /\ Len(outq[cur]) >= SndBuf;
                         undeliv := undeliv \cup {<<cur, rq>>};
                         closeConn(cur);
                     };
                     if (rdshut[cur] /\ srv[cur] = "open") {
                         \* the idle pass goes on with this connection
                         goto hsD;
                     } else {
                         cur := NoConn;
                         rq := 0;
                     };
                 };
             };
         };
         \* the idle timer: what was not read since the last pass falls due
hsC:     if (reap) {
             due := {k \in Owned(self) : ~fresh[k]};
             fresh := [k \in ConnIds |->
                       IF k \in Owned(self) THEN FALSE ELSE fresh[k]];
         };
         reap := FALSE;
         \* no connection is due, or none is left: the loop goes on
         if (due = {}) goto hsL;
         \* esdm_rpcs_close_idle_conn(): shutdown(SHUT_RD), esdm_rpcs_read()
hsR:     while (due # {}) {
             with (k \in due) {
                 viol := viol \cup UAF(owner[k] # self);
                 rdshut[k] := TRUE;
                 due := due \ {k};
                 cur := k;
                 if (inq[k] # <<>>) {
                     \* a request written before the shutdown: served
                     rq := Head(inq[k]);
                     taken := taken \cup {<<k, Head(inq[k])>>};
                     inq[k] := Tail(inq[k]);
                 };
             };
             if (rq # 0) {
                 goto hsP;
             } else {
                 goto hsK;
             };
             \* after a reply: esdm_rpcs_read() again, until EOF
hsD:         if (inq[cur] # <<>>) {
                 rq := Head(inq[cur]);
                 taken := taken \cup {<<cur, Head(inq[cur])>>};
                 inq[cur] := Tail(inq[cur]);
                 goto hsP;
             };
             \* EOF: esdm_rpcs_close_conn() " after timeout"
hsK:         closeConn(cur);
             cur := NoConn;
             rq := 0;
         };
     };
     goto hsY;
     \* out, with an error: the server ends, as for a failed start
hsF: wfailed[self] := TRUE;
     batch := {};
     reap := FALSE;
     due := {};
     serverExit := 1;
     \* out: esdm_rpcs_handoff_stop(), under handoff_lock: nothing is handed
     \* to this worker from now on, what was is closed
hsY: viol := viol \cup UAF(ArgsGone(self));
     serving[self] := FALSE;
     with (mine = Queued(self)) {
         srv := [k \in ConnIds |-> IF k \in mine THEN "closed" ELSE srv[k]];
         inq := [k \in ConnIds |-> IF k \in mine THEN <<>> ELSE inq[k]];
     };
     load[self] := load[self] - Len(hq[self]);
     hq[self] := <<>>;
     \* every connection of the worker closed, the job ends
hsX: with (mine = Owned(self)) {
         owner := [k \in ConnIds |-> IF k \in mine THEN NoW ELSE owner[k]];
         srv := [k \in ConnIds |-> IF k \in mine THEN "closed" ELSE srv[k]];
         inq := [k \in ConnIds |-> IF k \in mine THEN <<>> ELSE inq[k]];
         load[self] := load[self] - Cardinality(mine);
     };
     thr[self] := "idle";
     \* idle in the pool until thread_wait_all() shuts it down
hsI: await shut[self];
     thr[self] := "exit";
}

\* an RPC client: connects, pipelines up to Pipe requests and matches the
\* responses by order, as the ESDM client does
fair process (cl \in Clients)
    variables ck = NoConn, cn = 0, cgot = 0, ci = 0;
{
cl0: while (ci < MaxConn) {
         \* connect(): queued in the backlog of a listening socket
         \* or refused: no socket, the server gone, or no permission
         await lsock[Target(self)] # "none" \/ exited;
         if (lsock[Target(self)] = "listen" /\ Permitted(self)) {
             with (kk = <<self, ci + 1>>) {
                 backlog[Target(self)] := Append(backlog[Target(self)], kk);
                 srv[kk] := "backlog";
                 peerRoot[kk] := rootNow[self];
                 ck := kk;
             };
             ci := ci + 1;
         } else {
             goto Done;
         };
cl1:     while (TRUE) {
             either {
                 await cn < MaxReq /\ cn - cgot < Pipe /\ ~Gone(ck)
                       /\ ~rdshut[ck];
                 inq[ck] := Append(inq[ck], cn + 1);
                 asked := asked \cup {<<ck, cn + 1>>};
                 either { skip; }
                 or { await BadReq; bad := bad \cup {<<ck, cn + 1>>}; };
                 cn := cn + 1;
             } or {
                 await outq[ck] # <<>>;
                 viol := viol \cup (IF Head(outq[ck]) # cgot + 1
                                    THEN {"OutOfStep"} ELSE {});
                 outq[ck] := Tail(outq[ck]);
                 cgot := cgot + 1;
             } or {
                 \* write() fails with EPIPE, the server reads no more: the
                 \* client closes its end and connects anew
                 await cn < MaxReq /\ cn - cgot < Pipe /\ ~Gone(ck)
                       /\ rdshut[ck];
                 cclosed[ck] := TRUE;
                 outq[ck] := <<>>;
                 goto clN;
             } or {
                 \* EOF: closed by the server, all read
                 await Gone(ck) /\ outq[ck] = <<>>;
                 goto clN;
             } or {
                 \* done, or a timeout or exit
                 await ClientClose \/ (cn = MaxReq /\ cgot = cn);
                 cclosed[ck] := TRUE;
                 outq[ck] := <<>>;
                 goto clN;
             } or {
                 \* setuid(): the connection keeps its SO_PEERCRED
                 await self \in DropUid /\ rootNow[self];
                 rootNow[self] := FALSE;
             };
         };
clN:     ck := NoConn;
         cn := 0;
         cgot := 0;
     };
}
} *)
\* BEGIN TRANSLATION
\* END TRANSLATION

-----------------------------------------------------------------------------
(* Safety *)

TypeOK ==
    /\ initState \in {"uninit", "privdone", "unpdone", "unpfail", "dropped"}
    /\ thr \in [Workers -> {"none", "sched", "run", "idle", "exit"}]
    /\ owner \in [ConnIds -> Workers \cup {NoW}]
    /\ srv \in [ConnIds -> {"none", "backlog", "open", "closed", "refused"}]
    /\ load \in [Workers -> 0..Cap]
    /\ hfd \in [Workers -> {"none", "open", "set", "closed"}]
    /\ \A w \in Workers : Queued(w) \subseteq ConnIds

\* A connection is open exactly while one worker has it: in its list and
\* epoll set, in the queue of the connections handed to it, or accepted and
\* not yet kept or handed over.
Places(k) ==
    (IF owner[k] # NoW THEN 1 ELSE 0)
    + Cardinality({w \in Workers : k \in Queued(w)})
    + Cardinality({w \in Workers : held[w] = k})
ConnOwned ==
    /\ \A k \in ConnIds : Places(k) = (IF srv[k] = "open" THEN 1 ELSE 0)
    /\ \A w \in Workers : Cardinality(Queued(w)) = Len(hq[w])

\* The load of a worker counts its list, its queue and the connection it
\* accepted until that is kept or its slot returned (hsS), and stays within
\* the cap.
CountsConsistent ==
    \A w \in Workers :
        /\ load[w] = Cardinality(Owned(w)) + Len(hq[w])
                     + (IF held[w] # NoConn \/ pc[w] = "hsS" THEN 1 ELSE 0)
        /\ load[w] <= Cap

\* A job that ended left no connection behind, in its list or in its queue,
\* and none is handed to a worker that does not serve.
NoConnLeak ==
    \A w \in Workers :
        /\ thr[w] \in {"none", "idle", "exit"} => load[w] = 0
        /\ ~serving[w] => hq[w] = <<>>

\* No worker touches a freed connection, the freed threads array of its
\* esdm_rpcs_workerloop(), or the struct esdm_rpcs of a returned frame.
NoUseAfterFree == "UseAfterFree" \notin viol

\* The request a worker has read and not yet answered.
InService(x) == \E w \in Workers : cur[w] = x[1] /\ rq[w] = x[2]

\* Each response answers a request of its connection, once: the responses
\* written on a connection are as many as its requests answered, and all of
\* them were sent. It holds by the structure of the model, in which a worker
\* serves one request at a time and every handler replies once.
ExactlyOnce ==
    /\ answered \subseteq asked
    /\ \A k \in ConnIds :
           sent[k] = Cardinality({x \in answered : x[1] = k})

\* A request a worker has read is answered, unless it is invalid or its
\* reply could not be delivered: the client closed, or left SndBuf responses
\* unread until the write timed out.
RepliedOrBroken ==
    \A x \in taken : \/ x \in answered
                     \/ x \in bad
                     \/ x \in undeliv
                     \/ InService(x)

\* ... and then its connection is closed (struct esdm_rpcs_connection: "A
\* reply was lost and the client is out of step: the event loop closes it").
AnsweredOrClosed ==
    \A x \in undeliv \cup (bad \cap taken) :
        InService(x) \/ srv[x[1]] # "open"

\* A connection is closed with a request unread only for a cause: the client
\* closed it, an earlier request was invalid or its reply lost, it was
\* released at accept, or the server shuts down. The idle timer is no cause:
\* what the client wrote before the pass shut the connection is served.
Broken(k) == \E y \in undeliv \cup (bad \cap taken) : y[1] = k
ClosedForCause ==
    \A x \in asked \ taken :
        srv[x[1]] = "closed"
            => \/ cclosed[x[1]]
               \/ Broken(x[1])
               \/ x[1] \in rejected
               \/ serverExit # 0

\* The server closes a connection, with or without a request, only for a
\* cause: those of ClosedForCause, or the idle pass shut it. That a worker
\* handed it to another one is no cause.
ConnClosedForCause ==
    \A k \in ConnIds :
        srv[k] = "closed"
            => \/ cclosed[k]
               \/ Broken(k)
               \/ k \in rejected
               \/ rdshut[k]
               \/ serverExit # 0

\* A connection the idle pass shut for reading does not stay open: its worker
\* serves what is left in it and closes it.
ShutIsClosed ==
    \A k \in ConnIds :
        rdshut[k] /\ srv[k] = "open" => \E w \in Workers : cur[w] = k

\* A client matching responses by order gets the answer to its request.
InStep == "OutOfStep" \notin viol

\* A privileged call takes effect on the privileged interface, for a client
\* that was root ...
PrivAuthorized ==
    \A x \in applied : Target(Client(x[1])) = "priv" /\ peerRoot[x[1]]

\* ... but at connect(), not at the call (esdm_rpc_server.h on
\* esdm_rpc_client_is_privileged()).
PrivAtCall == "PrivAtCall" \notin viol

\* A worker that left on a failure has ended the server: no interface keeps
\* listening short of a worker.
WorkersServe ==
    \A w \in Workers :
        (wfailed[w] /\ thr[w] \notin {"sched", "run"}) => serverExit # 0

\* Nothing is served before the permanent privilege drop, or after
\* esdm_fini().
ServeAfterDrop == "ServedPrivileged" \notin viol
NoServeAfterFini == "ServedAfterFini" \notin viol

\* Privileges are dropped only once the ES monitor reported the privileged
\* initialization complete.
DropAfterPrivInit == dropped => monDone

\* A failed accept disarms the listener until the retry is due or a
\* connection closed, and the cap disarms it: no worker is woken twice in a
\* row for a backlog it does not accept from. It is woken once when another
\* worker handed it its last slot while its listener was armed.
NoAcceptSpin == \A w \in Workers : spins[w] <= 1

\* thread_wait_all(true) of esdm_fini() never waits for the unprivileged
\* interface thread while that waits in thread_start() for a slot it flagged.
NoCircularWait ==
    ~(pc["main"] = "maU" /\ pc["unp"] = "wl2" /\ shut[USeq[t["unp"]]])

\* Once the exit flag is set, a worker blocked in epoll_wait() has its
\* eventfd written, or the thread that started it is yet to write it: the
\* shutdown does not wait for the idle timer ("eventfd for fast termination").
LoopProc(w) == IF w \in PW THEN "main" ELSE "unp"
PromptShutdown ==
    \A w \in Workers :
        (serverExit # 0 /\ thr[w] = "run" /\ pc[w] = "hsW")
            => \/ efd[w] = "set"
               \/ pc[LoopProc(w)] \in {"wl0", "wlF", "wl1", "wl2", "wl3"}

-----------------------------------------------------------------------------
(* Liveness *)

\* A shutdown, signalled or after a failed start, ends main().
ShutdownTerminates == <>exited

\* A failed unprivileged worker loop ends the server.
FailureEnds == unpFailed ~> exited

\* A worker that left on a failure ends main(). wfailed only grows.
WorkerFailureEnds == []<>(exited \/ \A w \in Workers : ~wfailed[w])

\* ... and every worker job ends.
WorkersTerminate == <>[](\A w \in Workers : thr[w] # "run")

\* asked, answered, cclosed and a closed or refused connection only grow, so
\* each property below equals its leads-to form for every connection or
\* request, e.g. \A x : (x \in asked) ~> (x \in answered \/ Gone(x[1])),
\* and costs TLC one branch instead of one per connection.

\* A request sent is answered, or its connection closed or refused.
RequestsAnswered ==
    []<>(\A x \in asked : x \in answered \/ Gone(x[1]))

\* A connection the client closed is freed by the server.
CleanedUp ==
    []<>(\A kk \in ConnIds : cclosed[kk] => srv[kk] # "open")

\* A queued connection is accepted or reset.
AcceptedOrRefused ==
    []<>(exited \/ \A kk \in ConnIds : srv[kk] # "backlog")

\* An accepted connection comes to a worker that serves it: one handed over
\* is taken from the queue, unless it is closed first.
HandedOverTaken ==
    []<>(\A kk \in ConnIds : srv[kk] = "open" => owner[kk] # NoW)
=============================================================================
