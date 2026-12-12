------------------------------- MODULE EsdmEgd -------------------------------
(***************************************************************************)
(* The event loop of the ESDM EGD server: service-egd/server/              *)
(* esdm_egd_server.c, one worker thread serving every client of both EGD   *)
(* sockets. One step is one system call or one command; the labels name   *)
(* the C functions they come from.                                        *)
(*                                                                         *)
(* Abstractions:                                                           *)
(* - A request is one whole command (<<id, kind, units>>); kinds stand for *)
(*   the command classes: "cnt" is answered from the state (0x00, 0x04,    *)
(*   0xe3-0xe5), "nb" is a non-blocking read (0x01, 0xe0, 0xe2, 0xeb),     *)
(*   "blk" a blocking read (0x02, 0xe1), "wr" a write without response     *)
(*   (0x03), "priv" a privileged command (0xe6-0xea). conn->in holds       *)
(*   BufCmds commands; a command split across reads is left out.           *)
(* - A response goes out whole or not at all: a partial send() leaves the  *)
(*   rest pending just as EAGAIN does. The client's socket holds SndBuf    *)
(*   responses, the server's receive queue SqCap requests.                 *)
(* - Processing a command is one step: its generation, esdm_egd_write()    *)
(*   and the first send(). Nothing but the client can interleave there,    *)
(*   and a client closing before the step has the same effect.             *)
(* - The generators: until the environment turns good, one non-blocking    *)
(*   generation of n units yields any amount from 0 to n, an error with    *)
(*   GenFail, and a non-blocking read that got nothing may find the ESDM   *)
(*   operational (a reseed is awaited, the read is parked) or not. Which   *)
(*   reads can be parked depends on the command, not only on the socket    *)
(*   (0xe2 always can, 0xe0 never), so "nb" may be parked on either. Once  *)
(*   good, every generation yields all it is asked for.                    *)
(* - The calls of the worker that could wait return instead: the sockets   *)
(*   are non-blocking (EAGAIN from recv() and send()), a generation that   *)
(*   cannot deliver returns what it has. The locks the ESDM takes inside a *)
(*   call are left to EsdmReseed and EsdmAuxPool.                          *)
(* - epoll is level-triggered: epoll_wait() returns min(ready, MaxEvents)  *)
(*   of the ready descriptors with their flags at that moment, in any      *)
(*   order, or none after its timeout. The timeouts, deferred_progress and *)
(*   deferred_requests only set the pace and are left out, as is the park  *)
(*   time: a parked read may expire at any later attempt. The retry time   *)
(*   of a failed accept passes in an epoll_wait() that times out.          *)
(* - The write timeout may reclaim a connection whose response stayed      *)
(*   pending through a pass of the retry walk (Stall).                     *)
(* - A client has one connection; its UID is latched at accept (peer_uid,  *)
(*   the field root; Root is the truth it is checked against).             *)
(* - Not modelled: shutdown (esdm_egd_exit), the bulk insert 0xec, the     *)
(*   status buffers (out_heap behaves as out), unknown commands, failures  *)
(*   of calloc(), getsockopt() and epoll_ctl(), and what the ESDM does     *)
(*   inside a generation (EsdmReseed).                                     *)
(*                                                                         *)
(* The model is a server that does not end: the worker always has the      *)
(* timeout of epoll_wait() to go on with, so no deadlock is reached. A     *)
(* hang shows as a violation of WorkerNeverBlocks or of a liveness         *)
(* property.                                                               *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    Clients,      \* client processes, one connection each
    PrClients,    \* those connected to the prediction resistance socket
    Root,         \* clients with UID 0
    Streamers,    \* clients sending write requests without end
    Script,       \* Script[c]: the requests of client c, <<kind, units>>
    BufCmds,      \* commands conn->in holds (ESDM_EGD_BUFSIZE)
    SqCap,        \* requests the socket queues before the client's send blocks
    SndBuf,       \* responses the client's socket holds unread
    MaxEvents,    \* ESDM_EGD_MAX_EVENTS
    Cap,          \* ESDM_EGD_MAX_CONNECTIONS
    ClientClose,  \* clients close at any time, not only when done
    HalfClose,    \* clients shut down their sending side after the last request
    GenFail,      \* a generation may fail with an error other than -EAGAIN
    AcceptFail,   \* accept4() may fail (EMFILE, ENFILE) until the environment
                  \* turns good
    Stall,        \* the write timeout may reclaim a connection
    Liveness      \* the environment eventually turns good

Listeners == {"Lreg", "Lpr"}
Sock(c) == IF c \in PrClients THEN "Lpr" ELSE "Lreg"
NoCmd == <<>>
NoResp == <<>>
NoEv == <<>>
NoConn == "none"
Err == -1
Min(a, b) == IF a < b THEN a ELSE b

\* struct esdm_egd_conn: in, out, deferred with answer_len (ans), parked,
\* hangup, armed, peer_uid = 0 (root); fin is a ghost, the id of the last
\* command finished
Conn0 == [in |-> <<>>, out |-> NoResp, dfr |-> NoCmd, ans |-> 0,
          parked |-> FALSE, hup |-> FALSE, armed |-> "in", root |-> FALSE,
          fin |-> 0]

\* esdm_egd_cmd_has_effect()
HasEffect(k) == k \in {"wr", "priv"}

\* Request scripts, chosen by the configurations
\* a: a blocking read with a request pipelined behind it; b: privileged
SDeferred == [c \in Clients |->
                 IF c = "a" THEN <<<<"blk", 2>>, <<"cnt", 0>>>>
                 ELSE <<<<"priv", 0>>>>]
\* a: a non-blocking read, parked or answered, then a privileged command;
\* b: a blocking read
SPark == [c \in Clients |->
             IF c = "a" THEN <<<<"nb", 1>>, <<"priv", 0>>>>
             ELSE <<<<"blk", 1>>>>]
\* every client one blocking read
SBlk == [c \in Clients |-> <<<<"blk", 2>>>>]
\* every client one request answered from the state
SCnt == [c \in Clients |-> <<<<"cnt", 0>>>>]
\* a write followed by a privileged command
SWrPriv == [c \in Clients |-> <<<<"wr", 0>>, <<"priv", 0>>>>]
\* commands with an effect behind a request that holds up the connection:
\* a: a blocking read, then a write; b: two answers for a socket that holds
\* one, then a privileged command
SBehind == [c \in Clients |->
               IF c = "a" THEN <<<<"blk", 1>>, <<"wr", 0>>>>
               ELSE <<<<"cnt", 0>>, <<"cnt", 0>>, <<"priv", 0>>>>]

(* --algorithm EsdmEgd {
variables
    cst = [c \in Clients |-> "init"],   \* client: init, conn, wrshut, gone
    srv = [c \in Clients |-> "none"],   \* server: none, backlog, open, freed
    sq = [c \in Clients |-> <<>>],      \* requests sent, not yet received
    rq = [c \in Clients |-> <<>>],      \* responses the client has not read
    cn = [c \in Clients |-> Conn0],     \* struct esdm_egd_conn
    conns = <<>>,                       \* conn_list, in accept order
    backoff = FALSE,                    \* accepting failed, retry later
    good = FALSE,                       \* the generators deliver
    rv = "ok",                          \* the worker's return value
    \* ghosts: requests sent and responses read per client; the commands
    \* with an effect that reached esdm_egd_cmd_write_entropy() or
    \* esdm_egd_cmd_priv(); why each connection was closed; the listeners
    \* whose event accepted nobody in this round; properties violated
    nsent = [c \in Clients |-> 0],
    nrecv = [c \in Clients |-> 0],
    acted = [c \in Clients |-> {}],
    closed = [c \in Clients |-> "none"],
    lfail = {},
    viol = {};

define {
    NOpen == Cardinality({c \in Clients : srv[c] = "open"})
    \* esdm_egd_hangup()
    Hangup(r) == [r EXCEPT !.hup = TRUE, !.out = NoResp, !.dfr = NoCmd,
                           !.ans = 0, !.parked = FALSE,
                           !.fin = IF r.dfr # NoCmd THEN r.dfr[1] ELSE r.fin]
    \* esdm_egd_conn_arm()
    Arm(r) == IF r.out # NoResp THEN "out"
              ELSE IF r.dfr = NoCmd /\ ~r.parked THEN "in"
              ELSE "none"
    \* What epoll reports for connection c armed for a; EPOLLHUP comes
    \* regardless
    Flags(c, a) ==
        (IF a = "in" /\ (sq[c] # <<>> \/ cst[c] # "conn")
         THEN {"IN"} ELSE {})
        \cup (IF a = "in" /\ cst[c] # "conn" THEN {"RDHUP"} ELSE {})
        \cup (IF a = "out" /\ (Len(rq[c]) < SndBuf \/ cst[c] = "gone")
              THEN {"OUT"} ELSE {})
        \cup (IF cst[c] = "gone" THEN {"HUP"} ELSE {})
    Backlog(l) == {c \in Clients : srv[c] = "backlog" /\ Sock(c) = l}
    Ready(want) ==
        {<<c, Flags(c, cn[c].armed)>> :
            c \in {x \in Clients : srv[x] = "open"
                                   /\ Flags(x, cn[x].armed) # {}}}
        \cup {<<l, {"IN"}>> : l \in {x \in Listeners : want /\ Backlog(x) # {}}}
    Batches(S) ==
        {b \in SUBSET S : Cardinality(b) = Min(Cardinality(S), MaxEvents)}
    \* one non-blocking generation of len units
    GenOut(len) == IF good THEN {len}
                   ELSE (0..len) \cup (IF GenFail THEN {Err} ELSE {})
    \* esdm_state_operational() for a regular generation that yields nothing
    OpOut == IF good THEN {TRUE} ELSE BOOLEAN
    \* the state an event could change
    Snap(c, r) == <<r, sq[c], rq[c], cst[c]>>
    NResp(c, j) == Cardinality({i \in 1..j : Script[c][i][1] # "wr"})
    \* the commands with an effect the client has sent
    Effects(c) == {i \in 1..nsent[c] : HasEffect(Script[c][i][1])}
    \* responses to requests sent that the client has not got
    Owed(c) == IF c \in Streamers THEN 0
               ELSE NResp(c, nsent[c]) - nrecv[c] - Len(rq[c])
    RespIds(c) == SelectSeq([i \in 1..Len(Script[c]) |-> i],
                            LAMBDA i : Script[c][i][1] # "wr")
    \* what a response to the client's request i must say
    RespOK(c, i, v) ==
        CASE Script[c][i][1] = "blk" -> v = Script[c][i][2]
          [] Script[c][i][1] = "priv" ->
                 v = IF c \in Root THEN "ok" ELSE "eperm"
          [] Script[c][i][1] = "nb" -> v \in 0..Script[c][i][2]
          [] OTHER -> v = "cnt"
}

\* esdm_egd_write() of resp with record r (the command consumed), and its
\* first send(); bv: violations found on the way
macro respond(c, r, resp, bv) {
    viol := viol \cup bv
                 \cup (IF cn[c].out # NoResp THEN {"Overflow"} ELSE {});
    if (r.hup) {
        \* esdm_egd_flush(): nobody to deliver to, no send()
        cn[c] := r;
    } else if (cst[c] = "gone") {
        \* EPIPE: esdm_egd_hangup()
        cn[c] := Hangup(r);
    } else if (Len(rq[c]) < SndBuf) {
        cn[c] := r;
        rq[c] := Append(rq[c], resp);
    } else {
        \* EAGAIN: the response waits for EPOLLOUT
        cn[c] := [r EXCEPT !.out = resp];
    };
}

\* epoll_ctl(EPOLL_CTL_DEL) and esdm_egd_release_conn(); why: "eof", "err"
\* (a generation failed), "stall". A generation error and the write timeout
\* give up the connection with what is unprocessed of its input; the close
\* at the end of the input comes after the commands with an effect were
\* handled.
macro release(c, why) {
    srv[c] := "freed";
    cn[c] := Conn0;
    conns := SelectSeq(conns, LAMBDA x : x # c);
    closed[c] := why;
    viol := viol \cup (IF why = "eof" /\ cst[c] # "gone"
                          /\ Owed(c) > 0
                       THEN {"Lost"} ELSE {})
                 \cup (IF why \notin {"err", "stall"} /\ c \notin Streamers
                          /\ ~(Effects(c) \subseteq acted[c])
                       THEN {"Dropped"} ELSE {});
    \* a descriptor became free: accepting again at once is no spin
    lfail := {};
    backoff := FALSE;
}

\* esdm_egd_process(); rv: "ok", or "err" to close
procedure egdProcess(p)
{
     \* esdm_egd_flush() of the response in flight
pr1: if (cn[p].out # NoResp) {
         if (cst[p] = "gone") {
             \* EPIPE: esdm_egd_hangup()
             cn[p] := Hangup(cn[p]);
         } else if (Len(rq[p]) < SndBuf) {
             rq[p] := Append(rq[p], cn[p].out);
             cn[p].out := NoResp;
         };
     };
pr2: if (rv # "ok" \/ cn[p].out # NoResp) {
         return;
     } else if (cn[p].dfr # NoCmd) {
         \* esdm_egd_serve_deferred(): one generation for the rest
         with (r = cn[p], d = r.dfr, y \in GenOut(d[3] - r.ans)) {
             if (y = Err) {
                 rv := "err";
                 return;
             } else if (r.ans + y = d[3]) {
                 \* the response carries what was collected
                 respond(p, [r EXCEPT !.dfr = NoCmd, !.ans = 0, !.fin = d[1]],
                         <<d[1], r.ans + y>>, {});
             } else {
                 \* -EAGAIN: what came out stays in conn->answer
                 cn[p].ans := r.ans + y;
                 return;
             };
         };
     };
     \* the commands in the input buffer, one per step
pr3: while (rv = "ok" /\ cn[p].out = NoResp /\ cn[p].in # <<>>) {
         with (r = cn[p], cm = Head(r.in), id = cm[1], k = cm[2], n = cm[3],
               r1 = [r EXCEPT !.in = Tail(r.in), !.parked = FALSE,
                              !.fin = IF id > 0 THEN id ELSE r.fin],
               bv = IF id > 0 /\ r.fin # id - 1 THEN {"Bypass"} ELSE {}) {
             if (r.hup /\ ~HasEffect(k)) {
                 \* nobody to answer
                 cn[p] := r1;
                 viol := viol \cup bv;
             } else if (k = "cnt") {
                 respond(p, r1, <<id, "cnt">>, bv);
             } else if (k = "priv") {
                 \* esdm_egd_cmd_priv(): the UID latched at accept decides;
                 \* carried out for another peer than root is a violation
                 respond(p, r1, <<id, IF r.root THEN "ok" ELSE "eperm">>,
                         bv \cup (IF r.root /\ p \notin Root
                                  THEN {"PrivDone"} ELSE {}));
                 acted[p] := acted[p] \cup {id};
             } else if (k = "wr") {
                 \* esdm_egd_cmd_write_entropy(): no response
                 cn[p] := r1;
                 viol := viol \cup bv;
                 if (id > 0) acted[p] := acted[p] \cup {id};
             } else if (k = "nb") {
                 \* esdm_egd_cmd_read_nonblock(), esdm_egd_reseed_wait()
                 with (y \in GenOut(n), op \in OpOut,
                       ex \in IF r.parked THEN BOOLEAN ELSE {FALSE}) {
                     if (y = 0 /\ op /\ ~ex) {
                         \* parked at the head of the input
                         cn[p].parked := TRUE;
                         viol := viol \cup bv;
                         return;
                     } else {
                         respond(p, r1, <<id, IF y = Err THEN 0 ELSE y>>, bv);
                     };
                 };
             } else {
                 \* esdm_egd_cmd_read_block()
                 with (y \in GenOut(n)) {
                     if (y = Err) {
                         rv := "err";
                         return;
                     } else if (y = n) {
                         respond(p, r1, <<id, y>>, bv);
                     } else {
                         \* deferred: consumed, answered in a later round
                         cn[p] := [r EXCEPT !.in = Tail(r.in), !.dfr = cm,
                                            !.ans = y];
                         viol := viol \cup bv;
                         return;
                     };
                 };
             };
         };
     };
     return;
}

\* esdm_egd_read(); rv: "ok", "err", or "eof" to close
procedure egdRead(q)
{
rd1: if (cn[q].hup /\ cn[q].in # <<>>) {
         call egdProcess(q);
     };
rd2: if (rv # "ok" \/ cn[q].dfr # NoCmd \/ cn[q].parked \/ cn[q].out # NoResp
         \/ Len(cn[q].in) >= BufCmds) {
         return;
     } else if (sq[q] # <<>>) {
         \* recv() of what fits, once per event
         with (m = Min(BufCmds - Len(cn[q].in), Len(sq[q]))) {
             cn[q].in := cn[q].in \o SubSeq(sq[q], 1, m);
             sq[q] := SubSeq(sq[q], m + 1, Len(sq[q]));
         };
         call egdProcess(q);
     } else if (cst[q] # "conn") {
         \* recv() returns 0, or ECONNRESET
         rv := "eof";
         return;
     } else {
         \* EAGAIN
         return;
     };
     \* a step of its own: a return right behind the call would leave q set
rd3: return;
}

\* esdm_egd_handler()
fair process (worker = "worker")
    variables evs = {}, ev = NoEv, walk = <<>>, cur = NoConn, po = NoResp,
              snap = <<>>;
{
wt: while (TRUE) {
        \* the listeners re-armed (listen_armed), epoll_wait()
        with (want = NOpen < Cap /\ ~backoff, b \in Batches(Ready(want))) {
            evs := b;
            \* a listener whose event accepted nobody, with nothing
            \* changed since, is ready again at once
            viol := viol \cup
                    (IF \E l \in lfail : <<l, {"IN"}>> \in Ready(want)
                     THEN {"Spin"} ELSE {});
            lfail := {};
            \* the retry time of a failed accept passed
            if (b = {}) backoff := FALSE;
        };
ev1:    while (evs # {}) {
            with (e \in evs) {
                ev := e;
                evs := evs \ {e};
            };
ev2:        if (ev[1] \in Listeners /\ NOpen >= Cap) {
                \* at the limit: disarmed in the next round
                lfail := lfail \cup {ev[1]};
                ev := NoEv;
            } else if (ev[1] \in Listeners) {
                \* esdm_egd_accept(); the limit was checked before epoll_wait()
                either {
                    \* accept4() fails: the client stays queued
                    await AcceptFail /\ ~good;
                    lfail := lfail \cup {ev[1]};
                    \* accept_retry_at
                    backoff := TRUE;
                } or {
                    with (c \in Backlog(ev[1])) {
                        srv[c] := "open";
                        \* SO_PEERCRED
                        cn[c] := [Conn0 EXCEPT !.root = c \in Root];
                        conns := Append(conns, c);
                    };
                };
                ev := NoEv;
            } else {
                with (c = ev[1]) {
                    viol := viol \cup (IF srv[c] # "open"
                                       THEN {"UseAfterFree"} ELSE {});
                    snap := Snap(c, cn[c]);
                    \* gone, but its input is still to be processed
                    if ("HUP" \in ev[2]) cn[c] := Hangup(cn[c]);
                };
ev3:            if (cn[ev[1]].out # NoResp) {
                    call egdProcess(ev[1]);
                } else {
                    call egdRead(ev[1]);
                };
                \* close, or esdm_egd_conn_arm()
ev4:            with (c = ev[1], r = cn[c], a = Arm(r)) {
                    if (rv # "ok") {
                        release(c, rv);
                    } else {
                        cn[c].armed := a;
                        \* nothing changed and reported again at once
                        viol := viol \cup
                            (IF snap = Snap(c, [r EXCEPT !.armed = a])
                                /\ Flags(c, a) # {}
                             THEN {"Spin"} ELSE {});
                    };
                    ev := NoEv;
                    snap := <<>>;
                    rv := "ok";
                };
            };
        };
        \* the retry walk: deferred, parked, response pending
wk0:    walk := conns;
wk1:    while (walk # <<>>) {
            with (c = Head(walk), r = cn[c]) {
                walk := Tail(walk);
                viol := viol \cup (IF srv[c] # "open"
                                   THEN {"UseAfterFree"} ELSE {});
                if (r.dfr = NoCmd /\ ~r.parked /\ r.out = NoResp) {
                    goto wk1;
                } else {
                    cur := c;
                    po := r.out;
                };
            };
wk2:        call egdProcess(cur);
wk3:        with (r = cn[cur],
                  stuck \in IF Stall /\ rv = "ok" /\ r.out # NoResp
                               /\ r.out = po
                            THEN BOOLEAN ELSE {FALSE}) {
                if (rv # "ok" \/ stuck) {
                    with (why = IF stuck THEN "stall" ELSE rv)
                        release(cur, why);
                } else {
                    cn[cur].armed := Arm(r);
                };
                cur := NoConn;
                po := NoResp;
                rv := "ok";
            };
        };
    };
}

\* an EGD client: connects, pipelines its requests, reads the responses
fair process (client \in Clients)
{
cc: cst[self] := "conn";
    srv[self] := "backlog";
c1: while (TRUE) {
        either {
            \* send() the next request
            await cst[self] = "conn" /\ Len(sq[self]) < SqCap;
            if (self \in Streamers) {
                sq[self] := Append(sq[self], <<0, "wr", 0>>);
            } else {
                await nsent[self] < Len(Script[self]);
                with (i = nsent[self] + 1) {
                    sq[self] := Append(sq[self], <<i, Script[self][i][1],
                                                   Script[self][i][2]>>);
                    nsent[self] := i;
                };
            };
        } or {
            \* recv() a response: in order, exactly once, as asked
            await rq[self] # <<>>;
            with (rs = Head(rq[self]), j = nrecv[self] + 1) {
                if (j > Len(RespIds(self))) {
                    viol := viol \cup {"Dup"};
                } else if (rs[1] # RespIds(self)[j]) {
                    viol := viol \cup {"Order"};
                } else if (~RespOK(self, rs[1], rs[2])) {
                    viol := viol \cup
                        (CASE Script[self][rs[1]][1] = "blk" -> {"Short"}
                           [] Script[self][rs[1]][1] = "priv" -> {"Priv"}
                           [] OTHER -> {"Content"});
                };
                rq[self] := Tail(rq[self]);
                nrecv[self] := j;
            };
        } or {
            \* shutdown(SHUT_WR) after the last request
            await HalfClose /\ cst[self] = "conn" /\ self \notin Streamers
                  /\ nsent[self] = Len(Script[self]);
            cst[self] := "wrshut";
        } or {
            \* close(): done, giving up, or the server closed
            await \/ ClientClose
                  \/ self \notin Streamers /\ nsent[self] = Len(Script[self])
                     /\ nrecv[self] = Len(RespIds(self))
                  \/ srv[self] = "freed" /\ rq[self] = <<>>;
            goto cx;
        };
    };
    \* what it sent stays readable for the server, its receive queue goes
cx: cst[self] := "gone";
    rq[self] := <<>>;
}

\* the generators recover for good
process (env = "env")
{
en: await Liveness;
    good := TRUE;
}

} *)
\* BEGIN TRANSLATION
\* END TRANSLATION

-----------------------------------------------------------------------------
(* Safety *)

TypeOK ==
    /\ cst \in [Clients -> {"init", "conn", "wrshut", "gone"}]
    /\ srv \in [Clients -> {"none", "backlog", "open", "freed"}]
    /\ closed \in [Clients -> {"none", "eof", "err", "stall"}]
    /\ \A c \in Clients : (closed[c] = "none") = (srv[c] # "freed")
    /\ \A c \in Clients : acted[c] \subseteq 1..nsent[c]
    /\ lfail \subseteq Listeners
    /\ \A c \in Clients : Len(cn[c].in) <= BufCmds /\ Len(rq[c]) <= SndBuf
    /\ NOpen <= Cap

\* The worker never waits: it has a step in every state. The steps that
\* could wait are the recv(), the send() and the generation of a blocking
\* read; they return instead, as the non-blocking sockets and generator
\* calls of the code do.
WorkerNeverBlocks ==
    ENABLED (worker \/ egdProcess("worker") \/ egdRead("worker"))

\* At every epoll_wait(), each connection is armed for what it can make
\* progress on: EPOLLOUT while a response is pending, nothing while a
\* request is deferred or parked, EPOLLIN otherwise.
ArmedRight ==
    pc["worker"] = "wt" =>
        \A c \in Clients : srv[c] = "open" =>
            LET r == cn[c] IN
            r.armed = IF r.out # NoResp THEN "out"
                      ELSE IF r.dfr = NoCmd /\ ~r.parked THEN "in"
                      ELSE "none"

\* The state of a deferred request: what was collected is short of what was
\* asked for; neither a response nor a parked read stands beside it; a
\* connection whose client is gone owes nothing.
DeferredState ==
    \A c \in Clients : srv[c] = "open" =>
        LET r == cn[c] IN
        /\ r.dfr = NoCmd => r.ans = 0
        /\ r.dfr # NoCmd => r.ans < r.dfr[3] /\ r.out = NoResp /\ ~r.parked
        /\ r.hup => r.out = NoResp /\ r.dfr = NoCmd /\ ~r.parked

\* No more than ESDM_EGD_MAX_CONNECTIONS connections are served.
WithinCap == NOpen <= Cap

\* No connection is used after esdm_egd_release_conn().
NoUseAfterFree == "UseAfterFree" \notin viol

\* The client gets its responses in the order of its requests, each once.
InOrder == viol \cap {"Order", "Dup"} = {}

\* A blocking read is answered with all it asked for: the response carries
\* the amount collected, which the client compares with its request.
FullAnswer == "Short" \notin viol

\* A privileged command succeeds only for a peer with UID 0, and is refused
\* with -EPERM otherwise: as the client sees it in the response ("Priv"),
\* and as the server carries it out, answered or not ("PrivDone").
PrivOnlyRoot == viol \cap {"Priv", "PrivDone"} = {}

\* Answers say what the protocol says for them.
ContentOK == "Content" \notin viol

\* No command is carried out while an earlier one of its connection waits.
NoBypass == "Bypass" \notin viol

\* esdm_egd_write() never finds a response in flight.
OneResponse == "Overflow" \notin viol

\* The server closes a connection by itself (EOF) only once the client has
\* all its responses.
NoLoss == "Lost" \notin viol

\* The commands with an effect are not discarded: when the server closes a
\* connection for the end of its input or a hang-up, every write and every
\* privileged command the client sent has reached its handler. A connection
\* closed for a failed generation or by the write timeout is exempt: it is
\* given up with its input.
NoDrop == "Dropped" \notin viol

\* No event is handled without changing anything while its descriptor stays
\* ready: level-triggered epoll would report it again at once. For a
\* listener: after an event that accepted nobody, for a failed accept or
\* at the connection limit, it is not ready at the next epoll_wait() unless
\* a connection was closed in between.
NoSpin == "Spin" \notin viol

-----------------------------------------------------------------------------
(* Liveness, once the generators deliver *)

\* Every client that does not stream is served to its end.
Served ==
    <>[]good => \A c \in Clients \ Streamers : <>(pc[c] = "Done")

\* A client that is gone is cleaned up.
CleanedUp ==
    <>[]good => \A c \in Clients : [](cst[c] = "gone" => <>(srv[c] = "freed"))

-----------------------------------------------------------------------------
(* Liveness, whatever the generators do *)

\* The connection of a client that is gone is closed, with or without
\* output of the generators; with NoDrop, what it sent before is handled.
\* No fairness of epoll_wait() among the ready descriptors is needed for
\* it: the clients here are finite, and every event handled makes progress
\* (NoSpin).
Reclaimed ==
    \A c \in Clients : [](cst[c] = "gone" => <>(srv[c] = "freed"))
=============================================================================
