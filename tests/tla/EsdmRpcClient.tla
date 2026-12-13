---------------------------- MODULE EsdmRpcClient ----------------------------
(***************************************************************************)
(* The ESDM RPC client library: the connection pool, esdm_client_invoke()  *)
(* and the random-bytes wrappers of service-rpc/client, at the granularity *)
(* of their locks and socket operations. One step is one atomic variable   *)
(* access, one lock operation or one read() or write(); the labels name    *)
(* the C functions they come from.                                         *)
(*                                                                         *)
(* Abstractions:                                                           *)
(* - A socket is the state of one connection: the client's fd, the server *)
(*   end, the requests the server has not answered, the responses the      *)
(*   client has not read, and a pending ECONNRESET. Closing the client end *)
(*   discards all of it: a late answer goes to a dead socket, never to the *)
(*   next one.                                                             *)
(* - The server is nondeterministic within what esdm_rpc_server.c does: it *)
(*   answers a request with data or -EAGAIN, loses an answer (write        *)
(*   timeout), closes a connection (error, cap, the idle reaper of a       *)
(*   server that does not serve a pending request first) with or without a *)
(*   request unread, restarts, and refuses connects. Reading a request and *)
(*   answering it are one step: the client cannot tell them apart but by   *)
(*   ECONNRESET versus EOF, which a close chooses freely.                  *)
(*   Once the environment is good the server answers every request with   *)
(*   data within the client's receive timeout and closes nothing.          *)
(* - Time is left out. A read() that finds nothing is one SO_RCVTIMEO      *)
(*   slice, and the server is silent only while it is not good or on a     *)
(*   request whose answer it lost. The invoke bound (esdm_rpcc_expired())  *)
(*   may pass at any re-send, at the latest after MaxRounds of them; a     *)
(*   receive budget is Slices slices. It does not pass at the first        *)
(*   re-send of an invoke after a response refused for its identifier with *)
(*   no slice waited: that response was read at once, no time has passed.  *)
(* - The connect loop of esdm_connect_proto_service() is one step that    *)
(*   succeeds if the server listens. The write loop reconnects after EPIPE *)
(*   once. The reconnect after half the server's idle timeout is left out: *)
(*   it only drops a socket with no request in flight.                     *)
(* - rpc_conn->lock is taken with the connect, and the reader side of     *)
(*   esdm_rpcc_conn_lock with the pointer load and released with the       *)
(*   claim: nothing else touches what they guard in between.               *)
(* - A request is a tag <<thread, bit>>, the bit flipped per write; the    *)
(*   server echoes it. The tag stands for request_id and method_index:     *)
(*   esdm_rpc_client_pack() numbers the requests of a connection, the      *)
(*   server echoes both, and esdm_rpc_client_read_handler() takes the next *)
(*   message of the socket as the answer only if it carries them. A        *)
(*   response with others is not decoded: the socket is dropped and the    *)
(*   request sent again on a new one like one whose connection the server  *)
(*   closed, within the same bounds; a request that is not re-sendable     *)
(*   fails with -EPROTO. One bit per thread is enough: two requests that   *)
(*   follow each other on a socket differ in the thread or the bit, and    *)
(*   the code leaves no older answer on a socket, as every path that       *)
(*   abandons a request drops it.                                          *)
(* - The server writes at most one response per request it read, in their  *)
(*   order, as esdm_rpcs_unpack() does (one closure per request, the       *)
(*   connection closed when the write fails), unless MaxExtra > 0: then it *)
(*   may write an answer twice, which the client refuses by its tag.       *)
(* - The calls: "nb" esdm_rpcc_get_random_bytes(), "full"                 *)
(*   esdm_rpcc_get_random_bytes_full() and _pr() (same client logic),      *)
(*   "fullnb" _full_noblock() and _pr_noblock(), "timeout"                 *)
(*   _full_timeout(), "once" esdm_rpcc_rnd_add_entropy(), which is not     *)
(*   re-sendable. A request asks for 1 or 2 chunks, an answer carries one. *)
(*   The size negotiation (answers below -255) is left out.               *)
(* - An interrupt function is a flag the environment raises in a call; a  *)
(*   sticky one stays raised until the call returns (CUSE, the timeout     *)
(*   chain), a one-shot one is cleared when it reports.                    *)
(* - Fairness: every step is weakly fair, and the wait for the ref_cnt of  *)
(*   a busy connection (gs4) is strongly fair: a waiter gets the mutex     *)
(*   although other threads keep taking it in between. That is an          *)
(*   assumption on pthread_mutex_lock(), which POSIX and glibc do not      *)
(*   guarantee; WeakSpec is the specification without it. rpc_conn->lock   *)
(*   needs none: only the owner of ref_cnt takes it.                       *)
(* - A call starts its pass over the pool with any connection. The code   *)
(*   starts with the connection the thread took last, and with that of    *)
(*   the node it runs on before it took one: both are among them.         *)
(* - The robust mutexes hand a lock whose owner died to the next locker.  *)
(*   A thread can die (pthread_cancel) only in read(), the point where it  *)
(*   matters.                                                              *)
(* - The threads make MaxCalls calls each and end, and the server and the  *)
(*   environment end with them, so that a state without a successor other  *)
(*   than the final one is a hang; with Endless they call without end.     *)
(* - Not modelled: the fork handlers, a second init/fini pair (the init    *)
(*   reference count), the privileged service (identical code), the last  *)
(*   served time of the connect loop, the per-thread buffers, a write()   *)
(*   that finds no room within the send timeout.                           *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    Threads,      \* client threads
    NC,           \* connections in the pool
    Kinds,        \* calls the threads make: "nb", "full", "fullnb",
                  \* "timeout", "once"
    Sizes,        \* request sizes in chunks
    MaxCalls,     \* calls per thread
    Endless,      \* ... or calls without end
    MaxRounds,    \* re-sends of one invoke before its bound passes; 1 in
                  \* every configuration, so that the limit of two resets
                  \* (ESDM_CLIENT_RESET_RETRIES) is never reached
    Slices,       \* SO_RCVTIMEO slices of one receive budget
    Drops,        \* the server may lose an answer
    Closes,       \* the server may close connections and refuse connects
    MaxRestarts,  \* server restarts
    Interrupts,   \* the threads have interrupt functions
    Sticky,       \* ... which stay raised until the call returns
    InvokeRetry,  \* esdm_invoke() repeats a call failing with -EINTR
    MaxDeaths,    \* threads cancelled in read()
    Fini,         \* esdm_rpcc_fini_unpriv_service() while in use
    Heal,         \* the environment may turn good for good
    ReadErr,      \* read() may fail with another errno than EAGAIN, EINTR
                  \* and ECONNRESET
    Hog,          \* a caller holds the one connection longer than any
                  \* deadline
    MaxExtra      \* answers the server writes twice: not what the server
                  \* does

Conns == 1..NC
NoProc == "none"
SrvName == <<"s1", "s2", "s3">>
SrvProcs == {SrvName[c] : c \in Conns}
ConnOf(s) == CHOOSE c \in Conns : SrvName[c] = s
FiniProcs == IF Fini THEN {"fini"} ELSE {}
HogProcs == IF Hog THEN {"hog"} ELSE {}
\* the order esdm_rpcc_get_service() tries the connections in
Slot(nd, i) == ((nd + i - 1) % NC) + 1
\* esdm_rpcc_last_error(): -EAGAIN (an interrupt) is not reported
LastErr(v) == v \in {"err", "tmo", "reset"}

(* --algorithm EsdmRpcClient {
variables
    \* the connection pool
    ref = [c \in Conns |-> NoProc],       \* rpc_conn->ref_cnt
    lk = [c \in Conns |-> NoProc],        \* rpc_conn->lock
    waiters = [c \in Conns |-> 0],        \* rpc_conn->waiters
    cstate = [c \in Conns |-> "init"],    \* rpc_conn->state
    destroyed = [c \in Conns |-> FALSE],  \* esdm_fini_proto_service() ran
    published = TRUE,                     \* unpriv_rpc_conn is set
    freed = FALSE,                        \* the array is freed
    rdrs = {},                            \* esdm_rpcc_conn_lock readers
    wtr = NoProc,                         \* ... its writer
    wantW = FALSE,                        \* ... a writer waits
    \* the socket of each connection
    cfd = [c \in Conns |-> FALSE],        \* rpc_conn->fd >= 0
    sopen = [c \in Conns |-> FALSE],      \* the server's end is open
    toSrv = [c \in Conns |-> <<>>],       \* requests not answered
    toCli = [c \in Conns |-> <<>>],       \* responses the client has not read
    rst = [c \in Conns |-> FALSE],        \* ECONNRESET pending (sk_err)
    up = TRUE,                            \* the server listens
    restarts = 0,
    good = FALSE,
    \* per thread
    held = [t \in Threads |-> 0],         \* the connection checked out
    kind = [t \in Threads |-> "none"],    \* the call in progress
    intr = [t \in Threads |-> FALSE],     \* the interrupt function reports
    dl = [t \in Threads |-> FALSE],       \* the _full_timeout deadline passed
    gr = [t \in Threads |-> "none"],      \* esdm_rpcc_get_service() result
    ivr = [t \in Threads |-> "none"],     \* rpc_conn->last_error
    cres = [t \in Threads |-> "none"],    \* buffer.ret, set by the closure
    dead = {},
    extras = 0,                           \* answers written twice
    \* ghosts: tag bit of the last request, writes of a "once" call and
    \* its runs by the server, the call started while good, properties
    \* violated
    bit = [t \in Threads |-> 0],
    sent = [t \in Threads |-> 0],
    ran = [t \in Threads |-> 0],
    sg = [t \in Threads |-> FALSE],
    viol = {};

define {
    Free == {NoProc} \cup dead
    \* esdm_rpcc_interrupted(), with the deadline chained in front
    Intr(t) == intr[t] \/ (kind[t] = "timeout" /\ dl[t])
    AllDone == \A t \in Threads : pc[t] = "Done"
}

\* reset_conn_socket(): the client end closed, the socket gone
macro resetSock(c) {
    cfd[c] := FALSE;
    sopen[c] := FALSE;
    toSrv[c] := <<>>;
    toCli[c] := <<>>;
    rst[c] := FALSE;
}

\* a fresh socket, accepted by the server
macro connectSock(c) {
    cfd[c] := TRUE;
    sopen[c] := TRUE;
    toSrv[c] := <<>>;
    toCli[c] := <<>>;
    rst[c] := FALSE;
}

macro consumeIntr() {
    if (~Sticky) intr[self] := FALSE;
}

\* the server runs a "once" request when it reads it, whether the answer
\* goes out or is lost
macro run(q) {
    if (kind[q[1]] = "once") {
        if (ran[q[1]] > 0) viol := viol \cup {"RanTwice"};
        ran[q[1]] := ran[q[1]] + 1;
    };
}

\* esdm_rpcc_get_service() with esdm_rpcc_claim_service(); gr: "ok",
\* "efault" (no array), "eshutdown" (being torn down)
procedure getService()
    variables gi = 0, node = 1;
{
gs0: await wtr = NoProc /\ ~wantW;
     if (~published) {
         gr[self] := "efault";
         return;
     } else {
         rdrs := rdrs \cup {self};
         \* the connection the thread took last, or that of
         \* esdm_rpcc_curr_node() before it took one: any
         with (nd \in Conns) node := nd;
     };
     \* the optimistic pass: mutex_w_trylock(), the claim under the lock; a
     \* connection another thread waits for is left to it
gs2: while (gi < NC) {
         if (ref[Slot(node, gi)] \in Free /\ waiters[Slot(node, gi)] = 0) {
             if (cstate[Slot(node, gi)] = "init") {
                 ref[Slot(node, gi)] := self;
                 held[self] := Slot(node, gi);
                 gr[self] := "ok";
             } else {
                 ref[Slot(node, gi)] := NoProc;
                 gr[self] := "eshutdown";
             };
             rdrs := rdrs \ {self};
             return;
         } else {
             gi := gi + 1;
         };
     };
     \* wait for the home node outside the connection lock
gs3: waiters[node] := waiters[node] + 1;
     rdrs := rdrs \ {self};
     \* strongly fair: see the header
gs4:+ either {
         await ref[node] \in Free;
         ref[node] := self;
     } or {
         \* mutex_w_timedlock() up to the deadline of _full_timeout
         await kind[self] = "timeout" /\ dl[self];
         gr[self] := "tmo";
         goto gs6;
     };
gs5: if (cstate[node] = "init") {
         held[self] := node;
         gr[self] := "ok";
     } else {
         ref[node] := NoProc;
         gr[self] := "eshutdown";
     };
gs6: waiters[node] := waiters[node] - 1;
     return;
}

\* esdm_client_invoke() with esdm_connect_proto_service(),
\* esdm_rpc_client_write_data_fd() and esdm_rpc_client_read_handler() on
\* the connection held. ivr: "ok", "intr" (-EAGAIN), "err", "tmo"
\* (-ETIMEDOUT), "reset" (-ECONNRESET); cres as the closure leaves it.
\* Within the invoke r is also "eagain" and "stale", the response to another
\* request, which ivR re-sends or turns into "tmo" and "err" (-EPROTO).
procedure invoke(once)
    variables rounds = 0, resets = 0, sl = 0, wr = 0, r = "none";
{
     \* mutex_w_lock(): EOWNERDEAD drops the socket of the died owner;
     \* esdm_connect_proto_service() if there is no socket
iv0: await lk[held[self]] \in Free;
     with (gone = lk[held[self]] \in dead) {
         lk[held[self]] := self;
         if (~gone /\ cfd[held[self]]) {
             goto iv2;
         } else if (up) {
             either {
                 connectSock(held[self]);
                 goto iv2;
             } or {
                 \* the server's connection cap, a full backlog
                 await Closes /\ ~good;
                 resetSock(held[self]);
                 r := "err";
                 goto ivOut;
             };
         } else {
             resetSock(held[self]);
             r := "err";
             goto ivOut;
         };
     };
     \* esdm_rpc_client_write_data_fd(): the interrupt check, write()
iv2: if (Intr(self)) {
         consumeIntr();
         r := "intr";
         goto ivOut;
     } else if (~sopen[held[self]] /\ rst[held[self]]) {
         \* sk_err is reported by write() as well: not EPIPE, no retry
         rst[held[self]] := FALSE;
         r := "err";
         goto ivOut;
     } else if (~sopen[held[self]]) {
         \* EPIPE: reconnect and write again
         if (wr > 0 \/ ~up) {
             resetSock(held[self]);
             r := "err";
             goto ivOut;
         } else {
             connectSock(held[self]);
             wr := wr + 1;
             goto iv2;
         };
     } else {
         with (b = 1 - bit[self]) {
             bit[self] := b;
             toSrv[held[self]] := Append(toSrv[held[self]], <<self, b>>);
         };
         if (once) sent[self] := sent[self] + 1;
     };
     \* esdm_rpc_client_read_handler(): the interrupt check, read()
rh:  if (Intr(self)) {
         consumeIntr();
         \* the answer is still to come
         resetSock(held[self]);
         cres[self] := IF once THEN "tmo" ELSE "eintr";
         r := "ok";
         goto ivOut;
     } else {
         either {
             \* cancelled in read(), owning ref_cnt and the lock
             await Cardinality(dead) < MaxDeaths;
             dead := dead \cup {self};
             return;
         } or {
             if (toCli[held[self]] # <<>>
                 /\ Head(toCli[held[self]])[1] # <<self, bit[self]>>) {
                 \* another request_id or method_index than the ones sent:
                 \* not decoded, the closure not called
                 r := "stale";
             } else if (toCli[held[self]] # <<>>) {
                 \* the next message is the answer
                 cres[self] := Head(toCli[held[self]])[2];
                 toCli[held[self]] := Tail(toCli[held[self]]);
                 r := "ok";
                 goto ivOut;
             } else if (~sopen[held[self]]) {
                 \* EOF or ECONNRESET: closed without an answer
                 rst[held[self]] := FALSE;
                 r := "reset";
             } else {
                 \* EAGAIN: nothing within SO_RCVTIMEO; a good server is
                 \* silent only on a request whose answer it lost
                 await ~good \/ toSrv[held[self]] = <<>>;
                 either {
                     await sl + 1 < Slices;
                     sl := sl + 1;
                     goto rh;
                 } or {
                     \* the receive budget or the invoke bound is spent
                     r := "eagain";
                 } or {
                     \* any other errno: the closure gets -EPROTO
                     await ReadErr;
                     resetSock(held[self]);
                     cres[self] := "err";
                     r := "err";
                     goto ivOut;
                 };
             };
         };
     };
     \* -EAGAIN, -ECONNRESET and the response to another request: drop the
     \* socket, ask again within bounds
ivR: if (once) {
         resetSock(held[self]);
         r := CASE r = "eagain" -> "tmo" [] r = "stale" -> "err" [] OTHER -> r;
         goto ivOut;
     } else {
         either {
             await rounds < MaxRounds /\ ~(r # "eagain" /\ resets >= 2);
             rounds := rounds + 1;
             resets := IF r # "eagain" THEN resets + 1 ELSE resets;
             sl := 0;
             wr := 0;
             if (up) {
                 either {
                     connectSock(held[self]);
                     goto iv2;
                 } or {
                     await Closes /\ ~good;
                     resetSock(held[self]);
                     r := "err";
                     goto ivOut;
                 };
             } else {
                 resetSock(held[self]);
                 r := "err";
                 goto ivOut;
             };
         } or {
             \* expired, or the resets used up; a response refused at once
             \* took no time, see the header
             await r # "stale" \/ rounds > 0 \/ sl > 0;
             resetSock(held[self]);
             r := CASE r = "eagain" -> "tmo" [] r = "stale" -> "err" [] OTHER -> r;
             goto ivOut;
         };
     };
ivOut: ivr[self] := r;
     lk[held[self]] := NoProc;
     return;
}

fair process (cl \in Threads)
    variables calls = 0, n = 0, done = 0, tries = 0, res = "none";
{
c0: while (Endless \/ calls < MaxCalls) {
        with (k \in Kinds, s \in Sizes) {
            kind[self] := k;
            n := IF k \in {"fullnb", "once"} THEN 1 ELSE s;
        };
        calls := IF Endless THEN 0 ELSE calls + 1;
        intr[self] := FALSE;
        dl[self] := FALSE;
        sent[self] := 0;
        ran[self] := 0;
        sg[self] := good;
        \* esdm_rpcc_get_unpriv_service(), esdm_rpcc_timeout_get()
c1:     call getService();
c2:     if (gr[self] # "ok") {
            gr[self] := "none";
            res := "err";
            goto c9;
        } else {
            gr[self] := "none";
        };
c3:     while (done < n) {
            if (kind[self] = "timeout" /\ dl[self]) {
                res := "tmo";
                goto c8;
            } else {
                \* the -ETIMEDOUT placeholder
                cres[self] := "tmo";
                call invoke(kind[self] = "once");
            };
c4:         with (le = ivr[self], cr = cres[self]) {
                ivr[self] := "none";
                cres[self] := "none";
                if (self \in dead) {
                    goto Done;
                } else if (LastErr(le)) {
                    res := le;
                    goto c8;
                } else if (kind[self] = "timeout" /\ cr = "eintr" /\ dl[self]) {
                    res := "tmo";
                    goto c8;
                } else if (cr = "eagain") {
                    if (kind[self] = "nb") {
                        \* return what came so far
                        res := IF done > 0 THEN "ok" ELSE "eagain";
                        goto c8;
                    } else if (kind[self] = "fullnb") {
                        res := "eagain";
                        goto c8;
                    } else {
                        \* wait without holding the pooled connection
                        ref[held[self]] := NoProc;
                        held[self] := 0;
                        goto c5;
                    };
                } else if (cr # "data") {
                    res := cr;
                    goto c8;
                } else {
                    done := done + 1;
                };
            };
        };
        res := "ok";
        goto c8;
        \* esdm_client_poll_wait()
c5:     skip;
c6:     call getService();
c7:     if (gr[self] # "ok") {
            gr[self] := "none";
            res := "err";
            goto c9;
        } else {
            gr[self] := "none";
            goto c3;
        };
        \* esdm_rpcc_put_unpriv_service()
c8:     ref[held[self]] := NoProc;
        held[self] := 0;
        \* esdm_invoke() repeats on -EINTR
c9:     if (res = "eintr" /\ tries < InvokeRetry) {
            tries := tries + 1;
            done := 0;
            goto c1;
        } else {
            viol := viol
                \cup (IF kind[self] \in {"full", "timeout"} /\ res = "eagain"
                      THEN {"BlockingEagain"} ELSE {})
                \cup (IF sent[self] > 1 THEN {"SentTwice"} ELSE {})
                \cup (IF sg[self] /\ res # "ok" THEN {"GoodFailed"} ELSE {});
            kind[self] := "none";
            sg[self] := FALSE;
            res := "none";
            done := 0;
            tries := 0;
            n := 0;
        };
    };
}

\* the server end of one connection
fair process (sv \in SrvProcs)
{
sv0: while (~AllDone) {
         either {
             \* esdm_rpcs_read() and the handler's answer
             await sopen[ConnOf(self)] /\ toSrv[ConnOf(self)] # <<>>;
             \* x: the answer is written twice, see MaxExtra
             with (q = Head(toSrv[ConnOf(self)]),
                   v \in IF good \/ kind[q[1]] = "once"
                         THEN {"data"} ELSE {"data", "eagain"},
                   x \in IF ~good /\ extras < MaxExtra
                         THEN BOOLEAN ELSE {FALSE}) {
                 toCli[ConnOf(self)] :=
                     IF x THEN toCli[ConnOf(self)] \o << <<q, v>>, <<q, v>> >>
                     ELSE Append(toCli[ConnOf(self)], <<q, v>>);
                 extras := IF x THEN extras + 1 ELSE extras;
                 run(q);
             };
             toSrv[ConnOf(self)] := Tail(toSrv[ConnOf(self)]);
         } or {
             \* esdm_rpcs_write_data() timed out: the answer is lost
             await Drops /\ ~good /\ sopen[ConnOf(self)]
                   /\ toSrv[ConnOf(self)] # <<>>;
             run(Head(toSrv[ConnOf(self)]));
             toSrv[ConnOf(self)] := Tail(toSrv[ConnOf(self)]);
         } or {
             \* esdm_rpcs_close_conn(): error, cap, or idle in a server that
             \* does not serve a pending request first; a request not read
             \* yet leaves ECONNRESET
             await Closes /\ ~good /\ sopen[ConnOf(self)];
             with (e \in IF toSrv[ConnOf(self)] # <<>> THEN BOOLEAN
                         ELSE {FALSE})
                 rst[ConnOf(self)] := e;
             sopen[ConnOf(self)] := FALSE;
             toSrv[ConnOf(self)] := <<>>;
         };
     };
}

\* restarts, interrupts, deadlines; the environment may turn good
fair process (en = "env")
{
en0: while (~AllDone) {
         either {
             \* the server restarts: every connection closed
             await restarts < MaxRestarts /\ ~good /\ up;
             restarts := restarts + 1;
             up := FALSE;
             with (e \in [Conns -> BOOLEAN])
                 rst := [c \in Conns |-> rst[c] \/ (toSrv[c] # <<>> /\ e[c])];
             sopen := [c \in Conns |-> FALSE];
             toSrv := [c \in Conns |-> <<>>];
         } or {
             await ~up;
             up := TRUE;
         } or {
             await Interrupts /\ ~good;
             with (t \in {x \in Threads : kind[x] # "none" /\ ~intr[x]})
                 intr[t] := TRUE;
         } or {
             await ~good;
             with (t \in {x \in Threads : kind[x] = "timeout" /\ ~dl[x]})
                 dl[t] := TRUE;
         } or {
             await Heal /\ ~good;
             good := TRUE;
             up := TRUE;
         };
     };
}

\* a caller that checked out the one connection and keeps it past any
\* deadline, here until the calls of the threads are over: a slow request,
\* or a call of many
process (hg \in HogProcs)
{
hg0: await ref[1] \in Free;
     ref[1] := self;
hg1: await AllDone;
}

\* esdm_rpcc_fini_service() and esdm_rpcc_release_conns()
fair process (fi \in FiniProcs)
    variables fc = 1, inUse = FALSE;
{
fi0: wantW := TRUE;
fi1: await wtr = NoProc /\ rdrs = {};
     wtr := self;
     wantW := FALSE;
     \* the pointer swapped to NULL, the last reference dropped
fi2: published := FALSE;
     wtr := NoProc;
fi3: while (fc <= NC) {
         cstate[fc] := "term";
         fc := fc + 1;
     };
fi4: fc := 1;
fi5: while (fc <= NC) {
         either {
             \* mutex_w_timedlock() takes it
             await ref[fc] \in Free;
             ref[fc] := self;
         } or {
             \* ... or times out: a live caller still owns it
             await ref[fc] \notin Free;
             inUse := TRUE;
             fc := fc + 1;
             goto fi5;
         };
fi6:     ref[fc] := NoProc;
         \* wait for the getters blocked on ref_cnt, within the second
fi7:     either {
             await waiters[fc] = 0 /\ lk[fc] \in Free;
             \* esdm_fini_proto_service(), esdm_client_destroy()
             destroyed[fc] := TRUE;
             resetSock(fc);
         } or {
             await waiters[fc] > 0;
             inUse := TRUE;
         };
         fc := fc + 1;
     };
fi8: if (~inUse) freed := TRUE;
}

} *)
\* BEGIN TRANSLATION
\* END TRANSLATION

-----------------------------------------------------------------------------
(* Safety *)

InvokeLabels == {"iv2", "rh", "ivR", "ivOut"}
Live == Threads \ dead

TypeOK ==
    /\ ref \in [Conns -> Threads \cup FiniProcs \cup HogProcs \cup {NoProc}]
    /\ lk \in [Conns -> Threads \cup {NoProc}]
    /\ held \in [Threads -> 0..NC]
    /\ waiters \in [Conns -> 0..Cardinality(Threads)]
    /\ \A c \in Conns : Len(toSrv[c]) + Len(toCli[c]) <= 2 + MaxExtra
    /\ extras \in 0..MaxExtra

\* A socket is used by one thread at a time: the one that checked the
\* connection out and holds its lock.
ExclusiveUse ==
    /\ \A t \in Live :
           pc[t] \in InvokeLabels =>
               held[t] # 0 /\ ref[held[t]] = t /\ lk[held[t]] = t
    /\ \A t1, t2 \in Live : t1 # t2 /\ held[t1] # 0 => held[t1] # held[t2]

\* write() and read() only on an open fd
NoUseAfterClose ==
    \A t \in Live : pc[t] \in {"iv2", "rh"} => cfd[held[t]]

\* Between calls a thread holds no connection and no lock.
NoLockLeak ==
    \A t \in Live :
        pc[t] \in {"c0", "Done"} =>
            /\ held[t] = 0
            /\ \A c \in Conns : ref[c] # t /\ lk[c] # t
            /\ t \notin rdrs

\* No connection is used, nor waited for, once it is torn down, and no
\* getter reads the array once it is freed.
NoUseAfterFini ==
    \A t \in Live :
        /\ held[t] # 0 => ~destroyed[held[t]]
        /\ pc[t] \in {"gs4", "gs5", "gs6"} => ~destroyed[node[t]]
        /\ pc[t] = "gs2" => ~freed

\* A call that blocks for seeding never returns -EAGAIN, and only a call
\* that blocks waits between requests.
BlockingNoEagain == "BlockingEagain" \notin viol
NoblockNoWait ==
    \A t \in Threads : pc[t] = "c5" => kind[t] \in {"full", "timeout"}

\* A request whose effect adds up is written once per call, esdm_invoke()
\* included, and the server runs it once at most.
SentOnce == "SentTwice" \notin viol
RanOnce == "RanTwice" \notin viol

\* A _full_timeout call past its deadline is never left waiting for a
\* connection that another caller keeps.
DeadlineNoWait ==
    \A t \in Threads :
        pc[t] = "gs4" /\ kind[t] = "timeout" /\ dl[t] => ENABLED gs4(t)

\* A call made once the environment is good succeeds, whatever sockets
\* and locks the bad time left behind: a restart or a dropped connection
\* is recovered.
GoodCallsSucceed == "GoodFailed" \notin viol

-----------------------------------------------------------------------------
(* Liveness *)

Idle(t) == pc[t] \in {"c0", "Done"}

\* Every call returns, once the server answers with data for good. With
\* Endless this is freedom from starvation: a thread gets a connection
\* although the others never stop calling.
CallsReturn == <>[]good => \A t \in Threads : [](~Idle(t) => <>Idle(t))

\* Whatever the server does, a call returns or keeps asking: it is at no
\* time left waiting for a lock, a connection or an answer for good. Only
\* the calls that wait for seeding ask without end (c5), while the server
\* answers -EAGAIN.
CallsProgress ==
    \A t \in Threads : [](~Idle(t) => <>(Idle(t) \/ pc[t] = "c5"))

\* A _full_timeout call returns once its deadline passed, whatever the
\* server does and however long other callers hold the connections.
DeadlineReturns ==
    \A t \in Threads :
        [](kind[t] = "timeout" /\ dl[t] => <>(kind[t] # "timeout"))

\* The specification without the strong fairness of the wait for a busy
\* connection: what a mutex that guarantees no order gives.
WeakSpec ==
    /\ Init /\ [][Next]_vars
    /\ \A t \in Threads :
           WF_vars(cl(t)) /\ WF_vars(getService(t)) /\ WF_vars(invoke(t))
    /\ \A s \in SrvProcs : WF_vars(sv(s))
    /\ WF_vars(en)
    /\ \A f \in FiniProcs : WF_vars(fi(f))
=============================================================================
