------------------------- MODULE EsdmKernelCdevConn -------------------------
(***************************************************************************)
(* The connections of the kernel module esdm_cdev to the ESDM:             *)
(* esdm_cdev_invoke() of kernel/esdm_cdev/esdm_cdev_egd.c with the pool of *)
(* ESDM_CDEV_CONNS connections (esdm_cdev_conn_get/put, the exclusive wait *)
(* queue), the connect on the workqueue with its completion and reference  *)
(* count, the back-off, and the ESDM restarting. One step is one lock or   *)
(* wait queue operation, one socket call or one atomic access; the labels  *)
(* name the C functions they come from. esdm_cdev_conn_try() is one        *)
(* mutex_trylock() per step, so that with several connections one may be   *)
(* freed behind the scan.                                                  *)
(*                                                                         *)
(* Abstractions:                                                           *)
(* - A socket is the state of one connection: the module's end, the        *)
(*   ESDM's end, the requests the ESDM has not read and the answers the    *)
(*   module has not read. sock_release() discards the answers, so a late   *)
(*   answer never reaches the next socket. A request the ESDM has not read *)
(*   by then is discarded as well when it is a read or an insertion; a     *)
(*   privileged command stays with the ESDM (orph), which may still carry  *)
(*   it out: the data of a closed stream socket stays readable. A request  *)
(*   is the tag <<client, bit, what>>, the bit flipped per request, of     *)
(*   which the ESDM echoes client and bit: EGD has no tags, answers are    *)
(*   matched by order, which the tags check.                               *)
(* - Sockets are counted (live): one more with each connect that succeeds, *)
(*   one less with each sock_release(). conn->sock and c->sock are flags,  *)
(*   and NoSockLeak compares their number with the count.                  *)
(* - The ESDM reads a request and answers it in one step. Until the        *)
(*   environment turns good it restarts (closing every connection,         *)
(*   forgetting what it has not read and refusing connects while down),    *)
(*   closes single connections, possibly after carrying out the request it *)
(*   read, and any wait may time out; once good it answers every request   *)
(*   and closes nothing. Signals come only before that, and a request of a *)
(*   privileged command ("priv") waits for its answer despite them         *)
(*   (esdm_cdev_recv_committed()). The stops, closes and timeouts are      *)
(*   MaxFaults in all.                                                     *)
(* - Time: the back-off is a flag the passing of time clears; the timeouts *)
(*   of a transfer, a connect and the wait for a connection fire only      *)
(*   before the environment is good.                                       *)
(* - A connect work is one of MaxWorks slots, run by a worker of its own;  *)
(*   the connect and complete() are one step. With no slot free the        *)
(*   allocation fails (-ENOMEM, no back-off), the only way an allocation   *)
(*   failure is modelled. With InitConn the connections start out          *)
(*   connected, for the configurations about the pool alone.               *)
(* - esdm_cdev_conn_next is not modelled: a scan starts at any connection. *)
(* - Each client makes MaxCalls calls of one kind, "read" (the bulk read,  *)
(*   the state, the status), "priv" or "cred", and repeats a call that     *)
(*   failed, as a blocking read does. A call of the kind "cred" is the     *)
(*   last insertion of RNDADDENTROPY (esdm_cdev_insert_op() with bits):    *)
(*   two requests on one connection, the insertion, which changes nothing  *)
(*   and is made again like a read, and once it is answered the credit, a  *)
(*   privileged command (x->changes set, x->sent cleared). A call a signal *)
(*   ended (-ERESTARTSYS) returns to user space; that of a privileged      *)
(*   command or a credit may instead be restarted by the kernel, and is    *)
(*   then the same command to the ESDM. A request goes out in one send.    *)
(* - The ESDM is one process per time it is up. What it read on a socket   *)
(*   is that process's: data[c] has the clients whose insertion the end of *)
(*   the socket of connection c read, forgotten with the socket.           *)
(* - The model ends when every client made its calls: the environment      *)
(*   then idles (the last alternative of the process en), the only state   *)
(*   from which nothing else can happen. Any other state without a         *)
(*   successor is a deadlock, which every configuration checks for: the    *)
(*   faults, the signals, the restarts and the passing of the back-off are *)
(*   bounded, so no step of the environment hides a task that hangs.       *)
(*   Not modelled: answers that do not fit (-EPROTO, a closed connection   *)
(*   as well), an insertion the ESDM refuses (no credit then), partial     *)
(*   sends, fatal signals (-EINTR of a privileged command), module unload. *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    Clients,     \* tasks calling esdm_cdev_invoke()
    PrivClients, \* ... those sending a privileged command
    CredClients, \* ... those sending an insertion with its credit
    NC,          \* connections, ESDM_CDEV_CONNS
    MaxWorks,    \* connect works allocated at a time
    MaxCalls,    \* calls per client
    MaxSig,      \* signals in all
    MaxFaults,   \* stops, closes and timeouts in all
    Liveness,    \* the environment eventually turns good
    InitConn     \* the connections start out connected

Conns == 1..NC
WorkSeq == SubSeq(<<"w1", "w2", "w3", "w4">>, 1, MaxWorks)
Works == {WorkSeq[i] : i \in 1..MaxWorks}
NoProc == "none"
Kind(t) == IF t \in PrivClients THEN "priv"
           ELSE IF t \in CredClients THEN "cred" ELSE "read"
\* the request of t changes something in the ESDM, "changes" of
\* esdm_cdev_invoke(), which x.changes starts as: once such a request
\* went out it is not made again
Chg(t) == Kind(t) = "priv"
\* what a call sends first: an insertion ahead of its credit
Req(t) == IF Kind(t) = "cred" THEN "ins" ELSE Kind(t)
\* the connections in the order of esdm_cdev_conn_try(start)
Order(s) == [i \in 1..NC |-> ((s + i - 2) % NC) + 1]
RemoveAt(q, i) == SubSeq(q, 1, i - 1) \o SubSeq(q, i + 1, Len(q))
InQ(q, t) == \E i \in 1..Len(q) : q[i] = t
Count(S) == Cardinality(S)
\* The readers are interchangeable: the safety configurations with many of
\* them make the clients model values and name this as their SYMMETRY.
Sym == Permutations(Clients \ (PrivClients \cup CredClients))

(* --algorithm EsdmKernelCdevConn {
variables
    \* the pool
    lk = [c \in Conns |-> NoProc],        \* conn->lock
    held = [t \in Clients |-> 0],         \* conn of esdm_cdev_invoke()
    cq = <<>>,                            \* esdm_cdev_conn_wait, exclusive
    cst = [t \in Clients |-> "run"],      \* TASK_RUNNING or INTERRUPTIBLE
    \* the socket of each connection
    sk = [c \in Conns |-> InitConn],      \* conn->sock != NULL
    sopen = [c \in Conns |-> InitConn],   \* the ESDM's end is open
    toSrv = [c \in Conns |-> <<>>],
    toCli = [c \in Conns |-> <<>>],
    \* the connect works
    wSt = [w \in Works |-> "free"],       \* "free", "queued", "done"
    wRef = [w \in Works |-> 0],           \* c->ref
    wSock = [w \in Works |-> FALSE],      \* c->sock
    wOpen = [w \in Works |-> FALSE],      \* ... the ESDM's end open
    wOk = [w \in Works |-> FALSE],        \* c->ret == 0
    \* the back-off: esdm_cdev_backoff_ms set, esdm_cdev_retry_at ahead
    boff = FALSE,
    boffT = FALSE,
    \* the ESDM and the environment
    up = TRUE,
    good = FALSE,
    sig = [t \in Clients |-> FALSE],
    nsig = 0,
    faults = 0,
    \* privileged commands of sockets the module closed, unread by the ESDM
    orph = [t \in Clients |-> 0],
    \* ghost: the clients whose insertion the ESDM read on the socket,
    \* kept until the socket goes: one call per client with a credit
    data = [c \in Conns |-> {}],
    \* ghost: the credit in orph was sent on a socket without its data
    bare = [t \in Clients |-> FALSE],
    \* the error of esdm_cdev_conn_get()
    gerr = [t \in Clients |-> "none"],
    \* ghosts: request bit, executions of the current privileged command,
    \* sockets that exist, violations
    bit = [t \in Clients |-> 0],
    exec = [t \in Clients |-> 0],
    live = IF InitConn THEN NC ELSE 0,
    viol = {};

define {
    \* the first queued waiter a wakeup finds sleeping
    Sleepers == {i \in 1..Len(cq) : cst[cq[i]] = "intr"}
    FreeWorks == {i \in 1..MaxWorks : wSt[WorkSeq[i]] = "free"}
    AllDone == \A t \in Clients : pc[t] = "Done"
    \* a credit of t on the socket of c, which has not read its insertion
    NoData(c, t) == t \in CredClients /\ t \notin data[c]
}

\* wake_up(&esdm_cdev_conn_wait): one exclusive waiter, autoremoved;
\* try_to_wake_up() skips one that runs
macro wakeOne() {
    if (Sleepers # {}) {
        with (i = CHOOSE i \in Sleepers : \A j \in Sleepers : i <= j) {
            cst[cq[i]] := "run";
            cq := RemoveAt(cq, i);
        };
    };
}

\* sock_release() of conn->sock, esdm_cdev_conn_drop()
macro dropSock(c) {
    if (toSrv[c] # <<>> /\ Head(toSrv[c])[3] = "priv") {
        orph[Head(toSrv[c])[1]] := orph[Head(toSrv[c])[1]] + 1;
        if (NoData(c, Head(toSrv[c])[1])) bare[Head(toSrv[c])[1]] := TRUE;
    };
    sk[c] := FALSE;
    sopen[c] := FALSE;
    toSrv[c] := <<>>;
    toCli[c] := <<>>;
    data[c] := {};
    live := live - 1;
}

\* esdm_cdev_connect_put()
macro connectPut(w) {
    with (o = wRef[w]) {
        wRef[w] := o - 1;
        if (o = 1) {
            \* made for a waiter that gave up: sock_release(), kfree()
            if (wSock[w]) live := live - 1;
            wSock[w] := FALSE;
            wSt[w] := "free";
        };
    };
}

\* esdm_cdev_conn_get(); held[self] the connection, or 0 and gerr
procedure connGet()
    variables st = 1, ix = 1, tmo = FALSE;
{
    \* atomic_inc_return(&esdm_cdev_conn_next)
g0: with (s \in Conns) st := s;
    \* esdm_cdev_conn_try(): mutex_trylock() of one connection after the
    \* other
gA: if (lk[Order(st)[ix]] = NoProc) {
        lk[Order(st)[ix]] := self;
        held[self] := Order(st)[ix];
        return;
    } else if (ix < NC) {
        ix := ix + 1;
        goto gA;
    } else {
        ix := 1;
    };
    \* prepare_to_wait_exclusive()
g1: if (~InQ(cq, self)) cq := Append(cq, self);
    cst[self] := "intr";
    \* esdm_cdev_conn_try()
gB: if (lk[Order(st)[ix]] = NoProc) {
        lk[Order(st)[ix]] := self;
        held[self] := Order(st)[ix];
        ix := 1;
        goto g4;
    } else if (ix < NC) {
        ix := ix + 1;
        goto gB;
    } else {
        ix := 1;
    };
    \* the time left, the signal
g2: if (tmo) {
        gerr[self] := "etimedout";
        goto g4;
    } else if (sig[self]) {
        gerr[self] := "erestartsys";
        goto g4;
    };
    \* schedule_timeout(): woken, signalled, or the time is up
g3: either {
        await cst[self] = "run";
    } or {
        \* process_timeout() wakes the task, the entry stays queued
        await ~good /\ faults < MaxFaults;
        faults := faults + 1;
        cst[self] := "run";
        tmo := TRUE;
    };
    goto g1;
    \* TASK_RUNNING; under the lock of the wait queue the entry is removed
    \* unless a wakeup took it, and the next waiter is woken when a wakeup
    \* was taken or the waiter leaves with a connection
g4: cst[self] := "run";
g6: with (q = IF InQ(cq, self)
                 THEN RemoveAt(cq, CHOOSE j \in 1..Len(cq) : cq[j] = self)
                 ELSE cq,
              pass = ~InQ(cq, self) \/ held[self] # 0,
              S = {k \in 1..Len(q) : cst[q[k]] = "intr"}) {
        if (pass /\ S # {}) {
            with (k = CHOOSE k \in S : \A l \in S : k <= l) {
                cst[q[k]] := "run";
                cq := RemoveAt(q, k);
            };
        } else {
            cq := q;
        };
    };
    return;
}

\* a task in esdm_cdev_invoke(), one per call
fair process (cl \in Clients)
    variables nc = 0, att = 0, myw = "none", r = "none", ret = "none",
              sent = FALSE, chg = FALSE;
{
c0: while (nc < MaxCalls) {
        call connGet();
c1:     if (held[self] = 0) {
            ret := gerr[self];
            goto cR;
        };
        \* esdm_cdev_conn_connect(): the socket, or the back-off, or a
        \* connect queued on the workqueue
c2:     if (sk[held[self]]) {
            goto c5;
        } else if (boff /\ boffT) {
            ret := "enotconn";
            goto c9;
        } else if (FreeWorks = {}) {
            \* kzalloc() failed
            ret := "enomem";
            goto c9;
        } else {
            with (w = WorkSeq[CHOOSE k \in FreeWorks :
                                  \A l \in FreeWorks : k <= l]) {
                wSt[w] := "queued";
                wRef[w] := 2;
                wSock[w] := FALSE;
                wOpen[w] := FALSE;
                wOk[w] := FALSE;
                myw := w;
            };
        };
        \* wait_for_completion_interruptible_timeout()
c3:     either {
            await wSt[myw] = "done";
            if (wOk[myw]) {
                \* conn->sock = c->sock; c->sock = NULL
                sk[held[self]] := TRUE;
                sopen[held[self]] := wOpen[myw];
                toSrv[held[self]] := <<>>;
                toCli[held[self]] := <<>>;
                data[held[self]] := {};
                wSock[myw] := FALSE;
                r := "ok";
            } else {
                r := "err";
            };
        } or {
            await ~good /\ faults < MaxFaults;
            faults := faults + 1;
            r := "etimedout";
        } or {
            await sig[self];
            r := "erestartsys";
        };
c4:     connectPut(myw);
        myw := "none";
        if (r = "erestartsys") {
            ret := r;
            goto c9;
        } else if (r # "ok") {
            \* esdm_cdev_backoff(true)
            boff := TRUE;
            boffT := TRUE;
            ret := "enotconn";
            goto c9;
        };
        \* x.changes = changes; the request goes out: a closed end is
        \* -EPIPE, nothing sent
c5:     chg := Chg(self);
        if (~sopen[held[self]]) {
            r := "epipe";
            goto c7;
        } else {
            with (b = 1 - bit[self]) {
                bit[self] := b;
                toSrv[held[self]] := Append(toSrv[held[self]],
                                            <<self, b, Req(self)>>);
            };
            sent := TRUE;
        };
        \* the answer: data, EOF, the timeout, a signal unless committed
        \* (esdm_cdev_recv_committed())
c6:     either {
            await toCli[held[self]] # <<>>;
            if (Head(toCli[held[self]]) # <<self, bit[self]>>)
                viol := viol \cup {"Mismatch"};
            toCli[held[self]] := Tail(toCli[held[self]]);
            r := "ok";
        } or {
            await toCli[held[self]] = <<>> /\ ~sopen[held[self]];
            r := "econnreset";
        } or {
            await toCli[held[self]] = <<>> /\ ~good /\ faults < MaxFaults;
            faults := faults + 1;
            r := "etimedout";
        } or {
            await toCli[held[self]] = <<>> /\ sig[self]
                  /\ Kind(self) # "priv";
            r := "erestartsys";
        };
        if (r # "ok" \/ Kind(self) # "cred") goto c7;
        \* esdm_cdev_insert_op(), the insertion answered: the credit on
        \* the same socket, x->sent = false and x->changes = true. A send
        \* that timed out or that a signal ended before a byte went out
        \* ends the call as these outcomes of c6 do and is left out.
cA:     chg := TRUE;
        if (~sopen[held[self]]) {
            sent := FALSE;
            r := "epipe";
            goto c7;
        } else {
            with (b = 1 - bit[self]) {
                bit[self] := b;
                toSrv[held[self]] := Append(toSrv[held[self]],
                                            <<self, b, "priv">>);
            };
            sent := TRUE;
        };
        \* its answer, committed
cB:     either {
            await toCli[held[self]] # <<>>;
            if (Head(toCli[held[self]]) # <<self, bit[self]>>)
                viol := viol \cup {"Mismatch"};
            toCli[held[self]] := Tail(toCli[held[self]]);
            r := "ok";
        } or {
            await toCli[held[self]] = <<>> /\ ~sopen[held[self]];
            r := "econnreset";
        } or {
            await toCli[held[self]] = <<>> /\ ~good /\ faults < MaxFaults;
            faults := faults + 1;
            r := "etimedout";
        };
        \* esdm_cdev_invoke(): done, or the stream is lost
c7:     if (r = "ok") {
            boff := FALSE;
            ret := "ok";
            goto c9;
        } else if (chg /\ sent) {
            \* gone out: never again
            dropSock(held[self]);
            boff := TRUE;
            boffT := TRUE;
            ret := r;
            goto c9;
        } else {
            with (intr = r = "erestartsys" \/ sig[self],
                  again = att = 0 /\ ~intr /\ r \in {"econnreset", "epipe"}) {
                dropSock(held[self]);
                if (~intr /\ ~again) {
                    boff := TRUE;
                    boffT := TRUE;
                };
                if (intr) {
                    ret := "erestartsys";
                    goto c9;
                } else if (~again) {
                    ret := r;
                    goto c9;
                } else {
                    att := 1;
                    sent := FALSE;
                    goto c2;
                };
            };
        };
        \* esdm_cdev_conn_put(): unlock, then wake one
c9:     lk[held[self]] := NoProc;
        held[self] := 0;
c10:    wakeOne();
        \* the call returns: repeated by the task unless it succeeded or a
        \* signal ended it; a privileged command or a credit a signal ended
        \* may be restarted by the kernel instead, the same command once more
cR:     either {
            if (ret \in {"ok", "erestartsys"}) nc := nc + 1;
            exec[self] := 0;
            orph[self] := 0;
            bare[self] := FALSE;
        } or {
            await ret = "erestartsys" /\ Kind(self) # "read";
        };
        sig[self] := FALSE;
        gerr[self] := "none";
        att := 0;
        r := "none";
        ret := "none";
        sent := FALSE;
        chg := FALSE;
    };
}

\* esdm_cdev_connect_work() on the workqueue
fair process (wk \in Works)
{
k0: while (TRUE) {
        \* esdm_cdev_connect_init(), complete()
        await wSt[self] = "queued";
        if (up) {
            wSock[self] := TRUE;
            wOpen[self] := TRUE;
            wOk[self] := TRUE;
            live := live + 1;
        };
        wSt[self] := "done";
k1:     connectPut(self);
    };
}

\* the ESDM's EGD interface
fair process (sv \in {"esdm"})
{
s0: while (TRUE) {
        either {
            \* reads a request, carries it out, answers
            with (c \in {x \in Conns : up /\ sopen[x] /\ toSrv[x] # <<>>},
                  q = Head(toSrv[c])) {
                toCli[c] := Append(toCli[c], <<q[1], q[2]>>);
                toSrv[c] := Tail(toSrv[c]);
                if (q[3] = "ins") {
                    data[c] := data[c] \cup {q[1]};
                } else if (q[3] = "priv") {
                    exec[q[1]] := exec[q[1]] + 1;
                    if (NoData(c, q[1]))
                        viol := viol \cup {"CreditNoData"};
                };
            };
        } or {
            \* reads a privileged command of a connection the module
            \* closed and carries it out, the answer goes nowhere
            with (t \in {x \in Clients : up /\ orph[x] > 0}) {
                orph[t] := orph[t] - 1;
                exec[t] := exec[t] + 1;
                if (bare[t]) viol := viol \cup {"CreditNoData"};
            };
        } or {
            \* stops: every connection closed, connects refused, and what
            \* it read is gone with the process
            await ~good /\ up /\ faults < MaxFaults;
            faults := faults + 1;
            up := FALSE;
            sopen := [c \in Conns |-> FALSE];
            toSrv := [c \in Conns |-> <<>>];
            wOpen := [w \in Works |-> FALSE];
            orph := [t \in Clients |-> 0];
            data := [c \in Conns |-> {}];
            bare := [t \in Clients |-> FALSE];
        } or {
            await ~good /\ ~up;
            up := TRUE;
        } or {
            \* closes a connection, after carrying out what it read or not
            await ~good /\ faults < MaxFaults;
            faults := faults + 1;
            with (c \in {x \in Conns : sopen[x]},
                  ex \in IF toSrv[c] # <<>> /\ Head(toSrv[c])[3] = "priv"
                         THEN BOOLEAN ELSE {FALSE}) {
                if (ex) {
                    exec[Head(toSrv[c])[1]] := exec[Head(toSrv[c])[1]] + 1;
                    if (NoData(c, Head(toSrv[c])[1]))
                        viol := viol \cup {"CreditNoData"};
                };
                sopen[c] := FALSE;
                toSrv[c] := <<>>;
                data[c] := {};
            };
        };
    };
}

\* time and signals
fair process (en \in {"env"})
{
e0: while (TRUE) {
        either {
            \* esdm_cdev_retry_at passes
            await boffT;
            boffT := FALSE;
        } or {
            \* a signal, waking an interruptible sleeper
            await ~good /\ nsig < MaxSig;
            with (t \in {x \in Clients : pc[x] # "c0" /\ pc[x] # "Done"
                                         /\ ~sig[x]}) {
                sig[t] := TRUE;
                if (cst[t] = "intr") cst[t] := "run";
            };
            nsig := nsig + 1;
        } or {
            await Liveness /\ ~good;
            good := TRUE;
            up := TRUE;
        } or {
            \* every call is made: the model ends here
            await AllDone;
        };
    };
}

} *)
\* BEGIN TRANSLATION
\* END TRANSLATION
-----------------------------------------------------------------------------
(* Safety *)

TypeOK ==
    /\ lk \in [Conns -> Clients \cup {NoProc}]
    /\ held \in [Clients -> 0..NC]
    /\ cst \in [Clients -> {"run", "intr"}]
    /\ wRef \in [Works -> 0..2]
    /\ live \in 0..(NC + MaxWorks)
    /\ data \in [Conns -> SUBSET CredClients]
    /\ Len(cq) <= Cardinality(Clients)

\* Every answer a request reads is the answer to that request: a reader
\* never gets the data of another one, whatever was interrupted, timed out
\* or restarted before.
ResponseMatch == "Mismatch" \notin viol

\* A privileged command is carried out at most once, as is the credit of
\* an insertion: one that went out is never sent again, by
\* esdm_cdev_invoke() or by a restart of the system call. exec counts what
\* the ESDM carries out, also of connections the module has closed.
SentOnce == \A t \in Clients : exec[t] <= 1

\* The credit of an insertion is carried out only where its data is: by the
\* end of a socket on which the ESDM read that insertion before. An ESDM
\* restarted between the two gets both or no credit, never the credit for
\* data only the process before it has.
CreditWithData == "CreditNoData" \notin viol

\* A connection serves one request at a time: no two tasks have the same
\* one, and what is on its way on it, in either direction, is the one
\* request of the task that has it, or the answer to it.
OnConn(c) == {toSrv[c][k] : k \in 1..Len(toSrv[c])}
             \cup {toCli[c][k] : k \in 1..Len(toCli[c])}
ExclusiveUse ==
    /\ \A t, u \in Clients : t # u /\ held[t] # 0 => held[t] # held[u]
    /\ \A c \in Conns :
           /\ Len(toSrv[c]) + Len(toCli[c]) <= 1
           /\ \A m \in OnConn(c) : held[m[1]] = c

\* No socket is left behind and none is released twice: the sockets that
\* exist are those of the connections and those of the connects nobody
\* took yet. A connect is freed with its last reference, of its waiter and
\* of its work, and not before.
NoSockLeak ==
    /\ live = Count({c \in Conns : sk[c]}) + Count({w \in Works : wSock[w]})
    /\ \A w \in Works :
           /\ wRef[w] = Count({t \in Clients : myw[t] = w})
                        + (IF wSt[w] = "queued" \/ pc[w] = "k1"
                           THEN 1 ELSE 0)
           /\ wSt[w] = "free" <=> wRef[w] = 0
           /\ wSock[w] => wSt[w] # "free"

\* The entries of the wait queue are those of tasks in
\* esdm_cdev_conn_get(), one each: an entry lives on the stack of that
\* function.
NoStaleEntry ==
    \A k \in 1..Len(cq) :
        /\ pc[cq[k]] \in {"g1", "gB", "g2", "g3", "g4", "g6"}
        /\ \A l \in 1..Len(cq) : cq[l] = cq[k] => l = k

\* Once the ESDM is good, no task sleeps for a connection while nothing but
\* time can happen.
NoStrandedWaiter ==
    good /\ (\E t \in Clients : pc[t] = "g3" /\ cst[t] = "intr")
        => \/ \E t \in Clients : ENABLED (cl(t) \/ connGet(t))
           \/ \E w \in Works : ENABLED wk(w)
           \/ ENABLED sv("esdm")

\* A task sleeps for a connection, and neither is a wakeup on its way nor
\* a task about to look for a connection or to pass a wakeup on.
Asleep == \E t \in Clients : pc[t] = "g3" /\ cst[t] = "intr"
Unattended ==
    /\ Asleep
    /\ \A q \in Clients :
           /\ pc[q] \notin {"c10", "g0", "gA", "g1", "gB", "g2", "g4", "g6"}
           /\ ~(pc[q] = "g3" /\ cst[q] = "run")

\* No task is left asleep by a pool that is idle: while tasks sleep
\* unattended, a connection is in use, and its release wakes one of them.
NoSleeperByIdlePool == ~(Unattended /\ \A c \in Conns : lk[c] = NoProc)

\* No free connection is left with sleepers, the aim esdm_cdev_conn_get()
\* states for its wakeups. With one connection it is NoSleeperByIdlePool.
\* With several, the scan of esdm_cdev_conn_try() is not atomic: a waiter
\* has looked at a connection that is freed behind its scan; the wakeup
\* for that one goes to another waiter, which takes the connection the
\* first one was about to look at, and wakes the first one as it leaves
\* with its connection.
NoSleeperByFreeConn == ~(Unattended /\ \E c \in Conns : lk[c] = NoProc)

-----------------------------------------------------------------------------
(* Liveness, once the environment stays good *)

\* Every call returns.
CallsReturn ==
    <>[]good => \A t \in Clients :
                    [](pc[t] \notin {"c0", "Done"}
                       => <>(pc[t] \in {"c0", "Done"}))

\* Every client gets its answers in the end, but for calls a signal ended:
\* connections closed by a restart of the ESDM are made anew, and the
\* back-off ends.
CallsSucceed == <>[]good => <>AllDone
=============================================================================
