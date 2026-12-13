---------------------------- MODULE EsdmShmStatus ----------------------------
(***************************************************************************)
(* The status the esdm-server publishes in shared memory for other         *)
(* processes: esdm/esdm_shm_status.c on the server side, its readers in    *)
(* frontends/cuse/cuse_device.c (the poll checker of a CUSE daemon) and    *)
(* frontends/aux-client/esdm_aux_need_entropy.c. One System V segment      *)
(* under a well-known ftok() key holds version, operational, need_entropy  *)
(* and suspend_gen; POSIX named semaphores, one per CUSE daemon and the    *)
(* level-triggered need_entropy one, tell the readers to look again.       *)
(* One step is one atomic variable access or one system call; the labels   *)
(* name the C functions they come from.                                    *)
(*                                                                         *)
(* Abstractions:                                                           *)
(* - Cuse names the CUSE daemons by their semaphores: "R" is               *)
(*   esdm-cuse-random, "U" esdm-cuse-urandom. They share the segment.      *)
(*   Segments and semaphores have identities: IPC_RMID takes a segment off *)
(*   the key, it lives on while attached; sem_unlink() takes a semaphore   *)
(*   off its name, holders keep it. Every process has the same uid, the    *)
(*   ownership checks are left out, and so are the info/infolen/           *)
(*   unpriv_threads fields.                                                *)
(* - The server's threads: the one holding the initial DRNG's lock         *)
(*   (esdm_init_ops(), esdm_unset_fully_seeded()) flips the operational    *)
(*   state and publishes it; threads changing the auxiliary pool flip      *)
(*   esdm_need_entropy() and call esdm_shm_status_set_need_entropy(); the  *)
(*   thread serving RpcSetWriteWakeupThresh moves the threshold, the other *)
(*   side of esdm_need_entropy() (esdm_set_write_wakeup_bits()). The       *)
(*   suspend notification comes two ways. The SIGUSR1 handler is one       *)
(*   atomic step: that is exact for the thread it interrupts and leaves    *)
(*   out the steps of the other threads during the handler. The thread of  *)
(*   esdm_es_events.c (suspend and shutdown events of the kernel module)   *)
(*   calls esdm_shm_status_suspend() with its store and each of its posts  *)
(*   as separate steps; as nothing in it blocks, it also covers a handler  *)
(*   the other threads run alongside. All threads are quiescent while      *)
(*   esdm_shm_status_init() runs (the server starts no thread before) and  *)
(*   are joined before the exit.                                           *)
(* - A server restart is a new process: the ESDM is not operational,       *)
(*   SIGUSR1 has its default action until main() ignores it, and           *)
(*   esdm-server-signal-helper signals the process the PID file names. A   *)
(*   signal under the default action ends the server: sigEnded records     *)
(*   it, and the run of that server is not followed further. The           *)
(*   segment and semaphores stay (--keep_ipc) or                           *)
(*   esdm_shm_status_cleanup_ipc removes them. A failed shmat() makes the  *)
(*   server exit and start again.                                          *)
(* - The CUSE daemon's poll checker reads the status in each pass as       *)
(*   esdm_cuse_get_pollmask() does, as if a poller were always registered, *)
(*   one field per step (EsdmCuse.tla models the list). The poller of a    *)
(*   pass waits since the end of the pass that woke the one before: pend   *)
(*   holds a suspend notification it is owed. While no server publishes    *)
(*   the version, the checker makes another pass every second.             *)
(* - An aux client makes AuxCalls calls of                                 *)
(*   esdm_aux_timedwait_for_need_entropy(); with AuxTimeout its timeout    *)
(*   may expire at any time. It has no start: it uses segment 1 and the    *)
(*   level semaphore from the beginning, so a configuration with Life      *)
(*   needs Leftover and KeepIpc for it.                                    *)
(* - esdm_need_entropy() changes only where a pool thread or the threshold *)
(*   thread changes it, each publishing it then. In the code outdated      *)
(*   entropy of the auxiliary pool is retired by any reader of its level   *)
(*   (esdm_aux_avail_entropy()), which changes the need without a          *)
(*   publication until the next round of the ES monitor.                   *)
(* - Without Overlap, the server's shmget() to shmat() and the start of a  *)
(*   CUSE daemon exclude each other (startLock). The systemd units order   *)
(*   the starts with After= only, which does not exclude the overlap.      *)
(* - Every environment process is bounded. The only state without a        *)
(*   successor that is no deadlock is Quiescent: the server is up, every   *)
(*   budget is used, every checker waits having seen the status, every aux *)
(*   client is done or waits without a need. The process fin stutters      *)
(*   there, so that TLC's deadlock check reports every other such state.   *)
(* - Not modelled: the uid eviction, the EINVAL resize path, shutdown of   *)
(*   the readers, esdm_reinit() but for InitConcurrent.                    *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    Life,           \* server lifecycle: it starts, exits and restarts
    Leftover,       \* segment and semaphores of an earlier server that was
                    \* operational, needed entropy and died
    Restarts,       \* server restarts
    KeepIpc,        \* --keep_ipc (the stock unit): no IPC cleanup at the exit
    Overlap,        \* a CUSE daemon's start overlaps the server's
    Cuse,           \* the CUSE daemons: {"R"} or {"R", "U"}
    NeedW,          \* threads changing the auxiliary pool
    NeedChanges,    \* changes per such thread
    OpChanges,      \* operational state changes
    ThreshChanges,  \* changes of the write wakeup threshold that flip the need
    Suspends,       \* SIGUSR1 suspend signals
    ThreadSuspends, \* suspend notifications from the thread of esdm_es_events
    EarlySignal,    \* a signal may come before the handler is installed
    Aux,            \* aux clients waiting for need entropy
    AuxCalls,       \* calls per aux client
    AuxTimeout,     \* the calls of the aux clients may time out
    InitConcurrent, \* the DRNG thread runs during esdm_shm_status_init(), as
                    \* in esdm_reinit() (library API, not called by the server)
    MaxSeg,         \* segment identities
    MaxSem          \* semaphore identities

ASSUME "R" \in Cuse /\ Cuse \subseteq {"R", "U"}

Ready == 2                      \* ESDM_SHM_STATUS_VERSION
NoProc == "none"
Names == Cuse \cup (IF Aux = {} THEN {} ELSE {"L"})
SemId(n) == CASE n = "R" -> 1 [] n = "U" -> 2 [] n = "L" -> Cardinality(Cuse) + 1
LSem == SemId("L")
Segs == 1..MaxSeg
Sems == 1..MaxSem
DrngProcs == IF OpChanges > 0 THEN {"drng"} ELSE {}
ThreshProcs == IF ThreshChanges > 0 THEN {"thr"} ELSE {}
SigProcs == IF Suspends > 0 THEN {"sig"} ELSE {}
EvProcs == IF ThreadSuspends > 0 THEN {"ev"} ELSE {}
AuxProcs == Aux
Procs == {"srv"} \cup Cuse \cup DrngProcs \cup NeedW \cup ThreshProcs
         \cup SigProcs \cup EvProcs \cup AuxProcs
InitSegs == IF Life /\ ~Leftover THEN {} ELSE {1}

(* --algorithm EsdmShmStatus {
variables
    \* System V segments: the one the ftok() key names (0: none), the live
    \* ones, those taken off the key, attachments and contents; ssusp is
    \* suspend_gen, which only the server writes
    keyAt = IF InitSegs = {} THEN 0 ELSE 1,
    alive = [s \in Segs |-> s \in InitSegs],
    removed = [s \in Segs |-> FALSE],
    att = [s \in Segs |-> IF s = 1 /\ ~Life THEN {"srv"} \cup Cuse \cup AuxProcs
                          ELSE {}],
    ver = [s \in Segs |-> IF s \in InitSegs THEN Ready ELSE 0],
    sop = [s \in Segs |-> s = 1 /\ Life /\ Leftover],
    sneed = [s \in Segs |-> s = 1 /\ Life /\ Leftover],
    ssusp = [s \in Segs |-> 0],
    nextSeg = IF InitSegs = {} THEN 1 ELSE 2,
    \* POSIX semaphores: the one each name names (0: none) and the values
    semAt = [n \in Names |-> IF InitSegs = {} THEN 0 ELSE SemId(n)],
    sval = [o \in Sems |-> 0],
    nextSem = IF InitSegs = {} THEN 1 ELSE Cardinality(Names) + 1,
    \* the server: esdm_shm_status, esdm_semid_*, the ESDM state, the
    \* disposition of SIGUSR1 and whether the PID file names the process
    srvState = IF Life THEN "down" ELSE "up",
    srvSeg = IF Life THEN 0 ELSE 1,
    srvSem = [n \in Names |-> IF Life THEN 0 ELSE SemId(n)],
    esdmOp = FALSE,         \* esdm_state.esdm_operational
    needT = FALSE,          \* esdm_need_entropy()
    sigDisp = IF Life THEN "default" ELSE "handler",
    pidfile = ~Life,
    dlock = NoProc,         \* the initial DRNG's lock
    nlock = NoProc,         \* serializes the need_entropy publication
    req = [n \in Names |-> 0], \* requests of the combined posts
    startLock = NoProc,     \* systemd orders the starts (~Overlap)
    \* the CUSE daemons (esdm_cuse_shm_status, esdm_cuse_semid,
    \* esdm_cuse_suspend_seen) and the aux clients, attached from the start
    \* without Life
    cuseState = [d \in Cuse |-> IF Life THEN "off" ELSE "run"],
    cuseSeg = [d \in Cuse |-> IF Life THEN 0 ELSE 1],
    cuseSem = [d \in Cuse |-> IF Life THEN 0 ELSE SemId(d)],
    seenGen = [d \in Cuse |-> 0],
    \* the budgets of the environment
    restarts = 0,
    opc = 0,
    nc = [w \in NeedW |-> 0],
    tc = 0,
    sc = 0,
    ec = 0,
    calls = [a \in AuxProcs |-> 0],
    \* ghosts: what a checker last read (version ready, operational,
    \* need_entropy), the suspend notification its poller is owed, the posts
    \* a writer owes after its store, whether the need was published during
    \* an aux client's call, the semaphore names, who removed what and
    \* whether a SIGUSR1 ended the server by its default action
    seen = [d \in Cuse |-> <<FALSE, FALSE, FALSE>>],
    pend = [d \in Cuse |-> FALSE],
    owe = [p \in Procs |-> {}],
    needSeen = [a \in AuxProcs |-> FALSE],
    nameOf = [o \in Sems |-> IF InitSegs # {} /\ (\E n \in Names : SemId(n) = o)
                             THEN CHOOSE n \in Names : SemId(n) = o
                             ELSE "none"],
    rmBy = [s \in Segs |-> "none"],
    semRm = "none",
    sigEnded = FALSE;

define {
    Content(s) == <<sop[s], sneed[s]>>
    \* what the poll mask of a CUSE daemon follows: without the ready
    \* version the kernel's device, whatever the other fields say
    View(s) == IF ver[s] = Ready THEN <<TRUE, sop[s], sneed[s]>>
               ELSE <<FALSE, FALSE, FALSE>>
    OnOff(b) == IF b THEN "on" ELSE "off"
    \* the segment after IPC_RMID: gone if nobody is attached
    AliveAfterRm(s) == alive[s] /\ att[s] # {}
    \* esdm_cuse_suspend_pending()
    SuspVisible(d) == ssusp[cuseSeg[d]] # seenGen[d]
    \* a daemon whose checker waits having seen everything
    CuseIdle(d) ==
        /\ cuseState[d] = "run"
        /\ pc[d] = "ck4"
        /\ sval[cuseSem[d]] = 0
        /\ cuseSeg[d] = srvSeg
        /\ seen[d] = View(cuseSeg[d])
        /\ ~pend[d]
    \* the final state: nothing is left to do and nothing is owed
    Quiescent ==
        /\ pc["srv"] = "svUp" /\ restarts = Restarts
        /\ \A d \in DrngProcs : pc[d] = "dr1"
        /\ opc = OpChanges
        /\ \A w \in NeedW : pc[w] = "wn1" /\ nc[w] = NeedChanges
        /\ \A t \in ThreshProcs : pc[t] = "tw1"
        /\ tc = ThreshChanges
        /\ sc = Suspends
        /\ \A e \in EvProcs : pc[e] = "ev1"
        /\ ec = ThreadSuspends
        /\ \A d \in Cuse : CuseIdle(d)
        /\ \A a \in AuxProcs : \/ pc[a] = "Done"
                               \/ pc[a] = "ax2" /\ ~sneed[1]
}

\* IPC_RMID of segment s
macro rmid(s, who) {
    alive[s] := AliveAfterRm(s);
    removed[s] := TRUE;
    rmBy[s] := who;
    if (keyAt = s) keyAt := 0;
}

\* shmget(IPC_CREAT): a new zeroed segment unless the key names one
macro shmgetCreate(var) {
    if (keyAt = 0) {
        assert nextSeg <= MaxSeg;
        var := nextSeg;
        keyAt := nextSeg;
        alive[nextSeg] := TRUE;
        nextSeg := nextSeg + 1;
    } else {
        var := keyAt;
    };
}

\* sem_open(O_CREAT): a new semaphore of value 0 unless the name names one
macro semOpen(n, var) {
    if (semAt[n] = 0) {
        assert nextSem <= MaxSem;
        var := nextSem;
        semAt[n] := nextSem;
        nameOf[nextSem] := n;
        nextSem := nextSem + 1;
    } else {
        var := semAt[n];
    };
}

\* _esdm_shm_status_up(): sem_getvalue(), then sem_post() if it is 0; a
\* caller finding another one posting leaves it to that one, which looks
\* again until no request came in meanwhile
procedure up(un)
    variables uo = 0, rq = 0;
{
up0: if (srvSem[un] = 0) {
         owe[self] := owe[self] \ {un};
         return;
     } else if (req[un] > 0) {
         \* atomic_fetch_add() finds an owner
         req[un] := req[un] + 1;
         owe[self] := owe[self] \ {un};
         return;
     } else {
         req[un] := 1;
         uo := srvSem[un];
     };
     \* atomic_load(), sem_getvalue()
up1: rq := req[un];
     if (sval[uo] > 0) goto up3;
up2: sval[uo] := sval[uo] + 1;
     \* atomic_compare_exchange_strong()
up3: if (req[un] # rq) {
         goto up1;
     } else {
         req[un] := 0;
         owe[self] := owe[self] \ {un};
         return;
     };
}

\* esdm_shm_status_up(): the semaphores of the CUSE daemons
procedure upCuse()
{
uc1: if ("U" \in Cuse) {
         call up("R");
     } else {
         call up("R");
         return;
     };
uc2: call up("U");
     return;
}

\* esdm_shm_wake_all()
procedure wakeAll()
{
wa1: call upCuse();
wa2: if (Aux # {}) {
         call up("L");
         return;
     } else {
         return;
     };
}

\* esdm_shm_status_set_operational(): the pointer and the flag, the store;
\* en is "on" or "off"
procedure setOp(en)
    variables oseg = 0;
{
op1: if (srvSeg = 0 \/ sop[srvSeg] = (en = "on")) {
         return;
     } else {
         oseg := srvSeg;
     };
op2: sop[oseg] := en = "on";
     owe[self] := owe[self] \cup Cuse;
     call upCuse();
     return;
}

\* esdm_shm_status_set_need_entropy()
procedure setNeed()
    variables nseg = 0, curr = FALSE, nw = FALSE;
{
ne0: await nlock = NoProc;
     nlock := self;
ne1: if (srvSeg = 0) {
         goto ne5;
     } else {
         nseg := srvSeg;
         curr := sneed[srvSeg];
     };
     \* esdm_need_entropy()
ne2: nw := needT;
     if (needT /\ Aux # {}) owe[self] := owe[self] \cup {"L"};
ne3: if (curr # nw) {
         sneed[nseg] := nw;
         needSeen := [a \in AuxProcs |-> needSeen[a] \/ nw];
         owe[self] := owe[self] \cup Cuse;
         call upCuse();
     };
     \* the level-triggered semaphore
ne4: if (nw /\ Aux # {}) call up("L");
ne5: nlock := NoProc;
     return;
}

\* esdm_shm_status_set_suspend(): the pointer, the store, the posts
procedure setSuspend()
    variables sseg = 0;
{
ss1: if (srvSeg = 0) {
         return;
     } else {
         sseg := srvSeg;
     };
ss2: ssusp[sseg] := ssusp[sseg] + 1;
     pend := [d \in Cuse |->
                 pend[d] \/ (cuseState[d] = "run" /\ cuseSeg[d] = sseg)];
     owe[self] := owe[self] \cup Names;
     call wakeAll();
     return;
}

\* esdm_shm_status_create_sem()
procedure createSem(cn)
{
cm1: if (semAt[cn] = 0) {
         \* sem_open(O_CREAT | O_EXCL): nobody waits on a new semaphore
         semOpen(cn, srvSem[cn]);
         owe[self] := owe[self] \ {cn};
         return;
     };
     \* EEXIST: sem_open(O_CREAT), then re-synchronize
cm2: semOpen(cn, srvSem[cn]);
cm3: call up(cn);
     return;
}

fair process (srv = "srv")
    variables sid = 0;
{
sv0: if (~Life) goto svUp;
     \* main(): install_term() ignores SIGUSR1, then create_pid_file()
st1: sigDisp := "ignore";
st2: pidfile := TRUE;
     \* esdm_shm_status_get_shm(): the segment of the key or a new one. The
     \* code creates exclusively first and looks the key up on EEXIST
cs1: if (~Overlap) {
         await startLock = NoProc;
         startLock := "srv";
     };
     srvState := "init";
     sid := keyAt;
cs2: if (sid = 0) shmgetCreate(sid);
     \* shmat(), then version 0
cs3: if (~alive[sid]) {
         \* esdm_init() fails, systemd starts the server again
         sid := 0;
         if (~Overlap) startLock := NoProc;
         srvState := "down";
         sigDisp := "default";
         pidfile := FALSE;
         goto st1;
     } else {
         att[sid] := att[sid] \cup {"srv"};
         srvSeg := sid;
         \* a version withdrawn from under a waiting checker: the
         \* re-synchronizing posts of the semaphores announce it
         if (ver[sid] = Ready) owe["srv"] := owe["srv"] \cup Cuse;
         ver[sid] := 0;
         sid := 0;
         if (~Overlap) startLock := NoProc;
     };
     \* esdm_shm_status_init()
cs4: call createSem("R");
cs5: if ("U" \in Cuse) call createSem("U");
cs6: if (Aux # {}) call createSem("L");
     \* esdm_shm_status_set_operational(esdm_state_operational()) under
     \* the initial DRNG's lock
in2: await dlock = NoProc;
     dlock := "srv";
in3: call setOp(OnOff(esdmOp));
in4: dlock := NoProc;
     call setNeed();
     \* esdm_shm_status_install_signal_suspend()
in5: sigDisp := "handler";
     \* the version last, then esdm_shm_status_up()
in7: ver[srvSeg] := Ready;
     owe["srv"] := owe["srv"] \cup Cuse;
     call upCuse();
in8: srvState := "up";
svUp: await restarts < Restarts;
     srvState := "exit";
     \* esdm_fini() joins the threads first
sx1: await /\ \A d \in DrngProcs : pc[d] = "dr1"
           /\ \A w \in NeedW : pc[w] = "wn1"
           /\ \A t \in ThreshProcs : pc[t] = "tw1"
           /\ \A e \in EvProcs : pc[e] = "ev1";
     \* esdm_shm_status_exit_common(): the version withdrawn, then
     \* esdm_shm_status_set_suspend()
sx2: if (ver[srvSeg] = Ready) owe["srv"] := owe["srv"] \cup Cuse;
     ver[srvSeg] := 0;
sx3: call setSuspend();
     \* esdm_shm_status_delete_shm(), esdm_shm_status_delete_sem()
sx4: with (a = att[srvSeg] \ {"srv"}) {
         att[srvSeg] := a;
         alive[srvSeg] := alive[srvSeg] /\ ~(removed[srvSeg] /\ a = {});
     };
     srvSeg := 0;
     srvSem := [n \in Names |-> 0];
     if (KeepIpc) goto sx9;
     \* esdm_shm_status_cleanup_ipc(), by the server or its supervisor:
     \* IPC_STAT, IPC_RMID if nobody is attached, sem_unlink()
cl1: sid := keyAt;
     if (sid # 0 /\ att[sid] # {}) goto sx9;
cl2: if (sid # 0) rmid(sid, "cleanup");
cl3: if (\E n \in Names : semAt[n] # 0) semRm := "cleanup";
     semAt := [n \in Names |-> 0];
     \* the process ends, systemd starts it again
sx9: restarts := restarts + 1;
     srvState := "down";
     req := [n \in Names |-> 0];
     esdmOp := FALSE;
     sigDisp := "default";
     pidfile := FALSE;
     owe["srv"] := {};
     sid := 0;
     goto st1;
}

\* the thread holding the initial DRNG's lock: esdm_init_ops() and
\* esdm_unset_fully_seeded() change the state, then publish it
fair process (dr \in DrngProcs)
{
dr1: while (TRUE) {
         await opc < OpChanges /\ dlock = NoProc
               /\ (srvState = "up"
                   \/ (InitConcurrent /\ srvState = "init" /\ srvSeg # 0));
         dlock := self;
         esdmOp := ~esdmOp;
         opc := opc + 1;
dr2:     call setOp(OnOff(esdmOp));
dr3:     dlock := NoProc;
     }
}

\* threads changing the auxiliary pool under its lock, then calling
\* esdm_shm_status_set_need_entropy() without it
fair process (pw \in NeedW)
{
wn1: while (TRUE) {
         await nc[self] < NeedChanges /\ srvState = "up";
         nc[self] := nc[self] + 1;
         needT := ~needT;
wn2:     call setNeed();
     }
}

\* esdm_set_write_wakeup_bits(): the threshold moves across the level of the
\* pool, then esdm_shm_status_set_need_entropy()
fair process (tw \in ThreshProcs)
{
tw1: while (TRUE) {
         await tc < ThreshChanges /\ srvState = "up";
         tc := tc + 1;
         needT := ~needT;
tw2:     call setNeed();
     }
}

\* esdm_shm_status_signal_suspend(), sent by esdm-server-signal-helper to
\* the process the PID file names
fair process (sg \in SigProcs)
{
sg1: while (sc < Suspends) {
         await pidfile /\ (sigDisp = "handler" \/ EarlySignal);
         sc := sc + 1;
         \* the default action ends the process the PID file names; the
         \* run of that server is not followed further (SignalSurvived)
         if (sigDisp = "default") sigEnded := TRUE;
         if (sigDisp = "handler" /\ srvSeg # 0) {
             \* an owner in its loop posts for the handler
             ssusp[srvSeg] := ssusp[srvSeg] + 1;
             pend := [d \in Cuse |->
                         pend[d] \/ (cuseState[d] = "run"
                                     /\ cuseSeg[d] = srvSeg)];
             sval := [o \in Sems |->
                         IF /\ \E n \in Names : /\ srvSem[n] = o
                                                /\ req[n] = 0
                            /\ sval[o] = 0
                         THEN 1 ELSE sval[o]];
             req := [n \in Names |-> IF req[n] > 0 THEN req[n] + 1
                                     ELSE req[n]];
         };
     }
}

\* esdm_es_events_handle(): esdm_shm_status_suspend() from a thread
fair process (ev \in EvProcs)
{
ev1: while (TRUE) {
         await ec < ThreadSuspends /\ srvState = "up";
         ec := ec + 1;
         call setSuspend();
     }
}

\* a CUSE daemon
fair process (ck \in Cuse)
    variables cseg = 0, cr = FALSE, cg = 0, wk = FALSE;
{
ck0: if (~Life) goto ck1;
     \* esdm_cuse_init_done(): esdm_cuse_shm_status_create_sem()
cu1: if (~Overlap) {
         await startLock = NoProc;
         startLock := self;
     };
     if (semAt[self] = 0) {
         semOpen(self, cuseSem[self]);
         goto cu3;
     };
cu2: semOpen(self, cuseSem[self]);
     \* esdm_cuse_shm_status_create_shm(): shmget(); the daemon never
     \* removes a segment
cu3: cseg := keyAt;
     cr := keyAt = 0;
cu6: if (cseg = 0 /\ cr) shmgetCreate(cseg);
     \* shmat()
cu7: if (cseg = 0 \/ ~alive[cseg]) {
         \* the daemon exits, systemd starts it again
         cuseSem[self] := 0;
         cseg := 0;
         cr := FALSE;
         if (~Overlap) startLock := NoProc;
         goto cu1;
     } else {
         att[cseg] := att[cseg] \cup {self};
         cuseSeg[self] := cseg;
         cseg := 0;
         cr := FALSE;
         if (~Overlap) startLock := NoProc;
     };
     \* the suspend generation so far concerns no poller; the checker starts
cu8: seenGen[self] := ssusp[cuseSeg[self]];
     cuseState[self] := "run";
     \* esdm_cuse_poll_checker(): a pass under esdm_cuse_ph_lock, the
     \* suspend generation first
ck1: while (TRUE) {
         cg := ssusp[cuseSeg[self]];
         \* esdm_cuse_get_pollmask(): version, operational, need_entropy,
         \* the suspend generation against the one seen
ck1a:    if (ver[cuseSeg[self]] = Ready) {
             seen[self] := <<TRUE, seen[self][2], seen[self][3]>>;
         } else {
             seen[self] := <<FALSE, FALSE, FALSE>>;
             goto ck1d;
         };
ck1b:    seen[self] := <<TRUE, sop[cuseSeg[self]], seen[self][3]>>;
ck1c:    seen[self] := <<TRUE, seen[self][2], sneed[cuseSeg[self]]>>;
ck1d:    wk := SuspVisible(self);
         \* the end of the pass: the generation loaded first is the one seen;
         \* a poller woken by a suspend is followed by one that waits from
         \* here on. The store is the daemon's own: one step with the load of
         \* the version in esdm_cuse_shm_status_down(), which is followed by
         \* sem_wait(), or by another pass every second while no server
         \* publishes
ck2:     if (wk) pend[self] := FALSE;
         wk := FALSE;
         seenGen[self] := cg;
         cg := 0;
         if (ver[cuseSeg[self]] # Ready) {
             goto ck1;
         };
ck4:     await sval[cuseSem[self]] > 0;
         sval[cuseSem[self]] := sval[cuseSem[self]] - 1;
     }
}

\* esdm_aux_timedwait_for_need_entropy(), AuxCalls times
fair process (ax \in AuxProcs)
    variables av = 0;
{
ax0: while (calls[self] < AuxCalls) {
         needSeen[self] := sneed[1];
         \* the version, then the flag
ax1:     await ver[1] = Ready;
         if (sneed[1]) goto axR;
ax2:     either {
             \* sem_clockwait() returns 0
             await sval[LSem] > 0;
             sval[LSem] := sval[LSem] - 1;
             owe[self] := owe[self] \cup {"L"};
         } or {
             \* the timeout: returns -1
             await AuxTimeout;
             calls[self] := calls[self] + 1;
             goto ax0;
         };
         \* returns 0 only with the flag set, passing the wakeup on
         \* (sem_getvalue(), sem_post()); waits on without
ax3:     if (~sneed[1]) {
             owe[self] := owe[self] \ {"L"};
             goto ax1;
         };
ax4:     av := sval[LSem];
ax5:     if (av = 0) sval[LSem] := sval[LSem] + 1;
         owe[self] := owe[self] \ {"L"};
         av := 0;
         \* returns 0: the ESDM needs entropy
axR:     calls[self] := calls[self] + 1;
     }
}

\* the final state, see Quiescent
process (fin = "fin")
{
fn1: while (TRUE) {
         await Quiescent;
         skip;
     }
}

} *)
\* BEGIN TRANSLATION
\* END TRANSLATION

-----------------------------------------------------------------------------
(* Safety *)

TypeOK ==
    /\ keyAt \in 0..MaxSeg
    /\ srvSeg \in 0..MaxSeg
    /\ cuseSeg \in [Cuse -> 0..MaxSeg]
    /\ cuseSem \in [Cuse -> 0..MaxSem]
    /\ ver \in [Segs -> {0, Ready}]
    /\ ssusp \in [Segs -> Nat]
    /\ sval \in [Sems -> Nat]
    /\ seen \in [Cuse -> BOOLEAN \X BOOLEAN \X BOOLEAN]
    /\ sigDisp \in {"default", "ignore", "handler"}
    /\ srvState \in {"down", "init", "up", "exit"}
    /\ \A p \in Procs : owe[p] \subseteq Names

\* The semaphores of the CUSE daemons toggle between 0 and 1, as
\* _esdm_shm_status_up() means them to: only the server posts them.
SemBinary == \A o \in Sems : nameOf[o] \in Cuse => sval[o] <= 1

\* The level-triggered semaphore does not: an aux client passing the wakeup
\* on posts it too, and its sem_getvalue() and sem_post() are not combined
\* with the server's. A woken client checks the flag, so a value above 1
\* costs wakeups and no more.
LevelSemBinary == \A o \in Sems : nameOf[o] = "L" => sval[o] <= 1

\* Once the threads publishing a state are idle, the segment shows it.
OpFresh ==
    (srvState = "up" /\ \A d \in DrngProcs : pc[d] = "dr1")
        => sop[srvSeg] = esdmOp
NeedIdle == /\ \A w \in NeedW : pc[w] = "wn1"
            /\ \A t \in ThreshProcs : pc[t] = "tw1"
NeedFresh == (srvState = "up" /\ NeedIdle) => sneed[srvSeg] = needT

\* A segment showing the ready version shows this server's state once its
\* threads are idle, whoever wrote the segment before: the initialization
\* refreshes every field before the version (esdm_shm_status_init()).
StatusFresh ==
    (/\ srvSeg # 0
     /\ ver[srvSeg] = Ready
     /\ \A d \in DrngProcs : pc[d] = "dr1"
     /\ NeedIdle)
        => Content(srvSeg) = <<esdmOp, needT>>

\* A poll checker waits on its semaphore only if it saw what its poll mask
\* follows, or a writer has stored a change and still has to post: the
\* version, the operational state and the need for entropy, the suspend
\* notification.
Owed(n) == (\E p \in Procs : n \in owe[p]) \/ req[n] > 0
Blocked(d) ==
    /\ cuseState[d] = "run"
    /\ pc[d] = "ck4"
    /\ sval[cuseSem[d]] = 0
    /\ ~Owed(d)
NoLostVersion ==
    \A d \in Cuse : Blocked(d) => seen[d][1] = (ver[cuseSeg[d]] = Ready)
NoLostStatus ==
    \A d \in Cuse :
        (Blocked(d) /\ seen[d][1] /\ ver[cuseSeg[d]] = Ready)
            => seen[d] = View(cuseSeg[d])
NoLostSuspend ==
    \A d \in Cuse : Blocked(d) => ~pend[d] /\ ~SuspVisible(d)
NoLostWakeup == NoLostVersion /\ NoLostStatus /\ NoLostSuspend

\* A writer that is idle owes no post: every store is followed by its posts.
NoOwedIdle ==
    /\ pc["srv"] = "svUp" => owe["srv"] = {}
    /\ \A d \in DrngProcs : pc[d] = "dr1" => owe[d] = {}
    /\ \A w \in NeedW : pc[w] = "wn1" => owe[w] = {}
    /\ \A t \in ThreshProcs : pc[t] = "tw1" => owe[t] = {}
    /\ \A e \in EvProcs : pc[e] = "ev1" => owe[e] = {}
    /\ \A a \in AuxProcs :
           pc[a] \in {"ax0", "ax1", "ax2", "axR", "Done"} => owe[a] = {}

\* A CUSE daemon and a running server use the same segment and semaphore.
Connected ==
    \A d \in Cuse :
        (srvState = "up" /\ cuseState[d] = "run")
            => cuseSeg[d] = srvSeg /\ cuseSem[d] = srvSem[d]

\* No SIGUSR1 ends the server: while the PID file names the process, the
\* signal is ignored or handled (main() ignores it before create_pid_file()).
SignalSurvived == ~sigEnded

\* An aux client sleeps on the level semaphore only while the ESDM does not
\* need entropy, or a writer still has to post it.
AuxNoLostWakeup ==
    \A a \in AuxProcs :
        (pc[a] = "ax2" /\ sval[LSem] = 0 /\ sneed[1])
            => \E p \in Procs : "L" \in owe[p]

\* An aux client is told to deliver entropy only if the segment showed the
\* need during its call.
AuxSpurious == \A a \in AuxProcs : pc[a] = "axR" => needSeen[a]

-----------------------------------------------------------------------------
(* Liveness, under weak fairness of every process *)

\* The system reaches the final state and stays: the server is up, every
\* change is published, every checker has seen it and waits, every aux
\* client is done or waits without a need.
Settles == <>[]Quiescent

\* A suspend notification reaches the poller of every CUSE daemon.
SuspendReaches == \A d \in Cuse : pend[d] ~> ~pend[d]

\* While the need lasts, a waiting aux client returns.
AuxWoken ==
    \A a \in AuxProcs :
        (pc[a] = "ax2" /\ sneed[1]) ~> (pc[a] = "axR" \/ ~sneed[1])
=============================================================================
