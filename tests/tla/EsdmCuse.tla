------------------------------- MODULE EsdmCuse -------------------------------
(***************************************************************************)
(* The CUSE daemons behind /dev/random and /dev/urandom:                   *)
(* frontends/cuse/cuse_device.c with cuse_random.c and cuse_urandom.c, at  *)
(* the granularity of their locks and of their accesses to the status      *)
(* segment: read(), poll(), the privileged ioctls, the poll checker thread *)
(* and the FUSE worker threads, together with the kernel's side of FUSE    *)
(* poll and interrupts. One step is one access to a variable shared with   *)
(* another thread or process, one lock operation or one request or reply;  *)
(* the labels name the C functions they come from. A lock operation shares *)
(* its step with an adjoining access where it commutes with the steps of   *)
(* the other threads (taking a lock with what follows, releasing it with   *)
(* what precedes), and so do the operations on the registration list,      *)
(* which only the holder of esdm_cuse_ph_lock sees.                        *)
(*                                                                         *)
(* The status segment is read without a lock: esdm_cuse_get_pollmask()     *)
(* reads the version, the operational flag (or polls the kernel's device), *)
(* the need for entropy and the suspend generation one after the other,    *)
(* and the server may change any of them in between. The poll checker      *)
(* reads the suspend generation, the mask, marks the generation as acted   *)
(* on, looks at the version and waits on the semaphore, each in a step of  *)
(* its own. For its mask it reads the two generations in one step: only    *)
(* the checker writes the one acted on. Without a poller for POLLOUT the   *)
(* read of the need is skipped, nobody uses it.                            *)
(*                                                                         *)
(* A suspend notification is a new generation of a counter in the segment, *)
(* which only the server counts up and a starting server keeps. The daemon *)
(* keeps the generation it has acted on (esdm_cuse_suspend_seen): the mask *)
(* shows every event while the two differ, and the poll checker sets its   *)
(* own to the generation it loaded at the start of the pass.               *)
(* esdm_cuse_poll() notifies in its re-check also when the generation is   *)
(* newer than the one it answered with: the checker may have acted on it   *)
(* while the poll was not registered.                                      *)
(*                                                                         *)
(* Abstractions:                                                           *)
(* - The server is an environment process. It changes its state (the truth *)
(*   an RPC answers from), then publishes it in the status segment and     *)
(*   posts the daemon's semaphore if it is 0, in one step: the protocol of *)
(*   the posts is the subject of EsdmShmStatus.tla, and a daemon cannot    *)
(*   tell a store followed by its post from both at once, except that the  *)
(*   checker may pass earlier, which the interleaving allows anyway.       *)
(* - The server's exit and start follow the code step by step:             *)
(*   esdm_rpc_server_fini() ends the RPCs, esdm_shm_status_exit()          *)
(*   withdraws the version, counts the suspend generation up and posts;    *)
(*   esdm_shm_status_init() clears the version, re-synchronizes the        *)
(*   semaphore, publishes the operational state and the need (posting only *)
(*   on a change against what the segment holds from the predecessor),     *)
(*   and publishes the version - with a post after it (one step with the   *)
(*   store, as above), without which a checker that passed while the       *)
(*   version was withdrawn may block with nothing owed; then the RPC       *)
(*   sockets serve. A server may also be killed: nothing is published.     *)
(*   esdm_reinit() (a library call the server does not make) is left out.  *)
(* - The environment need not begin a change (no fairness for that), but   *)
(*   completes one it began. All its changes are bounded. It is one        *)
(*   sequential process: a suspend notification or the kernel's CRNG       *)
(*   turning ready does not fall inside an exit or a start, nor between a  *)
(*   change of the operational state and its publication.                  *)
(* - An RPC with the reader lock held is one step. It answers from the     *)
(*   server's state: data, -EAGAIN, or an error that sends the read to the *)
(*   kernel's device. The kernel's /dev/urandom always has data and always *)
(*   polls readable and writable; its /dev/random polls readable and has   *)
(*   data once the kernel's CRNG is ready, and polls writable before; a    *)
(*   read() of it blocks until then, whatever the flags of the request.    *)
(* - All threads use one open file, so one fh and one kernel poll handle   *)
(*   (kh) for the file: a notification on any handle of the file wakes all *)
(*   its pollers. The kernel asks for a notification (a non-NULL handle)   *)
(*   iff a thread waits on the file's poll waitqueue (fuse_file_poll()). A *)
(*   probe is a poll() that found another fd ready first: it asks once     *)
(*   without waiting. Poll timeouts are left out.                          *)
(* - libfuse runs at most Workers requests at a time (max_threads: 10 by   *)
(*   default from libfuse 3.12 on, ESDM_CUSE_MAX_THREADS = 1024 set by the *)
(*   daemon); the kernel hands out a queued FUSE_INTERRUPT first, and      *)
(*   libfuse marks the request it names as interrupted. A read waiting in  *)
(*   the kernel's device does not look at the mark.                        *)
(* - The registration list holds at most one node, as all requests use one *)
(*   fh. Time is left out: esdm_cuse_poll_wait() and the second the poll   *)
(*   checker sleeps while no server publishes are one step each.           *)
(* - One daemon: the second one reading the same suspend generation is not *)
(*   modelled; no daemon writes it.                                        *)
(* - Not modelled: O_SYNC, write() (it never waits), RNDGETENTCNT and the  *)
(*   ESDM ioctls 42-44, release(), the init handshake, shutdown, a failed  *)
(*   allocation of the registration.                                       *)
(*                                                                         *)
(* Fairness: weak fairness for every thread, strong fairness only where a  *)
(* request handler takes esdm_cuse_ph_lock (ph2), which the poll checker   *)
(* takes and releases again and again while no server publishes. The       *)
(* process "idle" stutters in the states in which the model rests          *)
(* legitimately (Quiescent), so that every other state without a step is   *)
(* a deadlock.                                                             *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    Urandom,        \* esdm-cuse-urandom, else esdm-cuse-random
    PollIn,         \* threads in poll() for POLLIN, waiting until ready
    PollOut,        \* threads in poll() for POLLOUT
    Probe,          \* threads whose poll() asks once for POLLIN, not waiting
    Readers,        \* threads in read()
    NbReaders,      \* threads in read() with O_NONBLOCK
    Ioctls,         \* threads issuing a privileged ioctl (RNDADDENTROPY ...)
    Signalled,      \* threads getting a signal while in read()
    Workers,        \* FUSE worker threads
    StartOp,        \* the ESDM is operational at the start
    KernelReady,    \* the kernel's CRNG is ready at the start, else later
    OpChanges,      \* operational state changes
    NeedChanges,    \* need_entropy changes
    SpentChanges,   \* every DRNG awaits its reseed, and no longer
    SrvChanges,     \* server exits and starts
    Kills,          \* servers killed: no exit handling
    Suspends,       \* suspend notifications (SIGUSR1, kernel events)
    RestartOp,      \* operational states a new server may publish at once
    RestartNeed     \* needs for entropy a new server may publish

NoProc == "none"
NoReg == [ev |-> {}, ph |-> "none"]
PollC == PollIn \cup PollOut
ReadC == Readers \cup NbReaders
Ev(c) == IF c \in PollOut THEN {"out"} ELSE {"in"}
Post(v) == IF v = 0 THEN 1 ELSE v
NoReq == [t |-> "none", c |-> "none", ph |-> "none"]
MaskP == Workers \cup {"ck"}

(* --algorithm EsdmCuse {
variables
    \* the server: its state and the status it published
    srvUp = TRUE,
    esdmOp = StartOp,
    spent = FALSE,
    shmVer = TRUE,
    shmOp = StartOp,
    shmNeed = FALSE,
    \* the suspend generation
    sgen = 0,
    sem = 0,
    \* the kernel: its CRNG, the file's poll waitqueue, woken pollers, queued
    \* requests, replies
    kReady = KernelReady,
    onWQ = {},
    woken = [c \in PollC |-> FALSE],
    reqs = {},
    pgot = [c \in PollC \cup Probe |-> FALSE],
    pmask = [c \in PollC \cup Probe |-> {}],
    rreply = [c \in ReadC |-> "none"],
    ireply = [c \in Ioctls |-> FALSE],
    \* libfuse: requests marked interrupted
    intrd = [c \in ReadC |-> FALSE],
    \* the daemon: the registration of the fh, esdm_cuse_ph_lock and
    \* esdm_cuse_priv (writer-preferring), the mask a thread read
    reg = NoReg,
    phLock = NoProc,
    rdrs = {},
    wrr = NoProc,
    wwait = {},
    gmask = [p \in MaskP |-> {}],
    \* ghosts: at one of the reads of its mask, a read would not have
    \* waited or the status showed the ESDM operational; violations
    \* the suspend generation the daemon acted on, the one a thread read
    cseen = 0,
    ggen = [p \in Workers |-> 0],
    gok = [p \in Workers |-> FALSE],
    viol = {};

define {
    \* the daemon takes the segment as published
    \* (esdm_cuse_shm_status_avail())
    Avail == shmVer
    \* what the status shows
    StatusOp == Avail /\ shmOp
    StatusNeed == Avail /\ shmNeed
    \* poll() of the kernel's device
    KMask == IF Urandom THEN {"in", "out"}
             ELSE IF kReady THEN {"in"} ELSE {"out"}
    \* what one RPC of the read loop yields: w is the waiting getter
    \* (esdm_rpcc_get_random_bytes_full_noblock_int()), else
    \* esdm_rpcc_get_random_bytes_int(); an error goes to the kernel's device
    Rpc(w) == IF ~srvUp THEN "kernel"
              ELSE IF esdmOp /\ ~spent THEN "data"
              ELSE IF ~w /\ ~esdmOp THEN "kernel"
              ELSE "eagain"
    \* a read would not wait
    NoWait == IF Urandom THEN ~(srvUp /\ esdmOp /\ spent)
              ELSE (~srvUp /\ kReady) \/ (srvUp /\ esdmOp /\ ~spent)
    \* a thread asleep in poll()
    Asleep(c) == pc[c] = "pl3" /\ ~woken[c]
    \* The model rests: every call returned, except a poll() whose event the
    \* status does not show while a read would wait.
    Quiescent ==
        /\ \A c \in PollIn :
               pc[c] = "Done" \/ (Asleep(c) /\ ~StatusOp /\ ~NoWait)
        /\ \A c \in PollOut : pc[c] = "Done" \/ (Asleep(c) /\ ~StatusNeed)
        /\ \A c \in Probe \cup ReadC \cup Ioctls : pc[c] = "Done"
}

\* fuse_lowlevel_notify_poll(): a handle wakes every poller of the file
macro notify(p) {
    if (p = "real") woken := [c \in PollC |-> woken[c] \/ c \in onWQ];
}

\* esdm_cuse_get_pollmask(): unlocked reads of the status segment
procedure getMask()
    variables gv = TRUE;
{
     \* esdm_cuse_shm_status_avail(): the version
gm1: gv := Avail;
     gmask[self] := {};
     if (self \in Workers) gok[self] := NoWait \/ StatusOp;
     \* esdm_cuse_fallback_pollmask(), or the operational flag - on
     \* /dev/urandom the kernel's device while it is not set
gm2: if (~gv) {
         gmask[self] := KMask;
         if (self \in Workers) gok[self] := gok[self] \/ NoWait \/ StatusOp;
         goto gm4;
     } else {
         if (shmOp) {
             gmask[self] := {"in"};
         } else if (Urandom) {
             gmask[self] := KMask \cap {"in"};
         };
         if (self \in Workers) gok[self] := gok[self] \/ NoWait \/ StatusOp;
         \* without a poller for POLLOUT nobody uses the next read
         if (PollOut = {}) {
             goto gm4;
         };
     };
     \* the need for entropy
gm3: if (shmNeed) gmask[self] := gmask[self] \cup {"out"};
     \* esdm_cuse_suspend_pending(): the suspend generation of the segment,
     \* then the one the daemon has acted on, which only the poll checker
     \* writes - its own read of it shares the step.
gm4: if (self \in Workers) ggen[self] := sgen;
     if (self \in Workers) gok[self] := gok[self] \/ NoWait \/ StatusOp;
     if (self = "ck") {
         if (sgen # cseen) gmask[self] := {"in", "out"};
         return;
     };
gm5: if (ggen[self] # cseen) gmask[self] := {"in", "out"};
     gok[self] := gok[self] \/ NoWait \/ StatusOp;
     return;
}

\* esdm_cuse_poll()
procedure pollH(pcl, pph)
    variables evs = {}, pg = 0;
{
ph0: call getMask();
     \* fuse_reply_poll(); a poll without a handle is done
ph1: pgot[pcl] := TRUE;
     pmask[pcl] := gmask[self] \cap Ev(pcl);
     if ("in" \in gmask[self] \cap Ev(pcl) /\ ~gok[self])
         viol := viol \cup {"SpuriousReadable"};
     gok[self] := FALSE;
     if (pph = "null") {
         gmask[self] := {};
         ggen[self] := 0;
         return;
     };
     \* under esdm_cuse_ph_lock: esdm_cuse_poll_remove_fh() keeps the events;
     \* the mask is the one replied
ph2:+ await phLock = NoProc;
     if (gmask[self] \cap (Ev(pcl) \cup reg.ev) # {}) {
         notify(pph);
         reg := NoReg;
         gmask[self] := {};
         ggen[self] := 0;
         return;
     } else {
         evs := Ev(pcl) \cup reg.ev;
         reg := [ev |-> Ev(pcl) \cup reg.ev, ph |-> pph];
         phLock := self;
         gmask[self] := {};
         \* the suspend generation the answer was made with
         pg := ggen[self];
     };
     \* the re-check closing the register-after-reply window, for the status
     \* and for a suspend generation newer than the one answered with, which
     \* the poll checker may have acted on meanwhile
ph3: call getMask();
ph4: if (gmask[self] \cap evs # {} \/ ggen[self] # pg) {
         notify(pph);
         reg := NoReg;
     };
     gmask[self] := {};
     ggen[self] := 0;
     gok[self] := FALSE;
     phLock := NoProc;
     return;
}

\* esdm_cuse_read_internal()
procedure readH(rcl)
    variables wmode = FALSE, res = "none";
{
rh0: wmode := ~Urandom;
     \* esdm_cuse_unpriv_call_start()
rh1: await wrr = NoProc /\ wwait = {};
     rdrs := rdrs \cup {self};
     \* the RPC, esdm_cuse_unpriv_call_end()
rh2: res := Rpc(wmode);
     rdrs := rdrs \ {self};
rh3: if (res = "eagain" /\ rcl \in NbReaders) {
         rreply[rcl] := "eagain";
         return;
     } else if (res = "eagain" /\ intrd[rcl]) {
         rreply[rcl] := "eintr";
         return;
     } else if (res = "eagain") {
         \* esdm_cuse_poll_wait(), then the same getter again: the read
         \* waits, which one with O_NONBLOCK must not
         if (rcl \in NbReaders) viol := viol \cup {"NonblockWaits"};
         res := "none";
         goto rh1;
     } else if (res = "kernel" /\ ~Urandom /\ ~kReady) {
         \* read() of the kernel's /dev/random: the descriptor is a
         \* blocking one, whatever the flags of the request
         if (rcl \in NbReaders) viol := viol \cup {"NonblockWaits"};
     } else {
         rreply[rcl] := "data";
         return;
     };
rh4: await kReady;
     rreply[rcl] := "data";
     return;
}

\* esdm_cuse_ioctl(): a privileged command
procedure ioctlH(icl)
{
     \* esdm_cuse_raise_privilege_transient()
io1: wwait := wwait \cup {self};
io2: await rdrs = {} /\ wrr = NoProc;
     wrr := self;
     wwait := wwait \ {self};
     \* the RPC, the kernel's ioctl, esdm_cuse_drop_privilege_transient()
io3: wrr := NoProc;
     ireply[icl] := TRUE;
     return;
}

\* libfuse's worker threads (fuse_session_loop_mt())
fair process (k \in Workers)
    variables r = NoReq;
{
wk1: while (TRUE) {
         await reqs # {};
         with (q \in IF \E x \in reqs : x.t = "intr"
                     THEN {x \in reqs : x.t = "intr"} ELSE reqs) {
             r := q;
             reqs := reqs \ {q};
         };
wk2:     if (r.t = "poll") {
             call pollH(r.c, r.ph);
         } else if (r.t = "read") {
             call readH(r.c);
         } else if (r.t = "ioctl") {
             call ioctlH(r.c);
         } else {
             \* do_interrupt()
             intrd[r.c] := TRUE;
         };
wk3:     r := NoReq;
     }
}

\* esdm_cuse_poll_checker()
fair process (ck = "ck")
    variables cgen = 0;
{
ck1: while (TRUE) {
         \* mutex_w_lock(); the suspend generation of this pass
         await phLock = NoProc;
         phLock := "ck";
         cgen := sgen;
         \* the mask, once for the list
ck2:     if (reg # NoReg) {
             call getMask();
ck3:         if (gmask["ck"] \cap reg.ev # {}) {
                 notify(reg.ph);
                 reg := NoReg;
             };
             gmask["ck"] := {};
         };
         \* the generation of this pass marked as acted on, in the daemon;
         \* mutex_w_unlock()
ck4:     cseen := cgen;
         cgen := 0;
         phLock := NoProc;
         \* esdm_cuse_shm_status_down(): without the version another pass
         \* after a second
ck5:     if (~shmVer) {
             goto ck1;
         };
         \* sem_wait()
ck6:     await sem > 0;
         sem := sem - 1;
     }
}

\* threads in poll(): fuse_file_poll() and do_poll()
fair process (pl \in PollC)
{
     \* poll_wait() puts the thread on the waitqueue, so the request asks
     \* for a notification
pl1: onWQ := onWQ \cup {self};
     reqs := reqs \cup {[t |-> "poll", c |-> self, ph |-> "real"]};
pl2: await pgot[self];
     pgot[self] := FALSE;
     if (pmask[self] # {}) {
         onWQ := onWQ \ {self};
         woken[self] := FALSE;
         goto plDone;
     } else if (woken[self]) {
         woken[self] := FALSE;
         reqs := reqs \cup {[t |-> "poll", c |-> self, ph |-> "real"]};
         goto pl2;
     };
     \* asleep on the waitqueue
pl3: await woken[self];
     woken[self] := FALSE;
     reqs := reqs \cup {[t |-> "poll", c |-> self, ph |-> "real"]};
     goto pl2;
plDone: skip;
}

\* a poll() that found another fd ready: no poll_wait(), so a handle only if
\* another thread waits on the file
fair process (pr \in Probe)
{
pr1: reqs := reqs \cup {[t |-> "poll", c |-> self,
                         ph |-> IF onWQ = {} THEN "null" ELSE "real"]};
pr2: await pgot[self];
}

\* threads in read(), perhaps getting a signal
fair process (rd \in ReadC)
    variables sigd = FALSE;
{
rc1: reqs := reqs \cup {[t |-> "read", c |-> self, ph |-> "none"]};
rc2: either {
         await rreply[self] # "none";
     } or {
         \* the kernel queues FUSE_INTERRUPT and waits on
         await self \in Signalled /\ ~sigd /\ rreply[self] = "none";
         sigd := TRUE;
         reqs := reqs \cup {[t |-> "intr", c |-> self, ph |-> "none"]};
         goto rc2;
     };
rcDone: skip;
}

fair process (io \in Ioctls)
{
ic1: reqs := reqs \cup {[t |-> "ioctl", c |-> self, ph |-> "none"]};
ic2: await ireply[self];
}

\* the server and the kernel's CRNG: no fairness for beginning a change
fair process (env = "env")
    variables opc = 0, ndc = 0, spc = 0, svc = 0, ssc = 0, klc = 0;
{
en1:- while (TRUE) {
         either {
             \* the initial DRNG changes state, then
             \* esdm_shm_status_set_operational() publishes it
             await srvUp /\ opc < OpChanges;
             opc := opc + 1;
             esdmOp := ~esdmOp;
en2:         shmOp := esdmOp;
             sem := Post(sem);
         } or {
             \* esdm_shm_status_set_need_entropy()
             await srvUp /\ ndc < NeedChanges;
             ndc := ndc + 1;
             shmNeed := ~shmNeed;
             sem := Post(sem);
         } or {
             \* operational, every DRNG awaits its reseed
             await srvUp /\ esdmOp /\ spc < SpentChanges;
             spc := spc + 1;
             spent := ~spent;
         } or {
             \* esdm_shm_status_signal_suspend(), esdm_shm_status_suspend()
             await srvUp /\ ssc < Suspends;
             ssc := ssc + 1;
             sgen := sgen + 1;
             sem := Post(sem);
         } or {
             \* the kernel's CRNG turns ready
             await ~kReady;
             kReady := TRUE;
         } or {
             \* the exit: esdm_rpc_server_fini() ends the RPCs
             await srvUp /\ svc < SrvChanges;
             svc := svc + 1;
             srvUp := FALSE;
             esdmOp := FALSE;
             spent := FALSE;
             \* esdm_shm_status_exit(): the version withdrawn, then the suspend
             \* notification, the post
ex2:         shmVer := FALSE;
ex3:         sgen := sgen + 1;
             sem := Post(sem);
         } or {
             \* killed: nothing is published
             await srvUp /\ klc < Kills;
             klc := klc + 1;
             srvUp := FALSE;
             esdmOp := FALSE;
             spent := FALSE;
         } or {
             \* a new server, esdm_shm_status_init():
             \* esdm_shm_status_create_shm() clears the version
             await ~srvUp /\ svc < SrvChanges;
             svc := svc + 1;
             shmVer := FALSE;
             \* esdm_shm_status_create_sem() re-synchronizes
st2:         sem := Post(sem);
             \* esdm_shm_status_set_operational(): a post on a change
st3:         with (o \in RestartOp) {
                 esdmOp := o;
                 if (shmOp # o) {
                     shmOp := o;
                     sem := Post(sem);
                 };
             };
             \* esdm_shm_status_set_need_entropy(): a post on a change
st4:         with (n \in RestartNeed) {
                 if (shmNeed # n) {
                     shmNeed := n;
                     sem := Post(sem);
                 };
             };
             \* the suspend generation is kept;
             \* the version published last, and the post after it
st6:         shmVer := TRUE;
             sem := Post(sem);
             \* the RPC sockets serve
st7:         srvUp := TRUE;
         };
     }
}

\* the model at rest
process (idle = "idle")
{
id1: while (TRUE) {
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
    /\ reg.ph \in {"none", "real", "null"}
    /\ reg.ev \subseteq {"in", "out"}
    /\ sem \in {0, 1}
    /\ cseen <= sgen
    /\ \A p \in MaskP : gmask[p] \subseteq {"in", "out"}
    /\ \A c \in Readers : rreply[c] \in {"none", "data", "eintr"}
    /\ \A c \in NbReaders : rreply[c] \in {"none", "data", "eintr", "eagain"}

\* A thread asleep in poll() can be woken: a registration with a handle
\* covers its events, or a poll request of the file is still under way.
Covered(c) ==
    \/ reg.ph = "real" /\ Ev(c) \subseteq reg.ev
    \/ \E q \in reqs : q.t = "poll"
    \/ \E x \in Workers : pc[x] \in {"ph0", "ph1", "ph2", "ph3", "ph4",
                                      "gm1", "gm2", "gm3", "gm4"}
WaiterCovered == \A c \in PollC : Asleep(c) => Covered(c)

\* poll() reports POLLIN only if, at one of the reads its mask comes from, a
\* read would not have waited or the status showed the ESDM operational.
PollReadable == "SpuriousReadable" \notin viol

\* A read with O_NONBLOCK never waits: it neither repeats its call after
\* -EAGAIN nor reads the kernel's device before the kernel's CRNG is ready.
NonblockNeverWaits == "NonblockWaits" \notin viol

\* Witnesses of the liveness defects, for the configurations demonstrating
\* them (TLC names violated invariants only): nothing changes any more and
\* a poller sleeps, though the status shows its event or a read would not
\* wait ...
PollNotStuck ==
    ~ENABLED Next
        => /\ \A c \in PollIn : Asleep(c) => (~StatusOp /\ ~NoWait)
           /\ \A c \in PollOut : Asleep(c) => ~StatusNeed

\* ... or the server changes nothing any more, reads wait, and every worker
\* loops in a read while a signalled reader's FUSE_INTERRUPT is queued.
InterruptNotStuck ==
    (~ENABLED env /\ ~NoWait)
        => \A c \in Signalled :
               (sigd[c] /\ ~intrd[c] /\ pc[c] = "rc2")
                   => \E x \in Workers :
                          pc[x] \notin {"rh0", "rh1", "rh2", "rh3", "rh4"}

-----------------------------------------------------------------------------
(* Liveness *)

\* A poller wakes once the status shows its event for good ...
Returned(c) == pc[c] \in {"plDone", "rcDone", "Done"}

PollWakes ==
    /\ \A c \in PollIn : <>[]StatusOp => <>Returned(c)
    /\ \A c \in PollOut : <>[]StatusNeed => <>Returned(c)

\* ... and once a read would not wait for good.
PollLive == \A c \in PollIn : <>[]NoWait => <>Returned(c)

\* A suspend notification the daemon has not acted on yet wakes the pollers
\* registered meanwhile ...
Pending == sgen # cseen
Registered(c) == reg.ph = "real" /\ Ev(c) \subseteq reg.ev
SuspendWakes ==
    \A c \in PollC :
        [](Pending /\ Asleep(c) /\ Registered(c) => <>~Asleep(c))

\* ... and every thread asleep in poll(), registered or not: the checker
\* may act on the notification while a poll that was answered before it is
\* not registered yet, and the re-check of that poll compares the generation.
SuspendReaches == \A c \in PollC : [](Pending /\ Asleep(c) => <>~Asleep(c))

\* A poll() that does not wait is answered.
ProbesReturn == \A c \in Probe : <>Returned(c)

\* A read returns once it would not wait for good, an interrupted read in
\* any case, and so does a privileged ioctl.
ReadsReturn == \A c \in ReadC : <>[]NoWait => <>Returned(c)
InterruptHonored == \A c \in Signalled : [](sigd[c] => <>Returned(c))
IoctlsReturn == \A c \in Ioctls : <>Returned(c)
=============================================================================
