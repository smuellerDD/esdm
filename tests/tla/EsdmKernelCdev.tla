--------------------------- MODULE EsdmKernelCdev ---------------------------
(***************************************************************************)
(* The devices of the kernel module esdm_cdev: esdm_cdev_read() and the    *)
(* poll functions of kernel/esdm_cdev/esdm_cdev_main.c with the flag that  *)
(* the ESDM is operational, its waiters and watcher, and the back-off of   *)
(* /dev/esdm_pr after a prediction resistant read that found nothing. One  *)
(* step is one atomic variable access, one wait queue operation or one     *)
(* request to the ESDM; the labels name the C functions they come from.    *)
(*                                                                         *)
(* Abstractions:                                                           *)
(* - A request to the ESDM, esdm_cdev_egd_read() or                        *)
(*   esdm_cdev_egd_get_state(), is one step with the contract of           *)
(*   esdm_cdev.h: data, none, an error, or -ERESTARTSYS with a signal      *)
(*   pending; the model EsdmKernelCdevConn checks the connections behind  *)
(*   it. The answer reflects the ESDM at that step, and the caller acts on *)
(*   it in later steps.                                                    *)
(* - The ESDM: reachable or not (stopped, restarting), operational or not, *)
(*   its prediction resistance DRNG with data or not. Until the            *)
(*   environment turns good these change at any time, and any request may *)
(*   fail (timeout, no free connection) or come back empty; once good, the *)
(*   ESDM is reachable and operational, delivers prediction resistant data *)
(*   and nothing changes any more. Signals come only before that. The     *)
(*   environment may turn good at any time and need not ever: a state in   *)
(*   which the module hangs has the same one with a good ESDM as its       *)
(*   successor, where TLC reports the deadlock. Once good and with every   *)
(*   read and poll() returned, the environment idles: the one state        *)
(*   without anything left to do that is no deadlock.                      *)
(* - Time: the 50 ms after a prediction resistant read that found nothing  *)
(*   are a flag that time clears. One step of time ends the 50 ms of       *)
(*   everything before it, so the model cannot tell a back-off that begins *)
(*   with the first such read from one that every such read prolongs. The  *)
(*   delays of the watcher and the back-off of its interval only delay it  *)
(*   and are left out. The 50 ms a blocking prediction resistant read      *)
(*   sleeps take no step of their own: the read goes on with its loop.     *)
(* - The wake work: esdm_cdev_pr_result(false) of the read that begins the *)
(*   back-off queues it, a read that finds the back-off running queues     *)
(*   nothing. esdm_cdev_pr_wake() queues itself again while a back-off     *)
(*   runs and wakes the pollers otherwise. A work that fires within a      *)
(*   back-off thus changes nothing but its timer and stays queued: the     *)
(*   model has the queued work (prPend) fire once no back-off runs. Its    *)
(*   look at the back-off and its wakeup are one step, as are the look of  *)
(*   esdm_cdev_pr_result() at the back-off and its beginning: of two reads *)
(*   that both find none in the code, the second begins the same one.      *)
(* - Wait queues: a waiter on esdm_cdev_wait is removed by its wakeup, a   *)
(*   poller stays registered until its poll() returns; a wakeup sets the   *)
(*   woken flag that schedule() and poll_schedule_timeout() wait for.      *)
(*   wait_event_interruptible() looks at its condition once more before it *)
(*   queues the task, which the look after queuing covers.                 *)
(* - A read asks for one chunk; copy_to_user() succeeds, kvmalloc() fails  *)
(*   where AllocFail says so. A poll() asks for readability, without       *)
(*   timeout or signal. The file flag O_SYNC makes a read of               *)
(*   /dev/esdm_random one of the prediction resistance DRNG; the poll      *)
(*   function of the device does not look at it.                           *)
(*   Not modelled: writes, the ioctls, /proc/esdm, module unload           *)
(*   (esdm_cdev_stopping), a copy_to_user() that fails (-EFAULT, also from *)
(*   /dev/esdm_pr with O_NONBLOCK), /dev/esdm_urandom opened with O_SYNC,  *)
(*   and epoll, whose entry stays on the wait queue while it watches.      *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    Readers,      \* reader threads, named after their device and mode, RK
    Pollers,      \* poll() callers: "rp" /dev/esdm_random, "pp" /dev/esdm_pr,
                  \* "sp" /dev/esdm_random opened with O_SYNC
    MaxReads,     \* reads per reader
    MaxPolls,     \* poll() calls per poller
    MaxSig,       \* signals in all
    AllocFail     \* kvmalloc() of a read may fail

\* device, O_NONBLOCK and O_SYNC of each reader; "pr" is /dev/esdm_pr
RK == [rb |-> [dev |-> "random", nb |-> FALSE, sync |-> FALSE],
       rb2 |-> [dev |-> "random", nb |-> FALSE, sync |-> FALSE],
       rn |-> [dev |-> "random", nb |-> TRUE, sync |-> FALSE],
       sb |-> [dev |-> "random", nb |-> FALSE, sync |-> TRUE],
       sn |-> [dev |-> "random", nb |-> TRUE, sync |-> TRUE],
       ub |-> [dev |-> "urandom", nb |-> FALSE, sync |-> FALSE],
       un |-> [dev |-> "urandom", nb |-> TRUE, sync |-> FALSE],
       pb |-> [dev |-> "pr", nb |-> FALSE, sync |-> FALSE],
       pn |-> [dev |-> "pr", nb |-> TRUE, sync |-> FALSE]]
PrDev(r) == RK[r].dev = "pr"
\* the read is one of the prediction resistance DRNG
Pr(r) == PrDev(r) \/ RK[r].sync
Ur(r) == RK[r].dev = "urandom"
Nb(r) == RK[r].nb
\* /dev/esdm_pr with O_NONBLOCK: data or -EAGAIN only
PrNb(r) == PrDev(r) /\ Nb(r)
Watch == "watch"
PrWake == "prwake"
Env == "env"

\* what a read may return: data, or -EAGAIN, -ERESTARTSYS, -ENOMEM and, for
\* /dev/esdm_urandom, the error of the request; /dev/esdm_pr with
\* O_NONBLOCK data or -EAGAIN only
Allowed(r) ==
    IF PrNb(r) THEN {"data", "eagain"}
    ELSE {"data", "erestartsys", "enomem"}
         \cup (IF Nb(r) THEN {"eagain"} ELSE {})
         \cup (IF Ur(r) THEN {"err"} ELSE {})

(* --algorithm EsdmKernelCdev {
variables
    opF = FALSE,       \* esdm_cdev_operational
    waiters = 0,       \* esdm_cdev_waiters
    onQ = {},          \* tasks queued on esdm_cdev_wait
    onPrQ = {},        \* ... on esdm_cdev_pr_wait
    wk = {},           \* tasks woken
    wPend = TRUE,      \* the watcher queued; module init kicks it
    prEmpty = FALSE,   \* time_before(jiffies, esdm_cdev_pr_empty_until)
    prPend = FALSE,    \* esdm_cdev_pr_wake_work queued
    \* the ESDM and the environment
    srvUp = FALSE,
    srvOp = FALSE,
    prData = FALSE,
    good = FALSE,
    sig = [r \in Readers |-> FALSE],
    nsig = 0,
    \* what the properties go by, none of it read by the module:
    \* a non-blocking prediction resistant read found nothing - no data in
    \* the answer, or no memory - less than 50 ms ago
    fresh = [r \in Readers |-> FALSE],
    \* such a read returned -EAGAIN less than 50 ms after it found nothing,
    \* and no read recorded data since: poll() owes "not readable"
    owed = FALSE,
    viol = {};

define {
    \* the answer to esdm_cdev_egd_read()
    ReadAns(r) ==
        (IF sig[r] THEN {"erestartsys"} ELSE {})
        \cup (IF good THEN {"data"}
              ELSE IF ~srvUp THEN {"err"}
              ELSE {"err", "zero"}
                   \cup (IF srvOp /\ (prData \/ ~Pr(r)) THEN {"data"} ELSE {}))
    \* the answer to esdm_cdev_egd_get_state()
    StateAns ==
        IF good THEN {"op"}
        ELSE IF ~srvUp THEN {"err"}
        ELSE {"err", IF srvOp THEN "op" ELSE "noop"}
    \* somebody waits: esdm_cdev_waiters or wq_has_sleeper()
    Waiting == waiters > 0 \/ onQ # {}
    NoFresh == [r \in Readers |-> FALSE]
}

\* wake_up_interruptible_all(&esdm_cdev_wait): wait_event entries are
\* removed, poll entries stay
macro wakeAll() {
    wk := wk \cup onQ;
    onQ := onQ \cap Pollers;
}

\* esdm_cdev_read() of a reader's device
fair process (rd \in Readers)
    variables nr = 0, got = "none", ret = "none", old = FALSE, intr = FALSE;
{
r0: while (nr < MaxReads) {
        nr := nr + 1;
        \* kvmalloc()
rA:     if (AllocFail) {
            either skip
            or {
                ret := "enomem";
                if (PrNb(self)) fresh[self] := TRUE;
                goto rM;
            };
        };
        \* the loop: a signal ends the read
r1:     if (sig[self]) {
            ret := "erestartsys";
            goto rE;
        };
        \* esdm_cdev_egd_read()
r2:     with (a \in ReadAns(self)) {
            got := a;
            if (Pr(self) /\ Nb(self) /\ a \in {"zero", "err"})
                fresh[self] := TRUE;
        };
        \* an interrupted request ends the read, an unreachable ESDM a read
        \* of /dev/esdm_urandom; otherwise the answer tells the state
r3:     if (got = "erestartsys" \/ (got = "err" /\ Ur(self))) {
            ret := got;
            goto rE;
        } else if (~Pr(self)) {
            \* esdm_cdev_set_operational(got)
            old := opF;
            opF := got = "data";
        } else if (got = "data") {
            \* esdm_cdev_pr_result(true): data recorded
            prEmpty := FALSE;
            owed := FALSE;
            fresh := NoFresh;
        } else if (prEmpty) {
            \* esdm_cdev_pr_result(false) finds the back-off running: it is
            \* not prolonged, and nothing is queued
            goto r5;
        } else {
            \* ... or begins it: esdm_cdev_pr_empty_until
            prEmpty := TRUE;
        };
        \* ... the wakeup of a change to operational, or the wake work
r4:     if (~Pr(self) /\ got = "data" /\ ~old) {
            wakeAll();
        } else if (~Pr(self) /\ got # "data" /\ old /\ Waiting) {
            \* turning the flag off kicks the watcher for waiters
            wPend := TRUE;
        } else if (Pr(self) /\ got # "data") {
            \* the read that began the back-off: queue_delayed_work()
            prPend := TRUE;
        };
r5:     if (got = "data") {
            ret := "data";
            goto rE;
        } else if (Nb(self)) {
            ret := "eagain";
            goto rE;
        } else if (Pr(self)) {
            \* schedule_timeout_interruptible() for the rest of a blocking
            \* prediction resistant read: the 50 ms pass, or a signal or
            \* any other wakeup ends it early. The loop looks for the
            \* signal.
            goto r1;
        };
        \* esdm_cdev_wait_operational(): esdm_cdev_set_operational(false)
r6:     old := opF;
        opF := FALSE;
r6a:    if (old /\ Waiting) wPend := TRUE;
r7:     waiters := waiters + 1;
        \* esdm_cdev_watch_kick()
r8:     wPend := TRUE;
        \* wait_event_interruptible(): prepare_to_wait_event() queues the
        \* task unless a signal is pending
r9:     if (sig[self]) {
            onQ := onQ \ {self};
            intr := TRUE;
        } else {
            onQ := onQ \cup {self};
            wk := wk \ {self};
        };
        \* ... the condition, then the signal prepare_to_wait_event() found
r10:    if (opF) {
            \* finish_wait()
            onQ := onQ \ {self};
            goto r12;
        } else if (intr) {
            ret := "erestartsys";
            goto r12;
        };
        \* ... schedule() until woken or signalled
r11:    await self \in wk \/ sig[self];
        goto r9;
r12:    waiters := waiters - 1;
        if (ret = "erestartsys") goto rE else goto r1;
        \* no memory: /dev/esdm_pr with O_NONBLOCK returns -EAGAIN, after
        \* esdm_cdev_pr_result(false), which begins the back-off and queues
        \* the wake work unless a back-off runs
rM:     if (PrNb(self) /\ ~prEmpty) prEmpty := TRUE else goto rE;
rM2:    prPend := TRUE;
        \* what the read returns; /dev/esdm_pr with O_NONBLOCK -EAGAIN for
        \* anything but data
rE:     with (rv = IF PrNb(self) /\ ret # "data" THEN "eagain" ELSE ret) {
            viol := viol
                \cup (IF rv \notin Allowed(self) THEN {"Result"} ELSE {})
                \cup (IF rv = "erestartsys" /\ ~sig[self] THEN {"Restart"}
                      ELSE {});
            if (rv = "eagain" /\ fresh[self]) owed := TRUE;
        };
        fresh[self] := FALSE;
        sig[self] := FALSE;
        got := "none";
        ret := "none";
        old := FALSE;
        intr := FALSE;
    };
}

\* poll() of /dev/esdm_random (esdm_cdev_poll) or /dev/esdm_pr
\* (esdm_cdev_pr_poll), until readable
fair process (pl \in Pollers)
    variables np = 0, rdbl = FALSE;
{
p0: while (np < MaxPolls) {
        np := np + 1;
        \* poll_wait(): queued before the condition
p1:     onQ := onQ \cup {self};
        if (self = "pp") onPrQ := onPrQ \cup {self};
        wk := wk \ {self};
        \* the poll function: the flag
p2:     if (~opF) {
            rdbl := FALSE;
            goto p2k;
        } else if (self # "pp") {
            \* esdm_cdev_poll(): readable, whatever the file flags
            rdbl := TRUE;
            if (self = "sp" /\ owed) viol := viol \cup {"SyncNoBackoff"};
            goto p4;
        };
        \* esdm_cdev_pr_poll(): not readable within the 50 ms
p3:     rdbl := ~prEmpty;
        if (rdbl /\ owed) viol := viol \cup {"PrNoBackoff"};
        goto p4;
        \* esdm_cdev_watch_kick()
p2k:    wPend := TRUE;
p4:     if (rdbl) {
            \* readable: poll_freewait()
            onQ := onQ \ {self};
            onPrQ := onPrQ \ {self};
            rdbl := FALSE;
        } else {
            \* poll_schedule_timeout(): until a wakeup triggers it
            await self \in wk;
            wk := wk \ {self};
            goto p2;
        };
    };
}

\* esdm_cdev_watch(), a delayed work item: never run twice at once
fair process (wa \in {Watch})
    variables ans = "none", wold = FALSE;
{
w0: while (TRUE) {
        await wPend;
        wPend := FALSE;
        \* esdm_cdev_egd_get_state()
w1:     with (a \in StateAns) ans := a;
        \* esdm_cdev_set_operational()
w2:     wold := opF;
        opF := ans = "op";
w3:     if (ans = "op" /\ ~wold) {
            wakeAll();
        } else if (ans # "op" /\ wold /\ Waiting) {
            wPend := TRUE;
        };
        ans := "none";
        wold := FALSE;
        \* done once operational, else again while somebody waits
w4:     if (~opF) {
w5:         if (Waiting) wPend := TRUE;
        };
    };
}

\* esdm_cdev_pr_wake(): the queued work wakes the pollers once no back-off
\* runs; while one runs it queues itself again for the rest of it
fair process (pw \in {PrWake})
{
x0: while (TRUE) {
        await prPend /\ ~prEmpty;
        prPend := FALSE;
        wk := wk \cup onPrQ;
    };
}

\* the ESDM, signals and time
fair process (e \in {Env})
{
e0: while (TRUE) {
        either {
            \* ESDM_CDEV_PR_RETRY_MS pass
            await prEmpty \/ owed \/ fresh # NoFresh;
            prEmpty := FALSE;
            owed := FALSE;
            fresh := NoFresh;
        } or {
            \* the ESDM stops, or starts again, not operational
            await ~good;
            srvUp := ~srvUp;
            srvOp := FALSE;
        } or {
            await ~good /\ srvUp;
            srvOp := ~srvOp;
        } or {
            await ~good;
            prData := ~prData;
        } or {
            await ~good /\ nsig < MaxSig;
            with (r \in {x \in Readers : pc[x] \notin {"r0", "Done"}
                                         /\ ~sig[x]})
                sig[r] := TRUE;
            nsig := nsig + 1;
        } or {
            await ~good;
            good := TRUE;
            srvUp := TRUE;
            srvOp := TRUE;
            prData := TRUE;
        } or {
            \* every read and poll() returned from a good ESDM: idle
            await good /\ \A p \in Readers \cup Pollers : pc[p] = "Done";
            skip;
        };
    };
}

} *)
\* BEGIN TRANSLATION
\* END TRANSLATION

-----------------------------------------------------------------------------
(* Safety *)

TypeOK ==
    /\ opF \in BOOLEAN
    /\ waiters \in 0..Cardinality(Readers)
    /\ onQ \subseteq Readers \cup Pollers
    /\ onPrQ \subseteq Pollers
    /\ wk \subseteq Readers \cup Pollers
    /\ wPend \in BOOLEAN /\ prEmpty \in BOOLEAN /\ prPend \in BOOLEAN
    /\ nsig \in 0..MaxSig
    /\ fresh \in [Readers -> BOOLEAN]
    /\ owed \in BOOLEAN
    /\ viol \subseteq {"Result", "Restart", "PrNoBackoff", "SyncNoBackoff"}

\* Every read returns data, -EAGAIN, -ERESTARTSYS, -ENOMEM or, from
\* /dev/esdm_urandom, the error of the ESDM: a blocking read of
\* /dev/esdm_random or /dev/esdm_pr waits for an ESDM it cannot reach, and
\* a read of /dev/esdm_pr with O_NONBLOCK gives data or -EAGAIN only.
ReadResult == "Result" \notin viol

\* A read returns -ERESTARTSYS only with a signal pending: without one the
\* system call is not restarted and the caller sees the value.
RestartSignal == "Restart" \notin viol

\* After a non-blocking prediction resistant read returned -EAGAIN because
\* it found nothing - no signal -, poll() of /dev/esdm_pr does not report
\* the device readable until the back-off of 50 ms that the read began or
\* found running has passed, or until a read records data. Recorded when
\* the poll function decides, from what the reads did in other steps.
PrBackoff == "PrNoBackoff" \notin viol

\* The same of poll() of /dev/esdm_random through a file opened with
\* O_SYNC. Not what the code does: esdm_cdev_poll() does not look at the
\* file flags. Only the configuration that shows it lists this property.
SyncBackoff == "SyncNoBackoff" \notin viol

\* esdm_cdev_waiters counts the readers in esdm_cdev_wait_operational().
WaitersCount ==
    waiters = Cardinality({r \in Readers :
                           pc[r] \in {"r8", "r9", "r10", "r11", "r12"}})

\* Nothing stays behind on the wait queues: a queued reader is in its
\* wait_event_interruptible(), a queued poller in its poll().
WaitQueue ==
    /\ \A r \in onQ \cap Readers : pc[r] \in {"r9", "r10", "r11"}
    /\ \A q \in onQ \cap Pollers : pc[q] \in {"p2", "p2k", "p3", "p4"}
    /\ onPrQ \subseteq onQ \cap {"pp"}

\* Once the ESDM is good, no reader sleeps for it to turn operational while
\* nothing but time can happen: somebody is left to wake it.
NoLostWakeup ==
    good /\ (\E r \in Readers : pc[r] = "r11" /\ r \notin wk /\ ~sig[r])
        => \/ \E q \in Readers : ENABLED rd(q)
           \/ \E q \in Pollers : ENABLED pl(q)
           \/ ENABLED wa(Watch)
           \/ ENABLED pw(PrWake)

-----------------------------------------------------------------------------
(* Liveness *)

\* Once the ESDM stays good, every read returns.
ReadsReturn ==
    <>[]good => \A r \in Readers :
                    [](pc[r] \notin {"r0", "Done"}
                       => <>(pc[r] \in {"r0", "Done"}))

\* Once the ESDM stays good, every poll() returns readable: no poller
\* sleeps on while the device is readable.
PollsReturn ==
    <>[]good => \A q \in Pollers :
                    [](pc[q] \notin {"p0", "Done"}
                       => <>(pc[q] \in {"p0", "Done"}))

\* A signal ends the read it finds, whatever the state of the ESDM: the
\* read returns, with data, -EAGAIN or -ERESTARTSYS.
SignalEnds == \A r \in Readers : [](sig[r] => <>(~sig[r]))

\* Once every read and poll() has returned, the watcher stops asking the
\* ESDM, whatever its state.
WatcherStops ==
    <>[](\A p \in Readers \cup Pollers : pc[p] = "Done")
        => <>[](pc[Watch] = "w0" /\ ~wPend)
=============================================================================
