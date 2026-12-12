---------------------------- MODULE EsdmKernelEs ----------------------------
(***************************************************************************)
(* The entropy buffer of the kernel module esdm_es: the per-CPU event      *)
(* rings of kernel/esdm_es/esdm_es_ring.[ch], filled by the interrupt and  *)
(* scheduler hooks through esdm_time_process() with the SP800-90B health   *)
(* tests of esdm_health.c, and emptied by the IOCTL reader through         *)
(* esdm_es_drbg_pool_extract() of esdm_es_drbg.c, with the resets of       *)
(* esdm_es_ring_reset() from health test failures and the notifiers, and   *)
(* with module exit. One step is one atomic variable access or one         *)
(* critical section; the labels name the C functions they come from.       *)
(*                                                                         *)
(* Abstractions:                                                           *)
(* - One entropy source: the interrupt and the scheduler source share the  *)
(*   ring code and the health code, each with a ring and health state of   *)
(*   its own. The model has one ring per CPU and one health state, those   *)
(*   of one source. A ring has N slots and holds N-1 events, as the code   *)
(*   with ESDM_DATA_NUM_VALUES. Timing values are left out: a slot holds a *)
(*   ghost event - whether it is unused, its write parity, and when it was *)
(*   sampled relative to the failures and resets.                          *)
(* - Contexts: an "irq" producer per CPU in IrqCpus runs in hard interrupt *)
(*   context, with interrupts off, and cannot be preempted: the interrupt  *)
(*   hook or, next to a "task" producer, the scheduler hook that a wakeup  *)
(*   from an interrupt calls. A "task" producer per CPU in TaskCpus is the *)
(*   scheduler hook called from try_to_wake_up() with preemption disabled; *)
(*   it disables interrupts, so that no interrupt nests into it. The IOCTL *)
(*   reader runs on CPU NC while it holds the ring lock, the notifiers and *)
(*   module exit on CPU 1; elsewhere the reader runs on any CPU. A task    *)
(*   context steps only while no interrupt runs on its CPU.                *)
(* - The health tests: a sample may fail the APT or the RCT (at most       *)
(*   MaxFail times in all) and may end an APT window (MaxWin times), so a  *)
(*   window lasts one sample or more; SB stands for                        *)
(*   ESDM_SP80090B_STARTUP_BLOCKS, which is 2 in the code and 1 in every   *)
(*   configuration but Blocks2, and the counter starts at StartBlocks:     *)
(*   SB as in the code, 0 for a startup test passed before, SB + 1 for the *)
(*   window of a failure whose reset is done. A failing sample may be      *)
(*   stored or dropped. The sample fails first and ends the window then,   *)
(*   as the APT does; the RCT failure of a sample that ended a window is   *)
(*   the failure of the CPU's next sample, which is dropped. A failure may *)
(*   be a permanent one (at most MaxPerm times): it sets the sticky flag   *)
(*   of the entropy source first, which is never cleared, and restarts the *)
(*   startup test like any failure. With the flag set, a sample is dropped *)
(*   before the tests and the startup test does not pass. The stuck test   *)
(*   and the RCT reset of a passing sample only drop samples and are left  *)
(*   out, as are the restart of the RCT and the APT window by a permanent  *)
(*   failure, the panic and the deferred messages.                         *)
(* - The reader asks for Blocks blocks of Need events each; a block is     *)
(*   credited when it collected Need events, the abstraction of the        *)
(*   oversampling arithmetic. esdm_es_ring_avail_events() is one step: it  *)
(*   only decides whether the request tries. drbg_seed()/drbg_generate()   *)
(*   may fail (SeedFail). NR readers stand for the descriptors of the      *)
(*   device, which the IOCTL mutex esdm_cdev_lock serializes.              *)
(* - Every context is bounded and ends: a state in which a context waits   *)
(*   and no other can step is a deadlock, which every configuration        *)
(*   checks; Termination states the same as a liveness property.           *)
(* - Not modelled: CPU hotplug (the online mask is all CPUs), the DRBG     *)
(*   registration work, last_timestamp, the timer GCD, the testing         *)
(*   interfaces, the reset an IOCTL asks for (under esdm_cdev_lock, one of *)
(*   the notifier resets at any time) and the reset of module exit, which  *)
(*   runs once the device is closed and the hooks are gone.                *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    NC,          \* CPUs
    N,           \* slots of a per-CPU ring
    IrqCpus,     \* CPUs with a producer in hard interrupt context
    TaskCpus,    \* CPUs with a scheduler hook producer in task context
    MaxEv,       \* samples per producer
    Need,        \* events a block needs to be credited
    Blocks,      \* blocks per request
    NR,          \* IOCTL readers: descriptors of the device, other ESDMs
    MaxReq,      \* requests per reader
    Fips,        \* fips_enabled: health tests and the startup gate
    SB,          \* ESDM_SP80090B_STARTUP_BLOCKS
    StartBlocks, \* sp80090b_startup_blocks at the start
    MaxFail,     \* health test failures
    MaxPerm,     \* of them permanent ones
    MaxWin,      \* APT windows completed
    MaxResets,   \* resets by the reboot, PM and vmgenid notifiers
    SeedFail,    \* drbg_seed() or drbg_generate() may fail
    Unload       \* module exit once the device is closed

Cpus == 1..NC
Slot == 0..N-1
NoCtx == 0
Cons == 100
ConsProcs == {Cons + 10 * i : i \in 0..NR-1}
Notif == 101
Exit == 102
Prods == IrqCpus \cup {10 + c : c \in TaskCpus}
NotifProcs == IF MaxResets > 0 THEN {Notif} ELSE {}
ExitProcs == IF Unload THEN {Exit} ELSE {}
IsIrq(p) == p \in IrqCpus
CpuOf(p) == IF p < 10 THEN p
            ELSE IF p < Cons THEN p - 10
            ELSE IF p \in ConsProcs THEN NC ELSE 1

Min(a, b) == IF a < b THEN a ELSE b
\* events between the read and the write position, as the code counts them
Dist(w, r) == IF w >= r THEN w - r ELSE N - r + w
Tag0 == [win |-> FALSE, fc |-> 0, rc |-> 0, sv |-> FALSE]
\* the requests read the sticky flag where a permanent failure can occur
PermStep == MaxPerm > 0

(* --algorithm EsdmKernelEs {
variables
    \* the ring: per-CPU positions, the staging, the lock and generation
    wp = [c \in Cpus |-> 0],
    rp = [c \in Cpus |-> 0],
    rpPend = [c \in Cpus |-> 0],        \* rp_pending
    mask = {},                          \* rp_pending_mask
    gen = 0,
    rpPendGen = 0,                      \* rp_pending_gen
    lock = NoCtx,                       \* ring->lock
    mtx = NoCtx,                        \* esdm_cdev_lock
    \* sp80090b_startup_blocks: APT windows still to pass
    blocks = StartBlocks,
    \* changes of the startup test whose reset is in progress
    pend = 0,
    \* permanent_failure: the sticky flag of the entropy source
    perm = FALSE,
    \* the CPUs: an interrupt runs, a task context disabled interrupts or
    \* preemption
    inIrq = [c \in Cpus |-> FALSE],
    irqOffT = [c \in Cpus |-> FALSE],
    taskOn = [c \in Cpus |-> NoCtx],
    \* the hook registered, the RCU readers in it, the ring arrays freed
    hook = TRUE,
    active = [p \in Prods |-> FALSE],
    freed = FALSE,
    \* ghosts: per slot unused, write parity and the event's tag; the tag
    \* of each producer's sample (sampled in a failure window, failures and
    \* resets before it, a reset while it was in flight) and whether it is
    \* in flight; failures, permanent failures detected, resets, ends of
    \* a window chosen, the startup
    \* test passed once; events stored, credited, and taken out of the
    \* rings - hashed by a block that was released, or discarded by a reset
    fr = [c \in Cpus |-> [i \in Slot |-> FALSE]],
    ver = [c \in Cpus |-> [i \in Slot |-> 0]],
    tg = [c \in Cpus |-> [i \in Slot |-> Tag0]],
    tagE = [p \in Prods |-> Tag0],
    infl = [p \in Prods |-> FALSE],
    fcnt = 0,
    pcnt = 0,
    rcnt = 0,
    wins = 0,
    passed = StartBlocks = 0,
    produced = 0,
    credited = 0,
    gone = 0,
    viol = {};

define {
    \* a task context steps only while no interrupt runs on its CPU
    Run(p) == IsIrq(p) \/ ~inIrq[CpuOf(p)]
    \* slot i holds an event not consumed: between rp and wp
    InRing(c, i) == Dist(i, rp[c]) < Dist(wp[c], rp[c])
    RECURSIVE SumAvail(_)
    SumAvail(S) == IF S = {} THEN 0
                   ELSE LET c == CHOOSE c \in S : TRUE
                        IN Dist(wp[c], rp[c]) + SumAvail(S \ {c})
    \* what a block takes from the slots it hashed: slots handed out or
    \* discarded before, slots overwritten since the collection, events of
    \* the window of a failure
    Bad(S) ==
        LET T(e) == tg[e[1]][e[2]]
            F == {e \in S : fr[e[1]][e[2]]}
        IN  (IF \E e \in S : ~fr[e[1]][e[2]] THEN {"Stale"} ELSE {})
            \cup (IF \E e \in S : ver[e[1]][e[2]] # e[3]
                  THEN {"Overwritten"} ELSE {})
            \cup (IF \E e \in F : T(e).win /\ ~T(e).sv
                  THEN {"Window"} ELSE {})
            \cup (IF \E e \in F : T(e).win THEN {"WindowSurv"} ELSE {})
    \* when the events a block hashed were sampled
    Tags(S) ==
        {[fc |-> tg[e[1]][e[2]].fc, rc |-> tg[e[1]][e[2]].rc,
          sv |-> tg[e[1]][e[2]].sv] : e \in {x \in S : fr[x[1]][x[2]]}}
    \* what a request credits of events sampled before the last of fs
    \* failures or of rs resets
    Old(H, fs, rs) ==
        (IF \E t \in H : t.fc < fs /\ ~t.sv THEN {"PreFail"} ELSE {})
        \cup (IF \E t \in H : t.rc < rs /\ ~t.sv THEN {"PreReset"} ELSE {})
}

\* raw_spin_lock_irqsave(&ring->lock): a task context disables interrupts
\* and preemption on its CPU
macro acq() {
    await lock = NoCtx /\ Run(self)
          /\ (IsIrq(self) \/ taskOn[CpuOf(self)] \in {NoCtx, self});
    lock := self;
    if (~IsIrq(self)) {
        irqOffT[CpuOf(self)] := TRUE;
        taskOn[CpuOf(self)] := self;
    };
}

\* raw_spin_unlock_irqrestore(), back to the state before the lock
macro rel() {
    lock := NoCtx;
    if (~IsIrq(self)) {
        irqOffT[CpuOf(self)] := self \in Prods;
        taskOn[CpuOf(self)] := IF self \in Prods THEN self ELSE NoCtx;
    };
}

\* esdm_es_ring_reset(): rp moves up to wp on every CPU, the generation
\* changes; a sample in flight is stored after it
macro resetBody() {
    gen := gen + 1;
    rcnt := rcnt + 1;
    gone := gone + SumAvail(Cpus);
    fr := [c \in Cpus |-> [i \in Slot |-> fr[c][i] /\ ~InRing(c, i)]];
    rp := wp;
    tagE := [q \in Prods |-> IF infl[q] THEN [tagE[q] EXCEPT !.sv = TRUE]
                             ELSE tagE[q]];
}

\* esdm_es_ring_reset()
procedure ringReset()
{
rr1: acq();
rr2: await Run(self);
     resetBody();
     rel();
     return;
}

\* the interrupt hook esdm_add_interrupt_randomness(), or the scheduler
\* hook esdm_sched_randomness(), each running esdm_time_process()
fair process (p \in Prods)
    variables n = 0, w = 0, r = 0, old = 0, res = -1, fl = FALSE,
              we = FALSE, st = TRUE, fno = 0, wfc = 0, pf = FALSE,
              late = FALSE;
{
pe0: while (n < MaxEv) {
         \* the hook fires, an RCU read-side critical section
         if (IsIrq(self)) {
             await ~inIrq[CpuOf(self)] /\ ~irqOffT[CpuOf(self)];
             inIrq[CpuOf(self)] := TRUE;
         } else {
             await ~inIrq[CpuOf(self)] /\ taskOn[CpuOf(self)] = NoCtx;
             taskOn[CpuOf(self)] := self;
             irqOffT[CpuOf(self)] := TRUE;
         };
         n := n + 1;
         active[self] := TRUE;
         if (~hook) {
             goto pe9;
         } else {
             \* random_get_entropy(): the sample is taken
             tagE[self] := [win |-> blocks = SB + 1, fc |-> fcnt,
                            rc |-> rcnt, sv |-> FALSE];
             infl[self] := TRUE;
         };
         \* esdm_apt_insert() / esdm_rct(): a failure restarts the startup
         \* test, esdm_sp80090b_startup_restart(), whose first step is
         \* esdm_sp80090b_change_begin(). esdm_health_test() drops the sample
         \* of a source that failed permanently, before the tests. A
         \* permanent failure, esdm_sp80090b_permanent_failure(), sets the
         \* flag in a step of its own and restarts with the next one. The
         \* ghost late: the sample went on into the tests although it found
         \* the flag of another sample set.
ht0:     await Run(self);
         if (perm /\ ~pf) {
             goto pe9;
         } else either {
             await ~pf;
             late := perm;
         } or {
             await Fips /\ fcnt < MaxFail /\ pcnt < MaxPerm /\ ~pf;
             late := perm;
             pcnt := pcnt + 1;
             pf := TRUE;
             perm := TRUE;
             goto ht0;
         } or {
             await Fips /\ (fcnt < MaxFail \/ pf);
             late := late \/ (perm /\ ~pf);
             fl := TRUE;
             pend := pend + 1;
             goto hp0;
         };
         \* the sample ends an APT window: esdm_sp80090b_startup(). The
         \* read of the counter is the step: the startup test passed,
         \* nothing to change and no change in progress.
ht2:     await Run(self);
         either {
             skip;
         } or {
             await Fips /\ wins < MaxWin;
             wins := wins + 1;
             we := TRUE;
             if (blocks = 0) goto ra1 else goto hp2;
         };
         \* esdm_es_ring_add(): load wp and rp; a failing sample may be
         \* dropped
ra1:     await Run(self);
         w := wp[CpuOf(self)];
         r := rp[CpuOf(self)];
         either st := TRUE or { await fl; st := FALSE };
         \* the full check, the slot and wp
ra2:     await Run(self);
         if (st /\ (w + 1) % N # r) {
             viol := viol
                 \cup (IF InRing(CpuOf(self), w) THEN {"Overrun"} ELSE {})
                 \cup (IF freed THEN {"UseAfterFree"} ELSE {})
                 \cup (IF late THEN {"PermStored"} ELSE {});
             fr[CpuOf(self)][w] := TRUE;
             ver[CpuOf(self)][w] := 1 - ver[CpuOf(self)][w];
             tg[CpuOf(self)][w] := tagE[self];
             wp[CpuOf(self)] := (w + 1) % N;
             produced := produced + 1;
         };
         \* the hook returns
pe9:     await Run(self);
         active[self] := FALSE;
         infl[self] := FALSE;
         if (IsIrq(self)) {
             inIrq[CpuOf(self)] := FALSE;
         } else {
             taskOn[CpuOf(self)] := NoCtx;
             irqOffT[CpuOf(self)] := FALSE;
         };
         w := 0;
         r := 0;
         old := 0;
         res := -1;
         fl := FALSE;
         we := FALSE;
         st := TRUE;
         fno := 0;
         wfc := 0;
         pf := FALSE;
         late := FALSE;
         goto pe0;
         \* a failure: the exchange, and the reset for the first failure
         \* of a window
hp0:     await Run(self);
         old := blocks;
         blocks := SB + 1;
         fcnt := fcnt + 1;
         fno := fcnt;
         if (old # SB + 1) {
             call ringReset();
             goto hp1;
         } else {
             goto hp1;
         };
         \* esdm_sp80090b_change_end()
hp1:     await Run(self);
         pend := pend - 1;
         goto ht2;
         \* ... the end of a window: esdm_sp80090b_change_begin(),
hp2:     await Run(self);
         pend := pend + 1;
         \* the decrement, and the reset when the window of a failure
         \* completed,
hp3:     await Run(self);
         res := blocks - 1;
         if (blocks > 0) blocks := blocks - 1;
         if (blocks = 0) passed := TRUE;
         wfc := fcnt;
         if (res = SB) {
             call ringReset();
             goto hp4;
         } else {
             goto hp4;
         };
         \* esdm_sp80090b_change_end()
hp4:     await Run(self);
         pend := pend - 1;
         goto ra1;
     };
}

\* esdm_cdev_ioctl() of ESDM_IRQ_ENT_BUF / ESDM_SCHED_ENT_BUF under
\* esdm_cdev_lock: esdm_es_drbg_pool_extract()
fair process (cs \in ConsProcs)
    variables nr = 0, g = 0, fseen = 0, b = 0, coll = 0, ci = 1,
              wpos = 0, staged = {}, ok = FALSE, valid = FALSE, rbad = {},
              htag = {}, pk = 0, ps = 0;
{
c0: while (nr < MaxReq) {
        \* esdm_cdev_ioctl(): mutex_lock(&esdm_cdev_lock)
        await mtx = NoCtx;
        mtx := self;
        nr := nr + 1;
        \* the ghost: the permanent failures detected before the request
        ps := pcnt;
        \* esdm_es_ring_gen(), before the startup test
c1:     acq();
c2:     await Run(self);
        g := gen;
        rel();
        \* esdm_sp80090b_startup_complete_es(): the sticky flag in a step
        \* of its own, then the counter
c3:     if (PermStep /\ pk = 0) {
            pk := 1;
            if (Fips /\ perm) goto c9 else goto c3;
        } else if (Fips /\ blocks # 0) {
            goto c9;
        } else if (Fips) {
            goto c3p;
        } else {
            fseen := fcnt;
        };
        \* esdm_es_drbg_avail_entropy()
c4:     if (SumAvail(Cpus) < Blocks * Need) goto c9;
cb:     while (b < Blocks) {
            \* esdm_es_ring_collect(): the generation of the staging
cl0:        acq();
cl1:        await Run(self);
            rpPendGen := gen;
            rel();
            \* per CPU: wp, then rp, then the staging
cl2:        while (ci <= NC /\ coll < Need) {
                wpos := wp[ci];
cl3:            with (rpos = rp[ci],
                      u = Min(Need - coll, Min(Dist(wpos, rpos), N))) {
                    if (u > 0) {
                        staged := staged \cup
                            {<<ci, (rpos + j) % N, ver[ci][(rpos + j) % N]>> :
                             j \in 0..u-1};
                        rpPend[ci] := (rpos + u) % N;
                        mask := mask \cup {ci};
                        coll := coll + u;
                    };
                    ci := ci + 1;
                };
            };
            \* too few: esdm_es_ring_discard(), the events stay
cl4:        if (coll < Need) {
                mask := {};
                goto c9;
            };
            \* drbg_seed() hashes the staged slots, drbg_generate()
hs1:        either {
                ok := TRUE;
                rbad := rbad \cup Bad(staged);
                htag := htag \cup Tags(staged);
            } or {
                await SeedFail;
                ok := FALSE;
            };
            \* esdm_es_ring_release(): publish only without a reset since
rl0:        acq();
rl1:        await Run(self);
            valid := gen = rpPendGen;
            if (gen = rpPendGen) {
                gone := gone + Cardinality(staged);
                fr := [c \in Cpus |->
                       [i \in Slot |->
                        fr[c][i]
                        /\ ~(c \in mask
                             /\ Dist(i, rp[c]) < Dist(rpPend[c], rp[c]))]];
                rp := [c \in Cpus |-> IF c \in mask THEN rpPend[c] ELSE rp[c]];
            };
            rel();
rl2:        mask := {};
            if (~(valid /\ ok)) {
                goto c9;
            } else {
                b := b + 1;
                coll := 0;
                ci := 1;
                staged := {};
                valid := FALSE;
                ok := FALSE;
            };
        };
        \* the startup test once more, before the generation
cf0:    if (PermStep /\ pk < 2) {
            pk := 2;
            if (Fips /\ perm) goto c9 else goto cf0;
        } else if (Fips /\ blocks # 0) {
            goto c9;
        } else if (Fips) {
            fseen := fcnt;
            goto cfp;
        } else {
            fseen := fcnt;
        };
        \* the generation across the whole request; the ghost: what the
        \* request credits, against the failures before its last startup
        \* check and the resets up to now, and whether the startup test
        \* runs without a failure since that check
cf1:    acq();
cf2:    await Run(self);
        if (gen = g) {
            viol := viol \cup rbad \cup Old(htag, fseen, rcnt)
                         \cup (IF ps > 0 THEN {"PostPerm"} ELSE {})
                         \cup (IF Fips /\ blocks # 0 /\ fcnt = fseen
                               THEN {"Startup"} ELSE {});
            credited := credited + Blocks * Need;
        };
        rel();
c9:     mtx := NoCtx;
        b := 0;
        coll := 0;
        ci := 1;
        wpos := 0;
        staged := {};
        ok := FALSE;
        valid := FALSE;
        rbad := {};
        htag := {};
        g := 0;
        fseen := 0;
        pk := 0;
        ps := 0;
        goto c0;
        \* no reset in progress either, read after the counter
c3p:    if (pend # 0) {
            goto c9;
        } else {
            fseen := fcnt;
            goto c4;
        };
cfp:    if (pend # 0) goto c9 else goto cf1;
    };
}

\* the reboot, PM and vmgenid notifiers: esdm_es_mgr_irq_reset()
fair process (nt \in NotifProcs)
    variables k = 0;
{
nf0: while (k < MaxResets) {
         k := k + 1;
         call ringReset();
     };
}

\* esdm_es_irq_module_exit() once the device is closed: unregister the
\* hook, synchronize_rcu(), free the arrays
fair process (ex \in ExitProcs)
{
ex0: await \A q \in ConsProcs : pc[q] = "Done";
     hook := FALSE;
ex1: await \A q \in Prods : ~active[q];
ex2: freed := TRUE;
}

} *)
\* BEGIN TRANSLATION
\* END TRANSLATION

-----------------------------------------------------------------------------
(* Safety *)

TypeOK ==
    /\ wp \in [Cpus -> Slot]
    /\ rp \in [Cpus -> Slot]
    /\ blocks \in 0..SB+1
    /\ pend \in 0..Cardinality(Prods)
    /\ passed \in BOOLEAN
    /\ gone \in Nat
    /\ lock \in Prods \cup ConsProcs \cup {Notif, Exit, NoCtx}
    /\ produced <= Cardinality(Prods) * MaxEv

\* A producer never writes a slot that holds an event not consumed.
NoOverrun == "Overrun" \notin viol

\* Every credited block hashed events that were never handed out or
\* discarded before: no double credit when readers, producers and resets
\* race.
NoStaleCredit == "Stale" \notin viol

\* No slot of a credited block was overwritten between its collection and
\* the hash.
HashIntact == "Overwritten" \notin viol

\* The entropy credited never exceeds the events stored by the producers,
\* each one passed by the health tests.
CreditBound == credited <= produced

\* No credited event was sampled before a reset that completed before the
\* request compared the generation at its end - before the request or
\* during it -, but for one stored concurrently with a reset.
NoPreResetCredit == "PreReset" \notin viol

\* No credited event was sampled before a health test failure that came
\* before the request's last check of the startup test, but for one stored
\* concurrently with a reset.
NoPreFailureCredit == "PreFail" \notin viol

\* No credited event was sampled within the APT window of a failure, which
\* the window's completion discards, but for one stored concurrently with a
\* reset.
NoWindowCredit == "Window" \notin viol
NoWindowCreditStrict == "WindowSurv" \notin viol

\* esdm_es_ring_reset(): what survives a reset is the event each producer
\* stores concurrently with it, at most one per producer context of a CPU.
SurvivorBound ==
    \A c \in Cpus :
        Cardinality({i \in Slot : InRing(c, i) /\ fr[c][i]
                                   /\ tg[c][i].rc < rcnt})
            <= Cardinality({q \in Prods : CpuOf(q) = c})

\* No interrupt spins on the ring lock held by a task context of its own
\* CPU, which cannot run before the interrupt returns.
NoSelfDeadlock ==
    ~\E q \in IrqCpus :
        /\ pc[q] = "rr1"
        /\ lock \notin {NoCtx, q}
        /\ ~IsIrq(lock)
        /\ CpuOf(lock) = q

\* No producer writes the ring arrays after module exit freed them.
NoUseAfterFree == "UseAfterFree" \notin viol

\* The rings lose no event and hand none out twice: every event stored is
\* in a ring until a block that hashed it is released, or a reset discards
\* it. The count of a release is what the block staged for the hash, not
\* what the read position moved by. By design, an event is not stored when
\* its ring is full, and the events of a released block are gone also when
\* the DRBG or the request fails after that.
NoEventLost == produced = SumAvail(Cpus) + gone

\* The events a ring holds, sampled before the given point and not stored
\* concurrently with a reset.
Held(Before(_)) ==
    {e \in Cpus \X Slot : /\ InRing(e[1], e[2]) /\ fr[e[1]][e[2]]
                          /\ ~tg[e[1]][e[2]].sv /\ Before(tg[e[1]][e[2]])}

\* The reset at the failure itself: once esdm_sp80090b_startup_restart()
\* of the first failure of a window did its reset, no ring holds an event
\* sampled before that failure, but for one stored concurrently with a
\* reset.
FailureDiscards ==
    \A q \in Prods :
        pc[q] \in {"hp1", "ht2"} /\ fl[q] /\ old[q] # SB + 1
            => LET Before(t) == t.fc < fno[q] IN Held(Before) = {}

\* The reset at the end of the window of a failure: once
\* esdm_sp80090b_startup() did it, no ring holds an event sampled within
\* that window, with the same exception.
WindowDiscards ==
    \A q \in Prods :
        pc[q] \in {"hp4", "ra1"} /\ we[q] /\ res[q] = SB
            => LET Before(t) == t.win /\ t.fc <= wfc[q] IN Held(Before) = {}

\* Nothing is credited before the startup test passed for the first time.
StartupGate == credited > 0 => passed

\* A permanent failure is sticky: no request that begins after a permanent
\* failure was detected is credited, whatever the source delivers and
\* however many APT windows it completes since.
NoPermanentCredit == "PostPerm" \notin viol

\* ... and the source delivers nothing: a sample that enters
\* esdm_health_test() after the flag of a permanent failure was set is not
\* stored. The sample that set the flag itself may be.
NoPermanentStore == "PermStored" \notin viol

\* Nothing is credited while the startup test runs, also after a failure
\* restarted it: at the credit the counter is zero, unless a failure
\* re-armed it after the request's last check of the startup test.
NoStartupCredit == "Startup" \notin viol

\* The early return of esdm_sp80090b_startup(): while the startup test has
\* passed and no failure began, no change is in progress - the windows that
\* end at runtime fail no request.
NoIdleChange ==
    StartBlocks = 0 /\ fcnt = 0 /\ (\A q \in Prods : ~fl[q]) => pend = 0

-----------------------------------------------------------------------------
(* Liveness: Termination of the translation, every context finishes -  *)
(* no request, hook, notifier or module exit spins or waits forever. *)

-----------------------------------------------------------------------------
(* State constraints for three CPUs. TwoStalled is the scenario of two     *)
(* resets outstanding at once: only the first producer fails, and it ends  *)
(* no window; the others sample after that failure, which comes after the  *)
(* request began. FewSamples keeps the roles and leaves the order free:   *)
(* only the first producer fails, and it ends no window; the first and    *)
(* the second take one sample.                                            *)
TwoStalled ==
    /\ \A q \in Prods : fl[q] => q = 1
    /\ \A q \in Prods : we[q] => q # 1
    /\ \A q \in Prods \ {1} : n[q] > 0 => fcnt > 0
    /\ fcnt > 0 => \A q \in ConsProcs : nr[q] > 0

FewSamples ==
    /\ \A q \in Prods : fl[q] => q = 1
    /\ \A q \in Prods : we[q] => q # 1
    /\ n[1] <= 1
    /\ n[2] <= 1
=============================================================================
