----------------------------- MODULE EsdmReseed -----------------------------
(***************************************************************************)
(* Reseeding and output of the ESDM DRNG manager: esdm/esdm_drng_mgr.c and *)
(* the seeding state of esdm/esdm_es_mgr.c, at the granularity of their    *)
(* locks and atomics. One step is one atomic variable access or one        *)
(* critical section; the labels name the C functions they come from.      *)
(*                                                                         *)
(* Abstractions:                                                           *)
(* - Entropy is counted in units (128 bits, 64 with SP800-90C oversampling *)
(*   in Osr.cfg, 16 where NtgMin = 15); a collection credits any amount    *)
(*   from Yield up to what it asks for, so that esdm_get_seed_buffers()    *)
(*   skipping the sources is the yield 0. Entropy only: the length of the  *)
(*   seed material is not counted.                                         *)
(* - Output is counted in units of 2^15 bits, the bit limits in the same.  *)
(* - The reseed interval and the request counter are one flag, due, which *)
(*   the environment raises at any time.                                   *)
(*   With PerRequest the interval is zero seconds, the mode in which every *)
(*   request reseeds its DRNG first: one that does not wait takes no      *)
(*   chunk when it cannot, and none takes a chunk after a seed operation   *)
(*   that failed. The mode is fixed per configuration.                     *)
(* - The worker's waits and retry backoffs are left out: each reseed or    *)
(*   bring-up runs on a task thread, and a pass that would start none is   *)
(*   no step. Wakeups only shorten waits and are left out as well.         *)
(* - A blocking request that waits for the operational state seeds again   *)
(*   itself while no reseed worker is on duty, in the code at the interval *)
(*   of the ES monitor: a step it may take whenever it waits.              *)
(* - esdm_reset() is called after a VM generation change, by the thread    *)
(*   of esdm_es_events.c, followed by                                      *)
(*   esdm_force_fully_seeded_all_drbgs(); the admin process runs both at   *)
(*   any time. A reset voids the entropy collected before it: the ghosts   *)
(*   count a collection made before the entropy sources were reset as      *)
(*   nothing once the DRNG it is injected into was reset.                  *)
(* - The environment is bounded: every requester may stop after any of its *)
(*   calls, and time lets a reseed fall due MaxDue times or, with AnyDue,  *)
(*   any number of times until it stops. With all of it stopped the model  *)
(*   comes to rest in the state Quiet, where only the stutter step of the  *)
(*   environment is left; any other state without a step is a deadlock.    *)
(* - A request to a node DRNG is one chunk, one to the initial DRNG is     *)
(*   split where its budget ends a chunk: ESDM_DRNG_MAX_REQSIZE is left    *)
(*   out. The ES monitor seeds whenever a DRNG is not fully seeded; in the *)
(*   code only when a source it polls delivers.                            *)
(* - Not modelled: the request count limit, esdm_get_seed(), shutdown,     *)
(*   DRNG allocation, the node array lock and the self test gate.          *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    NN,         \* DRNGs serving nodes; node 0 is the initial DRNG
    Req,        \* requester threads
    ReqKinds,   \* calls they make: "full", "fnb", "nb", "pr", "prnb"
    ReqSizes,   \* sizes of "full", "fnb" and "nb" requests, output units
    PRSizes,    \* request sizes of "pr" and "prnb", entropy units
    SS,         \* security strength, entropy units
    InitAdd,    \* initial seed oversampling, entropy units
    Osr,        \* entropy source oversampling, entropy units
    ES,         \* entropy sources credited with entropy, "jent" the Jitter RNG
    Yield,      \* entropy one source may credit per collection, has 0
    Ntg1,       \* es_jent_ntg1: NtgMin bits of the Jitter RNG for a full
                \* seed
    NtgMin,     \* ESDM_AIS2031_NPTRNG_MIN_ENTROPY, entropy units
    Budgeted,   \* drng_max_reseed_bits configured (SP800-90C, DRG.4)
    MaxBits,    \* drng_max_reseed_bits, output units
    ThreshBits, \* drng_reseed_threshold_bits, output units
    Worker,     \* the asynchronous reseed worker is on duty
    Tasks,      \* its task threads, one per Jitter RNG collector
    Monitor,    \* the ES monitor triggers seedings
    MaxResets,  \* esdm_reset() calls, each followed by
                \* esdm_force_fully_seeded_all_drbgs()
    MaxForces,  \* esdm_drng_force_reseed() calls
    MaxDue,     \* times a reseed falls due by time
    AnyDue,     \* ... or any number of times, until time stops
    InjectFail, \* drng_seed() may fail
    PerRequest, \* the reseed interval is zero seconds
    CountPasses, \* a ghost counts the collections an emergency reseeding
                \* adds up; off, the count stays 0
    Liveness    \* the environment eventually turns good

PR == NN
Nodes == 0..NN-1
Drngs == 0..NN
NoProc == "none"
NoDrng == -1
NoTask == -1
Bringup == -2

WorkerProcs == IF Worker THEN {"worker"} ELSE {}
TaskProcs == IF Worker THEN Tasks ELSE {}
MonProcs == IF Monitor THEN {"monitor"} ELSE {}
AdminProcs == IF MaxResets + MaxForces > 0 THEN {"admin"} ELSE {}
AllProcs == Req \cup WorkerProcs \cup TaskProcs \cup MonProcs \cup AdminProcs
            \cup {"env"}

Min(a, b) == IF a < b THEN a ELSE b
SetMax(S) == CHOOSE x \in S : \A y \in S : y <= x
Big == 1000
\* A node DRNG starts a chunk below the maximum and completes it
UCap == MaxBits + SetMax(ReqSizes)
\* Ghost entropy counters saturate above every threshold they are held to
FCap == SS + InitAdd
\* Per source only NtgMin matters, and only with NTG.1
ECap == IF Ntg1 THEN NtgMin ELSE 0

RECURSIVE SumSet(_, _)
SumSet(v, S) == IF S = {} THEN 0
                ELSE LET x == CHOOSE x \in S : TRUE IN v[x] + SumSet(v, S \ {x})
\* The AIS 20/31 NTG.1 seeding rule of esdm_fully_seeded(): the Jitter RNG
\* in its NTG.1 mode alone counts
Ntg1Full(v) == v["jent"] >= NtgMin
Delivered(v) == Cardinality({x \in ES : v[x] > 0})
\* esdm_fully_seeded_progress(): collections like v get closer to the full
\* seed. NTG.1 counts the Jitter RNG, so the other sources never get there.
Progress(dfi, v) == IF Ntg1 /\ dfi THEN v["jent"] > 0
                    ELSE Delivered(v) >= 1
\* Collections an emergency reseeding adds up at most: every one credits
\* the smallest yield at least, towards the entropy in all and, with
\* NTG.1, to the Jitter RNG still short of NtgMin.
MinYield == CHOOSE y \in Yield \ {0} : \A z \in Yield \ {0} : y <= z
Ceil(a, b) == (a + b - 1) \div b
PassBound == Ceil(SS + InitAdd + Osr, MinYield)
             + (IF Ntg1 THEN Ceil(NtgMin, MinYield) ELSE 0)
AddV(a, b) == [x \in ES |-> IF a[x] + b[x] > ECap THEN ECap ELSE a[x] + b[x]]
ZeroV == [x \in ES |-> 0]

\* The worker looks at node 1 first and at node 0 last
PassOrder == [i \in 1..NN |-> i % NN]
RECURSIVE FirstK(_, _, _)
\* The first k nodes in PassOrder from position i on that are in S
FirstK(S, k, i) ==
    IF i > NN \/ k = 0 THEN <<>>
    ELSE IF PassOrder[i] \in S THEN <<PassOrder[i]>> \o FirstK(S, k - 1, i + 1)
    ELSE FirstK(S, k, i + 1)
TaskList == CHOOSE s \in [1..Cardinality(TaskProcs) -> TaskProcs] :
                \A i, j \in DOMAIN s : i # j => s[i] # s[j]
InSeq(s, S) == SelectSeq(s, LAMBDA x : x \in S)

(* --algorithm EsdmReseed {
variables
    fs = [d \in Drngs |-> FALSE],          \* fully_seeded
    force = [d \in Drngs |-> FALSE],       \* force_reseed
    initiated = [d \in Drngs |-> FALSE],
    used = [d \in Drngs |-> 0],            \* request_bits_since_fully_seeded
    due = [d \in Drngs |-> FALSE],         \* reseed interval or count
    lock = [d \in Drngs |-> NoProc],       \* drng->lock
    seedLock = [d \in Drngs |-> NoProc],   \* drng->seed_lock
    operational = FALSE,                   \* esdm_state.esdm_operational
    allSeeded = FALSE,                     \* all_online_nodes_seeded
    reseedRunning = [d \in Drngs |-> FALSE],
    running = 0,                           \* esdm_drng_reseed_running
    bringups = 0,                          \* esdm_drng_reseed_bringups
    task = [t \in TaskProcs |-> NoTask],
    prLock = NoProc,                       \* esdm_pr_lock
    resets = 0,                            \* calls of esdm_reset() made
    forces = 0,                            \* ... of esdm_drng_force_reseed()
    dues = 0,                              \* reseeds fallen due by time
    resetGen = [d \in Drngs |-> 0],        \* reset_generation
    esGen = 0,          \* resets of the entropy sources, a ghost
    swRet = [p \in AdminProcs |-> FALSE],  \* result of seedWork
    good = FALSE,       \* sources deliver, collectors free, no failures
    \* return values of the procedures
    rv = [p \in AllProcs |-> 0],
    injRet = [p \in AllProcs |-> 0],
    \* esdm_drng_get_reseed(): 0, -2 for -EAGAIN, -3 for -EFAULT
    gret = [p \in Req |-> 0],
    \* ghosts: entropy injected since the last output or reset, in all and
    \* per source; whether the seed a DRNG serves from met the seeding rule;
    \* the output since the last seed that met it; the DRNG a requester
    \* asked the reseed of for its next chunk, and whether a seed operation
    \* of that DRNG succeeded since; properties violated
    freshOut = [d \in Drngs |-> 0],
    freshES = [d \in Drngs |-> ZeroV],
    goodSeed = [d \in Drngs |-> FALSE],
    outSince = [d \in Drngs |-> 0],
    watch = [p \in Req |-> NoDrng],
    tried = [p \in Req |-> FALSE],
    viol = {};

define {
    \* esdm_drng_budget()
    Budget(d, u) ==
        IF ~Budgeted THEN Big
        ELSE LET m == IF d = 0 THEN Min(MaxBits, ThreshBits) ELSE MaxBits
             IN IF u < m THEN m - u ELSE 0
    UsedAfter(u, t) == IF Budgeted THEN Min(u + t, UCap) ELSE 0
    \* esdm_drng_must_reseed()
    MustReseed(d) == \/ PerRequest \/ due[d] \/ force[d]
                     \/ (Budgeted /\ used[d] >= ThreshBits)
    \* esdm_drng_check_disable_threshold() without the request count limit
    Disable(d) == Budgeted /\ used[d] >= MaxBits
    \* esdm_drng_reseed_due()
    ReseedDue(d) == fs[d] /\ (\/ Budget(d, used[d]) = 0
                              \/ ~PerRequest /\ MustReseed(d))
    \* esdm_get_seed_entropy_osr()
    SeedReq(dfi, fe) ==
        SS + (IF dfi THEN InitAdd ELSE 0) + (IF fe THEN Osr ELSE 0)
    \* do_full_init of esdm_drng_seed_es()
    Dfi(d) == IF d = PR THEN ~initiated[PR] ELSE ~fs[d]
    \* Entropy needed to be declared fully seeded: an unseeded DRNG and the
    \* first seed of the PR DRNG need the initial seed size.
    Need(d) == SS + (IF Dfi(d) THEN InitAdd ELSE 0)
    \* esdm_fully_seeded(): cv per source, ct in all
    FullTest(dfi, ct, cv) ==
        IF Ntg1 /\ dfi THEN Ntg1Full(cv) ELSE ct >= SeedReq(dfi, FALSE)
    \* what one collection credits, per source
    Collect(req) == IF good THEN {[x \in ES |-> req]}
                    ELSE [ES -> {y \in Yield : y <= req}]
    InjOK == IF InjectFail /\ ~good THEN BOOLEAN ELSE {TRUE}
    \* tried after a seed operation of d succeeded
    Fresh(d) == [p \in Req |-> tried[p] \/ watch[p] = d]
    \* The seeding rule met by the entropy injected since the last output,
    \* counting this injection of yv
    Legit(d, yv) ==
        IF Ntg1 /\ Dfi(d) THEN Ntg1Full(AddV(freshES[d], yv))
        ELSE Min(freshOut[d] + SumSet(yv, ES), FCap) >= Need(d)
    \* Entropy only: the seed material is longer, every source fills its
    \* slot with the data of what is asked for. NTG.1 judges the seed of a
    \* DRNG not fully seeded by its own rule, 240 bits of entropy from the
    \* NTG.1 Jitter RNG, in at least 256 bits of material.
    CreditViol(d, full, yv) ==
        IF ~full THEN {}
        ELSE IF Ntg1 /\ Dfi(d)
        THEN IF Ntg1Full(AddV(freshES[d], yv)) THEN {} ELSE {"Ntg1Seed"}
        ELSE IF Min(freshOut[d] + SumSet(yv, ES), FCap) < Need(d)
        THEN {"CreditSinceOutput"} ELSE {}
    \* What the reseed worker starts in a pass: the reseeds due, node 0 (the
    \* initial DRNG) last, then one bring-up per unseeded DRNG, counting
    \* those under way, while task threads are free
    FreeTasks == InSeq(TaskList, {x \in TaskProcs : task[x] = NoTask})
    Starts == FirstK({d \in Nodes : ~reseedRunning[d] /\ ReseedDue(d)},
                     Len(FreeTasks), 1)
    Unseeded == Cardinality({d \in Nodes : ~fs[d]})
    NewBringups == Min(IF Unseeded > bringups THEN Unseeded - bringups ELSE 0,
                       Len(FreeTasks) - Len(Starts))
    \* The final state: the requesters and the administrator are done, the
    \* worker, its tasks and the ES monitor wait for work.
    Quiet ==
        /\ \A p \in Req \cup AdminProcs : pc[p] = "Done"
        /\ \A p \in TaskProcs : pc[p] = "tk0" /\ task[p] = NoTask
        /\ \A p \in WorkerProcs : pc[p] = "wk"
        /\ \A p \in MonProcs : pc[p] = "mo0"
}

\* esdm_unset_fully_seeded(), the caller holds lock[ud]
procedure unset(ud)
{
us1: fs[ud] := FALSE;
     goodSeed[ud] := FALSE;
us2: allSeeded := FALSE;
     if (ud = 0) operational := FALSE;
     return;
}

\* esdm_drngs_note_all_seeded()
procedure noteAll()
{
na1: allSeeded := TRUE;
na2: if (\E d \in Nodes : ~fs[d]) allSeeded := FALSE;
     return;
}

\* esdm_drng_seed_es(): the caller holds lock[sd], or with lockMode it is
\* taken for each injection, and passes do_full_init and forced as it finds
\* them.
\* Each pass of se1 is one collection and one esdm_drng_inject(). Returns
\* the entropy injected in injRet. With lockMode the collections are made
\* without the lock: ep is the reset generation of the DRNG and eg the one of
\* the entropy sources when a collection begins, here with the call and with
\* the step of the injection before.
procedure seedEs(sd, lockMode, dfi, forced, ep, eg)
    variables coll = 0, collV = ZeroV, injd = 0, seeded = FALSE, passes = 0;
{
se1: if (lockMode) await lock[sd] = NoProc;
     with (req = SeedReq(dfi, ~dfi /\ sd = PR),
           \* one taken out of the fully seeded state needs more
           dfi2 = dfi \/ (lockMode /\ ~fs[sd]),
           yv \in Collect(req),
           ok \in InjOK,
           \* esdm_reset() since the collection began: no credit for it
           \* nor for the ones before
           stale = lockMode /\ ep # resetGen[sd],
           y = IF stale THEN 0 ELSE SumSet(yv, ES),
           c = IF stale THEN 0 ELSE Min(coll + y, FCap + Osr),
           cv = IF stale THEN ZeroV ELSE AddV(collV, yv),
           full = FullTest(dfi2, c, cv) /\ (sd # PR \/ dfi2 \/ c >= req),
           \* the emergency reseeding loop goes on, not after a failed
           \* seed operation
           again = forced /\ ok /\ ~full /\ Progress(dfi2, yv),
           \* ghost: the collections added up, counted as coll is
           np = IF ~CountPasses \/ stale THEN 0
                ELSE IF ok THEN Min(passes + 1, PassBound + 1)
                ELSE passes,
           spin = IF again /\ np > PassBound THEN {"SeedSpins"} ELSE {},
           seeded2 = seeded \/ ok,
           injd2 = IF ok THEN Min(injd + y, FCap + Osr) ELSE injd,
           \* ghost: what the collection is worth, nothing if it was made
           \* before the sources were reset and the DRNG has been reset
           gv = IF (IF lockMode THEN eg ELSE esGen) < resetGen[sd]
                THEN ZeroV ELSE yv,
           g = SumSet(gv, ES)) {
         if (ok) {
             viol := viol \cup CreditViol(sd, full, gv) \cup spin;
             goodSeed[sd] := IF full THEN Legit(sd, gv)
                             ELSE fs[sd] /\ goodSeed[sd];
             freshOut[sd] := Min(freshOut[sd] + g, FCap);
             freshES[sd] := AddV(freshES[sd], gv);
             if (full) used[sd] := 0;
             if (full /\ Legit(sd, gv)) outSince[sd] := 0;
             due[sd] := FALSE;
             force[sd] := FALSE;
             if (~fs[sd] /\ full) {
                 fs[sd] := TRUE;
                 initiated[sd] := TRUE;
             };
             tried := Fresh(sd);
         } else {
             force[sd] := TRUE;
         };
         if (again) {
             dfi := dfi2;
             passes := np;
             coll := c;
             collV := cv;
             seeded := seeded2;
             injd := injd2;
             ep := resetGen[sd];
             eg := esGen;
             goto se1;
         } else if (lockMode /\ seeded2 /\ sd = 0) {
             goto se2;
         } else {
             \* esdm_init_ops(), under the lock the caller holds
             if (seeded2 /\ sd = 0 /\ (fs[0] \/ (ok /\ full)))
                 operational := TRUE;
             if (sd = PR) injRet[self] := injd2;
             return;
         };
     };
     \* esdm_init_ops(), the lock taken again
se2: await lock[0] = NoProc;
     if (fs[0]) operational := TRUE;
     return;
}

\* esdm_drng_seed()
procedure seed(sdd)
{
sdA: await lock[sdd] = NoProc;
     lock[sdd] := self;
     call seedEs(sdd, FALSE, Dfi(sdd), force[sdd] \/ Dfi(sdd), 0, 0);
sdB: lock[sdd] := NoProc;
     return;
}

\* esdm_drng_reseed_seed_locked(), the caller holds seedLock[rsd]
procedure reseedLocked(rsd)
    variables rep = 0, reg = 0;
{
rs0: if (rsd = PR \/ ~fs[rsd]) {
         call seed(rsd);
         return;
     } else if (Budget(rsd, used[rsd]) = 0) {
         \* spent: forced, adding up collections, locked per injection
         force[rsd] := TRUE;
         call seedEs(rsd, TRUE, Dfi(rsd), TRUE, resetGen[rsd], esGen);
         return;
     } else {
         \* the collection begins, without the lock
         rep := resetGen[rsd];
         reg := esGen;
     };
     \* the injection under the lock
rs1: await lock[rsd] = NoProc;
     with (yv \in Collect(SS), ok \in InjOK,
           y = SumSet(yv, ES),
           \* esdm_reset() since the collection began: no credit
           stale = rep # resetGen[rsd],
           full = ~stale /\ FullTest(~fs[rsd], y, yv),
           gv = IF reg < resetGen[rsd] THEN ZeroV ELSE yv,
           g = SumSet(gv, ES)) {
         if (ok) {
             viol := viol \cup CreditViol(rsd, full, gv);
             goodSeed[rsd] := IF full THEN Legit(rsd, gv)
                              ELSE fs[rsd] /\ goodSeed[rsd];
             freshOut[rsd] := Min(freshOut[rsd] + g, FCap);
             freshES[rsd] := AddV(freshES[rsd], gv);
             if (full) used[rsd] := 0;
             if (full /\ Legit(rsd, gv)) outSince[rsd] := 0;
             due[rsd] := FALSE;
             force[rsd] := FALSE;
             if (~fs[rsd] /\ full) {
                 fs[rsd] := TRUE;
                 initiated[rsd] := TRUE;
             };
             if (rsd = 0 /\ (fs[rsd] \/ full)) operational := TRUE;
             tried := Fresh(rsd);
         } else {
             force[rsd] := TRUE;
             \* the result of a DRNG that keeps serving, for getReseed
             if (PerRequest /\ self \in Req) gret[self] := -3;
         };
     };
     return;
}

\* __esdm_drng_seed_work(); its result, whether the DRNG is fully seeded now
\* or all are, is kept for esdm_force_fully_seeded_all_drbgs() only: for the
\* worker it sets the retry backoff, which is left out
procedure seedWork(swForce, swWait)
    variables i = 0, sel = NoTask, busy = NoTask;
{
sw1: while (i < NN) {
         if (fs[i]) {
             i := i + 1;
         } else if (seedLock[i] # NoProc) {
             if (busy = NoTask) busy := i;
             i := i + 1;
         } else {
             \* trylock and the look again: only a holder of seedLock[i]
             \* makes it fully seeded
             seedLock[i] := self;
             sel := i;
             i := NN;
         };
     };
sw2: if (sel # NoTask) {
         if (~fs[sel]) {
             if (swForce) force[sel] := TRUE;
             call seed(sel);
         };
sw3:     seedLock[sel] := NoProc;
         if (self \in AdminProcs) swRet[self] := fs[sel];
         return;
     } else if (busy # NoTask /\ swWait) {
         \* only a caller that may wait does, if no other is left
         await seedLock[busy] = NoProc;
         seedLock[busy] := self;
         sel := busy;
         goto sw2;
     } else if (busy # NoTask) {
         if (self \in AdminProcs) swRet[self] := FALSE;
         return;
     } else {
         if (self \in AdminProcs) swRet[self] := TRUE;
         call noteAll();
         return;
     };
}

\* esdm_drng_seed_work_try()
procedure seedWorkTry()
{
swt: either {
         call seedWork(FALSE, FALSE);
         return;
     } or {
         \* no Jitter RNG collector free
         await ~good;
         return;
     };
}

\* esdm_force_fully_seeded()
procedure forceFS()
{
ff: if (allSeeded) {
        return;
    } else {
        call seedWork(TRUE, TRUE);
        return;
    };
}

\* esdm_force_fully_seeded_all_drbgs(): one DRNG per pass, until a pass
\* does not fully seed its DRNG or esdm_es_reseed_wanted() finds all seeded
\* or too little entropy
procedure forceAll()
{
fa0: if (allSeeded) return;
fa1: call seedWork(TRUE, TRUE);
fa2: with (avail \in IF good THEN {TRUE} ELSE BOOLEAN) {
         if (swRet[self] /\ ~allSeeded /\ avail) {
             goto fa1;
         } else {
             return;
         };
     };
}

\* esdm_drng_get_reseed() of a node or the initial DRNG, its result in
\* gret. The interval is read several times, by esdm_drng_must_reseed(),
\* esdm_drng_reseed_async_capable() and for the result: one read here, the
\* mode is fixed.
procedure getReseed(rd, rnb)
{
gr0: if (~MustReseed(rd)) {
         return;
     } else if (rd # 0 /\ Worker /\ ~PerRequest) {
         \* left to the worker, esdm_drng_reseed_kick()
         return;
     } else if (rnb) {
         either {
             await seedLock[rd] = NoProc;
             seedLock[rd] := self;
             if (MustReseed(rd)) call reseedLocked(rd);
         } or {
             \* being seeded, or no Jitter RNG collector free
             await seedLock[rd] # NoProc \/ ~good;
             force[rd] := TRUE;
             if (PerRequest) gret[self] := -2;
             return;
         };
     } else {
         await seedLock[rd] = NoProc;
         seedLock[rd] := self;
         if (MustReseed(rd)) call reseedLocked(rd);
     };
gr1: seedLock[rd] := NoProc;
     return;
}

\* esdm_drng_get(); rv: units produced, -1 for -EOPNOTSUPP
procedure drngGet(gd, gnb, glen)
    variables processed = 0, exhausted = FALSE, stop = FALSE, uns = FALSE;
{
dg0: if (~operational) {
         rv[self] := -1;
         return;
     };
dg1: while (glen > 0) {
         if (gd = PR) {
             \* every chunk from a seed collected for it under the lock
             if (gnb /\ lock[PR] # NoProc) {
                 goto dg9;
             } else {
                 await lock[PR] = NoProc;
                 lock[PR] := self;
                 call seedEs(PR, FALSE, Dfi(PR), force[PR] \/ Dfi(PR), 0, 0);
             };
             \* the PR DRNG serves only once initially fully seeded
dgP:         with (t = IF ~initiated[PR] THEN 0
                       \* a reseed below the security strength: no chunk
                       ELSE IF injRet[self] < SS THEN 0
                       ELSE Min(Min(glen, injRet[self] - Osr), SS)) {
                 if (t <= 0) {
                     stop := TRUE;
                 } else {
                     viol := viol
                         \cup (IF t > freshOut[PR] - Osr
                               THEN {"PROutput"} ELSE {})
                         \cup (IF freshOut[PR] < SS
                               THEN {"PRReseed"} ELSE {})
                         \cup (IF ~initiated[PR]
                               THEN {"PRUnseeded"} ELSE {});
                     freshOut[PR] := 0;
                     freshES[PR] := ZeroV;
                     fs[PR] := FALSE;
                     goodSeed[PR] := FALSE;
                     processed := processed + t;
                     glen := glen - t;
                     stop := FALSE;
                 };
                 lock[PR] := NoProc;
                 injRet[self] := 0;
             };
             if (stop) goto dg9;
         } else {
             if (PerRequest) {
                 gret[self] := 0;
                 watch[self] := gd;
                 tried[self] := FALSE;
             };
             call getReseed(gd, gnb);
             \* interval zero: no chunk without its reseed
dgN:         if (PerRequest /\ gret[self] = -2) {
                 watch[self] := NoDrng;
                 goto dg9;
             } else if (PerRequest /\ gret[self] = -3) {
                 \* the seed operation failed: -EFAULT, or what was produced
                 watch[self] := NoDrng;
                 rv[self] := IF processed > 0 THEN processed ELSE -3;
                 return;
             } else {
                 \* lock, then the checks before every chunk and the chunk
                 await lock[gd] = NoProc;
                 with (f = fs[gd],
                       b = Budget(gd, used[gd]),
                       t = IF ~f THEN 0
                           ELSE IF gd = 0 THEN Min(glen, b)
                           ELSE IF b = 0 THEN 0 ELSE glen,
                       dis = Disable(gd),
                       gen = f /\ t > 0 /\ ~dis,
                       nu = IF gen THEN UsedAfter(used[gd], t) ELSE used[gd],
                       spent = gen /\ gd # 0 /\ Budget(gd, nu) = 0,
                       u = \/ f /\ ~gen /\ (IF gd = 0 THEN dis
                                            ELSE (b > 0 \/ ~Worker))
                           \/ spent /\ ~Worker) {
                     if (gen) {
                         viol := viol
                             \cup (IF Budgeted /\ gd # 0 /\ used[gd] >= MaxBits
                                   THEN {"ChunkPastMax"} ELSE {})
                             \cup (IF Budgeted /\ gd = 0
                                      /\ nu > Min(MaxBits, ThreshBits)
                                   THEN {"InitPastBudget"} ELSE {})
                             \cup (IF ~goodSeed[gd]
                                   THEN {"OutputUnseeded"} ELSE {})
                             \cup (IF PerRequest /\ ~tried[self]
                                   THEN {"NoReseed"} ELSE {});
                         used[gd] := nu;
                         outSince[gd] := IF Budgeted
                                         THEN Min(outSince[gd] + t, UCap)
                                         ELSE 0;
                         freshOut[gd] := 0;
                         freshES[gd] := ZeroV;
                         processed := processed + t;
                         glen := glen - t;
                     };
                     exhausted := exhausted \/ (f /\ ~gen) \/ spent;
                     stop := ~gen;
                     uns := u;
                     if (u) lock[gd] := self;
                     if (PerRequest) {
                         tried[self] := FALSE;
                         watch[self] := NoDrng;
                     };
                 };
                 if (uns) {
                     call unset(gd);
                 } else if (stop) {
                     goto dg9;
                 } else {
                     goto dg1;
                 };
             };
dgU:         lock[gd] := NoProc;
             if (stop) goto dg9;
         };
     };
     \* the caller reseeds only without a worker on duty
dg9: if (exhausted /\ ~Worker) {
         if (gnb) call seedWorkTry() else call forceFS();
     } else {
         rv[self] := processed;
         return;
     };
dgR: rv[self] := processed;
     return;
}

\* esdm_drng_get_sleep()
procedure getSleep(spr, snb, slen)
    variables pick = 0;
{
gs0: if (spr) {
         pick := PR;
     } else {
         \* a node DRNG that is free, fully seeded and not spent, else
         \* the initial DRNG
         with (c = {j \in 1..NN-1 :
                    lock[j] = NoProc /\ fs[j] /\ Budget(j, used[j]) > 0},
               j \in IF c = {} THEN {0} ELSE c)
             pick := j;
     };
gs1: call drngGet(pick, snb, slen);
gs2: if (~spr /\ pick # 0 /\ rv[self] = 0) {
         call drngGet(0, snb, slen);
         return;
     } else {
         return;
     };
}

\* esdm_drng_sleep_while_nonoperational(); rv: 0, or -2 for -EAGAIN
procedure sleepNonop(snb2)
{
sn0: if (snb2) {
         if (~allSeeded) call seedWorkTry();
     } else {
         call forceFS();
     };
sn1: if (snb2) {
         rv[self] := IF operational THEN 0 ELSE -2;
         return;
     } else if (operational) {
         rv[self] := 0;
         return;
     } else if (~Worker) {
         \* esdm_drng_wait_retry(): nothing else brings the DRNGs up, the
         \* waiting request seeds again
         goto sn0;
     } else {
         await operational;
         rv[self] := 0;
         return;
     };
}

\* esdm_drng_reseed_one()
procedure reseedOne(od)
{
ro0: await seedLock[od] = NoProc;
     seedLock[od] := self;
     if (MustReseed(od)) call reseedLocked(od);
ro1: seedLock[od] := NoProc;
     return;
}

fair+ process (r \in Req)
    variables kind = "full", n = 0, done = 0;
{
rq0: while (TRUE) {
         with (k \in ReqKinds \cup {"stop"},
               s \in IF k = "stop" THEN {0}
                     ELSE IF k \in {"pr", "prnb"} THEN PRSizes ELSE ReqSizes) {
             kind := k;
             n := s;
         };
         if (kind = "stop") {
             \* the requester makes no further call
             goto Done;
         } else if (kind = "full") {
             \* esdm_get_random_bytes_full()
rqF:         while (done < n) {
                 call sleepNonop(FALSE);
rqF1:            call getSleep(FALSE, FALSE, n - done);
rqF2:            if (rv[self] = -3) {
                     \* a failed seed operation fails the request
                     goto rqE;
                 } else if (rv[self] < 0) {
                     \* the ESDM stopped since the wait: wait again
                     goto rqF;
                 } else {
                     done := done + rv[self];
                 };
             };
         } else if (kind = "fnb") {
             \* esdm_get_random_bytes_full_noblock()
             call sleepNonop(TRUE);
rqG1:        if (rv[self] < 0) {
                 goto rqE;
             } else {
                 call getSleep(FALSE, TRUE, n);
             };
         } else if (kind = "nb") {
             \* esdm_get_random_bytes()
             call getSleep(FALSE, TRUE, n);
         } else if (kind = "pr") {
             \* esdm_get_random_bytes_pr()
             call sleepNonop(FALSE);
rqP1:        if (prLock # NoProc) {
                 goto rqE;
             } else {
                 prLock := self;
                 call getSleep(TRUE, FALSE, n);
             };
rqP2:        prLock := NoProc;
         } else {
             \* esdm_get_random_bytes_pr_noblock()
             call sleepNonop(TRUE);
rqQ1:        if (rv[self] < 0 \/ prLock # NoProc) {
                 goto rqE;
             } else {
                 prLock := self;
                 call getSleep(TRUE, TRUE, n);
             };
rqQ2:        prLock := NoProc;
         };
         \* a blocking request returns with all it asked for
rqE:     if (kind = "full" /\ done < n /\ rv[self] # -3)
             viol := viol \cup {"FullShort"};
         rv[self] := 0;
         kind := "full";
         n := 0;
         done := 0;
     };
}

\* esdm_drng_reseed_worker_run(): one esdm_drng_reseed_pass() per step
fair+ process (w \in WorkerProcs)
{
wk: while (TRUE) {
        \* a pass that starts nothing and has nothing to note is no step:
        \* the worker waits
        await \/ Len(Starts) + NewBringups > 0
              \/ (\A d \in Nodes : fs[d]) /\ ~allSeeded;
        with (free = FreeTasks, starts = Starts, nb = NewBringups) {
            task := [x \in TaskProcs |->
                     IF \E j \in 1..Len(starts) : free[j] = x
                     THEN starts[CHOOSE j \in 1..Len(starts) : free[j] = x]
                     ELSE IF \E j \in Len(starts)+1..Len(starts)+nb : free[j] = x
                     THEN Bringup ELSE task[x]];
            reseedRunning := [d \in Drngs |->
                              reseedRunning[d] \/ \E j \in 1..Len(starts) :
                                                    starts[j] = d];
            running := running + Len(starts) + nb;
            bringups := bringups + nb;
        };
        if ((\A d \in Nodes : fs[d]) /\ ~allSeeded) call noteAll();
    };
}

\* esdm_drng_reseed_task()
fair+ process (t \in TaskProcs)
{
tk0: while (TRUE) {
         await task[self] # NoTask;
         if (task[self] = Bringup) {
             call seedWork(TRUE, FALSE);
         } else {
             call reseedOne(task[self]);
         };
tk1:     if (task[self] = Bringup) {
             bringups := bringups - 1;
         } else {
             reseedRunning[task[self]] := FALSE;
         };
         running := running - 1;
         task[self] := NoTask;
     };
}

\* the ES monitor through esdm_es_add_entropy()
fair+ process (m \in MonProcs)
{
mo0: while (TRUE) {
         await ~allSeeded;
         call seedWorkTry();
     };
}

\* esdm_reset() and esdm_drng_force_reseed()
fair+ process (a \in AdminProcs)
    variables ai = 0;
{
ad0: while (resets < MaxResets \/ forces < MaxForces) {
         either {
             await resets < MaxResets;
             resets := resets + 1;
             \* esdm_es_reset(): the entropy of the sources is dropped
             esGen := esGen + 1;
             \* esdm_drng_reset_locked() of every node DRNG
ad1:         while (ai < NN) {
                 await lock[ai] = NoProc;
                 used[ai] := 0;
                 fs[ai] := FALSE;
                 goodSeed[ai] := FALSE;
                 force[ai] := FALSE;
                 initiated[ai] := FALSE;
                 due[ai] := TRUE;
                 resetGen[ai] := resetGen[ai] + 1;
                 freshOut[ai] := 0;
                 freshES[ai] := ZeroV;
                 if (ai = 0) {
                     allSeeded := FALSE;
                     operational := FALSE;
                 };
                 ai := ai + 1;
             };
ad2:         await lock[PR] = NoProc;
             used[PR] := 0;
             fs[PR] := FALSE;
             goodSeed[PR] := FALSE;
             force[PR] := FALSE;
             initiated[PR] := FALSE;
             due[PR] := TRUE;
             resetGen[PR] := resetGen[PR] + 1;
             freshOut[PR] := 0;
             freshES[PR] := ZeroV;
             \* esdm_reset_state()
ad3:         allSeeded := FALSE;
             ai := 0;
             \* esdm_es_events_handle() seeds all DRNGs anew
             call forceAll();
         } or {
             await forces < MaxForces;
             forces := forces + 1;
             if (Disable(0)) {
                 force[0] := fs[0];
             } else {
ad4:             while (ai < NN) {
                     force[ai] := fs[ai];
                     ai := ai + 1;
                 };
ad5:             ai := 0;
             };
         };
     };
}

\* time passes, a bounded number of times or until it stops; the entropy
\* sources may recover for good
process (e = "env")
{
en0: while (TRUE) {
         either {
             await AnyDue \/ dues < MaxDue;
             with (d \in Nodes) due[d] := TRUE;
             if (~AnyDue) dues := dues + 1;
         } or {
             await Liveness /\ ~good;
             good := TRUE;
         } or {
             await AnyDue;
             goto enQ;
         } or {
             \* the final state, once the others are at rest
             await ~AnyDue /\ Quiet;
         };
     };
     \* time has stopped: the final state, once the others are at rest
enQ: while (TRUE) {
         either {
             await Quiet;
         } or {
             await Liveness /\ ~good;
             good := TRUE;
         };
     };
}

} *)
\* BEGIN TRANSLATION
\* END TRANSLATION

\* The specification of the liveness checks: one fairness condition per
\* process, over its own actions and those of the procedures it calls. A
\* process has one program counter, so at most one of them is enabled at a
\* time. TLC expands the fairness conditions of a liveness check into
\* disjunctive normal form, which the conditions per procedure of Spec make
\* too large to compute.
\*
\* Weak fairness, which the strong fairness of Spec implies: it suffices in
\* every configuration that checks liveness. They have one requester each;
\* requesters that take a lock from each other again and again would need
\* strong fairness, a fair lock. No fairness for the environment: the
\* properties assume what they need of it.
ReqStep(self) ==
    \/ r(self) \/ sleepNonop(self) \/ getSleep(self) \/ noteAll(self)
    \/ seedEs(self) \/ seed(self) \/ seedWork(self) \/ seedWorkTry(self)
    \/ forceFS(self) \/ unset(self) \/ reseedLocked(self) \/ getReseed(self)
    \/ drngGet(self)
TaskStep(self) ==
    \/ t(self) \/ seedWork(self) \/ reseedOne(self) \/ noteAll(self)
    \/ seedEs(self) \/ seed(self) \/ reseedLocked(self)
MonStep(self) ==
    \/ m(self) \/ seedWorkTry(self) \/ noteAll(self) \/ seedEs(self)
    \/ seed(self) \/ seedWork(self)
AdminStep(self) ==
    \/ a(self) \/ forceAll(self) \/ seedWork(self) \/ noteAll(self)
    \/ seedEs(self) \/ seed(self)

LiveSpec == /\ Init /\ [][Next]_vars
            /\ \A self \in Req : WF_vars(ReqStep(self))
            /\ \A self \in WorkerProcs : WF_vars(w(self) \/ noteAll(self))
            /\ \A self \in TaskProcs : WF_vars(TaskStep(self))
            /\ \A self \in MonProcs : WF_vars(MonStep(self))
            /\ \A self \in AdminProcs : WF_vars(AdminStep(self))

-----------------------------------------------------------------------------
(* Safety *)

TypeOK ==
    /\ fs \in [Drngs -> BOOLEAN]
    /\ force \in [Drngs -> BOOLEAN]
    /\ used \in [Drngs -> 0..UCap]
    /\ lock \in [Drngs -> AllProcs \cup {NoProc}]
    /\ seedLock \in [Drngs -> AllProcs \cup {NoProc}]
    /\ running \in 0..Cardinality(TaskProcs)
    /\ bringups \in 0..Cardinality(TaskProcs)
    /\ outSince \in [Drngs -> 0..UCap]
    /\ resetGen \in [Drngs -> 0..MaxResets]
    /\ esGen \in 0..MaxResets
    /\ dues \in 0..(IF AnyDue THEN 0 ELSE MaxDue)

\* No thread returns from a call, idles or ends with a lock held.
IdleLabels == {"rq0", "rqE", "Done", "wk", "tk0", "mo0", "ad0", "en0", "enQ"}
LocksReleased ==
    \A p \in ProcSet :
        pc[p] \in IdleLabels =>
            /\ \A d \in Drngs : lock[d] # p /\ seedLock[d] # p
            /\ prLock # p

\* The counters of the reseed worker match its tasks.
TaskAccounting ==
    /\ running = Cardinality({x \in TaskProcs : task[x] # NoTask})
    /\ bringups = Cardinality({x \in TaskProcs : task[x] = Bringup})
    /\ \A d \in Drngs : reseedRunning[d] <=> \E x \in TaskProcs : task[x] = d

\* At rest nothing is locked and, with a reseed worker, every DRNG that
\* serves requests is fully seeded, none is spent or - unless every request
\* reseeds - due for a reseed, and the ESDM is operational.
AtRest ==
    /\ Quiet
    /\ Worker => /\ Len(Starts) + NewBringups = 0
                 /\ (\A d \in Nodes : fs[d]) => allSeeded
    /\ Monitor => allSeeded
QuietSeeded ==
    AtRest =>
        /\ \A d \in Drngs : lock[d] = NoProc /\ seedLock[d] = NoProc
        /\ prLock = NoProc
        /\ Worker => /\ \A d \in Nodes : /\ fs[d]
                                          /\ Budget(d, used[d]) > 0
                                          /\ (PerRequest \/ ~MustReseed(d))
                     /\ allSeeded /\ operational

\* The ESDM is operational only while the initial DRNG, every request's
\* fallback, is fully seeded.
OperationalSound == lock[0] = NoProc => (operational => fs[0])

\* ... and the initial DRNG being fully seeded makes it operational, but for
\* the window of a seeding locked per injection (se2).
OperationalComplete ==
    (lock[0] = NoProc /\ fs[0]) =>
        (operational \/ \E p \in ProcSet : pc[p] = "se2")

\* all_online_nodes_seeded is wrong only inside the windows the code
\* closes: esdm_unset_fully_seeded(), esdm_drngs_note_all_seeded() and
\* esdm_reset().
AllSeededSound ==
    (allSeeded /\ \E d \in Nodes : ~fs[d]) =>
        \E p \in ProcSet : pc[p] \in {"us2", "na2", "ad1", "ad2", "ad3"}

\* The output of a DRNG since its last seed that met the seeding rule, and
\* the count the code keeps of it: no node DRNG starts a chunk past the
\* maximum, the initial DRNG stops at its budget.
OutputBound ==
    Budgeted =>
        /\ \A d \in 1..NN-1 : /\ outSince[d] < MaxBits + SetMax(ReqSizes)
                              /\ used[d] < MaxBits + SetMax(ReqSizes)
        /\ outSince[0] <= Min(MaxBits, ThreshBits)
        /\ used[0] <= Min(MaxBits, ThreshBits)

\* Every DRNG declared fully seeded has the entropy it needs, injected since
\* its last output: no state compromise extends across a seeding that is
\* added up from several collections (catastrophic reseeding). The security
\* strength for a reseed, the initial seed size for a DRNG not fully seeded
\* - with NTG.1 the latter is Ntg1Seed.
CreditSinceOutput == "CreditSinceOutput" \notin viol

\* A PR chunk is no larger than the entropy injected for it less the
\* oversampling.
PROutput == "PROutput" \notin viol

\* A PR chunk is served only with the security strength at least injected
\* since the previous PR chunk and the last reset (SP800-90A 8.6.3,
\* SP800-90C 5.3 requirement 8 and 6.3 requirement 6): a reseed that
\* collected less ends the request.
PRReseed == "PRReseed" \notin viol

\* The PR DRNG serves a chunk only once it had its initial full seed: until
\* then every request tries that seed again. Noted where the chunk is
\* served.
PRFromSeeded == "PRUnseeded" \notin viol

\* Every chunk of the initial or a node DRNG comes from a seed that met the
\* seeding rule with entropy injected after the DRNG's previous output: an
\* ESDM that is not fully seeded - its sources failing or short - outputs
\* nothing.
OutputFromSeeded == "OutputUnseeded" \notin viol

\* With NTG.1, a DRNG not fully seeded becomes fully seeded only with NtgMin
\* from the NTG.1 Jitter RNG since its last output.
Ntg1Seed == "Ntg1Seed" \notin viol

ChunkBound == viol \cap {"ChunkPastMax", "InitPastBudget"} = {}

\* With a reseed interval of zero seconds, a seed operation of the initial
\* or node DRNG succeeds between the request for a chunk and that chunk.
ReseedPerRequest == "NoReseed" \notin viol

\* esdm_get_random_bytes_full() returns with all the data it was asked for:
\* where the ESDM stopped between its wait and its generation, it waits
\* again. Noted where the request ends.
FullComplete == "FullShort" \notin viol

\* An emergency reseeding returns: it adds up no more collections than it
\* takes to reach the full seed with the smallest yield. Checked with
\* CountPasses.
SeedingBounded == "SeedSpins" \notin viol

-----------------------------------------------------------------------------
(* Liveness, under the assumption that the sources eventually deliver for *)
(* good and that eventually no further reseed falls due by time, as with *)
(* MaxDue, or with AnyDue once time stopped.                            *)
(*                                                                       *)
(* The worker starts the reseeds due before the bring-ups, the one of    *)
(* the initial DRNG last. With fewer task threads than DRNGs, reseeds    *)
(* that fall due again and again keep the others waiting: by time,       *)
(* without the assumption above, the initial DRNG is not brought up      *)
(* (BringupNotStarved does not hold); by requests that use up a DRNG     *)
(* again and again, another is not brought up (SeededUnderLoad does not  *)
(* hold) or the initial DRNG, which no request needs then, stays spent.  *)
(* Every DRNG gets its turn with a task thread per DRNG, or once the     *)
(* requests stop: RequestsStop.                                          *)

Settled == <>[]good /\ (AnyDue => <>[](pc["env"] = "enQ"))

EventuallyOperational == Settled => <>[]operational

SeededUnderLoad == Settled => []<>allSeeded

RequestsStop ==
    (Worker /\ Cardinality(TaskProcs) < NN)
        => <>[](\A p \in Req : pc[p] = "Done")

AllEventuallySeeded == (Settled /\ RequestsStop) => []<>allSeeded

RequestsReturn ==
    Settled =>
        \A p \in Req : [](pc[p] \notin {"rq0", "Done"} => <>(pc[p] = "rq0"))

SpentReseeded ==
    (Settled /\ RequestsStop) =>
        \A d \in Nodes :
            [](fs[d] /\ Budget(d, used[d]) = 0
               => <>(~fs[d] \/ Budget(d, used[d]) > 0))

BringupNotStarved == <>[]good => <>[]operational
=============================================================================
