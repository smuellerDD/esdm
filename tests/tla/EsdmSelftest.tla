----------------------------- MODULE EsdmSelftest -----------------------------
(***************************************************************************)
(* The self test gate on the output of the ESDM: esdm/esdm_selftest.c,     *)
(* the verdict it records and the periodic self test worker, and the       *)
(* callers that depend on it in esdm/esdm_drng_mgr.c and esdm/esdm_lib.c,  *)
(* at the granularity of their locks and atomics. One step is one atomic   *)
(* variable access or one statement of a critical section where the        *)
(* verdict is read in it; the labels name the C functions they come from.  *)
(*                                                                         *)
(* The verdict is an atomic that esdm_selftest_record() writes without     *)
(* any lock. Every reader therefore checks it in one step and acts on it   *)
(* in a later one: the check of a chunk, its generation, the check after   *)
(* it and its handing out are four steps of esdm_drng_get(), the entry     *)
(* check of a seeding, its collection, the check before the injection and  *)
(* the injection four steps of esdm_drng_seed_es(). What the properties    *)
(* state is what such a reader can deliver: nothing produced after the     *)
(* failure was recorded is handed out; a failure recorded after a check    *)
(* does not stop what that check let through.                              *)
(*                                                                         *)
(* Abstractions:                                                           *)
(* - The crypto implementations either work or are broken; the             *)
(*   environment may break them once at any time. A self test of a broken  *)
(*   implementation fails, of a working one passes.                        *)
(* - One DRNG lock stands for the lock of the DRNG a request, a seeding    *)
(*   and esdm_selftest_crypto() take; esdm_node_cleanup_lock is a          *)
(*   reader-preferring lock: readers wait for a writer holding it only.    *)
(* - esdm_drng_get() is reduced to its gates and its chunks, each one      *)
(*   generate under the DRNG lock; esdm_get_seed() to its gates and the    *)
(*   collection it hands out. The generation of a chunk and a collection   *)
(*   are one step each: the moment they end.                               *)
(* - A seeding is esdm_drng_seed(): the DRNG lock held across the          *)
(*   collection and the injection. esdm_drng_reseed_seed_locked() collects *)
(*   before it takes the lock; its checks are in the same order.           *)
(* - The ESDM becomes operational with esdm_init() (SeedAtInit), or with   *)
(*   the first injection once the environment delivered entropy; it does   *)
(*   not leave that state. A blocking request (Blocking) is                *)
(*   esdm_get_random_bytes_full(): esdm_drng_sleep_while_nonoperational()  *)
(*   and then esdm_drng_get(). thread_wait_event() polls its condition     *)
(*   every 100 ms and needs no wakeup: it is one step enabled by the       *)
(*   condition. esdm_drng_sleep_while_not_all_nodes_seeded() has the same  *)
(*   shape and is not modelled apart.                                      *)
(* - The worker's timed waits are one wait until the next pass is due or   *)
(*   it is asked to leave; the environment makes the pass due after the    *)
(*   interval. The worker has one thread slot (its special thread group):  *)
(*   thread_start() waits while the slot is busy, or fails where           *)
(*   ThreadFail says so; without Threads, thread_available() is false.     *)
(* - Of the entropy source self tests only the one of the auxiliary pool   *)
(*   is modelled: whether its XOF context is there, which esdm_aux_init()  *)
(*   replaces in esdm_reinit().                                            *)
(* - esdm_fini() releases the DRNG state under the DRNG lock, after it set  *)
(*   esdm_drng_mgr_terminate; esdm_drng_get() checks for the state under   *)
(*   that lock. The entropy sources are shut down before either: what a    *)
(*   call begun after the flag was set collects, it collects from them.    *)
(* - The DRNG manager is available (avail) once the first crypto self test *)
(*   passed. The code sets esdm_avail before it runs that test: a seeding  *)
(*   in this window is not modelled. Of the return values only the         *)
(*   -EOPNOTSUPP of a request to an ESDM that is not operational is.       *)
(* - Not modelled: the seeding state beyond operational, the request and   *)
(*   reseed logic of EsdmReseed, the reseed worker's own stop request, the *)
(*   shared memory status and the log messages.                            *)
(* - Every thread but the worker and the environment is bounded, and the   *)
(*   environment acts a bounded number of times unless a worker is on      *)
(*   duty: the interval passes once per self test pass, the                *)
(*   implementations break once. Entropy for a full seed arrives once, at  *)
(*   some time (a process of its own, so that fairness makes it arrive).   *)
(*   When every bounded thread returned and no worker is on duty, the      *)
(*   environment idles: the only state without a successor that is not a   *)
(*   deadlock. Every process is weakly fair.                               *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    Req,          \* threads requesting random bits, esdm_drng_get()
    Chunks,       \* chunks of a request
    MaxReq,       \* requests per thread
    Blocking,     \* the requests wait for the ESDM to become operational:
                  \* esdm_get_random_bytes_full()
    SeedCallers,  \* threads calling esdm_get_seed()
    OnDemand,     \* threads running esdm_selftest_run() (the RPC self test)
    InitMonitor,  \* esdm_init_monitor() starts the periodic self tests
    SeedAtInit,   \* esdm_init() finds the entropy to seed with; otherwise
                  \* the first injection after entropy arrived does
    Reseeder,     \* the reseed worker seeds MaxReseeds times
    MaxReseeds,
    Reinit,       \* esdm_reinit() runs once
    Fini,         \* esdm_fini() runs once
    CanBreak,     \* the crypto implementations may break
    Threads,      \* thread_available(): the process has a thread pool
    ThreadFail    \* thread_start() may fail

NoProc == "none"
InitProcs == {"init"}
ReseedProcs == IF Reseeder THEN {"reseed"} ELSE {}
ReinitProcs == IF Reinit THEN {"reinit"} ELSE {}
FiniProcs == IF Fini THEN {"fini"} ELSE {}
\* the threads that finish
Finite == InitProcs \cup Req \cup SeedCallers \cup OnDemand \cup ReseedProcs
          \cup ReinitProcs \cup FiniProcs
AllProcs == Finite \cup {"pw", "ent", "env"}

(* --algorithm EsdmSelftest {
variables
    result = "undone",      \* esdm_selftest_result
    esResult = "undone",    \* esdm_es_selftest_result
    active = FALSE,         \* esdm_selftest_worker_active
    slot = FALSE,           \* the worker's thread slot is in use
    terminate = FALSE,      \* esdm_selftest_worker_terminate
    mgrTerminate = FALSE,   \* esdm_drng_mgr_terminate
    released = FALSE,       \* drng->drng released by esdm_fini()
    due = TRUE,             \* esdm_selftest_due(), no pass recorded yet
    avail = FALSE,          \* esdm_get_available()
    operational = FALSE,    \* esdm_state_operational()
    entropy = SeedAtInit,   \* the entropy sources deliver a full seed
    initFailed = FALSE,     \* esdm_init() failed
    broken = FALSE,
    drngLock = NoProc,      \* drng->lock
    readers = {},           \* esdm_node_cleanup_lock held for reading
    writer = NoProc,        \* ... and for writing
    xof = TRUE,             \* esdm_pools[0].xdrbg.xof is there
    poolLock = NoProc,      \* esdm_pools[0].lock
    \* ghosts: a failing self test was recorded; esdm_fini() joined the
    \* threads; the worker in the slot started after it was asked to leave;
    \* properties violated
    failRec = FALSE,
    joined = FALSE,
    lateWorker = FALSE,
    viol = {};

\* esdm_selftest_crypto()
procedure crypto()
    variables tret = FALSE;
{
     \* esdm_drng_node_instance(): esdm_drng_get_instances()
cr0: await writer = NoProc;
     readers := readers \cup {self};
     \* hash_selftest() and esdm_xdrbg_selftest(), unlocked
cr1: if (broken) {
         tret := TRUE;
         goto cr3;
     };
     \* drng_selftest() under drng->lock
cr2: await drngLock = NoProc;
     tret := broken;
     \* esdm_drng_put_instances(), then esdm_selftest_record(), under no
     \* lock: a failure by atomic_exchange(), a pass by
     \* atomic_compare_exchange_strong() from undone
cr3: readers := readers \ {self};
     if (tret) {
         result := "failed";
         failRec := TRUE;
     } else if (result = "undone") {
         result := "passed";
     };
     return;
}

\* esdm_selftest_es() with the auxiliary pool's esdm_aux_selftest(), which
\* reads under the pool lock
procedure es()
    variables esFail = FALSE;
{
es1: await poolLock = NoProc;
     esFail := ~xof;
     \* atomic_store() of the verdict; no source breaks in this model
es2: esResult := IF esFail THEN "failed" ELSE "passed";
     if (esFail) viol := viol \cup {"EsSpurious"};
     return;
}

\* esdm_selftest_run(); the entropy source self tests only where
\* esdm_reinit() can make one fail
procedure run()
{
ru1: call crypto();
ru2: if (Reinit) call es();
     \* esdm_selftest_last_pass stamped: the next pass is due later
ru3: due := FALSE;
     return;
}

\* esdm_selftest_periodic_start(). esdm_selftest_stop() also reads
\* esdm_drng_mgr_terminate, which esdm_fini() sets after terminate and never
\* withdraws: terminate decides.
procedure start()
{
ps1: if (terminate \/ active \/ ~Threads) return;
     \* atomic_exchange()
ps3: if (active) {
         return;
     } else {
         active := TRUE;
     };
     \* thread_start(): waits for the slot, or fails
ps4: either {
         await ~slot;
         slot := TRUE;
         return;
     } or {
         await ThreadFail;
     };
ps5: active := FALSE;
     return;
}

\* A seeding, esdm_drng_seed() with esdm_drng_seed_es(), of the initial
\* DRNG. failLock and failColl are ghosts: a failure was recorded when the
\* lock was taken, when the collection ended.
procedure seed()
    variables failLock = FALSE, failColl = FALSE;
{
     \* __esdm_drng_seed_work(): nothing to seed before esdm_init()
sd0: if (~avail) return;
sd1: await drngLock = NoProc;
     drngLock := self;
     failLock := (result = "failed");
     \* the check at the entry of esdm_drng_seed_es()
sd2: if (result = "failed") goto sd6;
     \* esdm_get_seed_buffers(): the entropy sources drained and conditioned
     \* with the hash
sd3: if (failLock) viol := viol \cup {"Collect"};
     failColl := (result = "failed");
     \* the check before the injection
sd4: if (result = "failed") goto sd6;
     \* esdm_drng_inject(), and esdm_init_ops() where the seed is a full one
sd5: viol := viol \cup (IF failColl THEN {"Inject"} ELSE {})
                  \cup (IF result = "failed" THEN {"InjectLate"} ELSE {});
     if (entropy) operational := TRUE;
sd6: drngLock := NoProc;
     return;
}

\* esdm_init(), then esdm_init_monitor()
fair process (ini \in InitProcs)
{
     \* esdm_drng_mgr_initialize()
in1: call crypto();
in2: if (result # "passed") {
         initFailed := TRUE;
         goto Done;
     } else {
         \* esdm_es_mgr_initialize() seeds the DRNGs where there is entropy
         avail := TRUE;
         operational := SeedAtInit;
     };
     \* the initial self test pass
in3: call run();
in4: if (InitMonitor) call start();
}

\* A request: esdm_get_random_bytes_full() where Blocking, with
\* esdm_drng_get_sleep() and esdm_drng_get(). late and failLk are ghosts: the
\* chunk was generated without a passed verdict; the verdict as it was one
\* step before the check that follows; fin: the call began after esdm_fini()
\* set esdm_drng_mgr_terminate.
fair process (r \in Req)
    variables nr = 0, c = 0, ret = "none", late = FALSE, failLk = FALSE,
              fin = FALSE;
{
rq0: while (nr < MaxReq) {
         nr := nr + 1;
         failLk := (Blocking /\ result = "failed");
         fin := mgrTerminate;
wt0:     if (Blocking) {
             \* esdm_drng_sleep_while_nonoperational(): nothing seeds after
             \* a failure or after esdm_fini(), nothing to wait for
wt1:         if (result = "failed" \/ mgrTerminate) goto rq0;
             \* esdm_force_fully_seeded(), which seeds nothing while all
             \* DRNGs are seeded
wt2:         await writer = NoProc;
             readers := readers \cup {self};
             viol := viol \cup (IF failLk THEN {"Wait"} ELSE {})
                          \cup (IF fin /\ ~operational THEN {"Fini"} ELSE {});
wt3:         call seed();
wt4:         readers := readers \ {self};
wt5:         if (~operational) {
                 \* thread_wait_event(): polled, no wakeup needed
wt6:             await operational \/ mgrTerminate \/ result = "failed";
                 failLk := (result = "failed");
                 \* a wait that esdm_fini() ended returns -EOPNOTSUPP too
wt7:             if (result = "failed" \/ mgrTerminate) goto rq0;
             };
         };
         \* esdm_drng_get_sleep(): -EOPNOTSUPP after esdm_fini()
rqf:     if (mgrTerminate) goto rq0;
         \* esdm_drng_get_instances()
rq1:     await writer = NoProc;
         readers := readers \cup {self};
         ret := "none";
         if (failLk) viol := viol \cup {"Wait"};
         failLk := (result = "failed");
         \* the gates at the entry of esdm_drng_get()
rq2:     if (~operational) {
             ret := IF Blocking THEN "notsupp" ELSE "none";
             goto rq5;
         };
rq3:     if (result # "passed") {
             goto rq5;
         } else {
             if (failLk) viol := viol \cup {"Entry"};
             c := Chunks;
             call start();
         };
rq4:     while (c > 0) {
             \* a chunk: drng->lock
             await drngLock = NoProc;
             drngLock := self;
             failLk := (result # "passed");
             \* the checks under the lock: the state esdm_fini() releases,
             \* the verdict
rq4a:        if (released \/ result # "passed") {
                 c := 0;
                 drngLock := NoProc;
                 goto rq5;
             };
             \* drng_generate()
rq4b:        viol := viol \cup (IF failLk THEN {"Generate"} ELSE {})
                          \cup (IF fin THEN {"Fini"} ELSE {});
             late := (result # "passed");
             \* the check after it: the chunk is wiped; the lock released
rq4c:        drngLock := NoProc;
             if (result # "passed") {
                 c := 0;
                 goto rq5;
             };
             \* the chunk is part of what the request returns
rq4d:        viol := viol \cup (IF late THEN {"Output"} ELSE {})
                          \cup (IF result # "passed" THEN {"OutputLate"}
                                ELSE {});
             c := c - 1;
         };
         \* esdm_drng_put_instances()
rq5:     readers := readers \ {self};
         \* esdm_get_random_bytes_full(): the ESDM stopped since the wait -
         \* wait again, unless it terminates or a self test failed
rq6:     if (ret = "notsupp" /\ ~mgrTerminate /\ result = "passed") {
             ret := "none";
             failLk := FALSE;
             goto wt1;
         };
     };
}

\* esdm_get_seed(); gLate is a ghost: called after a recorded failure, then
\* collected without a passed verdict; gFin: called after esdm_fini() set
\* esdm_drng_mgr_terminate
fair process (g \in SeedCallers)
    variables gLate = FALSE, gFin = FALSE;
{
gs0: gLate := (result = "failed");
     gFin := mgrTerminate;
gs1: if (result # "passed" \/ mgrTerminate) goto Done;
     \* the collection, esdm_get_seed_buffers()
gs2: viol := viol \cup (IF gLate THEN {"Entry"} ELSE {})
                  \cup (IF gFin THEN {"Fini"} ELSE {});
     gLate := (result # "passed");
     \* the check after it: the seed is wiped, also once esdm_fini() ran
gs3: if (result # "passed" \/ mgrTerminate) goto Done;
     \* the seed is handed out
gs4: viol := viol \cup (IF gLate THEN {"Output"} ELSE {})
                  \cup (IF result # "passed" THEN {"OutputLate"} ELSE {});
}

\* the privileged RPC self test, esdm_rpc_selftest()
fair process (o \in OnDemand)
{
od1: call run();
}

\* the reseed worker, started by esdm_init_monitor() and woken when entropy
\* arrived or a self test failed. failPrev is a ghost: a failure was
\* recorded when the previous seeding ended.
fair process (rs \in ReseedProcs)
    variables ns = 0, failPrev = FALSE;
{
rs0: await pc["init"] = "Done" /\ (initFailed \/ entropy \/ result = "failed");
     failPrev := (result = "failed");
     if (initFailed) goto Done;
     \* esdm_drng_reseed_stop(): a recorded failure, not one undone, ends it
rs1: while (ns < MaxReseeds /\ result # "failed") {
         ns := ns + 1;
rs2:     if (failPrev) viol := viol \cup {"Worker"};
         call seed();
rs3:     failPrev := (result = "failed");
     };
}

\* esdm_reinit(), once esdm_init() returned
fair process (ri \in ReinitProcs)
{
     \* esdm_drng_mgr_reinitialize()
ri0: await pc["init"] = "Done";
     if (initFailed) {
         goto Done;
     } else {
         call crypto();
     };
     \* esdm_es_mgr_reinitialize(): esdm_aux_init() replaces the XOF context
     \* under the pool lock, esdm_xdrbg_zero_free() then esdm_xdrbg_alloc()
ri1: await poolLock = NoProc;
     poolLock := self;
     xof := FALSE;
ri2: xof := TRUE;
     poolLock := NoProc;
ri3: call run();
}

\* esdm_fini(), once esdm_init() returned
fair process (fi \in FiniProcs)
{
     \* esdm_selftest_periodic_stop()
fi0: await pc["init"] = "Done";
     terminate := TRUE;
     \* esdm_es_mgr_finalize(): thread_wait_all() joins the worker
fi1: await ~slot;
     joined := TRUE;
     \* esdm_drng_mgr_finalize(): the flag, then esdm_drng_dealloc_common()
     \* under the DRNG lock
fi2: mgrTerminate := TRUE;
fi2a: await drngLock = NoProc;
     released := TRUE;
     \* esdm_node_fini(): the DRNGs released under their locks
fi3: await readers = {} /\ writer = NoProc;
     writer := self;
fi4: await drngLock = NoProc;
     writer := NoProc;
}

\* esdm_periodic_selftest_worker() in the thread slot
fair process (pw = "pw")
{
pw0: while (TRUE) {
         await slot;
         lateWorker := terminate;
pw1:     while (~terminate) {
             await due \/ terminate;
             if (terminate) {
                 goto pw4;
             } else {
                 if (lateWorker) viol := viol \cup {"LateRun"};
                 call run();
             };
             \* a failure is not recovered from: the worker leaves
pw3:         if (result # "passed") goto pw4;
         };
pw4:     active := FALSE;
pw5:     slot := FALSE;
     };
}

\* the entropy sources come to deliver a full seed, at some time
fair process (ea = "ent")
{
ea0: await ~entropy;
     entropy := TRUE;
}

\* the interval passing and the implementations breaking; idle when every
\* bounded thread returned and no worker is on duty
fair process (en = "env")
{
en0: while (TRUE) {
         either {
             await ~due;
             due := TRUE;
         } or {
             await CanBreak /\ ~broken;
             broken := TRUE;
         } or {
             await /\ \A p \in Finite : pc[p] = "Done"
                   /\ pc["pw"] = "pw0" /\ ~slot;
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
    /\ result \in {"undone", "passed", "failed"}
    /\ esResult \in {"undone", "passed", "failed"}
    /\ drngLock \in AllProcs \cup {NoProc}
    /\ readers \subseteq AllProcs
    /\ (writer # NoProc => readers = {})
    /\ viol \subseteq {"Output", "OutputLate", "Generate", "Entry", "Wait",
                       "Collect", "Inject", "InjectLate", "Worker",
                       "EsSpurious", "LateRun", "Fini"}

\* Every chunk and every seed handed out was generated or collected while
\* the crypto self tests stood passed: not before they ran, and not after a
\* failure was recorded. The ghost is set where the chunk is generated, the
\* check that keeps the property is the step after it.
OutputGated == "Output" \notin viol

\* No chunk is generated once a failure was recorded before the request took
\* the DRNG lock for it (nor before the self tests ran).
GenerateGated == "Generate" \notin viol

\* A request that found a failure recorded when it took the DRNG instances
\* starts no periodic worker and takes no DRNG lock; a call of
\* esdm_get_seed() that found one collects nothing.
EntryGated == "Entry" \notin viol

\* A blocking request that found a failure recorded when it began or ended
\* its wait returns: it starts no seeding and no request.
WaitGated == "Wait" \notin viol

\* A call that began after esdm_fini() set esdm_drng_mgr_terminate returns
\* -EOPNOTSUPP: it generates no chunk, and it collects nothing - for a seed
\* it hands out or for a seeding - from entropy sources that esdm_fini()
\* shut down before it set the flag.
FiniGated == "Fini" \notin viol

\* A failure is never lost, to a concurrent passing run or otherwise.
FailureKept == failRec => result = "failed"

\* The entropy source self test fails only for a source that is broken.
EsVerdictSound == "EsSpurious" \notin viol

\* After a failure, no seeding uses the crypto implementations, as far as a
\* check can tell: none collects once the failure was recorded before it
\* took the DRNG lock, none injects once it was recorded before its
\* collection ended, and the reseed worker starts none once it was recorded
\* before its previous one ended.
NoCryptoAfterFailure == viol \cap {"Collect", "Inject", "Worker"} = {}

\* A worker thread is marked active until it leaves: no second one starts.
WorkerMarked == (slot /\ pc["pw"] # "pw5") => active

\* thread_start() waits only for a worker on its way out.
StartWaitsForLeaving ==
    \A p \in Finite : (pc[p] = "ps4" /\ slot) => pc["pw"] = "pw5"

\* A worker that starts after it was asked to leave - a request can start
\* one after the join in esdm_fini(), see NoStartAfterJoin - runs no self
\* test pass.
LateWorkerIdle == "LateRun" \notin viol

\* The verdict only moves from undone to passed or failed, and from passed
\* to failed.
VerdictFinal ==
    [][/\ result = "failed" => result' = "failed"
       /\ result = "passed" => result' \in {"passed", "failed"}]_result

\* What the code does not deliver, each shown by a configuration that
\* expects the violation. A failure recorded after the
\* last check of a chunk, a seed or an injection does not stop it: the
\* verdict is not written under the lock the check is made under.
NoOutputAfterFailure == "OutputLate" \notin viol
NoInjectAfterFailure == "InjectLate" \notin viol
\* A request that read the stop flag before esdm_fini() set it starts the
\* worker after esdm_fini() joined the threads.
NoStartAfterJoin == ~(joined /\ slot)

-----------------------------------------------------------------------------
(* Liveness *)

\* Every thread but the worker and the environment finishes: no deadlock
\* between the DRNG lock, esdm_node_cleanup_lock, the thread slot and the
\* worker's join, and no request left waiting for an ESDM that does not
\* become operational any more.
Progress == \A p \in Finite : <>(pc[p] = "Done")

\* A worker on duty repeats the self tests as long as nothing breaks and
\* nobody stops it.
PeriodicRuns ==
    ([]~broken /\ []~terminate) => [](slot => []<>(pc["pw"] = "ru3"))

\* A request that passed the gate leaves a worker on duty for good.
WorkerOnDuty ==
    (Threads /\ ~ThreadFail /\ []~broken /\ []~terminate) =>
        \A p \in Req : [](pc[p] = "rq4" => <>[]slot)

\* After a failure, or once asked to stop, the worker leaves for good.
FailureStopsWorker == [](result = "failed" => <>[]~slot)
StopLeaves == [](terminate => <>[]~slot)
=============================================================================
