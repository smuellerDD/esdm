----------------------------- MODULE EsdmAuxPool -----------------------------
(***************************************************************************)
(* The auxiliary entropy pool, esdm/esdm_es_aux.c, at the granularity of   *)
(* its lock and atomics: the one pool with its lock, the input hash, the   *)
(* blocks, the XDRBG and the available entropy it publishes, the writers   *)
(* esdm_pool_insert_aux(), esdm_pool_add_entropy(),                        *)
(* esdm_pool_set_entropy(), esdm_aux_init() and                            *)
(* esdm_set_write_wakeup_bits(), the seedings of the DRNGs that collect    *)
(* from it at once through esdm_aux_get_backtrack(), and the readers of    *)
(* the need for entropy, esdm_need_entropy(), on their own and as          *)
(* esdm_shm_status_set_need_entropy() publishes it after an operation and  *)
(* in every round of the ES monitor, esdm_aux_monitor().                   *)
(* One step is one atomic variable access or one critical section, of an   *)
(* extraction one chunk of output; the labels name the C functions they    *)
(* come from.                                                              *)
(*                                                                         *)
(* The pool. Data inserted with entropy go into the input hash, which      *)
(* counts their credit (hashEnt) up to a block and the oversampling. Its   *)
(* digest then becomes a block, credited with what the input hash held     *)
(* less the oversampling; the blocks are a FIFO of at most NB. An insert   *)
(* closes the input hash only when it is full, an extraction also before.  *)
(* An extraction generates its output in chunks of at most the security    *)
(* strength: per chunk it takes as much from the oldest blocks, closing    *)
(* the input hash early when the blocks are empty, and the chunk is        *)
(* credited with what was taken. The XDRBG that generates the chunks also  *)
(* absorbs what gets no credit. Data without credit go into the input hash *)
(* as well, where a later credit of at most one block (creditable) raises  *)
(* the credit of the input hash. The entropy the pool delivers is          *)
(* published in the atomic avail under the lock; a reader that gets the    *)
(* lock without waiting brings it up to date first.                        *)
(*                                                                         *)
(* Abstractions:                                                           *)
(* - Entropy is counted in units: a block has Cap, the security strength   *)
(*   of the XDRBG Str, the SP800-90C oversampling OsrU, and a build with   *)
(*   ESDM_AUX_INPUT_HAS_FULL_ENTROPY has OsrU = 0. Data is as long as its  *)
(*   credit where it has full entropy ("insf") and longer otherwise; the   *)
(*   up to seven bits a block is longer than its credit are left out.      *)
(* - The XDRBG is its seed_initialized flag (seeded): it has a state. An   *)
(*   operation of the XOF may fail where XofFail says so, which discards   *)
(*   the state and leaves the input hash and the blocks alone. Where       *)
(*   HashFail says so, the input hash may fail: then every operation of    *)
(*   the hash within one operation on the pool fails, which empties the    *)
(*   input hash.                                                           *)
(* - The pool starts initialized for the seed: esdm_es_mgr_initialize()    *)
(*   inserts the seed and the personalization string before anything       *)
(*   else: the input hash holds data without credit. After "reinit",       *)
(*   esdm_es_mgr_reinitialize(), the XDRBG has no state and the input hash *)
(*   no data until the next data arrive.                                   *)
(* - Time is the flags old of the blocks and hashOld of the input hash: a  *)
(*   block or the input hash has reached its retirement time. The process  *)
(*   "clk" sets them, Ages times: for any one block, which is the fuzz of  *)
(*   esdm_aux_block_retire_time(), or for the input hash and with it every *)
(*   block, as the input hash is younger than every block and is retired   *)
(*   at the maximum age. An operation reads the clock once, with the lock  *)
(*   held: time that passes during a critical section is time that passes  *)
(*   after it, so "clk" steps while the lock is free only. A clock that    *)
(*   fails and esdm_aux_block_max_age_set() are left out.                  *)
(* - force_fips may flip at any time where Flips > 0                       *)
(*   (esdm_config_force_fips_set()), switching the oversampling. An        *)
(*   operation reads it once, in esdm_aux_drop_undersampled_entropy().     *)
(* - The callers that trigger a seeding after an insert                    *)
(*   (esdm_es_add_entropy()) are left out: they run after the pool lock is *)
(*   dropped. The seedings are processes of their own, each one            *)
(*   esdm_get_seed_buffers() of a DRNG, which holds the DRNG lock or none; *)
(*   nothing takes a lock under the pool lock.                             *)
(* - Of the shared memory status, the need flag alone is modelled, where   *)
(*   Publish says so: esdm_shm_status_set_need_entropy() evaluates         *)
(*   esdm_need_entropy() under its lock and stores the result. It is       *)
(*   called by the operations as the code calls it, a seeding through      *)
(*   esdm_writer_wakeup(); the switches WakePublishes, FailPublishes,      *)
(*   AddPublishes and StirPublishes each remove one of these calls. The    *)
(*   semaphores and the waiters are the subject of EsdmShmStatus; the      *)
(*   second, unlocked evaluation of esdm_writer_wakeup() is a reader as    *)
(*   the processes Readers are.                                            *)
(* - The ES monitor (esdm_es_mgr_monitor_initialize()) is the process      *)
(*   "mon", where Monitor says so: a round calls esdm_aux_monitor(), which *)
(*   publishes the need. The monitor runs for as long as the ESDM does and *)
(*   the other processes are bounded: it makes MonRounds rounds at any     *)
(*   time and one more round once every other process has ended, which is  *)
(*   the first round of the code after the last operation. Its interval    *)
(*   is no time of the model, and its lock, which esdm_reinit() holds, is  *)
(*   left out: the model has the rounds the lock excludes as well. Without *)
(*   Monitor the model is a libesdm without esdm_init_monitor().           *)
(* - esdm_aux_fini(), allocation failures and a pool without input hash    *)
(*   are left out.                                                         *)
(* - esdm_need_entropy() reads its operands in the order of the source:    *)
(*   the available entropy, then the threshold. C leaves the order of the  *)
(*   operands of the comparison open. The pool size the threshold is       *)
(*   capped at is a constant. Reading the available entropy                *)
(*   (esdm_aux_avail_entropy()) first tries the pool lock without waiting  *)
(*   and, with it, drops the outdated entropy and publishes; this is one   *)
(*   step, as it is one critical section.                                  *)
(* - Writers, seeders and readers run a bounded number of operations and   *)
(*   end in "Done"; every process is weakly fair, which suffices as a lock *)
(*   is taken a bounded number of times.                                   *)
(*                                                                         *)
(* The translation is extended below it by the history variable win,       *)
(* which records per evaluation of the need what held while it ran. It is  *)
(* updated from the state after every step of any process, in FullNext:    *)
(* the specification to check is FullSpec.                                 *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    NB,         \* ESDM_AUX_BLOCKS, ESDM_NUM_AUX_BLOCKS
    Cap,        \* ESDM_AUX_BLOCK_BITS, entropy units
    Str,        \* ESDM_XDRBG_SECURITY_STRENGTH_BITS, entropy units
    OsrU,       \* ESDM_OVERSAMPLE_ES_BITS, entropy units
    OsrInit,    \* esdm_es_oversampling() at start
    Flips,      \* how often force_fips flips
    Ages,       \* how often a block or the input hash reaches its retirement
                \* time
    Writers,    \* processes inserting and crediting
    WOps,       \* what they do: "ins" (data with less entropy than bits),
                \* "insf" (data with full entropy), "stir" (data without
                \* entropy), "add", "set", "clear" (esdm_pool_set_entropy(0)),
                \* "reinit", "wake" (esdm_set_write_wakeup_bits())
    Credits,    \* entropy_bits of "ins", "insf", "add", "set", entropy units
    WakeVals,   \* the thresholds "wake" asks for, entropy units
    MaxOps,     \* operations per writer
    Seeders,    \* seedings collecting from the aux source at once
    SeedReqs,   \* their requested_bits, entropy units
    MaxSeeds,   \* collections per seeder
    Readers,    \* threads evaluating esdm_need_entropy() on their own
    MaxReads,   \* evaluations per reader
    Publish,    \* the operations publish the need as the code does
    Monitor,    \* the ES monitor runs: esdm_init_monitor()
    MonRounds,  \* its rounds next to the other processes
    XofFail,    \* an operation of the XOF may fail
    HashFail,   \* the input hash may fail
    \* the calls that publish, FALSE for the code without them:
    WakePublishes, \* esdm_set_write_wakeup_bits() publishes the need
    FailPublishes, \* esdm_pool_insert_aux() publishes the need when the
                   \* insert failed and lost the credit of the input hash
    AddPublishes,  \* esdm_pool_add_entropy() publishes the need when it
                   \* credits nothing
    StirPublishes, \* esdm_pool_insert_aux() without entropy stores the
                   \* available entropy and publishes the need when it
                   \* failed
    \* the rules of the pool, FALSE for the code without them:
    FullBlocks, \* esdm_aux_insert_whole() does not close the input hash early
                \* to make room: a block made on an insert is a full one
    CreditLimit, \* the credits of esdm_pool_add_entropy() since the last
                 \* insert of data without credit add up to one block at
                 \* most, and an input hash without data gets none
                 \* (creditable_bits)
    OutCap      \* esdm_aux_get_pool() generates its output in chunks of at
                \* most the security strength of the XDRBG, each credited on
                \* its own

NoProc == "none"
EnvProcs == IF Flips > 0 THEN {"env"} ELSE {}
ClkProcs == IF Ages > 0 THEN {"clk"} ELSE {}
MonProcs == IF Monitor THEN {"mon"} ELSE {}
AllProcs == Writers \cup Seeders \cup Readers \cup EnvProcs \cup ClkProcs
            \cup MonProcs

ASSUME NB >= 1
ASSUME Str \in 1..Cap
ASSUME OsrU \in 0..Cap

Min(a, b) == IF a < b THEN a ELSE b
\* esdm_aux_max_entropy(), esdm_avail_poolsize_aux()
MaxEnt == NB * Cap
XofOK == IF XofFail THEN BOOLEAN ELSE {TRUE}
HashOK == IF HashFail THEN BOOLEAN ELSE {TRUE}
InsertCloses == ~FullBlocks

\* The one element of a set. The operators below bind what they use more
\* than once as the element of a set of one, which TLC evaluates once, where
\* it would evaluate a definition or an argument again at every use.
Only(S) == CHOOSE x \in S : TRUE

\* A block: its credit, and the ghosts o, the oversampling it was closed
\* with, and old, its retirement time has come
NewBlock(e, o) == [ent |-> e, o |-> o, old |-> FALSE]
RECURSIVE BlkSum(_)
BlkSum(bz) == Only({IF bs = << >> THEN 0
                    ELSE Head(bs).ent + BlkSum(Tail(bs)) : bs \in {bz}})

\* esdm_aux_hash_yield() and esdm_aux_hash_room() of an input hash that
\* holds h with the oversampling o
Yield(h, o) == Min(IF h > o THEN h - o ELSE 0, Cap)
Room(h, o) == Cap + o - Min(h, Cap + o)
\* esdm_aux_update_avail()
AvailOf(bs, h, o) == Min(BlkSum(bs) + Yield(h, o), MaxEnt)

\* The functions that change the input hash and the blocks work on a record
\* P: the blocks b, the credit h of the input hash, d, the input hash holds
\* data, and cr, the limit of the later credit; what they add to the ghosts
\* osrLoss (ol), osrDue (od), capLoss (cl) and failLoss (fl); st, data go on
\* to esdm_aux_stir(); hf, esdm_aux_hash_update() failed; c, what a later
\* credit credited, and nd, it credited an input hash without data.
PoolRec(bs, h, d, cr) ==
    [b |-> bs, h |-> h, d |-> d, cr |-> cr, ol |-> 0, od |-> 0, cl |-> 0,
     fl |-> 0, st |-> FALSE, hf |-> FALSE, c |-> 0, nd |-> FALSE]

\* esdm_aux_hash_close(): the digest becomes the newest block, unless there
\* is nothing to close - y, what the input hash yields, is 0 - or no block is
\* free; a failing hash empties the input hash. An emptied input hash holds
\* no data and nothing to credit later (esdm_aux_hash_reset()).
CloseV(P, o, hok, y) ==
    IF y = 0 \/ Len(P.b) >= NB THEN P
    ELSE IF ~hok THEN [P EXCEPT !.h = 0, !.d = FALSE, !.cr = 0,
                                !.fl = @ + P.h]
    ELSE [P EXCEPT !.b = Append(@, NewBlock(y, o)), !.h = 0, !.d = FALSE,
                   !.cr = 0, !.ol = @ + P.h - y, !.od = @ + o]
Close(Pz, o, hok) ==
    Only({CloseV(P, o, hok, Yield(P.h, o)) : P \in {Pz}})

\* esdm_aux_hash_add() with a working hash: credit c, what there is room
\* for, and close when full
HashAddV(P, o, e, c) ==
    Only({IF Room(Q.h, o) = 0 THEN Close(Q, o, TRUE) ELSE Q :
          Q \in {[P EXCEPT !.h = @ + c, !.d = TRUE, !.cl = @ + e - c]}})
HashAdd(Pz, o, e) ==
    Only({HashAddV(P, o, e, Min(e, Room(P.h, o))) : P \in {Pz}})

\* The input hash after esdm_aux_hash_update() failed
HashFailed(P, e) ==
    [P EXCEPT !.h = 0, !.d = FALSE, !.cr = 0, !.fl = @ + P.h + e,
              !.hf = TRUE]

\* esdm_aux_insert_whole(): the data go into the input hash as a whole and
\* are credited with what it has room for; an input hash left full is closed
\* first, and nothing is absorbed by a full input hash with no block free.
\* Before the fix the input hash was closed first whenever it lacked the
\* room for the entropy, which makes a short block.
InsWholeV(P1, o, e, hok) ==
    IF Room(P1.h, o) = 0 THEN [P1 EXCEPT !.cl = @ + e, !.st = TRUE]
    ELSE IF ~hok THEN [HashFailed(P1, e) EXCEPT !.st = TRUE]
    ELSE HashAdd(P1, o, e)
InsWhole(Pz, o, e, hok) ==
    Only({InsWholeV(P1, o, e, hok) :
          P1 \in {IF Room(P.h, o) = 0 \/ (InsertCloses /\ e > Room(P.h, o))
                  THEN Close(P, o, hok) ELSE P : P \in {Pz}}})

\* esdm_aux_insert_full_entropy(): the input hash takes what it has room
\* for, is closed, takes the next part; the rest is not absorbed. One round
\* of its loop, on the pool S.p with S.n still to insert, P1 being the pool
\* after an input hash left full was closed:
InsRoundV(S, P1, o, hok, c) ==
    IF S.n = 0 THEN S
    ELSE IF Room(P1.h, o) = 0
         THEN [p |-> [P1 EXCEPT !.cl = @ + S.n, !.st = TRUE], n |-> 0]
    ELSE IF ~hok
         THEN [p |-> [HashFailed(P1, S.n) EXCEPT !.st = TRUE], n |-> 0]
    ELSE [p |-> HashAdd(P1, o, c), n |-> S.n - c]
InsRoundP(S, P1, o, hok) ==
    InsRoundV(S, P1, o, hok, Min(Room(P1.h, o), S.n))
InsRound(Sz, o, hok) ==
    Only({Only({InsRoundP(S, P1, o, hok) :
                P1 \in {IF Room(S.p.h, o) = 0 THEN Close(S.p, o, hok)
                        ELSE S.p}}) : S \in {Sz}})
\* ... and the loop: every round but the last inserts at least one unit
RECURSIVE InsLoop(_, _, _, _)
InsLoop(Sz, o, hok, k) ==
    IF k = 0 THEN Sz
    ELSE Only({InsLoop(S, o, hok, k - 1) : S \in {InsRound(Sz, o, hok)}})
InsFull(P, o, n, hok) == InsLoop([p |-> P, n |-> n], o, hok, n).p

\* esdm_aux_stir(), the part of the input hash: the data without credit
\* wait in it, and one block may be credited to them later
StirHash(P, hok) ==
    IF hok THEN [P EXCEPT !.d = TRUE, !.cr = Cap] ELSE HashFailed(P, 0)

\* esdm_aux_credit(): raise the credit of the input hash by what is asked
\* for, at most by what is left of the limit and by the room; an input hash
\* left full is closed first, and one that is full then is closed. Before
\* the fix there was no limit.
CreditV(P1, o, hok, c) ==
    IF c = 0 THEN P1
    ELSE Only({IF Room(Q.h, o) = 0 THEN Close(Q, o, hok) ELSE Q :
               Q \in {[P1 EXCEPT !.h = @ + c,
                                 !.cr = IF CreditLimit THEN @ - c ELSE @,
                                 !.c = c, !.nd = ~P1.d]}})
Credit(Pz, o, e, hok) ==
    Only({CreditV(P1, o, hok,
                  Min(Min(e, IF CreditLimit THEN P1.cr ELSE Cap),
                      Room(P1.h, o))) :
          P1 \in {IF Room(P.h, o) = 0 THEN Close(P, o, hok) ELSE P :
                  P \in {Pz}}})

\* esdm_aux_blocks_take() on the blocks there are: n units from the oldest
\* blocks; a block used up is removed
RECURSIVE TakeBlocks(_, _)
TakeV(bs, n, t) ==
    Only({[b |-> T.b, got |-> t + T.got] :
          T \in {TakeBlocks(IF t = Head(bs).ent THEN Tail(bs)
                            ELSE << [Head(bs) EXCEPT !.ent = @ - t] >>
                                 \o Tail(bs), n - t)}})
TakeBlocks(bz, n) ==
    Only({IF n = 0 \/ bs = << >> THEN [b |-> bs, got |-> 0]
          ELSE TakeV(bs, n, Min(n, Head(bs).ent)) : bs \in {bz}})
\* ... and the blocks it takes from
RECURSIVE Touched(_, _)
Touched(bz, n) ==
    UNION {IF n = 0 \/ bs = << >> THEN {}
           ELSE {Head(bs)}
                \cup Touched(Tail(bs), n - Min(n, Head(bs).ent)) :
           bs \in {bz}}

(* --algorithm EsdmAuxPool {
variables
    blocks = << >>,             \* blocks[0 ... blocks_used - 1]
    hashEnt = 0,                \* hash_ent_bits
    hashOld = FALSE,            \* hash_time_s + the maximum age has come
    poolOsr = IF OsrInit THEN OsrU ELSE 0,      \* osr_bits
    hashData = TRUE,            \* hash_has_data
    creditable = Cap,           \* creditable_bits
    seeded = TRUE,              \* xdrbg.seed_initialized
    lock = NoProc,              \* pool->lock
    avail = 0,                  \* avail_bits
    osrOn = OsrInit,            \* force_fips
    \* esdm_write_wakeup_bits, as esdm_set_wakeup_bits() starts it
    wakeup = MaxEnt,
    needLock = NoProc,          \* esdm_shm_need_lock
    \* status->need_entropy, as esdm_aux_init() publishes it at start
    needPub = TRUE,
    \* the value an evaluation of esdm_need_entropy() returned, until its
    \* caller used it
    nres = [p \in AllProcs |-> FALSE],
    \* ghosts: credit accepted, handed out, and lost for want of room, to a
    \* failing XOF or hash, to clearing, to the oversampling, to retirement
    \* and to the oversampling switched on; the oversampling due for the
    \* blocks closed; properties violated
    inTot = 0,
    outTot = 0,
    capLoss = 0,
    failLoss = 0,
    clearLoss = 0,
    osrLoss = 0,
    ageLoss = 0,
    flipLoss = 0,
    osrDue = 0,
    \* ghost: what esdm_pool_add_entropy() credited since the last insert of
    \* data without credit
    since = 0,
    viol = {};

define {
    Osr == IF osrOn THEN OsrU ELSE 0
    \* the credit the pool holds
    Held == hashEnt + BlkSum(blocks)
    Fresh(b) == ~b.old
    \* esdm_aux_drop_outdated_entropy() with the oversampling o read: all
    \* credit goes if the oversampling was switched on, else the blocks and
    \* the input hash whose time has come
    DropB(o) == IF o > poolOsr THEN << >> ELSE SelectSeq(blocks, Fresh)
    \* ... which empties the input hash (esdm_aux_hash_reset())
    HashDropped(o) == o > poolOsr \/ hashOld
    DropH(o) == IF HashDropped(o) THEN 0 ELSE hashEnt
    P0(o) == PoolRec(DropB(o), DropH(o), hashData /\ ~HashDropped(o),
                     IF HashDropped(o) THEN 0 ELSE creditable)
    FlipL(o) == IF o > poolOsr THEN Held ELSE 0
    AgeL(o) == IF o > poolOsr THEN 0 ELSE Held - BlkSum(DropB(o)) - DropH(o)
}

\* Store the input hash and the blocks an operation leaves, which read the
\* oversampling o and dropped the outdated entropy first
macro Commit(P, o) {
    osrLoss := osrLoss + P.ol;
    osrDue := osrDue + P.od;
    capLoss := capLoss + P.cl;
    failLoss := failLoss + P.fl;
    flipLoss := flipLoss + FlipL(o);
    ageLoss := ageLoss + AgeL(o);
    blocks := P.b;
    hashEnt := P.h;
    hashData := P.d;
    creditable := P.cr;
    hashOld := FALSE;
    poolOsr := o;
}

\* esdm_need_entropy(): esdm_get_aux_ent() tries the pool lock without
\* waiting (esdm_aux_avail_entropy()) and, if it gets it, drops the outdated
\* entropy and publishes the available entropy, one critical section; then
\* it reads the available entropy. Then the threshold is read and capped at
\* the pool size. The result is left in nres for the caller.
procedure need()
    variables ncnt = 0;
{
nd0: if (lock = NoProc) {
         with (o = Osr) {
             Commit(P0(o), o);
             avail := AvailOf(DropB(o), DropH(o), o);
         };
     };
nd1: ncnt := avail;
nd2: nres[self] := ncnt < Min(wakeup, MaxEnt);
     return;
}

\* esdm_shm_status_set_need_entropy(): evaluate the need and store it, under
\* esdm_shm_need_lock
procedure publish()
{
pb1: await needLock = NoProc;
     needLock := self;
     call need();
pb2: needPub := nres[self];
     nres[self] := FALSE;
     needLock := NoProc;
     return;
}

\* esdm_pool_insert_aux() with entropy, under the lock: drop the outdated
\* entropy, insert into the input hash - split, if the data has full
\* entropy -, pass what the input hash did not absorb on as data without
\* credit (esdm_aux_stir()), publish the available entropy; then publish
\* the need
procedure insert(ie, ifull)
{
is1: await lock = NoProc;
     with (o = Osr, hok \in HashOK, xok \in XofOK,
           P1 = IF ifull THEN InsFull(P0(o), o, ie, hok)
                ELSE InsWhole(P0(o), o, ie, hok),
           P = IF P1.st /\ xok THEN StirHash(P1, hok) ELSE P1) {
         inTot := inTot + ie;
         Commit(P, o);
         avail := AvailOf(P.b, P.h, o);
         if (P1.st) {
             seeded := xok;
             if (xok /\ hok) since := 0;
         };
         if (Publish /\ (~(P.hf \/ (P1.st /\ ~xok)) \/ FailPublishes)) {
             call publish();
             return;
         } else {
             return;
         };
     };
}

\* esdm_pool_insert_aux() without entropy (esdm_aux_stir()): the data stir
\* the XDRBG and wait in the input hash, where one block may be credited to
\* them later. Nothing is dropped, and neither the available entropy nor
\* the need is published, as no credit changes - unless the XOF or the hash
\* failed: a failing hash empties the input hash, so the available entropy
\* is published under the lock and the need after it.
procedure stir()
{
st1: await lock = NoProc;
     with (xok \in XofOK, hok \in HashOK,
           P = IF xok THEN StirHash(PoolRec(blocks, hashEnt, hashData,
                                            creditable), hok)
               ELSE PoolRec(blocks, hashEnt, hashData, creditable)) {
         seeded := xok;
         failLoss := failLoss + P.fl;
         hashEnt := P.h;
         hashData := P.d;
         creditable := P.cr;
         if (P.hf) hashOld := FALSE;
         if (xok /\ hok) since := 0;
         if (StirPublishes /\ ~(xok /\ hok))
             avail := AvailOf(blocks, P.h, poolOsr);
         if (Publish /\ StirPublishes /\ ~(xok /\ hok)) {
             call publish();
             return;
         } else {
             return;
         };
     };
}

\* esdm_pool_add_entropy(): RNDADDTOENTCNT credits the data that wait in
\* the input hash without credit (esdm_aux_credit()). The need is published
\* also without a credit: the call may have dropped outdated entropy.
procedure add(ae)
{
ad1: await lock = NoProc;
     with (o = Osr, hok \in HashOK, P = Credit(P0(o), o, ae, hok)) {
         Commit(P, o);
         avail := AvailOf(P.b, P.h, o);
         if (P.c > 0) {
             inTot := inTot + P.c;
             since := since + P.c;
             if (P.nd) viol := viol \cup {"CreditNoData"};
         };
         if (Publish /\ (P.c > 0 \/ AddPublishes)) {
             call publish();
             return;
         } else {
             return;
         };
     };
}

\* esdm_pool_set_entropy(): the blocks are wiped and the credit of the
\* input hash is withdrawn (RNDCLEARPOOL, esdm_aux_reset() with 0); the
\* input hash keeps its data, to which one block may be credited again; a
\* value above 0 is then credited as esdm_pool_add_entropy() does
procedure set(se)
{
se1: await lock = NoProc;
     with (o = Osr, hok \in HashOK,
           E = [P0(o) EXCEPT !.b = << >>, !.h = 0,
                             !.cr = IF P0(o).d THEN Cap ELSE 0],
           P = IF se > 0 THEN Credit(E, o, se, hok) ELSE E) {
         clearLoss := clearLoss + BlkSum(DropB(o)) + DropH(o);
         Commit(P, o);
         avail := AvailOf(P.b, P.h, o);
         inTot := inTot + P.c;
         since := P.c;
         if (P.nd) viol := viol \cup {"CreditNoData"};
         if (Publish) {
             call publish();
             return;
         } else {
             return;
         };
     };
}

\* esdm_set_write_wakeup_bits(): the threshold is stored, capped at the
\* pool size, and the need published, which the threshold is one side of
procedure wake(wv)
{
wk1: wakeup := Min(wv, MaxEnt);
     if (Publish /\ WakePublishes) {
         call publish();
         return;
     } else {
         return;
     };
}

\* esdm_aux_init() as the reinit callback: a new XOF context, an empty
\* input hash, no blocks and the oversampling read, under the pool lock;
\* then esdm_set_wakeup_bits() stores the threshold, and the need is
\* published
procedure reinit()
{
ri1: await lock = NoProc;
     clearLoss := clearLoss + Held;
     blocks := << >>;
     hashEnt := 0;
     hashOld := FALSE;
     poolOsr := Osr;
     hashData := FALSE;
     creditable := 0;
     seeded := FALSE;
     avail := 0;
ri2: wakeup := MaxEnt;
     if (Publish) {
         call publish();
         return;
     } else {
         return;
     };
}

\* esdm_aux_get_backtrack(): under the lock, drop the outdated entropy,
\* generate the output chunk by chunk (esdm_aux_get_pool()) and publish the
\* available entropy. The caller, esdm_get_seed_buffers(), publishes the
\* need afterwards (esdm_writer_wakeup()).
procedure extract(rq)
    variables r = 0, eo = 0, out = 0, cred = 0, failed = FALSE;
{
ex1: await lock = NoProc;
     lock := self;
     with (o = Osr) {
         Commit(P0(o), o);
         eo := o;
     };
     \* the request still to generate
     r := Min(rq, Cap);
     out := 0;
     cred := 0;
     failed := FALSE;
     \* One chunk of at most the security strength; before the fix one
     \* chunk took the request. esdm_aux_blocks_take(): from the oldest
     \* blocks, and with these empty the input hash is closed early.
     \* esdm_xdrbg_insert() and esdm_xdrbg_extract(): the chunk is generated
     \* whatever was taken.
exc: while (r > 0) {
         with (b = IF OutCap THEN Min(r, Str) ELSE r,
               hok \in HashOK, ok \in XofOK,
               T = TakeBlocks(blocks, b),
               y = IF T.b = << >> /\ T.got < b
                   THEN Yield(hashEnt, poolOsr) ELSE 0,
               closes = y > 0 /\ hok,
               hfail = y > 0 /\ ~hok,
               t2 = IF closes THEN Min(b - T.got, y) ELSE 0,
               nb = IF closes /\ t2 < y
                    THEN << NewBlock(y - t2, poolOsr) >> ELSE T.b,
               got = T.got + t2,
               tb = Touched(blocks, b),
               h0 = hashEnt) {
             blocks := nb;
             if (closes \/ hfail) {
                 hashEnt := 0;
                 hashData := FALSE;
                 creditable := 0;
             };
             osrLoss := osrLoss + (IF closes THEN h0 - y ELSE 0);
             osrDue := osrDue + (IF closes THEN poolOsr ELSE 0);
             if (ok) {
                 seeded := TRUE;
                 cred := cred + got;
                 failLoss := failLoss + (IF hfail THEN h0 ELSE 0);
                 \* never more credit than bits of output of the chunk, nor
                 \* than the security strength of the XDRBG; none from a
                 \* block or an input hash that is outdated
                 viol := viol
                     \cup (IF got > b THEN {"OverOutput"} ELSE {})
                     \cup (IF got > Str THEN {"OverStrength"} ELSE {})
                     \cup (IF (\E k \in tb : k.old) \/
                              (closes /\ hashOld)
                           THEN {"Retired"} ELSE {})
                     \cup (IF (\E k \in tb : k.o < eo) \/
                              (closes /\ poolOsr < eo)
                           THEN {"Undersampled"} ELSE {});
                 r := r - b;
                 out := out + b;
             } else {
                 \* the XOF failed: the XDRBG discards its state, the
                 \* output is wiped with the credit of its earlier chunks,
                 \* what was taken for this chunk is lost, and the request
                 \* ends; the blocks that remain and the input hash keep
                 \* their credit
                 failLoss := failLoss + cred + got
                             + (IF hfail THEN h0 ELSE 0);
                 seeded := FALSE;
                 r := 0;
                 out := 0;
                 cred := 0;
                 failed := TRUE;
             };
         };
     };
ex9: avail := AvailOf(blocks, hashEnt, poolOsr);
     lock := NoProc;
     outTot := outTot + cred;
     \* output of the length requested unless the XOF failed
     if (~failed /\ out # Min(rq, Cap))
         viol := viol \cup {"NoOutput"};
     if (Publish) {
         call publish();
         return;
     } else {
         return;
     };
}

fair process (w \in Writers)
    variables nw = 0;
{
wr0: while (nw < MaxOps) {
         nw := nw + 1;
         with (op \in WOps) {
             if (op = "ins") {
                 with (cr \in Credits) call insert(cr, FALSE);
             } else if (op = "insf") {
                 with (cr \in Credits) call insert(cr, TRUE);
             } else if (op = "stir") {
                 call stir();
             } else if (op = "add") {
                 with (cr \in Credits) call add(cr);
             } else if (op = "set") {
                 with (cr \in Credits) call set(cr);
             } else if (op = "clear") {
                 call set(0);
             } else if (op = "wake") {
                 with (v \in WakeVals) call wake(v);
             } else {
                 call reinit();
             };
         };
     };
}

fair process (s \in Seeders)
    variables ns = 0;
{
sd0: while (ns < MaxSeeds) {
         ns := ns + 1;
         with (q \in SeedReqs) call extract(q);
     };
}

\* A thread that evaluates the need on its own: esdm_writer_wakeup() for the
\* writers blocked in the process, the status calls
fair process (rd \in Readers)
    variables nr = 0;
{
rd0: while (nr < MaxReads) {
         nr := nr + 1;
         call need();
rd1:     nres[self] := FALSE;
     };
}

fair process (en \in EnvProcs)
    variables nf = 0;
{
en0: while (nf < Flips) {
         nf := nf + 1;
         osrOn := ~osrOn;
     };
}

\* The clock: the retirement time of a block comes, or the one of the input
\* hash and hence of every block; or nothing is due
fair process (ck \in ClkProcs)
    variables na = 0;
{
ag0: while (na < Ages) {
         await lock = NoProc;
         na := na + 1;
         either {
             skip;
         } or {
             with (i \in {j \in 1..Len(blocks) : ~blocks[j].old})
                 blocks[i].old := TRUE;
         } or {
             await hashEnt > 0 /\ ~hashOld;
             hashOld := TRUE;
             blocks := [j \in 1..Len(blocks) |->
                           [blocks[j] EXCEPT !.old = TRUE]];
         };
     };
}

\* The ES monitor: every round calls esdm_aux_monitor(), which publishes the
\* need. MonRounds rounds run next to the other processes, and one round
\* follows their last step.
fair process (mo \in MonProcs)
    variables nm = 0;
{
mo0: while (nm < MonRounds) {
         nm := nm + 1;
         call publish();
     };
mo1: await \A p \in AllProcs \ MonProcs : pc[p] = "Done";
     call publish();
}

} *)
\* BEGIN TRANSLATION
CONSTANT defaultInitValue
VARIABLES blocks, hashEnt, hashOld, poolOsr, hashData, creditable, seeded, 
          lock, avail, osrOn, wakeup, needLock, needPub, nres, inTot, outTot, 
          capLoss, failLoss, clearLoss, osrLoss, ageLoss, flipLoss, osrDue, 
          since, viol, pc, stack

(* define statement *)
Osr == IF osrOn THEN OsrU ELSE 0

Held == hashEnt + BlkSum(blocks)
Fresh(b) == ~b.old



DropB(o) == IF o > poolOsr THEN << >> ELSE SelectSeq(blocks, Fresh)

HashDropped(o) == o > poolOsr \/ hashOld
DropH(o) == IF HashDropped(o) THEN 0 ELSE hashEnt
P0(o) == PoolRec(DropB(o), DropH(o), hashData /\ ~HashDropped(o),
                 IF HashDropped(o) THEN 0 ELSE creditable)
FlipL(o) == IF o > poolOsr THEN Held ELSE 0
AgeL(o) == IF o > poolOsr THEN 0 ELSE Held - BlkSum(DropB(o)) - DropH(o)

VARIABLES ncnt, ie, ifull, ae, se, wv, rq, r, eo, out, cred, failed, nw, ns, 
          nr, nf, na, nm

vars == << blocks, hashEnt, hashOld, poolOsr, hashData, creditable, seeded, 
           lock, avail, osrOn, wakeup, needLock, needPub, nres, inTot, outTot, 
           capLoss, failLoss, clearLoss, osrLoss, ageLoss, flipLoss, osrDue, 
           since, viol, pc, stack, ncnt, ie, ifull, ae, se, wv, rq, r, eo, 
           out, cred, failed, nw, ns, nr, nf, na, nm >>

ProcSet == (Writers) \cup (Seeders) \cup (Readers) \cup (EnvProcs) \cup (ClkProcs) \cup (MonProcs)

Init == (* Global variables *)
        /\ blocks = << >>
        /\ hashEnt = 0
        /\ hashOld = FALSE
        /\ poolOsr = IF OsrInit THEN OsrU ELSE 0
        /\ hashData = TRUE
        /\ creditable = Cap
        /\ seeded = TRUE
        /\ lock = NoProc
        /\ avail = 0
        /\ osrOn = OsrInit
        /\ wakeup = MaxEnt
        /\ needLock = NoProc
        /\ needPub = TRUE
        /\ nres = [p \in AllProcs |-> FALSE]
        /\ inTot = 0
        /\ outTot = 0
        /\ capLoss = 0
        /\ failLoss = 0
        /\ clearLoss = 0
        /\ osrLoss = 0
        /\ ageLoss = 0
        /\ flipLoss = 0
        /\ osrDue = 0
        /\ since = 0
        /\ viol = {}
        (* Procedure need *)
        /\ ncnt = [ self \in ProcSet |-> 0]
        (* Procedure insert *)
        /\ ie = [ self \in ProcSet |-> defaultInitValue]
        /\ ifull = [ self \in ProcSet |-> defaultInitValue]
        (* Procedure add *)
        /\ ae = [ self \in ProcSet |-> defaultInitValue]
        (* Procedure set *)
        /\ se = [ self \in ProcSet |-> defaultInitValue]
        (* Procedure wake *)
        /\ wv = [ self \in ProcSet |-> defaultInitValue]
        (* Procedure extract *)
        /\ rq = [ self \in ProcSet |-> defaultInitValue]
        /\ r = [ self \in ProcSet |-> 0]
        /\ eo = [ self \in ProcSet |-> 0]
        /\ out = [ self \in ProcSet |-> 0]
        /\ cred = [ self \in ProcSet |-> 0]
        /\ failed = [ self \in ProcSet |-> FALSE]
        (* Process w *)
        /\ nw = [self \in Writers |-> 0]
        (* Process s *)
        /\ ns = [self \in Seeders |-> 0]
        (* Process rd *)
        /\ nr = [self \in Readers |-> 0]
        (* Process en *)
        /\ nf = [self \in EnvProcs |-> 0]
        (* Process ck *)
        /\ na = [self \in ClkProcs |-> 0]
        (* Process mo *)
        /\ nm = [self \in MonProcs |-> 0]
        /\ stack = [self \in ProcSet |-> << >>]
        /\ pc = [self \in ProcSet |-> CASE self \in Writers -> "wr0"
                                        [] self \in Seeders -> "sd0"
                                        [] self \in Readers -> "rd0"
                                        [] self \in EnvProcs -> "en0"
                                        [] self \in ClkProcs -> "ag0"
                                        [] self \in MonProcs -> "mo0"]

nd0(self) == /\ pc[self] = "nd0"
             /\ IF lock = NoProc
                   THEN /\ LET o == Osr IN
                             /\ osrLoss' = osrLoss + (P0(o)).ol
                             /\ osrDue' = osrDue + (P0(o)).od
                             /\ capLoss' = capLoss + (P0(o)).cl
                             /\ failLoss' = failLoss + (P0(o)).fl
                             /\ flipLoss' = flipLoss + FlipL(o)
                             /\ ageLoss' = ageLoss + AgeL(o)
                             /\ blocks' = (P0(o)).b
                             /\ hashEnt' = (P0(o)).h
                             /\ hashData' = (P0(o)).d
                             /\ creditable' = (P0(o)).cr
                             /\ hashOld' = FALSE
                             /\ poolOsr' = o
                             /\ avail' = AvailOf(DropB(o), DropH(o), o)
                   ELSE /\ TRUE
                        /\ UNCHANGED << blocks, hashEnt, hashOld, poolOsr, 
                                        hashData, creditable, avail, capLoss, 
                                        failLoss, osrLoss, ageLoss, flipLoss, 
                                        osrDue >>
             /\ pc' = [pc EXCEPT ![self] = "nd1"]
             /\ UNCHANGED << seeded, lock, osrOn, wakeup, needLock, needPub, 
                             nres, inTot, outTot, clearLoss, since, viol, 
                             stack, ncnt, ie, ifull, ae, se, wv, rq, r, eo, 
                             out, cred, failed, nw, ns, nr, nf, na, nm >>

nd1(self) == /\ pc[self] = "nd1"
             /\ ncnt' = [ncnt EXCEPT ![self] = avail]
             /\ pc' = [pc EXCEPT ![self] = "nd2"]
             /\ UNCHANGED << blocks, hashEnt, hashOld, poolOsr, hashData, 
                             creditable, seeded, lock, avail, osrOn, wakeup, 
                             needLock, needPub, nres, inTot, outTot, capLoss, 
                             failLoss, clearLoss, osrLoss, ageLoss, flipLoss, 
                             osrDue, since, viol, stack, ie, ifull, ae, se, wv, 
                             rq, r, eo, out, cred, failed, nw, ns, nr, nf, na, 
                             nm >>

nd2(self) == /\ pc[self] = "nd2"
             /\ nres' = [nres EXCEPT ![self] = ncnt[self] < Min(wakeup, MaxEnt)]
             /\ pc' = [pc EXCEPT ![self] = Head(stack[self]).pc]
             /\ ncnt' = [ncnt EXCEPT ![self] = Head(stack[self]).ncnt]
             /\ stack' = [stack EXCEPT ![self] = Tail(stack[self])]
             /\ UNCHANGED << blocks, hashEnt, hashOld, poolOsr, hashData, 
                             creditable, seeded, lock, avail, osrOn, wakeup, 
                             needLock, needPub, inTot, outTot, capLoss, 
                             failLoss, clearLoss, osrLoss, ageLoss, flipLoss, 
                             osrDue, since, viol, ie, ifull, ae, se, wv, rq, r, 
                             eo, out, cred, failed, nw, ns, nr, nf, na, nm >>

need(self) == nd0(self) \/ nd1(self) \/ nd2(self)

pb1(self) == /\ pc[self] = "pb1"
             /\ needLock = NoProc
             /\ needLock' = self
             /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "need",
                                                      pc        |->  "pb2",
                                                      ncnt      |->  ncnt[self] ] >>
                                                  \o stack[self]]
             /\ ncnt' = [ncnt EXCEPT ![self] = 0]
             /\ pc' = [pc EXCEPT ![self] = "nd0"]
             /\ UNCHANGED << blocks, hashEnt, hashOld, poolOsr, hashData, 
                             creditable, seeded, lock, avail, osrOn, wakeup, 
                             needPub, nres, inTot, outTot, capLoss, failLoss, 
                             clearLoss, osrLoss, ageLoss, flipLoss, osrDue, 
                             since, viol, ie, ifull, ae, se, wv, rq, r, eo, 
                             out, cred, failed, nw, ns, nr, nf, na, nm >>

pb2(self) == /\ pc[self] = "pb2"
             /\ needPub' = nres[self]
             /\ nres' = [nres EXCEPT ![self] = FALSE]
             /\ needLock' = NoProc
             /\ pc' = [pc EXCEPT ![self] = Head(stack[self]).pc]
             /\ stack' = [stack EXCEPT ![self] = Tail(stack[self])]
             /\ UNCHANGED << blocks, hashEnt, hashOld, poolOsr, hashData, 
                             creditable, seeded, lock, avail, osrOn, wakeup, 
                             inTot, outTot, capLoss, failLoss, clearLoss, 
                             osrLoss, ageLoss, flipLoss, osrDue, since, viol, 
                             ncnt, ie, ifull, ae, se, wv, rq, r, eo, out, cred, 
                             failed, nw, ns, nr, nf, na, nm >>

publish(self) == pb1(self) \/ pb2(self)

is1(self) == /\ pc[self] = "is1"
             /\ lock = NoProc
             /\ LET o == Osr IN
                  \E hok \in HashOK:
                    \E xok \in XofOK:
                      LET P1 == IF ifull[self] THEN InsFull(P0(o), o, ie[self], hok)
                                ELSE InsWhole(P0(o), o, ie[self], hok) IN
                        LET P == IF P1.st /\ xok THEN StirHash(P1, hok) ELSE P1 IN
                          /\ inTot' = inTot + ie[self]
                          /\ osrLoss' = osrLoss + P.ol
                          /\ osrDue' = osrDue + P.od
                          /\ capLoss' = capLoss + P.cl
                          /\ failLoss' = failLoss + P.fl
                          /\ flipLoss' = flipLoss + FlipL(o)
                          /\ ageLoss' = ageLoss + AgeL(o)
                          /\ blocks' = P.b
                          /\ hashEnt' = P.h
                          /\ hashData' = P.d
                          /\ creditable' = P.cr
                          /\ hashOld' = FALSE
                          /\ poolOsr' = o
                          /\ avail' = AvailOf(P.b, P.h, o)
                          /\ IF P1.st
                                THEN /\ seeded' = xok
                                     /\ IF xok /\ hok
                                           THEN /\ since' = 0
                                           ELSE /\ TRUE
                                                /\ since' = since
                                ELSE /\ TRUE
                                     /\ UNCHANGED << seeded, since >>
                          /\ IF Publish /\ (~(P.hf \/ (P1.st /\ ~xok)) \/ FailPublishes)
                                THEN /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "publish",
                                                                              pc        |->  Head(stack[self]).pc ] >>
                                                                          \o Tail(stack[self])]
                                     /\ pc' = [pc EXCEPT ![self] = "pb1"]
                                     /\ UNCHANGED << ie, ifull >>
                                ELSE /\ pc' = [pc EXCEPT ![self] = Head(stack[self]).pc]
                                     /\ ie' = [ie EXCEPT ![self] = Head(stack[self]).ie]
                                     /\ ifull' = [ifull EXCEPT ![self] = Head(stack[self]).ifull]
                                     /\ stack' = [stack EXCEPT ![self] = Tail(stack[self])]
             /\ UNCHANGED << lock, osrOn, wakeup, needLock, needPub, nres, 
                             outTot, clearLoss, viol, ncnt, ae, se, wv, rq, r, 
                             eo, out, cred, failed, nw, ns, nr, nf, na, nm >>

insert(self) == is1(self)

st1(self) == /\ pc[self] = "st1"
             /\ lock = NoProc
             /\ \E xok \in XofOK:
                  \E hok \in HashOK:
                    LET P == IF xok THEN StirHash(PoolRec(blocks, hashEnt, hashData,
                                                          creditable), hok)
                             ELSE PoolRec(blocks, hashEnt, hashData, creditable) IN
                      /\ seeded' = xok
                      /\ failLoss' = failLoss + P.fl
                      /\ hashEnt' = P.h
                      /\ hashData' = P.d
                      /\ creditable' = P.cr
                      /\ IF P.hf
                            THEN /\ hashOld' = FALSE
                            ELSE /\ TRUE
                                 /\ UNCHANGED hashOld
                      /\ IF xok /\ hok
                            THEN /\ since' = 0
                            ELSE /\ TRUE
                                 /\ since' = since
                      /\ IF StirPublishes /\ ~(xok /\ hok)
                            THEN /\ avail' = AvailOf(blocks, P.h, poolOsr)
                            ELSE /\ TRUE
                                 /\ avail' = avail
                      /\ IF Publish /\ StirPublishes /\ ~(xok /\ hok)
                            THEN /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "publish",
                                                                          pc        |->  Head(stack[self]).pc ] >>
                                                                      \o Tail(stack[self])]
                                 /\ pc' = [pc EXCEPT ![self] = "pb1"]
                            ELSE /\ pc' = [pc EXCEPT ![self] = Head(stack[self]).pc]
                                 /\ stack' = [stack EXCEPT ![self] = Tail(stack[self])]
             /\ UNCHANGED << blocks, poolOsr, lock, osrOn, wakeup, needLock, 
                             needPub, nres, inTot, outTot, capLoss, clearLoss, 
                             osrLoss, ageLoss, flipLoss, osrDue, viol, ncnt, 
                             ie, ifull, ae, se, wv, rq, r, eo, out, cred, 
                             failed, nw, ns, nr, nf, na, nm >>

stir(self) == st1(self)

ad1(self) == /\ pc[self] = "ad1"
             /\ lock = NoProc
             /\ LET o == Osr IN
                  \E hok \in HashOK:
                    LET P == Credit(P0(o), o, ae[self], hok) IN
                      /\ osrLoss' = osrLoss + P.ol
                      /\ osrDue' = osrDue + P.od
                      /\ capLoss' = capLoss + P.cl
                      /\ failLoss' = failLoss + P.fl
                      /\ flipLoss' = flipLoss + FlipL(o)
                      /\ ageLoss' = ageLoss + AgeL(o)
                      /\ blocks' = P.b
                      /\ hashEnt' = P.h
                      /\ hashData' = P.d
                      /\ creditable' = P.cr
                      /\ hashOld' = FALSE
                      /\ poolOsr' = o
                      /\ avail' = AvailOf(P.b, P.h, o)
                      /\ IF P.c > 0
                            THEN /\ inTot' = inTot + P.c
                                 /\ since' = since + P.c
                                 /\ IF P.nd
                                       THEN /\ viol' = (viol \cup {"CreditNoData"})
                                       ELSE /\ TRUE
                                            /\ viol' = viol
                            ELSE /\ TRUE
                                 /\ UNCHANGED << inTot, since, viol >>
                      /\ IF Publish /\ (P.c > 0 \/ AddPublishes)
                            THEN /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "publish",
                                                                          pc        |->  Head(stack[self]).pc ] >>
                                                                      \o Tail(stack[self])]
                                 /\ pc' = [pc EXCEPT ![self] = "pb1"]
                                 /\ ae' = ae
                            ELSE /\ pc' = [pc EXCEPT ![self] = Head(stack[self]).pc]
                                 /\ ae' = [ae EXCEPT ![self] = Head(stack[self]).ae]
                                 /\ stack' = [stack EXCEPT ![self] = Tail(stack[self])]
             /\ UNCHANGED << seeded, lock, osrOn, wakeup, needLock, needPub, 
                             nres, outTot, clearLoss, ncnt, ie, ifull, se, wv, 
                             rq, r, eo, out, cred, failed, nw, ns, nr, nf, na, 
                             nm >>

add(self) == ad1(self)

se1(self) == /\ pc[self] = "se1"
             /\ lock = NoProc
             /\ LET o == Osr IN
                  \E hok \in HashOK:
                    LET E == [P0(o) EXCEPT !.b = << >>, !.h = 0,
                                           !.cr = IF P0(o).d THEN Cap ELSE 0] IN
                      LET P == IF se[self] > 0 THEN Credit(E, o, se[self], hok) ELSE E IN
                        /\ clearLoss' = clearLoss + BlkSum(DropB(o)) + DropH(o)
                        /\ osrLoss' = osrLoss + P.ol
                        /\ osrDue' = osrDue + P.od
                        /\ capLoss' = capLoss + P.cl
                        /\ failLoss' = failLoss + P.fl
                        /\ flipLoss' = flipLoss + FlipL(o)
                        /\ ageLoss' = ageLoss + AgeL(o)
                        /\ blocks' = P.b
                        /\ hashEnt' = P.h
                        /\ hashData' = P.d
                        /\ creditable' = P.cr
                        /\ hashOld' = FALSE
                        /\ poolOsr' = o
                        /\ avail' = AvailOf(P.b, P.h, o)
                        /\ inTot' = inTot + P.c
                        /\ since' = P.c
                        /\ IF P.nd
                              THEN /\ viol' = (viol \cup {"CreditNoData"})
                              ELSE /\ TRUE
                                   /\ viol' = viol
                        /\ IF Publish
                              THEN /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "publish",
                                                                            pc        |->  Head(stack[self]).pc ] >>
                                                                        \o Tail(stack[self])]
                                   /\ pc' = [pc EXCEPT ![self] = "pb1"]
                                   /\ se' = se
                              ELSE /\ pc' = [pc EXCEPT ![self] = Head(stack[self]).pc]
                                   /\ se' = [se EXCEPT ![self] = Head(stack[self]).se]
                                   /\ stack' = [stack EXCEPT ![self] = Tail(stack[self])]
             /\ UNCHANGED << seeded, lock, osrOn, wakeup, needLock, needPub, 
                             nres, outTot, ncnt, ie, ifull, ae, wv, rq, r, eo, 
                             out, cred, failed, nw, ns, nr, nf, na, nm >>

set(self) == se1(self)

wk1(self) == /\ pc[self] = "wk1"
             /\ wakeup' = Min(wv[self], MaxEnt)
             /\ IF Publish /\ WakePublishes
                   THEN /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "publish",
                                                                 pc        |->  Head(stack[self]).pc ] >>
                                                             \o Tail(stack[self])]
                        /\ pc' = [pc EXCEPT ![self] = "pb1"]
                        /\ wv' = wv
                   ELSE /\ pc' = [pc EXCEPT ![self] = Head(stack[self]).pc]
                        /\ wv' = [wv EXCEPT ![self] = Head(stack[self]).wv]
                        /\ stack' = [stack EXCEPT ![self] = Tail(stack[self])]
             /\ UNCHANGED << blocks, hashEnt, hashOld, poolOsr, hashData, 
                             creditable, seeded, lock, avail, osrOn, needLock, 
                             needPub, nres, inTot, outTot, capLoss, failLoss, 
                             clearLoss, osrLoss, ageLoss, flipLoss, osrDue, 
                             since, viol, ncnt, ie, ifull, ae, se, rq, r, eo, 
                             out, cred, failed, nw, ns, nr, nf, na, nm >>

wake(self) == wk1(self)

ri1(self) == /\ pc[self] = "ri1"
             /\ lock = NoProc
             /\ clearLoss' = clearLoss + Held
             /\ blocks' = << >>
             /\ hashEnt' = 0
             /\ hashOld' = FALSE
             /\ poolOsr' = Osr
             /\ hashData' = FALSE
             /\ creditable' = 0
             /\ seeded' = FALSE
             /\ avail' = 0
             /\ pc' = [pc EXCEPT ![self] = "ri2"]
             /\ UNCHANGED << lock, osrOn, wakeup, needLock, needPub, nres, 
                             inTot, outTot, capLoss, failLoss, osrLoss, 
                             ageLoss, flipLoss, osrDue, since, viol, stack, 
                             ncnt, ie, ifull, ae, se, wv, rq, r, eo, out, cred, 
                             failed, nw, ns, nr, nf, na, nm >>

ri2(self) == /\ pc[self] = "ri2"
             /\ wakeup' = MaxEnt
             /\ IF Publish
                   THEN /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "publish",
                                                                 pc        |->  Head(stack[self]).pc ] >>
                                                             \o Tail(stack[self])]
                        /\ pc' = [pc EXCEPT ![self] = "pb1"]
                   ELSE /\ pc' = [pc EXCEPT ![self] = Head(stack[self]).pc]
                        /\ stack' = [stack EXCEPT ![self] = Tail(stack[self])]
             /\ UNCHANGED << blocks, hashEnt, hashOld, poolOsr, hashData, 
                             creditable, seeded, lock, avail, osrOn, needLock, 
                             needPub, nres, inTot, outTot, capLoss, failLoss, 
                             clearLoss, osrLoss, ageLoss, flipLoss, osrDue, 
                             since, viol, ncnt, ie, ifull, ae, se, wv, rq, r, 
                             eo, out, cred, failed, nw, ns, nr, nf, na, nm >>

reinit(self) == ri1(self) \/ ri2(self)

ex1(self) == /\ pc[self] = "ex1"
             /\ lock = NoProc
             /\ lock' = self
             /\ LET o == Osr IN
                  /\ osrLoss' = osrLoss + (P0(o)).ol
                  /\ osrDue' = osrDue + (P0(o)).od
                  /\ capLoss' = capLoss + (P0(o)).cl
                  /\ failLoss' = failLoss + (P0(o)).fl
                  /\ flipLoss' = flipLoss + FlipL(o)
                  /\ ageLoss' = ageLoss + AgeL(o)
                  /\ blocks' = (P0(o)).b
                  /\ hashEnt' = (P0(o)).h
                  /\ hashData' = (P0(o)).d
                  /\ creditable' = (P0(o)).cr
                  /\ hashOld' = FALSE
                  /\ poolOsr' = o
                  /\ eo' = [eo EXCEPT ![self] = o]
             /\ r' = [r EXCEPT ![self] = Min(rq[self], Cap)]
             /\ out' = [out EXCEPT ![self] = 0]
             /\ cred' = [cred EXCEPT ![self] = 0]
             /\ failed' = [failed EXCEPT ![self] = FALSE]
             /\ pc' = [pc EXCEPT ![self] = "exc"]
             /\ UNCHANGED << seeded, avail, osrOn, wakeup, needLock, needPub, 
                             nres, inTot, outTot, clearLoss, since, viol, 
                             stack, ncnt, ie, ifull, ae, se, wv, rq, nw, ns, 
                             nr, nf, na, nm >>

exc(self) == /\ pc[self] = "exc"
             /\ IF r[self] > 0
                   THEN /\ LET b == IF OutCap THEN Min(r[self], Str) ELSE r[self] IN
                             \E hok \in HashOK:
                               \E ok \in XofOK:
                                 LET T == TakeBlocks(blocks, b) IN
                                   LET y == IF T.b = << >> /\ T.got < b
                                            THEN Yield(hashEnt, poolOsr) ELSE 0 IN
                                     LET closes == y > 0 /\ hok IN
                                       LET hfail == y > 0 /\ ~hok IN
                                         LET t2 == IF closes THEN Min(b - T.got, y) ELSE 0 IN
                                           LET nb == IF closes /\ t2 < y
                                                     THEN << NewBlock(y - t2, poolOsr) >> ELSE T.b IN
                                             LET got == T.got + t2 IN
                                               LET tb == Touched(blocks, b) IN
                                                 LET h0 == hashEnt IN
                                                   /\ blocks' = nb
                                                   /\ IF closes \/ hfail
                                                         THEN /\ hashEnt' = 0
                                                              /\ hashData' = FALSE
                                                              /\ creditable' = 0
                                                         ELSE /\ TRUE
                                                              /\ UNCHANGED << hashEnt, 
                                                                              hashData, 
                                                                              creditable >>
                                                   /\ osrLoss' = osrLoss + (IF closes THEN h0 - y ELSE 0)
                                                   /\ osrDue' = osrDue + (IF closes THEN poolOsr ELSE 0)
                                                   /\ IF ok
                                                         THEN /\ seeded' = TRUE
                                                              /\ cred' = [cred EXCEPT ![self] = cred[self] + got]
                                                              /\ failLoss' = failLoss + (IF hfail THEN h0 ELSE 0)
                                                              /\ viol' =     viol
                                                                         \cup (IF got > b THEN {"OverOutput"} ELSE {})
                                                                         \cup (IF got > Str THEN {"OverStrength"} ELSE {})
                                                                         \cup (IF (\E k \in tb : k.old) \/
                                                                                  (closes /\ hashOld)
                                                                               THEN {"Retired"} ELSE {})
                                                                         \cup (IF (\E k \in tb : k.o < eo[self]) \/
                                                                                  (closes /\ poolOsr < eo[self])
                                                                               THEN {"Undersampled"} ELSE {})
                                                              /\ r' = [r EXCEPT ![self] = r[self] - b]
                                                              /\ out' = [out EXCEPT ![self] = out[self] + b]
                                                              /\ UNCHANGED failed
                                                         ELSE /\ failLoss' = failLoss + cred[self] + got
                                                                             + (IF hfail THEN h0 ELSE 0)
                                                              /\ seeded' = FALSE
                                                              /\ r' = [r EXCEPT ![self] = 0]
                                                              /\ out' = [out EXCEPT ![self] = 0]
                                                              /\ cred' = [cred EXCEPT ![self] = 0]
                                                              /\ failed' = [failed EXCEPT ![self] = TRUE]
                                                              /\ viol' = viol
                        /\ pc' = [pc EXCEPT ![self] = "exc"]
                   ELSE /\ pc' = [pc EXCEPT ![self] = "ex9"]
                        /\ UNCHANGED << blocks, hashEnt, hashData, creditable, 
                                        seeded, failLoss, osrLoss, osrDue, 
                                        viol, r, out, cred, failed >>
             /\ UNCHANGED << hashOld, poolOsr, lock, avail, osrOn, wakeup, 
                             needLock, needPub, nres, inTot, outTot, capLoss, 
                             clearLoss, ageLoss, flipLoss, since, stack, ncnt, 
                             ie, ifull, ae, se, wv, rq, eo, nw, ns, nr, nf, na, 
                             nm >>

ex9(self) == /\ pc[self] = "ex9"
             /\ avail' = AvailOf(blocks, hashEnt, poolOsr)
             /\ lock' = NoProc
             /\ outTot' = outTot + cred[self]
             /\ IF ~failed[self] /\ out[self] # Min(rq[self], Cap)
                   THEN /\ viol' = (viol \cup {"NoOutput"})
                   ELSE /\ TRUE
                        /\ viol' = viol
             /\ IF Publish
                   THEN /\ /\ cred' = [cred EXCEPT ![self] = Head(stack[self]).cred]
                           /\ eo' = [eo EXCEPT ![self] = Head(stack[self]).eo]
                           /\ failed' = [failed EXCEPT ![self] = Head(stack[self]).failed]
                           /\ out' = [out EXCEPT ![self] = Head(stack[self]).out]
                           /\ r' = [r EXCEPT ![self] = Head(stack[self]).r]
                           /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "publish",
                                                                    pc        |->  Head(stack[self]).pc ] >>
                                                                \o Tail(stack[self])]
                        /\ pc' = [pc EXCEPT ![self] = "pb1"]
                        /\ rq' = rq
                   ELSE /\ pc' = [pc EXCEPT ![self] = Head(stack[self]).pc]
                        /\ r' = [r EXCEPT ![self] = Head(stack[self]).r]
                        /\ eo' = [eo EXCEPT ![self] = Head(stack[self]).eo]
                        /\ out' = [out EXCEPT ![self] = Head(stack[self]).out]
                        /\ cred' = [cred EXCEPT ![self] = Head(stack[self]).cred]
                        /\ failed' = [failed EXCEPT ![self] = Head(stack[self]).failed]
                        /\ rq' = [rq EXCEPT ![self] = Head(stack[self]).rq]
                        /\ stack' = [stack EXCEPT ![self] = Tail(stack[self])]
             /\ UNCHANGED << blocks, hashEnt, hashOld, poolOsr, hashData, 
                             creditable, seeded, osrOn, wakeup, needLock, 
                             needPub, nres, inTot, capLoss, failLoss, 
                             clearLoss, osrLoss, ageLoss, flipLoss, osrDue, 
                             since, ncnt, ie, ifull, ae, se, wv, nw, ns, nr, 
                             nf, na, nm >>

extract(self) == ex1(self) \/ exc(self) \/ ex9(self)

wr0(self) == /\ pc[self] = "wr0"
             /\ IF nw[self] < MaxOps
                   THEN /\ nw' = [nw EXCEPT ![self] = nw[self] + 1]
                        /\ \E op \in WOps:
                             IF op = "ins"
                                THEN /\ \E cr \in Credits:
                                          /\ /\ ie' = [ie EXCEPT ![self] = cr]
                                             /\ ifull' = [ifull EXCEPT ![self] = FALSE]
                                             /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "insert",
                                                                                      pc        |->  "wr0",
                                                                                      ie        |->  ie[self],
                                                                                      ifull     |->  ifull[self] ] >>
                                                                                  \o stack[self]]
                                          /\ pc' = [pc EXCEPT ![self] = "is1"]
                                     /\ UNCHANGED << ae, se, wv >>
                                ELSE /\ IF op = "insf"
                                           THEN /\ \E cr \in Credits:
                                                     /\ /\ ie' = [ie EXCEPT ![self] = cr]
                                                        /\ ifull' = [ifull EXCEPT ![self] = TRUE]
                                                        /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "insert",
                                                                                                 pc        |->  "wr0",
                                                                                                 ie        |->  ie[self],
                                                                                                 ifull     |->  ifull[self] ] >>
                                                                                             \o stack[self]]
                                                     /\ pc' = [pc EXCEPT ![self] = "is1"]
                                                /\ UNCHANGED << ae, se, wv >>
                                           ELSE /\ IF op = "stir"
                                                      THEN /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "stir",
                                                                                                    pc        |->  "wr0" ] >>
                                                                                                \o stack[self]]
                                                           /\ pc' = [pc EXCEPT ![self] = "st1"]
                                                           /\ UNCHANGED << ae, 
                                                                           se, 
                                                                           wv >>
                                                      ELSE /\ IF op = "add"
                                                                 THEN /\ \E cr \in Credits:
                                                                           /\ /\ ae' = [ae EXCEPT ![self] = cr]
                                                                              /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "add",
                                                                                                                       pc        |->  "wr0",
                                                                                                                       ae        |->  ae[self] ] >>
                                                                                                                   \o stack[self]]
                                                                           /\ pc' = [pc EXCEPT ![self] = "ad1"]
                                                                      /\ UNCHANGED << se, 
                                                                                      wv >>
                                                                 ELSE /\ IF op = "set"
                                                                            THEN /\ \E cr \in Credits:
                                                                                      /\ /\ se' = [se EXCEPT ![self] = cr]
                                                                                         /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "set",
                                                                                                                                  pc        |->  "wr0",
                                                                                                                                  se        |->  se[self] ] >>
                                                                                                                              \o stack[self]]
                                                                                      /\ pc' = [pc EXCEPT ![self] = "se1"]
                                                                                 /\ wv' = wv
                                                                            ELSE /\ IF op = "clear"
                                                                                       THEN /\ /\ se' = [se EXCEPT ![self] = 0]
                                                                                               /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "set",
                                                                                                                                        pc        |->  "wr0",
                                                                                                                                        se        |->  se[self] ] >>
                                                                                                                                    \o stack[self]]
                                                                                            /\ pc' = [pc EXCEPT ![self] = "se1"]
                                                                                            /\ wv' = wv
                                                                                       ELSE /\ IF op = "wake"
                                                                                                  THEN /\ \E v \in WakeVals:
                                                                                                            /\ /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "wake",
                                                                                                                                                        pc        |->  "wr0",
                                                                                                                                                        wv        |->  wv[self] ] >>
                                                                                                                                                    \o stack[self]]
                                                                                                               /\ wv' = [wv EXCEPT ![self] = v]
                                                                                                            /\ pc' = [pc EXCEPT ![self] = "wk1"]
                                                                                                  ELSE /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "reinit",
                                                                                                                                                pc        |->  "wr0" ] >>
                                                                                                                                            \o stack[self]]
                                                                                                       /\ pc' = [pc EXCEPT ![self] = "ri1"]
                                                                                                       /\ wv' = wv
                                                                                            /\ se' = se
                                                                      /\ ae' = ae
                                                /\ UNCHANGED << ie, ifull >>
                   ELSE /\ pc' = [pc EXCEPT ![self] = "Done"]
                        /\ UNCHANGED << stack, ie, ifull, ae, se, wv, nw >>
             /\ UNCHANGED << blocks, hashEnt, hashOld, poolOsr, hashData, 
                             creditable, seeded, lock, avail, osrOn, wakeup, 
                             needLock, needPub, nres, inTot, outTot, capLoss, 
                             failLoss, clearLoss, osrLoss, ageLoss, flipLoss, 
                             osrDue, since, viol, ncnt, rq, r, eo, out, cred, 
                             failed, ns, nr, nf, na, nm >>

w(self) == wr0(self)

sd0(self) == /\ pc[self] = "sd0"
             /\ IF ns[self] < MaxSeeds
                   THEN /\ ns' = [ns EXCEPT ![self] = ns[self] + 1]
                        /\ \E q \in SeedReqs:
                             /\ /\ rq' = [rq EXCEPT ![self] = q]
                                /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "extract",
                                                                         pc        |->  "sd0",
                                                                         r         |->  r[self],
                                                                         eo        |->  eo[self],
                                                                         out       |->  out[self],
                                                                         cred      |->  cred[self],
                                                                         failed    |->  failed[self],
                                                                         rq        |->  rq[self] ] >>
                                                                     \o stack[self]]
                             /\ r' = [r EXCEPT ![self] = 0]
                             /\ eo' = [eo EXCEPT ![self] = 0]
                             /\ out' = [out EXCEPT ![self] = 0]
                             /\ cred' = [cred EXCEPT ![self] = 0]
                             /\ failed' = [failed EXCEPT ![self] = FALSE]
                             /\ pc' = [pc EXCEPT ![self] = "ex1"]
                   ELSE /\ pc' = [pc EXCEPT ![self] = "Done"]
                        /\ UNCHANGED << stack, rq, r, eo, out, cred, failed, 
                                        ns >>
             /\ UNCHANGED << blocks, hashEnt, hashOld, poolOsr, hashData, 
                             creditable, seeded, lock, avail, osrOn, wakeup, 
                             needLock, needPub, nres, inTot, outTot, capLoss, 
                             failLoss, clearLoss, osrLoss, ageLoss, flipLoss, 
                             osrDue, since, viol, ncnt, ie, ifull, ae, se, wv, 
                             nw, nr, nf, na, nm >>

s(self) == sd0(self)

rd0(self) == /\ pc[self] = "rd0"
             /\ IF nr[self] < MaxReads
                   THEN /\ nr' = [nr EXCEPT ![self] = nr[self] + 1]
                        /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "need",
                                                                 pc        |->  "rd1",
                                                                 ncnt      |->  ncnt[self] ] >>
                                                             \o stack[self]]
                        /\ ncnt' = [ncnt EXCEPT ![self] = 0]
                        /\ pc' = [pc EXCEPT ![self] = "nd0"]
                   ELSE /\ pc' = [pc EXCEPT ![self] = "Done"]
                        /\ UNCHANGED << stack, ncnt, nr >>
             /\ UNCHANGED << blocks, hashEnt, hashOld, poolOsr, hashData, 
                             creditable, seeded, lock, avail, osrOn, wakeup, 
                             needLock, needPub, nres, inTot, outTot, capLoss, 
                             failLoss, clearLoss, osrLoss, ageLoss, flipLoss, 
                             osrDue, since, viol, ie, ifull, ae, se, wv, rq, r, 
                             eo, out, cred, failed, nw, ns, nf, na, nm >>

rd1(self) == /\ pc[self] = "rd1"
             /\ nres' = [nres EXCEPT ![self] = FALSE]
             /\ pc' = [pc EXCEPT ![self] = "rd0"]
             /\ UNCHANGED << blocks, hashEnt, hashOld, poolOsr, hashData, 
                             creditable, seeded, lock, avail, osrOn, wakeup, 
                             needLock, needPub, inTot, outTot, capLoss, 
                             failLoss, clearLoss, osrLoss, ageLoss, flipLoss, 
                             osrDue, since, viol, stack, ncnt, ie, ifull, ae, 
                             se, wv, rq, r, eo, out, cred, failed, nw, ns, nr, 
                             nf, na, nm >>

rd(self) == rd0(self) \/ rd1(self)

en0(self) == /\ pc[self] = "en0"
             /\ IF nf[self] < Flips
                   THEN /\ nf' = [nf EXCEPT ![self] = nf[self] + 1]
                        /\ osrOn' = ~osrOn
                        /\ pc' = [pc EXCEPT ![self] = "en0"]
                   ELSE /\ pc' = [pc EXCEPT ![self] = "Done"]
                        /\ UNCHANGED << osrOn, nf >>
             /\ UNCHANGED << blocks, hashEnt, hashOld, poolOsr, hashData, 
                             creditable, seeded, lock, avail, wakeup, needLock, 
                             needPub, nres, inTot, outTot, capLoss, failLoss, 
                             clearLoss, osrLoss, ageLoss, flipLoss, osrDue, 
                             since, viol, stack, ncnt, ie, ifull, ae, se, wv, 
                             rq, r, eo, out, cred, failed, nw, ns, nr, na, nm >>

en(self) == en0(self)

ag0(self) == /\ pc[self] = "ag0"
             /\ IF na[self] < Ages
                   THEN /\ lock = NoProc
                        /\ na' = [na EXCEPT ![self] = na[self] + 1]
                        /\ \/ /\ TRUE
                              /\ UNCHANGED <<blocks, hashOld>>
                           \/ /\ \E i \in {j \in 1..Len(blocks) : ~blocks[j].old}:
                                   blocks' = [blocks EXCEPT ![i].old = TRUE]
                              /\ UNCHANGED hashOld
                           \/ /\ hashEnt > 0 /\ ~hashOld
                              /\ hashOld' = TRUE
                              /\ blocks' = [j \in 1..Len(blocks) |->
                                               [blocks[j] EXCEPT !.old = TRUE]]
                        /\ pc' = [pc EXCEPT ![self] = "ag0"]
                   ELSE /\ pc' = [pc EXCEPT ![self] = "Done"]
                        /\ UNCHANGED << blocks, hashOld, na >>
             /\ UNCHANGED << hashEnt, poolOsr, hashData, creditable, seeded, 
                             lock, avail, osrOn, wakeup, needLock, needPub, 
                             nres, inTot, outTot, capLoss, failLoss, clearLoss, 
                             osrLoss, ageLoss, flipLoss, osrDue, since, viol, 
                             stack, ncnt, ie, ifull, ae, se, wv, rq, r, eo, 
                             out, cred, failed, nw, ns, nr, nf, nm >>

ck(self) == ag0(self)

mo0(self) == /\ pc[self] = "mo0"
             /\ IF nm[self] < MonRounds
                   THEN /\ nm' = [nm EXCEPT ![self] = nm[self] + 1]
                        /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "publish",
                                                                 pc        |->  "mo0" ] >>
                                                             \o stack[self]]
                        /\ pc' = [pc EXCEPT ![self] = "pb1"]
                   ELSE /\ pc' = [pc EXCEPT ![self] = "mo1"]
                        /\ UNCHANGED << stack, nm >>
             /\ UNCHANGED << blocks, hashEnt, hashOld, poolOsr, hashData, 
                             creditable, seeded, lock, avail, osrOn, wakeup, 
                             needLock, needPub, nres, inTot, outTot, capLoss, 
                             failLoss, clearLoss, osrLoss, ageLoss, flipLoss, 
                             osrDue, since, viol, ncnt, ie, ifull, ae, se, wv, 
                             rq, r, eo, out, cred, failed, nw, ns, nr, nf, na >>

mo1(self) == /\ pc[self] = "mo1"
             /\ \A p \in AllProcs \ MonProcs : pc[p] = "Done"
             /\ stack' = [stack EXCEPT ![self] = << [ procedure |->  "publish",
                                                      pc        |->  "Done" ] >>
                                                  \o stack[self]]
             /\ pc' = [pc EXCEPT ![self] = "pb1"]
             /\ UNCHANGED << blocks, hashEnt, hashOld, poolOsr, hashData, 
                             creditable, seeded, lock, avail, osrOn, wakeup, 
                             needLock, needPub, nres, inTot, outTot, capLoss, 
                             failLoss, clearLoss, osrLoss, ageLoss, flipLoss, 
                             osrDue, since, viol, ncnt, ie, ifull, ae, se, wv, 
                             rq, r, eo, out, cred, failed, nw, ns, nr, nf, na, 
                             nm >>

mo(self) == mo0(self) \/ mo1(self)

(* Allow infinite stuttering to prevent deadlock on termination. *)
Terminating == /\ \A self \in ProcSet: pc[self] = "Done"
               /\ UNCHANGED vars

Next == (\E self \in ProcSet:  \/ need(self) \/ publish(self)
                               \/ insert(self) \/ stir(self) \/ add(self)
                               \/ set(self) \/ wake(self) \/ reinit(self)
                               \/ extract(self))
           \/ (\E self \in Writers: w(self))
           \/ (\E self \in Seeders: s(self))
           \/ (\E self \in Readers: rd(self))
           \/ (\E self \in EnvProcs: en(self))
           \/ (\E self \in ClkProcs: ck(self))
           \/ (\E self \in MonProcs: mo(self))
           \/ Terminating

Spec == /\ Init /\ [][Next]_vars
        /\ \A self \in Writers : /\ WF_vars(w(self))
                                 /\ WF_vars(insert(self))
                                 /\ WF_vars(stir(self))
                                 /\ WF_vars(add(self))
                                 /\ WF_vars(set(self))
                                 /\ WF_vars(wake(self))
                                 /\ WF_vars(reinit(self))
                                 /\ WF_vars(need(self))
                                 /\ WF_vars(publish(self))
        /\ \A self \in Seeders : /\ WF_vars(s(self))
                                 /\ WF_vars(extract(self))
                                 /\ WF_vars(need(self))
                                 /\ WF_vars(publish(self))
        /\ \A self \in Readers : WF_vars(rd(self)) /\ WF_vars(need(self))
        /\ \A self \in EnvProcs : WF_vars(en(self))
        /\ \A self \in ClkProcs : WF_vars(ck(self))
        /\ \A self \in MonProcs : WF_vars(mo(self)) /\ WF_vars(publish(self)) /\ WF_vars(need(self))

Termination == <>(\A self \in ProcSet: pc[self] = "Done")

\* END TRANSLATION

-----------------------------------------------------------------------------
(* The history of an evaluation of the need *)

\* The need as a function of the state: of the available entropy as it is
\* published
Need == avail < Min(wakeup, MaxEnt)
Full == avail = MaxEnt
\* What esdm_aux_drop_outdated_entropy() and esdm_aux_update_avail() would
\* publish now: the entropy an extraction would deliver
Current ==
    IF Osr > poolOsr THEN 0
    ELSE AvailOf(SelectSeq(blocks, Fresh),
                 IF hashOld THEN 0 ELSE hashEnt, Osr)

NeedLabels == {"nd0", "nd1", "nd2"}
\* where the caller of an evaluation holds its result
AfterLabels == {"pb2", "rd1"}

\* Per process, for the evaluation it runs or has just finished, over the
\* states from its call to its return: the pool published its maximum in all
\* of them (full); the threshold (thr) did not change; the need held in one
\* of them (ever), in all of them (always); the available entropy published
\* was current in one of them (cur).
VARIABLE win
varsG == << vars, win >>

WinIdle == [full |-> FALSE, thr |-> FALSE, ever |-> FALSE, always |-> FALSE,
            cur |-> FALSE]
WinOpen == [full |-> Full', thr |-> TRUE, ever |-> Need', always |-> Need',
            cur |-> avail' = Current']
WinStep(x) == [full |-> win[x].full /\ Full',
               thr |-> win[x].thr /\ wakeup' = wakeup,
               ever |-> win[x].ever \/ Need',
               always |-> win[x].always /\ Need',
               cur |-> win[x].cur \/ avail' = Current']
\* Not part of any step of the algorithm: computed from the state a step
\* leaves, whichever process took it
WinNext ==
    win' = [x \in AllProcs |->
               IF pc'[x] \in NeedLabels
               THEN IF pc[x] \in NeedLabels THEN WinStep(x) ELSE WinOpen
               ELSE IF pc'[x] \in AfterLabels
                    THEN IF pc[x] \in NeedLabels THEN WinStep(x) ELSE win[x]
                    ELSE WinIdle]

ProcStep(self) ==
    \/ need(self) \/ publish(self) \/ insert(self) \/ stir(self)
    \/ add(self) \/ set(self) \/ wake(self) \/ reinit(self)
    \/ extract(self)
    \/ (self \in Writers /\ w(self))
    \/ (self \in Seeders /\ s(self))
    \/ (self \in Readers /\ rd(self))
    \/ (self \in EnvProcs /\ en(self))
    \/ (self \in ClkProcs /\ ck(self))
    \/ (self \in MonProcs /\ mo(self))

FullNext == Next /\ WinNext

\* Spec with the history variable. Weak fairness per process: a process is
\* at one label, so this is the fairness of Spec.
FullSpec == /\ Init /\ win = [x \in AllProcs |-> WinIdle]
            /\ [][FullNext]_varsG
            /\ \A self \in AllProcs : WF_varsG(ProcStep(self) /\ WinNext)

-----------------------------------------------------------------------------
(* Safety *)

TypeOK ==
    /\ blocks \in Seq([ent : 1..Cap, o : {0, OsrU}, old : BOOLEAN])
    /\ Len(blocks) <= NB
    /\ hashEnt \in 0..Cap + OsrU
    /\ hashOld \in BOOLEAN
    /\ poolOsr \in {0, OsrU}
    /\ hashData \in BOOLEAN
    /\ creditable \in 0..Cap
    /\ seeded \in BOOLEAN
    /\ lock \in AllProcs \cup {NoProc}
    /\ avail \in 0..MaxEnt
    /\ needLock \in AllProcs \cup {NoProc}
    /\ needPub \in BOOLEAN
    /\ nres \in [AllProcs -> BOOLEAN]
    /\ wakeup \in 0..MaxEnt

\* Credit of the chunks of an extraction that has not returned yet
InFlight == LET S == {x \in Seeders : pc[x] \in {"exc", "ex9"}}
                F[T \in SUBSET S] ==
                    IF T = {} THEN 0
                    ELSE LET x == CHOOSE x \in T : TRUE
                         IN  cred[x] + F[T \ {x}]
            IN  F[S]
\* Conservation of credit: what the pool hands out and still holds never
\* exceeds what it was credited with. Two extractions never both hand out
\* the same credit.
Conservation == outTot + Held + InFlight <= inTot

\* ... and every unit credited is accounted for: handed out, held, or lost
\* for want of room, to a failing XOF or hash, to clearing, to the
\* oversampling, to retirement or to the oversampling switched on.
Accounting ==
    inTot = outTot + Held + InFlight + capLoss + failLoss + clearLoss + osrLoss
            + ageLoss + flipLoss

\* No entropy is created: every block closed cost the input hash its credit
\* and the oversampling in effect on top, once.
OsrPaid == osrLoss >= osrDue /\ outTot + Held + InFlight + osrDue <= inTot

\* The available entropy readers see is the one of the pool whenever no
\* operation is under way: every operation that changes the credit
\* publishes it before it releases the lock.
AvailPublished ==
    lock = NoProc => avail = AvailOf(blocks, hashEnt, poolOsr)

\* The lock of the need is taken with the pool lock released: there is no
\* lock order to keep.
OneLock == \A p \in AllProcs : needLock = p => lock # p

\* A chunk of an extraction is credited with no more bits than it outputs.
CreditFitsOutput == "OverOutput" \notin viol

\* A chunk - one reseed and one generate of the XDRBG - is credited with no
\* more than the security strength of the XDRBG.
CreditFitsStrength == "OverStrength" \notin viol

\* No chunk is credited from a block or an input hash whose retirement time
\* had come when the extraction began.
RetireHolds == "Retired" \notin viol

\* No chunk is credited from a block that was closed with less than the
\* oversampling in effect when the extraction began.
OsrApplied == "Undersampled" \notin viol

\* An extraction delivers output of the length requested, with or without
\* credit, unless the XOF failed.
AlwaysOutput == "NoOutput" \notin viol

\* An extraction whose XOF failed delivers neither output nor credit and
\* leaves the XDRBG without state.
FailureDeliversNothing ==
    \A x \in Seeders :
        pc[x] = "ex9" /\ failed[x] => out[x] = 0 /\ cred[x] = 0 /\ ~seeded

\* esdm_pool_add_entropy() and esdm_pool_set_entropy() credit data that
\* wait in the input hash only: there is no credit for an input hash that
\* was emptied - closed into a block, retired, re-initialized - and holds
\* no data, and nothing is left of the limit of the later credit then.
CreditHasData ==
    /\ "CreditNoData" \notin viol
    /\ creditable > 0 => hashData

\* The credits esdm_pool_add_entropy() gives between two inserts of data
\* without credit never exceed one block.
CreditBounded == since <= Cap

\* A pool that takes no more credit is full: with every block in use and
\* the input hash full, the available entropy is the pool size. A block
\* made on an insert is a full one.
FillsUp ==
    Len(blocks) = NB /\ Room(hashEnt, poolOsr) = 0 =>
        AvailOf(blocks, hashEnt, poolOsr) = MaxEnt

\* An evaluation of the need that has returned
Returned(x) == pc[x] \in AfterLabels

\* The available entropy an evaluation reads was current in a state it ran
\* across: it retired what was outdated itself. It holds where the
\* evaluation gets the pool lock, which it does not next to an extraction.
ReadCurrent == \A x \in AllProcs : Returned(x) => win[x].cur

\* A full pool needs no more entropy: an evaluation returns the need only
\* if the pool published less than its maximum at some time while it ran.
NeedSound == \A x \in AllProcs : Returned(x) /\ nres[x] => ~win[x].full

\* The value returned is the need of some state the evaluation ran across,
\* provided the threshold did not change meanwhile: the available entropy is
\* one atomic, read once.
NeedNotSpurious == \A x \in AllProcs :
    Returned(x) /\ nres[x] => win[x].ever \/ ~win[x].thr
NeedNotMissed == \A x \in AllProcs :
    Returned(x) /\ ~nres[x] => ~win[x].always \/ ~win[x].thr

\* ... which the change of the threshold cannot be left out of: the
\* available entropy is read before a threshold set after it.
NeedThrFree == \A x \in AllProcs : Returned(x) /\ nres[x] => win[x].ever

Quiet == \A p \in AllProcs : pc[p] = "Done"

\* The need of the entropy an extraction would deliver now
CurrentNeed == Current < Min(wakeup, MaxEnt)

\* The published need is the need of the available entropy as it is stored
\* once every operation has completed: each operation that changes the
\* available entropy or the threshold publishes after it, the evaluations
\* for publishing are serialized, and the last of them runs after every
\* change. Without the ES monitor it does not hold where an evaluation on
\* its own drops outdated entropy: it stores the available entropy and
\* does not publish the need.
NeedSettles == Quiet => needPub = Need

\* ... and it is the need of the entropy an extraction would deliver now.
\* Entropy becomes outdated without an operation, by the passing of time or
\* by force_fips switching: the round of the ES monitor that follows drops
\* it and publishes the need. Without the ES monitor it does not hold: the
\* next operation drops and publishes.
NeedCurrent == Quiet => needPub = CurrentNeed

-----------------------------------------------------------------------------
(* Liveness *)

\* Every operation returns - no thread waits for the pool lock or the lock
\* of the need forever - and every process ends.
AllDone == <>(\A p \in AllProcs : pc[p] = "Done")

\* With the ES monitor, the published need becomes the need of the entropy
\* an extraction would deliver and stays it: whatever became outdated is
\* published by a round of the monitor, under its weak fairness.
NeedFollows == <>[](needPub = CurrentNeed)
=============================================================================
