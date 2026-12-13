#import "../template.typ": *

=== Auxiliary Pool <sec:fv-aux>

`tests/tla/EsdmAuxPool.tla` models `esdm/esdm_es_aux.c`: the one pool with
its lock, the input hash, the blocks (`ESDM_NUM_AUX_BLOCKS`, build option
`num-aux-blocks`), the #ac("XDRBG") and the available entropy that the pool
publishes in an atomic variable.

#paragraph[Purpose][The auxiliary pool collects the data that callers
insert into the #ac("ESDM") and accounts for the entropy credited to them.
Writers insert data and change the credit while the seedings of several
#ac("DRNG", pl: true) extract from the pool at the same time. One lock
protects the pool. The pool also stores how much entropy it can deliver, and
other threads derive from this value whether the #ac("ESDM") needs more
entropy. Two failures are possible: the pool delivers more entropy than it
was credited with or the published need for entropy no longer matches the
pool. The model checks the accounting of the entropy across all operations
and when the published need agrees with the pool.]

#paragraph[Terms][The section uses the following terms.]

/ Credit: The entropy that the pool attributes to data, in bits.
/ Input hash: The hash state that absorbs inserted data and counts their
  credit, up to one block and the oversampling.
/ Block: The digest of a closed input hash together with its credit. The
  pool keeps the blocks in their order.
/ Oversampling: The entropy that the input hash must hold beyond the credit
  of the block it is closed into (#ac("SP") 800-90C).
/ Data without credit: Data inserted with an entropy of zero. They enter
  the #ac("XDRBG") and the input hash.
/ Later credit: A credit given to data that already wait in the input hash
  (`esdm_aux_credit`). The field `creditable_bits` limits it.
/ Extraction: The collection of a seeding from the pool
  (`esdm_aux_get_backtrack`). It generates its output in chunks.
/ Chunk: The output of one reseed and one generate operation of the
  #ac("XDRBG"), at most its security strength.
/ Outdated entropy: The credit of a block or of the input hash whose
  retirement time has come. The pool drops it.
/ Available entropy: The entropy that the pool can deliver, stored in an
  atomic variable under the pool lock.
/ Threshold: The write wakeup threshold, which
  `esdm_set_write_wakeup_bits` sets.
/ Need for entropy: The result of `esdm_need_entropy`: the available
  entropy is below the threshold.
/ Evaluation: One call of `esdm_need_entropy`.
/ Published need: The need for entropy that
  `esdm_shm_status_set_need_entropy` stores in the status in shared memory.

#paragraph[Model][The state under the pool lock is that of the code. It
has five parts.]

- The credit of the input hash.
- The blocks in their order with the credit of each.
- The flag that the input hash holds data (`pool->hash_has_data`).
- The limit of the later credit.
- The flag of the #ac("XDRBG") that it is initialized for a seed.

#par(first-line-indent: 0pt)[The model has the following participants.]

- The writers call `esdm_pool_insert_aux` with data whose entropy is below
  its length, with data of full entropy and with data without credit. They
  also call `esdm_pool_add_entropy` (`RNDADDTOENTCNT`),
  `esdm_pool_set_entropy` with zero (`RNDCLEARPOOL`) and with a value above
  zero, `esdm_aux_init` as the reinitialization and
  `esdm_set_write_wakeup_bits`.
- The seedings of different #ac("DRNG", pl: true) extract concurrently
  through `esdm_aux_get_backtrack`, as `esdm_get_seed_buffers` does for each
  of them.
- The readers evaluate the need for entropy on their own.
- The #ac("ES") monitor, where a configuration has it, publishes the need in
  each of its rounds.
- The clock is the environment. It lets the retirement time of a block or
  of the input hash come.

#paragraph[Operations][The operations follow the functions of the code.]

- Every operation that credits or extracts first drops the outdated entropy
  (`esdm_aux_drop_outdated_entropy`). The oversampling is a constant of a
  run: the code does not handle a #ac("FIPS") mode that changes at runtime.
- An insertion with entropy credits the input hash with what it has room
  for, a block and the oversampling at most. A full input hash is closed
  into a block, which is credited with the content less the oversampling.
  With every block in use, the new block replaces the oldest one. Data of
  full entropy are split over several fillings of the input hash. Data that
  the input hash does not absorb are passed on as data without credit.
- Data without credit (`esdm_aux_stir`) go into the #ac("XDRBG") and into
  the input hash, where they wait and set the limit of the later credit to
  one block.
- A later credit raises the credit of the input hash by what is requested,
  at most by what is left of the limit and by the room of the input hash.
- An input hash that is emptied holds no data, and its limit is zero. It is
  emptied when it is closed into a block, retired or reinitialized or when
  it failed.
- `esdm_pool_set_entropy` removes the blocks and the credit of the input
  hash, which keeps its data. The limit is one block if the input hash
  holds data, and a value above zero is then credited as a later credit.
- An extraction holds the lock over all its chunks. A chunk takes at most
  the security strength from the oldest blocks, closes the input hash early
  when no block is left and is credited with what it took.
- A failing #ac("XOF") ends the extraction without output and without
  credit. The blocks that remain and the input hash keep their credit.
- Every operation that changes the credit stores the available entropy
  (`esdm_aux_update_avail`) before it releases the lock.

#paragraph[Need for entropy][The need for entropy is evaluated with the
steps of the code.]

- `esdm_aux_avail_entropy` tries the pool lock without waiting. If it
  obtains the lock, it drops the outdated entropy and stores the available
  entropy. The evaluation then reads the available entropy and then the
  threshold.
- Where a configuration specifies it, every operation publishes the need
  afterwards as the code does, through `esdm_shm_status_set_need_entropy`
  under the lock of that function.
- Where a configuration has the #ac("ES") monitor, each of its rounds
  publishes the need as well (`esdm_aux_monitor`, the monitor callback of
  the pool).
- The monitor of the code runs for as long as the #ac("ESDM") does, whereas
  the threads of the model are bounded. The monitor of the model makes a
  bounded number of rounds at any time and one more round once every other
  thread has ended. This last round stands for the first round of the code
  after the last operation.
- A configuration without the monitor represents a `libesdm` used without
  `esdm_init_monitor`.
- A history variable records for every evaluation what held in the states
  it ran across. It is computed from the state that every step of any
  thread leaves, not by the steps of the evaluation.

#paragraph[Publication of the need][The published need follows the pool in
two ways. First, every operation that changes or may change the available
entropy or the threshold publishes the need after it.]

- An insertion with entropy publishes on every path, also when it failed
  and lost the credit of the input hash.
- An insertion of data without credit publishes when it failed, after it
  stored the available entropy under the lock. A failing hash operation
  empties the input hash.
- `esdm_pool_add_entropy` publishes also when it credits nothing, because it
  drops the outdated entropy before it knows whether it credits.
- `esdm_pool_set_entropy`, the reinitialization and a seeding publish.
- `esdm_set_write_wakeup_bits` publishes after it stored the threshold.
  Version 1.2.3 lacked this publication, which is the defect that section
  @sec:fv-shm-status lists.

#par(first-line-indent: 0pt)[The evaluations that publish are serialized,
so that the last of them runs across no change. Second, the round of the
#ac("ES") monitor publishes the need, because the available entropy also
changes without an operation that publishes.]

- The retirement time of a block or of the input hash comes, so that
  entropy becomes outdated without an operation.
- An evaluation outside `esdm_shm_status_set_need_entropy` drops outdated
  entropy and stores the lower available entropy without publishing the
  need. Examples are the second evaluation of `esdm_writer_wakeup` and a
  status call.

#paragraph[Abstractions][The model simplifies the code as follows.]

- Entropy is counted in units. A block has 4 units of 128 bits, the
  security strength of the #ac("XDRBG") is half a block and the oversampling
  is one unit.
- One unit of oversampling therefore stands for 128 bits, whereas the code
  oversamples by 64 bits. Only `Strength` has the proportions of the code,
  with 8 units of 64 bits per block.
- The data is omitted. An insertion carries at least the bits it is
  credited with. The up to seven bits by which a block is longer than its
  credit are not modeled.
- Time is one flag per block and one for the input hash: the retirement
  time has come. The clock sets the flag of any one block, which covers the
  fuzz of `esdm_aux_block_retire_time`. Or it sets the flag of the input
  hash together with those of all blocks, because the input hash is younger
  than every block.
- An operation reads the clock once under the lock. The clock therefore
  steps only while the lock is free.
- A failing hash fails every hash operation within one operation on the
  pool.
- Of the status in shared memory, the need flag alone is modeled. Its
  semaphores and waiters are the subject of section @sec:fv-shm-status.
- The interval of the #ac("ES") monitor is not a time of the model. The
  lock of the monitor, which `esdm_reinit` holds, is omitted, so that the
  model has the rounds this lock excludes as well.
- The model takes the mutual exclusion from the one lock: a critical section
  is one step, and an extraction is one step per chunk.
- The model omits a failing clock, `esdm_aux_block_max_age_set`,
  `esdm_aux_fini`, allocation failures, a pool without input hash and the
  callers that start a seeding after an insertion, which run after the pool
  lock is released.

#paragraph[Deadlock and liveness][Every thread runs a bounded number of
operations and then ends. The deadlock check is therefore enabled in every
configuration and reports a thread that waits for a lock forever. The
configurations whose properties hold check in addition that every thread
ends, under weak fairness (`AllDone`).]

#figure(
  table(columns: (0.8fr, 2fr),
    table.header([Property], [Statement]),
    [`Accounting`], [Every unit of credit accepted is issued, held or lost.
      It is lost for lack of room, to a failing #ac("XOF") or hash, to
      clearing, to the oversampling or to the retirement.],
    [`OsrPaid`], [No entropy is created: every block closed cost the input
      hash its credit and, in addition, the oversampling in effect, once.],
    [`AvailPublished`], [While no operation holds the lock, the available
      entropy stored is the credit of the blocks plus what the input hash
      yields, at most the pool size.],
    [`CreditFitsOutput`], [A chunk of an extraction is credited with no more
      bits than it outputs.],
    [`CreditFitsStrength`], [A chunk is credited with no more than the
      security strength of the #ac("XDRBG").],
    [`RetireHolds`], [No chunk is credited from a block or an input hash
      whose retirement time had come when the extraction began.],
    [`AlwaysOutput`], [An extraction delivers output of the length
      requested, with or without credit, unless the #ac("XOF") failed.],
    [`FailureDeliversNothing`], [An extraction whose #ac("XOF") failed
      delivers neither output nor credit and leaves the #ac("XDRBG") without
      state.],
    [`CreditBounded`], [The later credits given between two insertions of
      data without credit do not exceed one block.],
    [`CreditHasData`], [A later credit is given only to an input hash that
      holds data. The limit of the later credit is zero for an input hash
      without data.],
    [`FillsUp`], [Only the oldest block is ever short. A block made by an
      insertion is a full one, so that the pool fills up to its size.],
    [`NeedSound`], [A full pool needs no more entropy. An evaluation returns
      the need only if the available entropy stored was below the pool size
      in some state it ran across.],
    [`NeedNotSpurious`], [An evaluation that returns the need ran across a
      state with the need, unless the threshold changed meanwhile.],
    [`NeedNotMissed`], [An evaluation that returns no need ran across a
      state without the need, unless the threshold changed meanwhile.],
    [`ReadCurrent`], [The available entropy stored was current in a state
      the evaluation ran across: nothing outdated was counted in it. The
      code delivers this only for an evaluation that obtains the pool
      lock.],
    [`NeedSettles`], [Once every thread has ended, the published need is the
      need of the available entropy as it is stored. Without the #ac("ES")
      monitor it does not hold where an evaluation on its own drops outdated
      entropy.],
    [`NeedCurrent`], [Once every thread has ended, the published need is the
      need of the entropy an extraction would deliver. The #ac("ES") monitor
      ends with the round that follows the last step of the others. Without
      the #ac("ES") monitor the property does not hold where a retirement
      time comes.],
    [`NeedFollows`], [Liveness, with the #ac("ES") monitor: the published
      need becomes the need of the entropy an extraction would deliver and
      remains so.],
    [`NeedThrFree`], [`NeedNotSpurious` without the exception for the
      threshold. Not claimed: it shows that the exception is needed.],
    [`AllDone`], [Every operation returns and every thread ends. With the
      deadlock check, no thread waits for the pool lock or the lock of the
      published need forever.],
  ),
  caption: [Properties of the auxiliary pool model],
) <tab:fv-aux-properties>

#figure(
  table(columns: (auto, 1fr, auto, auto),
    table.header([Configuration], [Checks], [Result], [States]),
    [`Default`], [One block with oversampling, as a build with `sp80090c` has: every writer, failing #ac("XOF"), two seedings], [holds], [42,566],
    [`NoOsr`], [The default build, one block without oversampling: every writer, failing #ac("XOF"), two seedings], [holds], [48,548],
    [`Concurrent`], [Two blocks: every writer next to two seedings], [holds], [28,857],
    [`Failures`], [Two blocks, two writers inserting with and without entropy and crediting later, a seeding, failing #ac("XOF") and hash operations], [holds], [7,980],
    [`Retire`], [Two blocks: retirement times of blocks and of the input hash next to insertions, a later credit and a seeding of two collections], [holds], [23,532],
    [`Strength`], [One block in units of 64 bits, a seeding of two collections that request 256, 320 or 384 bits: the output in chunks of at most the security strength], [holds], [5,910],
    [`NeedReader`], [Two blocks: an evaluation of the need next to insertions, a changed threshold and a retirement time], [holds], [784],
    [`NeedReaderWide`], [As `NeedReader`, with clearing, two thresholds and two evaluations], [holds], [2,992],
    [`NeedMoment`], [One block: the value of an evaluation next to insertions, clearing and a seeding is the need of a state it ran across], [holds], [3,780],
    [`NeedMomentWide` \ (slow)], [As `NeedMoment`, with further writers (all but data without credit and `esdm_pool_set_entropy` above zero), a retirement time, failing #ac("XOF"), two evaluations], [holds], [199,172],
    [`NeedSettles`], [Two blocks, the need published after every operation, the setter of the threshold included, failing #ac("XOF"), no #ac("ES") monitor], [holds], [26,193],
    [`NeedSettlesFail`], [As `NeedSettles`, with failing hash operations], [holds], [44,899],
    [`NeedSettlesRetire`], [As `NeedSettles`, without failures, without the reinitialization and `esdm_pool_set_entropy` above zero, with a retirement time: `NeedSettles` without the #ac("ES") monitor and without readers of the need, whose unlocked evaluation `NeedStaleRead` shows], [holds], [62,580],
    [`Monitor`], [One block and the #ac("ES") monitor: a retirement time, an evaluation on its own and a later credit that credits nothing; `NeedCurrent` and `NeedFollows`], [holds], [61,258],
    [`MonitorRetire` \ (slow)], [As `NeedSettlesRetire`, with the #ac("ES") monitor: `NeedCurrent`], [holds], [370,343],
    [`NeedStaleRead`], [Without the #ac("ES") monitor: an evaluation on its own drops a block and does not publish the need], [finds \ `NeedSettles`], [≈ 830],
    [`NeedStaleAge`], [Without the #ac("ES") monitor: a retirement time comes and nothing is published], [finds \ `NeedCurrent`], [≈ 53],
    [`NeedThreshold`], [By design: the threshold raised during an evaluation], [finds \ `NeedThrFree`], [≈ 5,400],
    [`ReadBusy`], [By design: an evaluation next to an extraction does not obtain the pool lock], [finds \ `ReadCurrent`], [≈ 880],
  ),
  caption: [Configurations of the auxiliary pool model and their results],
) <tab:fv-aux-results>

#finding[The pool with its input hash, its blocks and one #ac("XDRBG") is
new in version 1.2.4, so that no defect of a release is among the results.
The accounting, the oversampling paid once per block, the bounds of the
credit of a chunk, the publication of the available entropy and progress
hold in each of the following scopes. The retirement holds in the last
one.

- One block with oversampling, every writer including clearing and
  reinitialization, a failing #ac("XOF") and two concurrent seedings
  (`Default`).
- The same without oversampling, which is the default build (`NoOsr`).
- Two blocks, every writer and two concurrent seedings, without failures
  (`Concurrent`).
- Two blocks, two writers that insert and credit later, one seeding, a
  failing #ac("XOF") and failing hash operations (`Failures`).
- Two blocks with retirement times next to insertions, a later credit and
  one seeding (`Retire`).

The published need agrees with the pool as follows.

- Without the #ac("ES") monitor, the published need is the need of the
  available entropy stored once every operation has ended (`NeedSettles` in
  `NeedSettles`, `NeedSettlesFail`, `NeedSettlesRetire`).
- With the #ac("ES") monitor, the published need is the need of the entropy
  an extraction would deliver once the round that follows the last change
  has run (`NeedCurrent` in `Monitor` and `MonitorRetire`, `NeedFollows` in
  `Monitor`).
- An evaluation returns the need of a state it ran across unless the
  threshold changed meanwhile (`NeedNotSpurious`, `NeedNotMissed`,
  `NeedSound`).

No caller outside the fuzzing harness calls `esdm_pool_set_entropy` with a
value above zero. The model covers that call.
]

#paragraph[Limits][Two behaviors are by design, and configurations retain
them. Further limits concern the model.]

- Without the #ac("ES") monitor, nothing publishes entropy that became
  outdated without an operation. This is the case of a process that uses
  `libesdm` without `esdm_init_monitor`. The published need is then the
  need of entropy that an extraction no longer delivers, until the next
  insertion, credit, clearing, change of the threshold or seeding publishes
  it (`NeedStaleAge`, `NeedCurrent`). This also holds when an evaluation on
  its own has dropped the entropy and stored the lower available entropy
  meanwhile (`NeedStaleRead`, `NeedSettles`). `esdm-server` runs the monitor
  (`esdm_init_monitor` in `service-rpc/server/esdm_rpc_server.c`).
- An evaluation of `esdm_need_entropy` is not a snapshot: it tries the pool
  lock, reads the available entropy and then the threshold. What holds is
  `NeedSound` and that the value is the need of a state the evaluation ran
  across unless the threshold changed meanwhile (`NeedMoment`,
  `NeedReader`). A threshold raised after the available entropy was read
  makes one evaluation return a need that held in no state
  (`NeedThreshold`).
- An evaluation next to an extraction does not obtain the pool lock. It
  reads the available entropy stored before the extraction, which may count
  a block the extraction has retired (`ReadBusy`). The extraction stores the
  current value when it ends and publishes the need. The need is a level
  that is evaluated again after every operation, and for the published need
  the model shows that this suffices (`NeedSettles`).
- `ReadCurrent` has no content in `NeedReader` and `NeedReaderWide`. They
  have no seeding, so that every evaluation obtains the pool lock and stores
  the current value itself. The property also compares the value stored in
  the states of the evaluation, not the value the evaluation read.
- With the #ac("ES") monitor, `NeedSettles`, `NeedCurrent` and `NeedFollows`
  hold by the last round of the monitor of the model. `Monitor` still passes
  when no operation publishes. `Monitor` and `MonitorRetire` therefore show
  nothing about the publications of the operations. `NeedFollows` states
  the same as `NeedCurrent` together with `AllDone`.
- The model has no time. That the round of the monitor follows within one
  interval of $2^29$ ns is a statement of the code
  (`esdm_es_mgr_monitor_initialize`).
- No configuration extracts without oversampling next to two blocks, and
  `NoOsr` is the only one that extracts without oversampling.
- The scopes of the finding are not combined. Among them, retirement times
  come only in `Retire`. Hash operations fail only with two blocks and one
  seeding (`Failures`, `NeedSettlesFail`). No configuration combines the
  retirement with a failing hash or with `esdm_pool_set_entropy` above
  zero.
- The model does not show that the lock is needed. It assumes that the
  operations exclude each other and checks that the lock is released and
  that no thread waits for it forever.
- The model counts entropy and does not model the data. It states nothing
  about the wiping of the blocks or about the content of the output.
- The retirement is modeled as an event, not as a time. The bounds of the
  fuzz and the arithmetic of the retirement time are the subject of the
  test suite.

#par(first-line-indent: 0pt)[The test "ESDM aux pool need for entropy"
(`tests/esdm/esdm_aux_need_test.c`) checks three cases on the code.]

- Case Add: a later credit that credits nothing.
- Case Monitor: blocks that become outdated without an operation.
- Case Stir: a failing input hash.

#paragraph[Consistency checks][Two properties hold by the construction of
the model (section @sec:fv-models) and show nothing about the code beyond
the reading of one step.]

- `Conservation`: the credit issued, the credit of the chunks of
  extractions in progress and the credit the pool holds never exceed the
  credit accepted. The property follows from `Accounting`, because no loss
  is negative.
- `OneLock`: no thread holds the pool lock and the lock of the published
  need together between two steps. A publishing thread of the code holds the
  lock of the published need and takes the pool lock without waiting, and
  the model makes this critical section one step.

#par(first-line-indent: 0pt)[What holds in the code is that the lock of the
published need is never taken under the pool lock. This follows from the
control flow of `esdm/esdm_es_aux.c`, which publishes only after it released
the pool lock. As the publishing thread only tries the pool lock, there is
no lock order to keep.]

#paragraph[Sensitivity][Three rules of the pool have a property each, which
the model violates without the rule.]

- `esdm_aux_get_pool` generates the output in chunks of at most the security
  strength of the #ac("XDRBG"), each by its own reseed and generate
  operation and each credited with what it took from the blocks
  (`Strength`). One reseed and one generate operation for a request of 320
  or 384 bits, as the #ac("SP") 800-90C oversampling requires, would be
  credited with more than the security strength of 256 bits. #ac("FIPS")
  140-3 #ac("IG") D.K resolutions 5 and 19 @fips1403ig limit the output of a
  #ac("DRBG") as conditioning component to this strength
  (`CreditFitsStrength`).
- `creditable_bits` limits the later credit to one block per insertion of
  data without credit and to zero for an input hash that was emptied.
  Without the limit, `esdm_pool_add_entropy` (`RNDADDTOENTCNT`) credits a
  pool after a reinitialization, which discards the data the credit is
  intended for (`CreditHasData`). Every call also credits the same data
  again (`CreditBounded`).
- An insertion closes only a full input hash and is credited with what the
  input hash has room for. A short block arises only from the early close of
  an extraction that finds no block. With an insertion that closes the input
  hash early whenever it lacks the room, short blocks take the slots of full
  ones. A pool of more than one block (`num-aux-blocks`) then stays below
  its size, the default of the write wakeup threshold (`FillsUp`).

#par(first-line-indent: 0pt)[Further guards were removed in copies of the
model.]

- Without the drop of the blocks whose retirement time has come,
  `RetireHolds` fails in `Retire` and `NeedSettlesRetire`.
- With an early close that does not deduct the oversampling, `OsrPaid` fails
  in `Default`, `Concurrent` and `Failures`.
- With `esdm_pool_set_entropy` not storing the available entropy,
  `AvailPublished` fails in `Default`, `Concurrent` and `NeedSettles`.
- With the credit of the earlier chunks kept by an extraction whose
  #ac("XOF") fails, `Accounting` fails in `Default`.
- Without the publication after an extraction or without the lock of the
  publication, `NeedSettles` fails in `NeedSettles` and `NeedSettlesRetire`.
- `NeedSettles` fails as well without the publication after an insertion
  that failed, after a change of the threshold or after a later credit that
  credits nothing and dropped a block whose retirement time had come.
- Without the available entropy stored after a failed insertion of data
  without credit, `AvailPublished` fails.

#par(first-line-indent: 0pt)[`Conservation`, `OneLock`, `CreditFitsOutput`,
`AlwaysOutput`, `FailureDeliversNothing` and `NeedSound` were not shown to
fail.]
