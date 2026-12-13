#import "../template.typ": *

= Formal Verification <sec:formal-verification>

The concurrent parts of the #ac("ESDM") are modeled in TLA+ and model
checked: the seeding and the output of its #ac("DRNG", pl: true), the
servers, the frontends, the supervisor and the kernel modules. A test of
chapter @sec:testing runs some of the interleavings of the threads. The
model checker runs all of them within bounds, and for every property that
does not hold it returns the sequence of steps that violates it. This
chapter is intended for auditors and developers.

#finding(title: [Status: preview])[The formal verification of the
#ac("ESDM") is a preview and work in progress. The models and this chapter
are not fully reviewed: a model may deviate from the code it describes, and
a property may state less than its description. Both are subject to change
in future versions, and no claim of conformance of the #ac("ESDM") rests on
them. The models are of use nevertheless. They found the defects of table
@tab:fv-findings in code that had passed the test suite, and they give an
#ac("LLM") that works on the code a precise description of the concurrent
parts to reason with.]

#paragraph[How to read this chapter][A reader who wants the results reads
section @sec:fv-findings, which lists every finding, and section
@sec:fv-limitations, which states what the method does not show. A reader
who wants to judge one part of the #ac("ESDM") reads its section in
@sec:fv-models. Each of these sections can be read on its own. It begins
with the purpose of the model and the terms it uses and ends with the
results and their limits. A reader who is new to the method reads sections
@sec:fv-tla to @sec:fv-example first. The chapter is organized as follows.]

- Section @sec:fv-scope states which parts of the #ac("ESDM") are model
  checked and which methods cover the others.
- Section @sec:fv-tla introduces TLA+ and the tools and gives the reason for
  their choice.
- Sections @sec:fv-approach and @sec:fv-assumptions state how code is
  translated into a model and under which assumptions the results hold.
- Section @sec:fv-example presents one model step by step.
- Sections @sec:fv-overview and @sec:fv-models give the overview of the
  models and describe each model with its properties and results.
- Sections @sec:fv-validation, @sec:fv-limitations and @sec:fv-findings
  state how the models are validated against the code, what their limits
  are and what they found.

== Scope <sec:fv-scope>

Model checking suits one kind of code: the logic of threads, locks and
state machines. The other parts of the #ac("ESDM") require other methods.

- Parsers and memory safety: fuzzing, sanitizers and bounded model checking
  of the C code.
- Cryptographic primitives: known-answer tests and algorithm validation.
- Entropy sources: the #ac("SP") 800-90B @sp80090b assessment and the health
  tests.
- Integration with the kernel and the system: tests in virtual machines.

#par(first-line-indent: 0pt)[Table @tab:fv-scope lists the subsystems, the
methods suited to each and what is currently applied. Model checking covers
the #ac("DRNG") manager, the self test gate, the auxiliary pool, the status
in shared memory, the #ac("CUSE") frontends, the #ac("EGD") server, the
supervisor, the #ac("RPC") server and client and the kernel modules
`esdm_es` and `esdm_cdev`. The testing of chapter @sec:testing covers every
subsystem.]

#figure(
  table(columns: (1fr, 1.1fr, 1.3fr),
    table.header([Subsystem], [Suitable methods], [Currently applied]),
    [#ac("DRNG") manager: seeding, reseeding, output
      (`esdm/esdm_drng_mgr.c`)],
    [Model checking of locks, flags and entropy accounting; deductive
      proof of the accounting],
    [TLA+ model (section @sec:fv-reseed); test suite; security tests of
      reseeding and of output stopping with a failed Jitter #acs("RNG")\;
      thread sanitizer],
    [#ac("ES") manager: seeding decision, NTG.1, monitor
      (`esdm/esdm_es_mgr.c`)],
    [Model checking of the seeding decision and the triggers],
    [Seeding decision with NTG.1 in the TLA+ model, the monitor as a trigger
      only; test suite],
    [Entropy sources: Jitter #acs("RNG"), #ac("CPU"), interrupts and
      scheduler, #ac("eBPF"), #ac("HWRAND"), #ac("TPM"), kernel #acs("RNG"),
      external],
    [#ac("SP") 800-90B assessment of raw data; health tests; model checking
      of the collector locking; fuzzing of the external source protocol],
    [Assessments of chapters @sec:kernel-es-assessment and
      @sec:ebpf-assessment; test suite per source; `ebpf_raw` machine;
      fuzzing harnesses of the external source protocol (section
      @sec:fuzzing); in the TLA+ model a source delivers any amount],
    [Auxiliary pool (`esdm/esdm_es_aux.c`)],
    [Model checking of insertion, later credit, retirement and extraction
      against the entropy accounting and the available entropy published;
      bounded model checking of the arithmetic in bits and bytes],
    [TLA+ model (section @sec:fv-aux); test suite, including a failing
      #ac("XOF") and a failing hash\; library #ac("API") fuzzing],
    [Cryptographic primitives and backends],
    [Known-answer tests; #ac("ACVP") validation; constant-time analysis;
      verified implementations],
    [Known-answer tests in the suite; self tests at start-up and every 600
      seconds (section @sec:self-tests)],
    [Self tests and operational state (`esdm/esdm_selftest.c`)],
    [Model checking of the gate on output],
    [TLA+ model (section @sec:fv-selftest); security tests: a failed self
      test stops all output, the periodic self test worker and the reseed
      worker],
    [#ac("RPC") server and client (`service-rpc/`)],
    [Model checking of the workers, the start-up and shutdown and the response
      matching; fuzzing of the codec],
    [TLA+ models of the server and the client (sections @sec:fv-rpc-server
      and @sec:fv-rpc-client); fuzzing of requests, responses and the client;
      robustness tests of server and client],
    [#ac("EGD") server and client (`service-egd/`)],
    [Model checking of the single worker and its deferred clients; fuzzing],
    [TLA+ model of the server (section @sec:fv-egd); fuzzing; test suite;
      `egd_gnupg` and `egd_openssh` machines],
    [#ac("CUSE") and `getrandom` frontends (`frontends/`)],
    [Model checking of the blocking and poll semantics],
    [TLA+ model (section @sec:fv-cuse); test suite (as root); `live`
      machines],
    [Status in shared memory (`esdm/esdm_shm_status.c`)],
    [Model checking of the writer and reader protocol],
    [TLA+ model (section @sec:fv-shm-status); test suite],
    [Server process: privilege drop, #ac("PID") namespace supervisor
      (`frontends/server/`, `common/linux_support.c`)],
    [Model checking of the supervisor and child life cycle and its signals],
    [TLA+ model of the supervisor (section @sec:fv-supervisor); test suite;
      virtual machine tests; hardening of chapter @sec:hardening],
    [Kernel modules `esdm_es` and `esdm_cdev` (`kernel/`)],
    [Static analysis; model checking of the buffer, the health test gate,
      the wakeups and the connections],
    [TLA+ models of the `esdm_es` buffer and of the `esdm_cdev` devices and
      connections (sections @sec:fv-kernel-es, @sec:fv-kernel-cdev and
      @sec:fv-kernel-cdev-conn); builds with `W=1` and warnings as errors
      against every supported kernel; `live` and `cdev` machines],
    [All C code],
    [Sanitizers; fuzzing; static analysis; bounded model checking],
    [Address and undefined behavior sanitizers in #ac("CI")\; CodeQL; fuzz
      replay in the suite and in the check `fuzz_replay`; `memory-debug`],
  ),
  caption: [Subsystems of the #ac("ESDM"), suitable methods and what is
    currently applied],
) <tab:fv-scope>

== TLA+ and the Tools <sec:fv-tla>

TLA+ is a language for specifying concurrent and distributed systems, based
on the Temporal Logic of Actions @tla @specifying-systems. A specification
describes a system as a state machine: its variables, a predicate for the
initial states and a next-state relation composed of actions, each a predicate
over the values of the variables before and after one step. The behaviors of
a system are the sequences of states the specification allows, and its
properties are formulas of temporal logic over them: an invariant holds in
every state of every behavior, whereas a liveness property such as "every
request is eventually answered" holds over a behavior as a whole.

PlusCal @pluscal is an algorithm language with a C-like syntax, which its
translator converts into a TLA+ specification. A PlusCal process stands for a
thread, a procedure for a function, and a label marks the end of an atomic
step; the translation makes the program counter of each process explicit.
The models of the #ac("ESDM") are written in PlusCal, which keeps them close
to the C code, except for the supervisor model, which is written in plain
TLA+ because signal handlers interrupt the code like asynchronous events.

TLC @tlc is an explicit-state model checker for TLA+. A configuration assigns
values to the constants of a specification, which makes its state space
finite, and names the properties to check. TLC enumerates every reachable
state in breadth-first order and checks the invariants in each state. It
checks the temporal properties on the state graph, under the fairness that
the specification states. For a violated property, TLC reports a behavior
that leads to the violation. For an invariant, this behavior has the minimal
length when TLC runs with one worker thread. The properties of a
configuration checked without a violation hold for every interleaving of its
processes within its bounds. Figure @fig:fv-method shows the method as a
whole.

#figure(
  image("../figures/fv-method.svg", width: 100%),
  caption: [From the C code to a checked model],
) <fig:fv-method>

#paragraph[Why TLA+][The choice of the method weighs three criteria against
each other: the effort of applying it, the defects it finds and the number
of people who can read and maintain the result. TLA+ with a model checker was
chosen because it offers the best balance of these criteria for the
concurrent parts of the #ac("ESDM")\; table @tab:fv-methods compares it with
the alternatives. The defects of these parts are interleavings: a check and
an action that another thread separates, a wakeup that arrives before its
waiter, a lock taken in the wrong order. A model checker enumerates the
interleavings of a small instance and returns a short interleaving that
violates a property, as a sequence of steps named after the C functions. A
developer who knows the code can follow such a trace without knowledge of a
logic or a proof language and learns PlusCal in a fraction of the time that
a proof language requires. The method is in industrial use for this class of
defects @aws-formal-methods.]

#figure(
{
  show: small-table.with(hyphenate: true)
  table(columns: (0.8fr, 1.2fr, 2fr),
    table.header([Method], [What it would provide], [Why it is not the
      method of this chapter]),
    [Interactive theorem provers: Rocq, Isabelle/HOL, Lean], [A
      machine-checked proof for every number of threads and every value of
      the counters, and, with a formal semantics of C, a proof about the
      code itself instead of a model of it], [The effort is larger by
      orders of magnitude: the proof, not the model, constitutes the bulk of
      the work and must be repaired with every change of the code. Few
      developers can read or maintain it, and a failed proof attempt does
      not name the faulty interleaving. The benefit would be the
      removal of the bounds and of the gap between model and code (section
      @sec:fv-limitations); for code that changes with every release, this
      does not justify the cost],
    [Proofs of the same specifications with the TLA+ proof system], [The
      properties for unbounded instances, on the models as they are], [Not
      done; it is the path to remove the bounds of individual models without
      changing the method, should a model warrant it],
    [Other explicit-state model checkers, e.g. SPIN], [The same kind of
      result], [No decisive difference. PlusCal reads like the C code it
      models, TLA+ expresses the data of the models – sets, records,
      sequences – directly, and fairness and temporal properties are part of
      the language],
    [Bounded model checking and static analysis of the C code], [Defects of
      the code itself, without a hand-written model], [Suited to memory
      safety and to sequential code, where they are applied (chapter
      @sec:testing); the interleavings of several threads over locks,
      condition variables and sockets exceed what they explore],
    [Tests, stress tests, thread sanitizer], [Defects in the executed
      code], [Applied as well (chapter @sec:testing), but they show only the
      interleavings that happen to occur: the test suite
      passed on the code of version 1.2.3, in which the models show the
      defects of table @tab:fv-findings],
  )
}
, caption: [Verification methods considered for the concurrent parts of the
  #ac("ESDM")]) <tab:fv-methods>

#par(first-line-indent: 0pt)[The cost of this choice is stated in section
@sec:fv-limitations: the models are finite instances, written by an
#ac("LLM") from the code and checked by hand, and nothing proves that they
describe the code. Within these limits, the models show the defects of table
@tab:fv-findings in code that had passed the test suite.]

The models are checked with the TLA+ tools @tlatools in version 1.8.0 – the
parser SANY, the PlusCal translator `pcal` and TLC – as nixpkgs packages them
(`tlaplus18`), on the OpenJDK runtime packaged with them. Each model is a
file `tests/tla/<model>.tla` with its configurations in the directory
`tests/tla/<model>/`. The models are stored without the translation of their
algorithm; `tests/tla/check.py` translates them in a temporary copy and
checks the models and configurations given as arguments or, if none is
given, all configurations. Configurations marked with a line `\* Slow` are
omitted from a model unless `--all` is given. The exit status and diagnostic
of TLC must both indicate success or the violation named by `\* Expect:` in
the configuration. If the configuration gives a `\* Witness:` pattern, the
counterexample must also match it. The check `tla` of the
Nix flake runs the script on every configuration not marked slow:

```sh
nix develop .#tla -c tests/tla/check.py
nix develop .#tla -c tests/tla/check.py EsdmReseed
nix develop .#tla -c tests/tla/check.py EsdmReseed/Drg4.cfg
nix develop .#tla -c tests/tla/check.py --all
nix build .#checks.x86_64-linux.tla
```

`check.py` limits the Java heap of TLC to 1 GiB (`JAVA_TOOL_OPTIONS`), so
that several runs fit into memory concurrently. TLC stores on disk the
states that do not fit into the heap. The liveness check of a slow
configuration can need more, which the variable provides
(`JAVA_TOOL_OPTIONS=-Xmx4g`). The largest configurations store several GiB
of states in the temporary directory, which `TMPDIR` selects.

== Modeling Approach <sec:fv-approach>

#paragraph[Terms][The chapter uses the following terms.]

/ Model: A description of one part of the code as a state machine, written
  in PlusCal or TLA+. Its file is `tests/tla/<model>.tla`.
/ Process: A participant of a model: a thread, a signal handler or a part of
  the environment.
/ Step: An atomic action of a process. In PlusCal a label ends a step. The
  label is named after the C function from which the step originates.
/ Environment: Everything that the code does not control: the entropy a
  source credits, a failing call, a client, a signal, the passing of time.
/ Property: A statement that TLC checks. An invariant holds in every
  reachable state. A liveness property states that something eventually
  happens, such as a request returning.
/ Ghost variable: A variable that the code does not have. It records what a
  property needs, such as the entropy a #ac("DRNG") received since its last
  output.
/ Configuration: A finite instance of a model. It fixes the number of
  threads and clients and the bounds of the counters, and it names the
  properties to check. Its file is
  `tests/tla/<model>/<configuration>.cfg`.
/ Holds and finds: A configuration holds when TLC finds no violation in it.
  It finds a property when TLC reports the violation that the configuration
  expects.
/ Consistency check: A property that holds by the construction of the model
  and shows nothing about the code beyond the reading of one step (section
  @sec:fv-models).

#paragraph[Processes and steps][Every participating thread of the code is a
process of a model: requesters, worker threads, monitors, signal handlers.
The C functions they run are procedures. One step is one access to an atomic
variable, one critical section under a lock or one system call. Code between
two such points that accesses only data of its own thread belongs to the
preceding step. Where the code holds no lock across two accesses, the model
takes two steps, so that every interleaving the code allows is checked.]

#paragraph[Environment][Everything that the code does not control is modeled
as a separate process or as a nondeterministic choice. An entropy source
credits any amount up to the amount requested, including none. A seed
operation or a system call fails. Clients connect, send, read and close at
any time. Signals arrive, and time passes and lets a reseed fall due. A
model therefore checks the code against every such behavior, not only
against the typical ones.]

#paragraph[Abstractions][A model omits what the properties do not need. It
does so in three ways.]

- Data becomes a count: entropy in units, output in chunks, sockets and
  events as numbers. The code under test decides by comparing counts with
  thresholds, and the properties state amounts and order, not values. The
  unit is chosen so that every threshold a configuration compares with is a
  whole number of units, which keeps both outcomes of each comparison of the
  code in the model. A section states where a configuration departs from
  this rule.
- Time becomes an event that may happen at any step (section
  @sec:fv-assumptions). The model then contains every behavior that the
  timers of the code allow, and more. A safety property that holds in the
  model therefore does not depend on a timing.
- Code that accesses no state shared with another thread, or that another
  model covers, is omitted. The paragraph "Abstractions" of each model
  section names what is omitted, and no property of that model covers it.

#par(first-line-indent: 0pt)[The first two abstractions add behaviors and
can therefore report a violation that the code cannot exhibit. For this
reason every violation was traced in the C code (section
@sec:fv-validation).]

#paragraph[Properties][A safety property is an invariant. It is an invariant
of the state, of a ghost variable or of a set of violations to which a step
adds a name when it performs a forbidden action. Progress is stated as a
temporal property, such as a request returning or a waiting thread waking.
The temporal properties hold under fairness. Where the environment decides,
they hold under an assumption that is written into the property, for example
that the entropy sources eventually deliver permanently
($diamond.stroked square.stroked "good" => dots$).]

#paragraph[Defects and guards][The chapter distinguishes findings from
guards.]

- A finding is a defect of the released version 1.2.3 that a model shows and
  version 1.2.4 fixes, or a behavior of the current code that is open or by
  design.
- A guard is a measure of the design that excludes a defect. A defect that
  was introduced and removed between the two versions was never part of a
  release. It is not a finding, and the measure that excludes it is a guard
  like any other.
- The models describe the current code only. A fixed defect is a property
  that the configurations of its model check, not a switch that
  reintroduces the defect.
- A configuration expects a violation only for a behavior that the current
  code has, open or by design. Its line `\* Expect:` names the property that
  TLC has to find violated (section @sec:fv-tla). `Expect: Deadlock`
  requires a state without a step.
- A temporal property is accepted as expected only when it is the single
  temporal property of its configuration, because TLC does not name the
  temporal property that failed. Where another violation of the same
  property could be found by chance, a line `\* Witness:` holds a pattern
  that a state of the counterexample has to match.

#par(first-line-indent: 0pt)[Section @sec:fv-validation states how it was
shown that the properties can fail.]

#paragraph[Deadlock and termination][TLC reports every state without a step
as a deadlock. The check is enabled in all configurations. For the check to
be meaningful, a model terminates or idles explicitly. A process that has
finished takes a terminating step. A server that waits for work stutters in
exactly the states in which waiting is correct. The environment is bounded,
so that no process that can always step hides a thread that cannot. A thread
that hangs while the others cycle is found by an invariant on the waiting
state or by a liveness property.]

#paragraph[Configurations][A configuration bounds the instance: two or three
threads of a kind, two #ac("DRNG") instances besides the prediction
resistance one, a few requests or clients, counters in coarse units. Within
its bounds TLC checks every interleaving. The bounds are set by the state
space, which grows with every further thread. The largest configurations
have about $10^8$ states (table @tab:fv-overview), and larger instances that
were tried did not complete within the time allowed. That a defect of
concurrent code appears in an instance of this size is an assumption, not a
result. Section @sec:fv-limitations states what a bounded instance leaves
open. Configurations that take more than a few minutes are marked slow.
Every configuration listed ran to completion.]

== Assumptions <sec:fv-assumptions>

The models presuppose the following; the results hold under these
assumptions:

+ Interleaving and atomicity: threads interleave arbitrarily at the step
  boundaries, and each step is atomic. Accesses to C11 atomic variables are
  sequentially consistent, as the default operations of the code are. The
  code uses a weaker order in two places, neither of which is part of a
  model: the time stamp `esdm_rpcc_last_served` of the #ac("RPC") client and
  the exchange of the pointer to the #ac("DRNG") instances in
  `esdm_node_fini`. Weaker memory orders are not modeled. The kernel modules
  obtain the order the models assume from locks, fully ordered atomic
  operations and barriers that pair with acquire reads, as the health test
  gate of `esdm_es` does (section @sec:fv-kernel-es). This pairing is
  argued, not checked by TLC.
+ Locks: a mutex grants mutual exclusion, a thread blocked on it waits until
  it is released, and a trylock fails exactly while the lock is held. Data that
  the code protects by a lock is accessed only under that lock, except where a
  model has an explicit unlocked access.
+ Fairness: a thread that can proceed continuously (weak fairness) or again
  and again (strong fairness) eventually does; neither the scheduler nor the
  lock implementation nor the kernel starves a thread forever. Only the
  liveness properties depend on this assumption.
+ Environment: inputs are nondeterministic within the ranges a model states;
  the liveness properties assume in addition that the environment eventually
  and permanently behaves well: the entropy sources deliver, clients read their
  responses, descriptors are available.
+ Cryptography: the primitives are ideal. A #ac("DRNG") holds the entropy of
  the seeds injected since its last output, added up, and its output reveals
  nothing about a seed beyond that; conditioning loses none of the entropy
  credited. Only this accounting is modeled, not the primitives.
+ Entropy sources: the entropy a source credits is present in its data, as
  the #ac("SP") 800-90B assessment of chapters @sec:kernel-es-assessment and
  @sec:ebpf-assessment establishes for the kernel sources, and the sources are
  independent. The seeding rule of NTG.1 rests on this. Requirement NTG.1.4
  of #ac("AIS") 20/31 version 3.0 @ais2031 requires 240 bits of min-entropy
  from each of two noise sources that employ different principles, and its
  paragraph 465 requires a joint min-entropy of the raw data of at least
  $2 dot 240$ bits (section @sec:ntg1-2022). The Jitter #acs("RNG") in its
  NTG.1 mode contains both noise sources, and the #ac("ESDM") meets the
  requirement through this one entropy source. Seed length and seed entropy
  differ. A source writes data of the amount requested, at least the
  security strength of 256 bits, and credits the entropy that it estimates
  in the data. The rule of NTG.1 requires a credit of at least 240 bits from
  the Jitter #acs("RNG"). The models count the entropy. The length of the
  seed material follows from the code.
+ Operating system and libraries: the kernel and the libraries behave as
  documented – signal delivery and masks, the protection of a #ac("PID")
  namespace init, epoll in level-triggered mode, System V and #ac("POSIX")
  semaphores, the poll handles of #ac("FUSE"), and for the kernel modules the
  interrupt and preemption contexts, spinlocks taken with interrupts
  disabled, #ac("RCU") grace periods, wait queues and delayed work. This
  semantics is taken from the documentation, not checked against the kernel
  sources.
+ Time: the models have no notion of time. A timeout, an interval or a
  backoff is an event that may happen at any step, which covers every timing,
  including timings the real timers exclude.
+ Correspondence: each model follows the C code of the revision it was
  written against and is kept consistent with the code by hand.

== The Models by Example <sec:fv-example>

// Listings start at the left margin, their captions stay centered. A long
// listing continues on the next page: kept whole, each of them left a
// third of a page empty.
#show figure.where(kind: raw): set align(left)
#show figure.where(kind: raw): set block(breakable: true)

This section presents the reseeding model, `tests/tla/EsdmReseed.tla`, step
by step: how C code is translated into PlusCal and TLA+, how the environment
and the properties are written, and how TLC reports a violation. Table
@tab:fv-concepts relates the constructs of the models to the code.

#figure(
  table(columns: (auto, 1fr, 1.2fr),
    table.header([Construct], [Meaning], [In the code]),
    [`process (r \in Req)`], [A set of processes, one per element], [The
      threads of one kind, here the requesters],
    [`procedure seedEs(...)`], [A procedure with parameters and local
      variables, kept on a stack], [A C function and its stack frame, here
      `esdm_drng_seed_es`],
    [`se1:`], [A label: the statements up to the next label are one atomic
      step], [One atomic access, one critical section or one system call],
    [`await P`], [The step is enabled only while `P` holds], [Waiting for a
      lock or a condition],
    [`with (x \in S)`], [A nondeterministic choice: TLC explores every
      element], [Input the code does not control: entropy, failures, arrivals],
    [`either ... or ...`], [Alternative steps, all explored], [Alternative
      behaviors of a thread or the environment],
    [`fair process`, `fair+ process`], [Weak or strong fairness of the
      process], [A scheduler that does not starve a thread that can proceed],
    [Variable], [A component of the global state], [Shared memory: flags,
      counters, the holders of locks],
    [Ghost variable], [State only the properties read: `freshOut`, `viol`],
      [Absent; bookkeeping of the verification],
    [Invariant], [A state predicate checked in every reachable state], [An
      assertion that never fails],
    [Temporal formula], [A property of whole behaviors, with $square.stroked$
      (always) and $diamond.stroked$ (eventually)], [Something that happens
      eventually, such as a request returning],
    [`CONSTANTS` of a configuration], [The values that make an instance
      finite], [Build options and the bounds of the check],
  ),
  caption: [Constructs of the models and what they stand for in the code],
) <tab:fv-concepts>

#paragraph[From C to TLA+][The function `esdm_unset_fully_seeded` takes a
#ac("DRNG") out of the fully seeded state with two atomic stores that no
lock covers (listing @lst:fv-unset-c). The model takes two steps for them,
`us1` and `us2` (listing @lst:fv-unset-pcal), so that every thread may run
between them. In this window the flag of all fully seeded #ac("DRNG",
pl: true) is still set, and the invariant `AllSeededSound` admits it. The
ghost variable `goodSeed` follows `fully_seeded`. The PlusCal translator
converts each step into a TLA+ action (listing @lst:fv-unset-tla). An action
is a predicate over the state before the step and, primed, after it, which
leaves every other variable unchanged. The models are stored without this
translation; `check.py` generates it in a temporary copy.]

#figure(
```c
void esdm_unset_fully_seeded(struct esdm_drng *drng)
{
    atomic_store(&drng->fully_seeded, false);
    esdm_pool_all_nodes_seeded(false);
    if (drng == esdm_drng_init_instance() &&
        atomic_exchange(&esdm_state.esdm_operational, false)) {
        /* ... log, clear the fully seeded state, the status ... */
    }
    esdm_es_mgr_monitor_wakeup();
}
```,
  caption: [`esdm_unset_fully_seeded` in `esdm/esdm_es_mgr.c`, abridged],
) <lst:fv-unset-c>

#figure(
```tla
procedure unset(ud)
{
us1: fs[ud] := FALSE;
     goodSeed[ud] := FALSE;
us2: allSeeded := FALSE;
     if (ud = 0) operational := FALSE;
     return;
}
```,
  caption: [The procedure `unset` of the model in PlusCal],
) <lst:fv-unset-pcal>

#figure(
```tla
us1(self) == /\ pc[self] = "us1"
             /\ fs' = [fs EXCEPT ![ud[self]] = FALSE]
             /\ goodSeed' = [goodSeed EXCEPT ![ud[self]] = FALSE]
             /\ pc' = [pc EXCEPT ![self] = "us2"]
             /\ UNCHANGED << force, initiated, used, ... >>

us2(self) == /\ pc[self] = "us2"
             /\ allSeeded' = FALSE
             /\ IF ud[self] = 0
                   THEN /\ operational' = FALSE
                   ELSE /\ TRUE
                        /\ UNCHANGED operational
             /\ pc' = [pc EXCEPT ![self] = Head(stack[self]).pc]
             /\ ud' = [ud EXCEPT ![self] = Head(stack[self]).ud]
             /\ stack' = [stack EXCEPT ![self] = Tail(stack[self])]
             /\ UNCHANGED << fs, force, initiated, used, ... >>
```,
  caption: [The TLA+ actions the translator generates for `unset`, abridged],
) <lst:fv-unset-tla>

#paragraph[A step with its environment][An emergency reseeding is the loop
of `esdm_drng_seed_es` that collects entropy, decides whether it suffices
and injects it. The loop runs until a #ac("DRNG") is fully seeded or the
sources stop delivering (listing @lst:fv-seed-c). The model combines one
collection and one injection into one step (listing @lst:fv-seed-pcal). The
step has the following parts.]

- The environment enters through two choices. `yv` is the entropy each
  source credits, any amount up to the amount requested. `ok` states
  whether the seed callback succeeds.
- `Collect` and `InjOK` (listing @lst:fv-env) restrict the two choices only
  once the environment process has turned `good`. The liveness properties
  assume that this happens.
- The environment is bounded. Time lets a reseed fall due `MaxDue` times, or
  with `AnyDue` any number of times until it stops. Once every other process
  is at rest (`Quiet`), only a stutter step of the environment is left, so
  that the deadlock check reports every other state without a step.
- A collection that was made without the lock of the #ac("DRNG") and that an
  `esdm_reset` overtook is `stale`. It is injected without credit, and the
  ghost value `gv` counts nothing for a collection made before a reset.
- A failed injection ends the loop. `again` requires `ok`, so that `coll`
  adds up only what was injected.

#figure(
```c
do {
    /* ... */
    reset_generation = atomic_load(&drng->reset_generation);
    esdm_get_seed_buffers(&seedbuf, &addtl, requested_bits, forced);
    if (lock) {
        mutex_w_lock(&drng->lock);
        do_full_init |= !atomic_load(&drng->fully_seeded);
        /* esdm_reset() since the collection began: no credit */
        stale = reset_generation !=
                atomic_load(&drng->reset_generation);
    }
    pass_entropy = stale ? 0 : esdm_entropy_rate_eb(&seedbuf);
    if (stale)
        collected_entropy = injected_entropy = 0;
    collected_entropy += pass_entropy;
    /* ... per source: collected_seedbuf, num_es_delivered ... */
    fully_seeded = !stale &&
                   esdm_fully_seeded(do_full_init, collected_entropy,
                                     &collected_seedbuf) &&
                   (!pr || do_full_init ||
                    collected_entropy >= requested_bits);
    if (!esdm_selftest_crypto_failed() &&
        esdm_drng_inject(drng, (uint8_t *)&seedbuf, sizeof(seedbuf),
                         (uint8_t *)&addtl, sizeof(addtl),
                         fully_seeded, drng_type)) {
        seeded = true;
        injected_entropy += pass_entropy;
        reached = fully_seeded;
    } else {
        failed = true;
        if (!stale) {
            collected_entropy -= pass_entropy;
            /* ... the same per source ... */
        }
    }
    if (lock)
        mutex_w_unlock(&drng->lock);
} while (forced && !reached && progress && !failed && /* ... */);
```,
  caption: [The emergency reseeding loop of `esdm_drng_seed_es`, abridged],
) <lst:fv-seed-c>

#figure(
```tla
se1: if (lockMode) await lock[sd] = NoProc;
     with (req = SeedReq(dfi, ~dfi /\ sd = PR),
           dfi2 = dfi \/ (lockMode /\ ~fs[sd]),
           yv \in Collect(req),       \* what each source credits
           ok \in InjOK,              \* drng_seed() succeeds or fails
           \* esdm_reset() since the collection began: no credit
           stale = lockMode /\ ep # resetGen[sd],
           y = IF stale THEN 0 ELSE SumSet(yv, ES),
           c = IF stale THEN 0 ELSE Min(coll + y, FCap + Osr),
           cv = IF stale THEN ZeroV ELSE AddV(collV, yv),
           full = FullTest(dfi2, c, cv) /\ (sd # PR \/ dfi2 \/ c >= req),
           \* the loop goes on, not after a failed seed operation
           again = forced /\ ok /\ ~full /\ Progress(dfi2, yv),
           \* ghost: what the collection is worth, nothing if it was
           \* made before a reset
           gv = IF (IF lockMode THEN eg ELSE esGen) < resetGen[sd]
                THEN ZeroV ELSE yv,
           g = SumSet(gv, ES)
           \* ... seeded2, injd2, spin: the ghost of SeedingBounded ...
           ) {
         if (ok) {                     \* esdm_drng_inject()
             viol := viol \cup CreditViol(sd, full, gv) \cup spin;
             goodSeed[sd] := IF full THEN Legit(sd, gv)
                             ELSE fs[sd] /\ goodSeed[sd];
             freshOut[sd] := Min(freshOut[sd] + g, FCap);
             \* ... freshES, used, due, force ...
             if (~fs[sd] /\ full) {
                 fs[sd] := TRUE;
                 initiated[sd] := TRUE;
             };
         } else {
             force[sd] := TRUE;
         };
         if (again) {                  \* the loop goes on
             dfi := dfi2;
             coll := c;
             \* ... collV, seeded, injd, passes, ep, eg ...
             goto se1;
         } \* ... else esdm_init_ops() and return ...
     };
```,
  caption: [One collection and injection, the step `se1` of the procedure
    `seedEs`, abridged],
) <lst:fv-seed-pcal>

#figure(
```tla
Collect(req) == IF good THEN {[x \in ES |-> req]}
                ELSE [ES -> {y \in Yield : y <= req}]
InjOK == IF InjectFail /\ ~good THEN BOOLEAN ELSE {TRUE}

process (e = "env")
{
en0: while (TRUE) {
         either {                              \* a reseed falls due
             await AnyDue \/ dues < MaxDue;
             with (d \in Nodes) due[d] := TRUE;
             if (~AnyDue) dues := dues + 1;
         } or {
             await Liveness /\ ~good;
             good := TRUE;                     \* the sources recover
         } or {
             await AnyDue;                     \* time stops
             goto enQ;
         } or {
             await ~AnyDue /\ Quiet;           \* the final state
         };
     };
enQ: \* ... the final state once the others are at rest ...
}
```,
  caption: [The environment of the reseeding model],
) <lst:fv-env>

#paragraph[Properties][A property that concerns the history of the state
uses ghost variables (listing @lst:fv-props).]

- `freshOut` counts the entropy a #ac("DRNG") received since its last
  output. An injection that declares a #ac("DRNG") fully seeded without
  sufficient entropy adds `CreditSinceOutput` to the set of violations.
- A generation from a #ac("DRNG") whose seed did not meet the seeding rule
  adds `OutputUnseeded`, which the invariant `OutputFromSeeded` excludes.
- `OperationalSound` and `AllSeededSound` refer to the state alone.
  `AllSeededSound` admits the windows of the steps in which the code allows
  the flag to be wrong.
- `RequestsReturn` is a liveness property. Once the environment stays good
  and time has stopped letting reseeds fall due (`Settled`), every request
  that has started returns.
- `SeededUnderLoad` states under the same assumption that all #ac("DRNG",
  pl: true) are noted as fully seeded again and again. The code does not
  deliver this, as the check below shows.

#par(first-line-indent: 0pt)[The liveness properties are checked against a
specification with weak fairness for each process and none for the
environment (listing @lst:fv-spec). The safety properties need no
fairness.]

#figure(
```tla
\* in the step se1 of seedEs, as in listing above
viol := viol \cup CreditViol(sd, full, gv);
\* in the generation step of drngGet
viol := viol \cup (IF ~goodSeed[gd] THEN {"OutputUnseeded"} ELSE {});

CreditViol(d, full, yv) ==
    IF ~full THEN {}
    ELSE IF Ntg1 /\ Dfi(d)
    THEN IF Ntg1Full(AddV(freshES[d], yv)) THEN {} ELSE {"Ntg1Seed"}
    ELSE IF Min(freshOut[d] + SumSet(yv, ES), FCap) < Need(d)
    THEN {"CreditSinceOutput"} ELSE {}

OutputFromSeeded == "OutputUnseeded" \notin viol

OperationalSound == lock[0] = NoProc => (operational => fs[0])

AllSeededSound ==
    (allSeeded /\ \E d \in Nodes : ~fs[d]) =>
        \E p \in ProcSet : pc[p] \in {"us2", "na2", "ad1", "ad2", "ad3"}

Settled == <>[]good /\ (AnyDue => <>[](pc["env"] = "enQ"))

RequestsReturn ==
    Settled =>
        \A p \in Req : [](pc[p] \notin {"rq0", "Done"} => <>(pc[p] = "rq0"))

SeededUnderLoad == Settled => []<>allSeeded
```,
  caption: [Properties of the reseeding model],
) <lst:fv-props>

#figure(
```tla
LiveSpec == /\ Init /\ [][Next]_vars
            /\ \A self \in Req : WF_vars(ReqStep(self))
            /\ \A self \in WorkerProcs : WF_vars(w(self) \/ noteAll(self))
            /\ \A self \in TaskProcs : WF_vars(TaskStep(self))
            /\ \A self \in MonProcs : WF_vars(MonStep(self))
            /\ \A self \in AdminProcs : WF_vars(AdminStep(self))
```,
  caption: [The specification of the liveness configurations with its
    fairness],
) <lst:fv-spec>

#paragraph[A configuration and its check][A configuration fixes the
constants and names the properties (listing @lst:fv-cfg). `LiveLoad` shows a
limit of the current code, not a defect before its fix. It has one task
thread of the reseed worker for two #ac("DRNG", pl: true) and a requester
that uses up the output of the initial #ac("DRNG") again and again. Its line
`\* Expect:` specifies that TLC has to find a violation of
`SeededUnderLoad`. Its line `\* Witness:` specifies that the behavior found
has to contain the reseed of the initial #ac("DRNG") on the task thread.
`check.py` reports the result in one line. TLC, run on a translated copy of
the model, prints the behavior (listing @lst:fv-trace). The counterexample
of a liveness property is a behavior that ends in a cycle. In the run shown
it reads as follows.]

+ The initial #ac("DRNG") is brought up (state 11).
+ The request uses up its output (state 17), and the worker starts its
  reseed on the task thread (state 19).
+ The cycle of the states 33 to 53 begins. The reseed completes (state 34),
  and the task thread becomes free (state 42).
+ The request uses the output up again (state 44). The worker starts the
  reseeds that are due before the bring-ups and assigns the task thread to
  the reseed of the initial #ac("DRNG") again (state 45).

#par(first-line-indent: 0pt)[The per-node #ac("DRNG") 1 is therefore never
brought up, and `allSeeded` stays false. Section @sec:fv-reseed states the
limit. Another run may report another behavior with the same cycle and
another number of states.]

#figure(
```tla
\* One task thread for two DRNGs: requests that use up the initial DRNG
\* again and again keep the node DRNG from being brought up
\* Expect: SeededUnderLoad
\* Witness: task = \[t1 \|-> 0\]
CONSTANTS
    NN = 2                \* the initial and one per-node DRNG
    Req = {"r1"}          \* one requester ...
    ReqKinds = {"nb"}     \* ... calling esdm_get_random_bytes
    SS = 2                \* units of 128 bits: 256 bits for a full seed
    Yield = {0, 2}        \* a collection credits 0 or 256 bits
    MaxBits = 2           \* drng_max_reseed_bits, units of 2^15 bits
    ThreshBits = 1        \* drng_reseed_threshold_bits
    Worker = TRUE
    Tasks = {"t1"}        \* one task thread
    Liveness = TRUE       \* the sources eventually deliver for good
    \* ... the other constants ...
SPECIFICATION LiveSpec
CHECK_DEADLOCK TRUE
PROPERTIES
    SeededUnderLoad
```,
  caption: [The configuration `LiveLoad`, abridged and annotated],
) <lst:fv-cfg>

#figure(
```console
$ nix develop .#tla -c tests/tla/check.py -w 1 EsdmReseed/LiveLoad.cfg
pass  [1/1] EsdmReseed/LiveLoad.cfg (finds SeededUnderLoad, 43464 states, 43 s)
1 passed, 0 failed, 0 skipped of 1 in 43 s

$ pcal -nocfg EsdmReseed.tla    # in a copy of the model
$ tlc -workers 1 -config EsdmReseed/LiveLoad.cfg EsdmReseed.tla
Error: Temporal properties were violated.
Error: The following behavior constitutes a counter-example:
State 1: <Initial predicate>
...
State 11: <se1 line 1128, col 14 to line 1242, col 40 of module EsdmReseed>
/\ fs = (0 :> TRUE @@ 1 :> FALSE @@ 2 :> FALSE)
...
State 17: <dgN line 1906, col 14 to line 1972, col 59 of module EsdmReseed>
/\ used = (0 :> 1 @@ 1 :> 0 @@ 2 :> 0)
...
State 19: <wk line 2500, col 13 to line 2531, col 64 of module EsdmReseed>
/\ task = [t1 |-> 0]
...
State 34: <se1 line 1128, col 14 to line 1242, col 40 of module EsdmReseed>
/\ used = (0 :> 0 @@ 1 :> 0 @@ 2 :> 0)
...
State 42: <tk1 line 2571, col 14 to line 2588, col 81 of module EsdmReseed>
/\ task = [t1 |-> -1]
...
State 44: <dgN line 1906, col 14 to line 1972, col 59 of module EsdmReseed>
/\ used = (0 :> 1 @@ 1 :> 0 @@ 2 :> 0)
State 45: <wk line 2500, col 13 to line 2531, col 64 of module EsdmReseed>
/\ fs = (0 :> TRUE @@ 1 :> FALSE @@ 2 :> FALSE)
/\ task = [t1 |-> 0]
/\ allSeeded = FALSE
...
Back to state 33: <rqE line 2302, col 14 to line 2321, col 50 of module EsdmReseed>
```,
  caption: [The check of `LiveLoad` and the trace TLC prints, abridged],
) <lst:fv-trace>

== Overview of the Models <sec:fv-overview>

Figure @fig:fv-models shows the parts of the #ac("ESDM") and the model that
covers each. Table @tab:fv-overview lists the models, the code each follows
and the threads and environment it consists of. Its last column gives the
number of configurations, the number of those that expect a violation and
thereby show a behavior of the current code and the largest state space
checked, slow configurations included.

#figure(
  image("../figures/fv-models.svg", width: 100%),
  caption: [The parts of the #ac("ESDM") and the models that cover them],
) <fig:fv-models>

#figure(
  table(columns: (auto, 1fr, 1.9fr, 1.1fr),
    table.header([Model], [Code], [Processes], [Configurations]),
    [`EsdmReseed` \ section @sec:fv-reseed], [`esdm/esdm_drng_mgr.c`, `esdm/esdm_es_mgr.c`, `esdm/esdm_es_events.c`], [Requesters of the five output calls, the reseed worker and its tasks, the #ac("ES") monitor, an administrator, the environment], [41, 2 expecting a violation; largest 105,996,577 states],
    [`EsdmSelftest` \ section @sec:fv-selftest], [`esdm/esdm_selftest.c` and its callers], [Initialization, requests with and without blocking, seed callers, the #ac("RPC") self test, the reseed worker, the periodic worker, reinitialization, finalization, the environment], [16, 3 expecting a violation; largest 287,713 states],
    [`EsdmAuxPool` \ section @sec:fv-aux], [`esdm/esdm_es_aux.c`], [Writers with and without entropy, crediting and clearing, seedings extracting, readers of the need for entropy, reinitialization, the #ac("ES") monitor, the clock], [19, 4 expecting a violation; largest 370,343 states],
    [`EsdmShmStatus` \ section @sec:fv-shm-status], [`esdm/esdm_shm_status.c`, its readers], [The publishing threads of the server, the thread setting the threshold, the signal handler and the event thread, server start, exit and restart, the poll checkers of both #ac("CUSE") daemons, aux clients], [27, 2 expecting a violation; largest 2,904,036 states],
    [`EsdmCuse` \ section @sec:fv-cuse], [`frontends/cuse/`], [Polling and reading threads, the #ac("FUSE") workers and the kernel, the poll checker, the server], [27, 4 expecting a violation; largest 6,009,495 states],
    [`EsdmEgd` \ section @sec:fv-egd], [`service-egd/server/esdm_egd_server.c`], [The worker, clients of both sockets, the generators], [15, none expecting a violation; largest 1,898,812 states],
    [`EsdmSupervisor` \ section @sec:fv-supervisor], [`common/linux_support.c` and its callers], [The supervisor, the daemon, senders of signals], [8, 1 expecting a violation; largest 239,648 states],
    [`EsdmRpcServer` \ section @sec:fv-rpc-server], [`service-rpc/server/esdm_rpc_server.c`, the thread pool], [The main thread, the unprivileged interface thread, its workers, clients, termination signals, `esdm_fini`], [32, 1 expecting a violation; largest 17,676,542 states],
    [`EsdmRpcClient` \ section @sec:fv-rpc-client], [`service-rpc/client/`], [Client threads of the calls for random bytes and of a call not re-sent, the server per connection, interrupts, deadlines, the teardown], [22, 2 expecting a violation; largest 7,007,093 states],
    [`EsdmKernelEs` \ section @sec:fv-kernel-es], [`kernel/esdm_es/`: `esdm_es_ring.c`, `esdm_health.c`, `esdm_es_drbg.c`], [The interrupt and scheduler hooks per #ac("CPU"), the #ac("IOCTL") readers, notifier resets, module exit], [19, 1 expecting a violation; largest 112,970,609 states],
    [`EsdmKernelCdev` \ section @sec:fv-kernel-cdev], [`kernel/esdm_cdev/esdm_cdev_main.c`], [Readers and pollers of the three devices, the watcher, the wake work of `/dev/esdm_pr`, the #ac("ESDM"), signals], [16, 1 expecting a violation; largest 2,336,957 states],
    [`EsdmKernelCdevConn` \ section @sec:fv-kernel-cdev-conn], [`kernel/esdm_cdev/esdm_cdev_egd.c`], [Tasks calling `esdm_cdev_invoke`, the connect work, the #ac("ESDM") with restarts and closes, signals, timeouts], [21, none expecting a violation; largest 61,155,842 states],
  ),
  caption: [The models of the #ac("ESDM")],
) <tab:fv-overview>

== The Models <sec:fv-models>

The sections of the models share one structure, so that each can be read on
its own and the models can be compared.

- The first sentence names the model and the code it follows.
- "Purpose" states in plain words what the code does, what could go wrong
  and what the model checks.
- "Terms" defines the words the section uses in a special sense.
- "Model" lists the processes and the environment. Paragraphs with their
  own titles state what is particular to the model.
- "Abstractions" lists what the model simplifies and what it omits.
- "Deadlock and liveness" states the final states, the deadlock check and
  the fairness that the liveness properties assume.
- One table states the properties and a second one the configurations.
- "Findings" states what holds and the defects of version 1.2.3 that are
  fixed (section @sec:fv-approach, paragraph "Defects and guards").
- "Limits" states what the code does not deliver, what the model does not
  cover and where a property has no content.
- "Consistency checks" lists the properties that hold by the construction
  of the model.
- "Sensitivity" states how the properties and the guards of the code were
  shown to be effective: a property fails in a copy of the model once a
  guard is removed.

#par(first-line-indent: 0pt)[A paragraph is absent where a model has nothing
to state under it. A property holds in every configuration that lists it
and whose result is "holds". A property that the code does not deliver says
so in its statement.]

#paragraph[Consistency checks][Some properties cannot be violated by any
interleaving, because they restate the text of one step of the model. An
example is a property stating that a response has the content of its
request, in a model that builds each response from its request in one step.
Such a property guards the model against a later change, and it fails when
a step is rewritten wrongly. It shows nothing about the code beyond the
reading of that step. The sections list these properties apart from the
others, so that a reader does not take them for results. Where a property
has content in some configurations only, the limits name the configurations
in which it has none.]

#paragraph[Table of the configurations][The table has the same four columns
for every model.]

- Configuration: a file `tests/tla/<model>/<configuration>.cfg`. It is marked
  "slow" where `check.py` omits it unless `--all` is given (section
  @sec:fv-tla).
- Checks: what the configuration checks.
- Result: "holds" where TLC finds no error. "finds" with a property or a
  deadlock where the line `\* Expect:` of the configuration names it and TLC
  finds it.
- States: the number of distinct states TLC reports. A check that finds a
  violation stops there. The number of states it has reached by then varies
  from run to run, for a temporal property by a multiple. These counts are
  those of one run and are rounded (≈).

#include "formal-verification-reseed.typ"
#include "formal-verification-selftest.typ"
#include "formal-verification-aux-pool.typ"
#include "formal-verification-shm-status.typ"
#include "formal-verification-cuse.typ"
#include "formal-verification-egd.typ"
#include "formal-verification-supervisor.typ"
#include "formal-verification-rpc-server.typ"
#include "formal-verification-rpc-client.typ"
#include "formal-verification-kernel-es.typ"
#include "formal-verification-kernel-cdev.typ"
#include "formal-verification-kernel-cdev-conn.typ"

== Validation of the Models <sec:fv-validation>

A model that TLC checks without a violation shows nothing about the code in
two cases: the model does not do what the code does, or its properties
cannot fail. The models are validated against both. This validation is
incomplete, as the status of the chapter states.

#paragraph[Correspondence][Every procedure and label is named after the C
function it derives from. The header of each model lists its abstractions
and what it omits. The steps were derived from the code line by line and
checked against it. Where code and comments disagree, the model follows the
code.]

#paragraph[Sensitivity][A property is sensitive when it fails once the guard
it depends on is removed. Sensitivity was shown in two ways.]

- During the development of the models: earlier versions carried a switch
  for each defect of version 1.2.3 and for each guard of the design, and TLC
  found the property violated with the fix or the guard switched off.
  Seeded defects and mutations of the code violated further properties: a
  reply not sent, a privilege check omitted, a lock not taken, interrupts
  left enabled, a wakeup not passed on. The deadlock check reported the
  hangs it was given. The switches, their configurations and the properties
  that could fail only with them have since been removed, because the models
  check the current code. The record of this validation is the history of
  the repository.
- For the present models: guards were removed in copies of the models. The
  paragraph "Sensitivity" of each section states the removals and the
  property that then fails.

#par(first-line-indent: 0pt)[Not every property was shown to fail. The
properties that cannot fail by the construction of a model are listed as
consistency checks (section @sec:fv-models). A review of the models found
results for which the cited configuration could not fail. The models were
extended so that these results are checked, and the sections state the runs
that show it. The configurations that expect a violation (21 of 259) show
behaviors of the current code.]

#paragraph[Non-vacuity][An invariant on a state holds trivially if the state
never occurs. States that the properties refer to are therefore shown to be
reachable: an emergency reseeding over several collections, a deferred
#ac("EGD") request with another one pipelined behind it, a parked read, a
half-closed client. Where a property has no content in a configuration that
lists it, the limits of the section name the configuration.]

#paragraph[Counterexamples against the code][Every violation was traced in
the C code before it was reported, and the fixes in the code follow the
fixes that were first made in the models. Statements of the supervisor model
were reproduced on the code itself.]

- A harness that runs `linux_isolate_namespace_prefork` in a user namespace
  shows the supervisor mirroring the status of the daemon when `SIGCHLD` is
  inherited as ignored. It confirms that a forwarded signal for which the
  daemon has no handler is discarded.
- The test `tests/common/linux_pidns_test.c` runs the function in the same
  way and kills the supervisor. A daemon that dropped its privileges
  continues to run unless it sets the parent-death signal again, as the
  model assumes of the kernel. It ends when it does so, when it polls the
  lifeline after the end of the supervisor or when a thread waits at the
  lifeline.
- The test `tests/server/server_supervisor_test.c` shows the same for
  `esdm-server`.

#par(first-line-indent: 0pt)[The test suite passes with every fix, and the
`cdev` virtual machine test passes with the module `esdm_cdev` as it is.]

#paragraph[Composition][Where one model relies on another subsystem, it
relies on the behavior that the other model verifies. The #ac("CUSE") model
takes two elements from the shared memory model: the step that stores a status
and posts and the order of the version and the post at the start of a
server. The self test model leaves the seeding to the reseeding model.]

== Limitations <sec:fv-limitations>

- Status: the formal verification is a preview and work in progress. The
  models and this chapter are not fully reviewed and are subject to change.
  The paragraphs "Limits" of the sections state the gaps that are known.
- Models, not code: the models are written by an #ac("LLM") from the code and
  checked against it by hand. They are not extracted from the code, and no
  refinement proof connects the two. A step that a model makes atomic where
  the code does not, or a path it omits, is a gap the checks cannot detect.
  A change of the code requires a corresponding change of the model, which
  nothing enforces.
- Bounded instances: TLC checks every behavior of a finite instance. A defect
  that needs more threads, #ac("DRNG") instances, clients or larger counters
  than the configurations allow remains undetected. The slow configurations
  extend the bounds, but do not remove them. State constraints truncate two
  of the larger instances. A constrained configuration checks safety only up
  to its constraint and no liveness. One instance was abandoned:
  `EsdmKernelEs` with three #ac("CPU", pl: true), two samples each and no
  constraint did not end within the time allowed (section
  @sec:fv-kernel-es).
- Combinations: a configuration combines a few of the behaviors of the
  environment. A result holds for the combinations that the configurations
  contain, and the limits of the sections name combinations that none
  contains.
- Assumptions: the results rest on the assumptions of section
  @sec:fv-assumptions. Memory orders weaker than sequential consistency,
  faulty locks or kernels, weaknesses of the cryptographic primitives and
  entropy estimates that are too high are outside the models. The barriers
  of the kernel modules are checked by review, not by TLC. #ac("CPU") hotplug
  is not modeled.
- Data and time: data are abstracted to counts and time to events. The
  models show whether an event can occur, not how likely it is or how fast
  it occurs. That a request is answered, for example, is a statement about
  the order of the steps, not about the time a round of a worker takes.
  Throughput, latency and real-time bounds are not covered.
- Liveness: progress holds under fairness and the environment assumptions
  only. A scheduler that starves a thread, or an environment that never
  recovers, is not covered.
- Coverage: the models cover the subsystems for which table @tab:fv-scope
  names a TLA+ model. The cryptographic primitives, the entropy sources
  themselves, the parsers and memory safety rely on the methods of chapter
  @sec:testing. The flake check, which #ac("CI") runs, covers the quick
  configurations. The slow ones are run by hand.

== Findings <sec:fv-findings>

Table @tab:fv-findings lists the findings of all models: the defects of the
released version 1.2.3 that the models show and that version 1.2.4 fixes,
and the behaviors of the current code that are open, mitigated or by
design. A defect that was introduced after version 1.2.3 and removed before
version 1.2.4 was never part of a release and is not listed. The guard that
excludes it is stated with its model (section @sec:fv-approach, paragraph
"Defects and guards"). The models of the auxiliary pool, of the #ac("EGD")
server, of the supervisor and of the kernel module `esdm_cdev` cover code
that is new in version 1.2.4 and therefore have no fixed finding. A behavior
by design is listed where a configuration expects the violation of a
property for it.

#paragraph[Status][The column "Status" has one of four values.]

- Fixed: the defect was in version 1.2.3, the code carries the fix and the
  model checks the fixed code.
- Open: the code is unchanged, the model states the behavior and the fix is
  a decision about the design.
- Mitigated: the code narrows the defect without closing it.
- By design: the behavior is intended.

#paragraph[Severity][The column "Severity" has one of three values.]

- Medium: a local user or an ordinary event can trigger the defect, and a
  service stops or data is released against a stated rule.
- Low: the defect requires a rare interleaving or a failing system call, or
  its effect is a bounded delay.
- Informational: nothing but the statement of the behavior was wrong.

#figure(
  table(columns: (2.2fr, 1.2fr, auto, auto),
    table.header([Finding], [Model], [Severity], [Status]),
    [A failed seed operation counted towards the fully seeded level], [Reseeding], [medium], [fixed],
    [The prediction resistance #ac("DRNG") serves before its initial seed], [Reseeding], [low], [fixed],
    [The prediction resistance #ac("DRNG") serves a chunk after a reseed below the security strength], [Reseeding], [low], [fixed],
    [The emergency reseeding continues to collect after a failed seed operation], [Reseeding], [low], [fixed],
    [A blocking request fails with `-EOPNOTSUPP` when the initial #ac("DRNG") stops the #ac("ESDM") between the wait of the request and its generation], [Reseeding], [low], [fixed],
    [`esdm_reset` resets the #ac("DRNG", pl: true) before the entropy sources: a seeding in between credits entropy from before the reset], [Reseeding], [medium], [fixed],
    [A waiting request without reseed worker and monitor seeded once and then only waited, also after the entropy sources recovered], [Reseeding], [low], [fixed],
    [The worker starts due reseeds before bring-ups, which can keep a bring-up waiting], [Reseeding], [low], [open],
    [A chunk that passed its last check is returned after a later failure], [Self test], [informational], [by design],
    [A request that read the stop request before `esdm_fini` set it starts the periodic worker after the join; this worker runs no pass], [Self test], [informational], [by design],
    [Output calls made after `esdm_fini` collect from the entropy sources that are shut down; `esdm_get_seed` returns the result], [Self test], [low], [fixed],
    [A single evaluation of the need for entropy is not a snapshot of the pool and of the threshold and may be wrong in either direction], [Auxiliary pool], [informational], [by design],
    [Without the #ac("ES") monitor (`libesdm` used without `esdm_init_monitor`), entropy of the pool that becomes outdated without an operation leaves the published need for entropy as it is until the next operation], [Auxiliary pool], [low], [by design],
    [The need for entropy published stale], [Shared memory], [low], [fixed],
    [A semaphore rising above 1], [Shared memory], [low], [fixed],
    [The level-triggered post outlives the need, one post for several clients], [Shared memory], [low], [fixed],
    [The level-triggered semaphore rises above 1 when aux clients pass a wakeup on; the cost is one additional wakeup], [Shared memory], [informational], [by design],
    [The ready version published before the state], [Shared memory], [low], [fixed],
    [The snapshot of the initialization outside the lock], [Shared memory], [low], [fixed],
    [A #ac("CUSE") daemon removing the segment of the server], [Shared memory], [medium], [fixed],
    [The cleanup at the exit without `--keep_ipc` racing a starting reader], [Shared memory], [low], [open],
    [`SIGUSR1` before its handler ends the server], [Shared memory], [low], [fixed],
    [The one-shot suspend trigger reaches one of two #ac("CUSE") daemons], [Shared memory], [low], [fixed],
    [A changed write wakeup threshold is not published], [Shared memory], [low], [fixed],
    [A poll without handle drops the registration of a waiter], [#ac("CUSE")], [medium], [fixed],
    [`O_NONBLOCK` ignored by reads], [#ac("CUSE")], [medium], [fixed],
    [Blocking reads occupy every #ac("FUSE") worker], [#ac("CUSE")], [medium], [mitigated],
    [poll ignores the fallback to the kernel device], [#ac("CUSE")], [low], [fixed],
    [The suspend trigger reports `POLLIN` early], [#ac("CUSE")], [low], [by design],
    [A starting server revokes the suspend notification of its predecessor], [#ac("CUSE")], [low], [fixed],
    [A change of the status or a suspend notification between the answer of a poll and its registration reaches no thread], [#ac("CUSE")], [low], [fixed],
    [Two threads in `poll` on one file for different events: the registration keeps the events of the later poll only], [#ac("CUSE")], [low], [fixed],
    [A killed server leaves `poll` on its last status], [#ac("CUSE")], [low], [open],
    [The kernel device read through a blocking descriptor: `O_NONBLOCK` waits before the kernel is ready], [#ac("CUSE")], [low], [open],
    [After a receive timeout the request is sent again on its socket: a request that must not run twice runs again, and a late answer is taken for that of the next call], [#ac("RPC") client], [medium], [fixed],
    [An interrupted request not re-sent is repeated by `esdm_invoke`], [#ac("RPC") client], [low], [fixed],
    [The #ac("CUSE") daemons credit the kernel #acs("RNG") after a request to the #ac("ESDM") whose outcome is unknown], [#ac("RPC") client], [low], [fixed],
    [A failed read keeps the socket with a request in flight], [#ac("RPC") client], [low], [fixed],
    [The deadline of the timeout call does not bound the wait for a connection], [#ac("RPC") client], [low], [fixed],
    [The echoed request identifier is not compared: a duplicated answer is accepted for the next request], [#ac("RPC") client], [low], [fixed],
    [A call waiting for its connection can be starved by calls that wait for it as well and obtain its mutex each time], [#ac("RPC") client], [low], [open],
    [A request that must not run twice fails with `-EPROTO` when the answer on its socket is not its own; its outcome is unknown], [#ac("RPC") client], [informational], [by design],
    [A `SIGUSR1` that arrives before the daemon installs its suspend handler is discarded], [Supervisor], [informational], [by design],
    [A failing eventfd leaves workers on freed memory], [#ac("RPC") server], [medium], [fixed],
    [A lost reply leaves the connection open], [#ac("RPC") server], [low], [fixed],
    [The shutdown deadlocks while the unprivileged workers start], [#ac("RPC") server], [medium], [fixed],
    [A failing `accept4` spins a worker], [#ac("RPC") server], [low], [fixed],
    [A worker leaving on a failure leaves its interface with fewer workers], [#ac("RPC") server], [low], [fixed],
    [A request arriving during the pass of the idle timer is closed unanswered], [#ac("RPC") server], [low], [fixed],
    [A privileged connection outlives the privilege drop of its client], [#ac("RPC") server], [informational], [by design],
    [Events sampled after a health test failure are credited during the new start-up test], [Kernel `esdm_es`], [low], [fixed],
    [An entropy source delivers again after a permanent health test failure], [Kernel `esdm_es`], [medium], [fixed],
    [The sample of the hook that performs a reset is stored after it and credited after the next start-up test; at most one per ring and reset], [Kernel `esdm_es`], [informational], [by design],
    [No poll back-off for `/dev/esdm_random` opened with `O_SYNC`], [Kernel `esdm_cdev`], [low], [open],
  ),
  caption: [Findings of the model checking: defects of version 1.2.3 fixed
    in version 1.2.4, and open, mitigated and by-design behaviors of the
    current code],
) <tab:fv-findings>
