#import "../template.typ": *

= Symbols <sec:symbols>

The letters $a$, $S$, $U$ and $m$ have more than one meaning. The section or
equation that an entry names is the place where its meaning applies.

== Operators and Functions <sec:symbols-ops>

/ $x || y$: Concatenation of the bit strings $x$ and $y$
/ $|x|$: Length of $x$ in bits
/ $"MSB"_b (x)$: The $b$ most significant bits of $x$
/ $ceil(x)$, $floor(x)$: $x$ rounded up, rounded down
/ $"DRBG.Seed"(S, x)$: Seeds the #ac("DRBG") of state $S$ with $x$ (equation
  @eq:ep-cpu)
/ $"DRBG.Generate"(S, n, a)$: $n$ bits from the #ac("DRBG") of state $S$ with the
  additional input $a$ (equation @eq:ep-all)
/ $"XDRBG.Extract"(P, D, alpha)$: Reseeds the XDRBG-256 $P$ with the
  data $D$ and generates its output (section @sec:dp-aux)
/ $"SHAKE256"(x, l)$: $l$ bits of SHAKE256 output over $x$
/ $"SHA"(x)$: Message digest of $x$ (equation @eq:c-cond)
/ $"encode"(alpha, n)$: $alpha$ followed by the byte $85 n + |alpha|$
  (section @sec:dp-aux)
/ #emph[Output_Entropy]$(n_"in", n_"out", italic("nw"), h_"in")$: The
  Output_Entropy function of #ac("SP") 800-90B @sp80090b, section 3.1.5.1.2
  (section @sec:90b-315)

== Seeding and Data Processing <sec:symbols-seeding>

/ $s$: Security strength of the #ac("DRNG", pl: true), 256 bits
/ $o$: Oversampling in bits of entropy: 64 for an output block of a
  conditioning component and for a reseed with prediction resistance, 128
  for the initial seed, one bit more in the kernel module (section
  @sec:dp-irq)
/ $"OSR"$: Oversampling rate, the timestamps credited with one bit of
  entropy; `ESDM_ES_OSR` in the kernel module (section @sec:dp-sched-irq)
/ $r$: Timestamps credited with 256 bits of entropy (section @sec:dp-irq)
/ $b$: Bits that the #ac("ESDM") requests from an entropy source: 256, 320
  or 384 (section @sec:dp-irq)
/ $t$, $t_n$: Timestamp divided by the #ac("GCD") (section @sec:dp-sched-irq);
  in $T_n$, the current time
/ $d$: Time delta of an #acs("eBPF")-based entropy source (section @sec:dp-ebpf)
/ $"CP"_"CPU"$: Per-#acs("CPU") ring of timestamps (equation @eq:cp)
/ $"EP"_n$, $"SP"_n$: State of the #ac("DRBG") of the interrupt and of the
  scheduler entropy source after the $n$-th seed (equations @eq:ep-cpu and
  @eq:sp-cpu)
/ $B_n$: Output block of that #ac("DRBG") (equation @eq:ep-all)
/ $E_n$, $S_n$: Data of the interrupt and of the scheduler entropy source
  (equations @eq:e and @eq:s)
/ $E^"eBPF"_n$, $S^"eBPF"_n$: Data of the #acs("eBPF")-based interrupt and
  scheduler entropy sources (equation @eq:ebpf)
/ $J_n$, $C_n$, $K_n$, $H_n$, $M_n$, $J^"K"_n$, $X_n$, $A_n$: Data of the
  Jitter #acs("RNG"), the #ac("CPU"), the kernel #ac("RNG"), #ac("HWRAND"),
  #ac("TPM") 2.0, the kernel Jitter #acs("RNG"), the external entropy source and
  the auxiliary pool (equation @eq:t)
/ $T_n$: Temporary seed buffer of the $n$-th seeding (equation @eq:t)
/ $U_n$: Additional input of the $n$-th seeding (section
  @sec:dp-seed-buffer)
/ $"AP"$, $"XP"$: XDRBG-256 of the auxiliary pool and of the conditioning
  pool of an #acs("eBPF")-based entropy source (sections @sec:dp-aux and
  @sec:dp-ebpf)
/ $"AB"_i$, $l_i$, $e_i$, $rho_i$: Block $i$ of the auxiliary pool, its
  length in bytes, the entropy of its remaining bytes in bits and its
  retirement time (section @sec:dp-aux)
/ $N_A$: Number of blocks of the auxiliary pool, meson option
  `num-aux-blocks` (section @sec:dp-aux)
/ $c$, $r_A$, $tau$: Entropy credited to the input hash of the auxiliary
  pool, its room and the time of its first credit (equation @eq:aux-credit)
/ $o_A$: Oversampling of the auxiliary pool, 64 or 0 bits (section
  @sec:dp-aux)
/ $y(c)$: Entropy of the block into which the input hash is closed (equation
  @eq:aux-yield)
/ $a$, $f$: Maximum age of a block and the fuzz of its retirement, in
  seconds (section @sec:dp-aux)
/ $k_i$, $S_i$, $A_i$: Length of a chunk of output of the auxiliary pool,
  its seed bits from the blocks and the chunk (equation @eq:aux-extract)
/ $Z$, $g$: Data that the XDRBG-256 of the auxiliary pool absorbed without
  credit and the limit of a later credit in bits (section @sec:dp-aux)
/ $"IM"$: Message of the input hash of the auxiliary pool (section
  @sec:dp-aux)
/ $lambda_"X"$, $lambda_"H"$: Strings that precede data without entropy in the
  XDRBG-256 and in the input hash of the auxiliary pool (equation
  @eq:aux-stir)
/ $V_n$, $V'_n$: State of an XDRBG-256 after its reseed and after its
  extraction (equations @eq:ap and @eq:a)
/ $D_m$: Data inserted into an XDRBG-256 or into the input hash of the
  auxiliary pool (section @sec:dp-aux)
/ $alpha$: Additional input of an XDRBG-256 pool (section @sec:dp-aux); in
  the health tests, their significance level (section @sec:health-tests)
/ $m$: Data multiplier of the #ac("CPU") entropy source (section @sec:dp-cpu)
/ $r_C$: Entropy rate of the #ac("CPU") entropy source, bits per 256 bits of
  output (equation @eq:h-c)
/ $C_1, ..., C_k$, $C_"cond"$: Data of the #ac("CPU") entropy source and their
  digest (equation @eq:c-cond)

== Entropy Assessment <sec:symbols-entropy>

/ $H$: Min-entropy per sample as the #ac("SP") 800-90B tools estimate it,
  $min(H_"original", 8 dot H_"bitstring")$ (section @sec:90b-313)
/ $H_"original"$, $H_"bitstring"$: Estimates over the samples and over
  their bits (section @sec:90b-313)
/ $H_I$, $H_r$, $H_c$: Initial estimate and the estimates over the rows
  and the columns of the restart data (section @sec:90b-314)
/ $chi^2$: Chi-squared statistic, with its P value and degrees of freedom
  (section @sec:raw-distribution)
/ $h_t$: Entropy per timestamp, $1 \/ "OSR"$ (equation @eq:h-t)
/ $N$: Timestamps collected for one output block, $(256 + o) dot "OSR"$
  (section @sec:90b-3151)
/ $N_"CPU"$: Timestamps in the ring of a #ac("CPU") (section @sec:90b-3151)
/ $h_"CP"$: Entropy of the $N$ timestamps collected for one output block
  (equation @eq:h-cp)
/ $h_("DRBG"_n)$: Entropy in the state of the #ac("DRBG") after the $n$-th seed
  (equation @eq:h-pool)
/ $h_"aux pool"$: Entropy reported by the auxiliary pool (equation @eq:h-aux)
/ $h_B$: Entropy credited to an output block (equation @eq:h-hash-pools)
/ $h_s$: Entropy in the buffer of an entropy source (equation @eq:h-s)
/ $h_T$: Entropy of the temporary seed buffer (equation @eq:h-t-buffer)
/ $h_A, h_E, h_S, h_E^"eBPF", h_S^"eBPF", h_J, h_J^"K", h_C, h_K, h_H, h_M, h_X$: Entropy
  credited to the data of each entropy source (equation @eq:h-t-buffer)
/ $n_"in"$, $n_"out"$, $italic("nw")$, $h_"in"$, $h_"out"$: Input size,
  output size, narrowest internal width, input entropy and output entropy of
  a conditioning function (section @sec:90b-315)
/ $P_"high"$, $P_"low"$, $n$, $psi$, $U$, $omega$: Intermediate values of
  the Output_Entropy function (section @sec:90b-315)

== SP 800-90C <sec:symbols-90c>

/ $3s \/ 2$: Entropy to instantiate a #ac("DRBG") of security strength $s$
  (#ac("SP") 800-90C @sp80090c, section 2.6 item 11; section @sec:rbgc)
/ $s + 64$: Fresh entropy for $s$ bits of full-entropy output (#ac("SP")
  800-90C section 2.6 item 11; section @sec:90c-constructions)
/ $epsilon$: Shortfall of full entropy from one bit per bit, at most
  $2^(-32)$ (section @sec:glossary)
