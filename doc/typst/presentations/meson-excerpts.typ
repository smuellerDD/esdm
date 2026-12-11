// Verbatim excerpts of meson_options.txt of ESDM 1.2.4 for the editor
// windows of the slides (Typst cannot read files outside doc/typst).
// Each is a line range of the file; regenerate them, do not edit.

// sp80090c: entropy source oversampling, meson_options.txt lines 639-649
#let meson-sp80090c = (
  "# Option for: ESDM_OVERSAMPLE_ENTROPY_SOURCES",
  "option('sp80090c', type: 'boolean', value: false,",
  "       description:'''SP800-90C compliance",
  "",
  "If enabled, the ESDM oversamples the entropy sources compliant to SP800-90C.",
  "",
  "The following oversampling is applied:",
  "* Seed the DRNG with 128 more bits of entropy from the conditioning component.",
  "* Inject 64 more bits of entropy from the noise source into the conditioning",
  "  component.",
  "''')",
)

// es_jent_ntg1: the NTG.1 mode of the Jitter RNG, meson_options.txt lines 30-45
#let meson-ntg1 = (
  "option('es_jent_ntg1', type: 'feature', value: 'disabled',",
  "       description:'''Jitter RNG NTG.1 compliance mode",
  "",
  "The option enables the NTG.1 mode of the jitter RNG (a BSI AIS 20/31 functionality",
  "class). This internally also enables FIPS mode and health tests.",
  "Please make sure, that you configured jitterentropy according to",
  "entropy estimates on your target platform. Otherwise failing health tests",
  "may disable the output of this entropy source.",
  "",
  "The mode requires jitterentropy 3.7.0 or later with support for secure",
  "memory. A jitter RNG operated this way is NTG.1 conformant according to",
  "German AIS 20/31 3.0 from 2024 on its own: a DRNG is considered fully",
  "seeded once the jitter RNG delivered 240 bits of entropy, in data of at",
  "least 256 bits in length, to its initial seeding, added up over the",
  "collections of that seeding. No other entropy source counts for it.",
  "The mode requires es_jent_entropy_rate=256.",
)

// ais2031_drg4: the DRG.4 class, meson_options.txt lines 668-691
#let meson-drg4 = (
  "option('ais2031_drg4', type: 'boolean', value: false,",
  "       description:'''German AIS 20/31 3.0 (2024) DRG.4 class.",
  "",
  "DRG.4 satisfies DRG.3: this option applies the entropy source",
  "oversampling of 'ais2031_drg3' and in addition the request",
  "size based reseeding limits of DRG.4.",
  "",
  "When enabling this option, the request size based reseeding",
  "limits are capped to the values required by DRG.4.10 of",
  "German AIS 20/31 3.0 from 2024: a DRNG instance starts no",
  "request after 2**17 output bits without a successful reseed",
  "(one started before is completed, in generate operations",
  "of 2**19 bits at most) and tries to reseed after three",
  "quarters of that at the latest.",
  "",
  "Smaller values configured through 'drng_reseed_threshold_bits'",
  "and 'drng_max_reseed_bits' are kept as they are.",
  "",
  "NTG.1 of the same standard has nothing to do with DRG.4: a DRG.4",
  "cannot be reached with an NTG.1 seed. Its option 'es_jent_ntg1' can",
  "be combined with this one, if desired, for the reseeding limits.",
  "",
  "Mutually exclusive with 'ais2031_drg3'.",
  "''')",
)

// threading_max_worker_threads: the maximum number of DRNGs, meson_options.txt lines 693-710
#let meson-threads = (
  "# Option for: THREADING_MAX_WORKER_THREADS",
  "option('threading_max_worker_threads', type: 'integer', min: 1, value: 64,",
  "       description:'''Maximum number of concurrent worker threads supported.",
  "",
  "This value can be set to any arbitrary number. Depending on the number",
  "of threads, the required numbers of thread contexts are statically allocated.",
  "",
  "The number of threads define:",
  "",
  "* the number of concurrent DRNG instances that are maintained independent of",
  "  each other - this value is limited by the number of found CPUs as it makes no",
  "  sense to have more DRNG instances than CPUs that can execute them.",
  "",
  "There is no other value that needs changing if the number of threads",
  "shall be adjusted.",
  "",
  "The value must not be lower than 1.",
  "''')",
)

// crypto_backend: the cryptographic backend, meson_options.txt lines 827-838
#let meson-backend = (
  "option('crypto_backend', type: 'combo', value: 'builtin',",
  "       choices: ['builtin',",
  "\t\t 'leancrypto',",
  "\t\t 'openssl',",
  "\t\t 'botan',",
  "\t\t 'gnutls',",
  "\t\t],",
  "       description: '''Select the cryptographic backend",
  "",
  "The cryptographic backend provides the cryptographic primitives used by the",
  "ESDM for the conditioning operation as well as random number generation. Only",
  "one backend can be enabled.",
)

// es_tpm2_entropy_rate: the credit of the TPM 2.0 entropy source, meson_options.txt lines 479-491
#let meson-tpm2 = (
  "# Option for: ESDM_TPM2_ENTROPY_RATE",
  "option('es_tpm2_entropy_rate', type: 'integer', min: 0, max: 256, value: 0,",
  "       description:'''TPM 2.0 entropy source entropy rate.",
  "",
  "The option defines the amount of entropy the ESDM applies to 256",
  "bits of data obtained from the TPM 2.0 entropy source. The ESDM",
  "enforces the limit that this value must be in the range between 0 and 256.",
  "",
  "When configuring this value to 0, the default, the TPM 2.0 entropy source",
  "provides 256 bits of data without being credited to contain entropy. A",
  "seeding then skips the TPM while another uses it: it serves one command at a",
  "time, and waiting would serialize every seeding.",
  "''')",
)

// esdm-server-egd-pr-socket-path: the EGD socket of the prediction resistance DRNG, meson_options.txt lines 969-976
#let meson-egd-pr = (
  "option('esdm-server-egd-pr-socket-path', type: 'string', value: '/run/esdm-egd-pr.socket',",
  "       description: '''Path of the optional prediction resistance EGD socket",
  "",
  "       Counterpart of esdm-server-egd-socket-path serving the prediction",
  "       resistance generator. The EGD protocol cannot ask for prediction",
  "       resistance per request, so it is a property of the socket: everything",
  "       arriving here is answered from esdm_get_random_bytes_pr().",
  "       ''')",
)

// es_jent_instances: Jitter RNG collectors, meson_options.txt lines 82-91
#let meson-jent-instances = (
  "# Option for: ESDM_JENT_INSTANCES",
  "option('es_jent_instances', type: 'integer', min: 0, max: 64, value: 0,",
  "       description:'''Jitter RNG collectors working side by side",
  "",
  "Each collector serves DRNG seedings behind a lock of its own. Collecting",
  "dominates a seeding, so a build reseeding often (sp80090c, ais2031_drg4)",
  "scales with the CPUs for the collectors, at a collector's memory each. The",
  "default for esdm_config_es_jent_instances_set() and esdm-server",
  "--es_jent_instances; 0 picks 4 for a build reseeding often and 1 otherwise.",
  "''')",
)
