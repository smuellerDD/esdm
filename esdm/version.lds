/*
 * Linker version script for libesdm.
 *
 * The library is already compiled with -fvisibility=hidden, but a fair number
 * of symbols have to be marked DSO_PUBLIC so that they can be used across the
 * static convenience libraries the ESDM server is assembled from. Those
 * symbols then leak out of libesdm.so as well, even though they are not part
 * of the supported API.
 *
 * This script draws the line explicitly: LIBESDM_1.x is the supported API as
 * declared by the installed headers esdm.h and esdm_config.h, everything an
 * in-tree consumer additionally needs lives in LIBESDM_PRIVATE_1.0, and
 * everything else is hidden.
 *
 * Both nodes together define the ABI - do not remove a symbol from
 * LIBESDM_1.0 or rename the node without bumping the library soversion. API
 * that is new after a release is added in a new node (LIBESDM_1.1 { ... }
 * LIBESDM_1.0;) so that existing binaries keep binding to the version they
 * were linked against. A node that no release carries yet is extended
 * instead: there is one new node per release at most.
 */

LIBESDM_1.0 {
	global:
		/* esdm.h - library life cycle */
		esdm_init;
		esdm_reinit;
		esdm_init_monitor;
		esdm_fini;

		/* esdm.h - random number generation */
		esdm_get_random_bytes;
		esdm_get_random_bytes_full;
		esdm_get_random_bytes_full_noblock;
		esdm_get_random_bytes_pr;
		esdm_get_random_bytes_pr_noblock;
		esdm_get_seed;

		/* esdm.h - status reporting */
		esdm_status;
		esdm_status_json;
		esdm_status_drng_json;
		esdm_status_drng_pr_json;
		esdm_status_machine;
		esdm_version;
		esdm_state_operational;
		esdm_state_fully_seeded;
		esdm_sp80090c_compliant;
		esdm_es_oversampling;
		esdm_ntg1_compliant;
		esdm_ntg1_2024_compliant;
		esdm_drg3_compliant;
		esdm_drg4_compliant;

		/* esdm.h - entropy pool handling */
		esdm_pool_insert_aux;
		esdm_pool_set_entropy;
		esdm_pool_add_entropy;
		esdm_avail_entropy;
		esdm_avail_entropy_aux;
		esdm_avail_poolsize_aux;
		esdm_get_aux_ent;
		esdm_get_digestsize;
		esdm_drng_force_reseed;
		esdm_get_write_wakeup_bits;
		esdm_set_write_wakeup_bits;
		esdm_get_reseed_max_time;
		esdm_set_reseed_max_time;

		/* esdm_config.h - node handling */
		esdm_config_curr_node;
		esdm_config_max_nodes;
		esdm_config_max_nodes_set;
		esdm_config_online_nodes;

		/* esdm_config.h - DRNG management */
		esdm_config_drng_max_wo_reseed;
		esdm_config_drng_max_wo_reseed_bits;

		/* esdm_config.h - compliance settings */
		esdm_config_fips_enabled;
		esdm_config_force_fips_set;
		esdm_config_sp80090c_compliant;

		/* esdm_config.h - miscellaneous settings */
		esdm_config_ipc_cleanup;
		esdm_config_ipc_cleanup_set;

		/* esdm_config.h - entropy source settings */
		esdm_config_es_cpu_entropy_rate;
		esdm_config_es_cpu_entropy_rate_set;
		esdm_config_es_hwrand_entropy_rate;
		esdm_config_es_hwrand_entropy_rate_set;
		esdm_config_es_irq_ebpf_entropy_rate;
		esdm_config_es_irq_ebpf_entropy_rate_set;
		esdm_config_es_irq_entropy_rate;
		esdm_config_es_irq_entropy_rate_set;
		esdm_config_es_irq_retry;
		esdm_config_es_irq_retry_set;
		esdm_config_es_jent_instances;
		esdm_config_es_jent_instances_set;
		esdm_config_es_jent_entropy_rate;
		esdm_config_es_jent_entropy_rate_set;
		esdm_config_es_jent_kernel_entropy_rate;
		esdm_config_es_jent_kernel_entropy_rate_set;
		esdm_config_es_ext_entropy_rate;
		esdm_config_es_ext_entropy_rate_set;
		esdm_config_es_krng_entropy_rate;
		esdm_config_es_krng_entropy_rate_set;
		esdm_config_es_sched_ebpf_entropy_rate;
		esdm_config_es_sched_ebpf_entropy_rate_set;
		esdm_config_es_sched_entropy_rate;
		esdm_config_es_sched_entropy_rate_set;
		esdm_config_es_sched_retry;
		esdm_config_es_sched_retry_set;
		esdm_config_es_tpm2_entropy_rate;
		esdm_config_es_tpm2_entropy_rate_set;

	local:
		*;
};

/*
 * Not API: these are consumed by the ESDM server and the test suite, which
 * ship from this very tree and are therefore always in lockstep with the
 * library. They may change or disappear in any release - do not use them from
 * outside this project.
 */
LIBESDM_PRIVATE_1.0 {
	global:
		/* esdm_logger.h */
		_esdm_logger;
		esdm_logger_enable_syslog;
		esdm_logger_set_verbosity;

		/* esdm_es_jent.h */
		esdm_jent_status;

		/* esdm_es_extsock.h - set by the server, built with es_ext */
		esdm_es_ext_set_path;
		esdm_es_ext_set_peer_uid;

		/*
		 * esdm_es_jent_kernel.h - the kernel RNG the server sets from
		 * its command line. Only built when es_jent_kernel is enabled.
		 */
		esdm_es_jent_kernel_set_name;

		/* esdm_shm_status.h */
		esdm_shm_status_cleanup_ipc;

		/* esdm_config_internal.h - the DRNG each RPC worker keeps to */
		esdm_config_thread_node_set;

		/*
		 * esdm_drng_mgr.h / esdm_es_mgr.h - the self tests the server
		 * runs on demand for its privileged RPC endpoint, and the
		 * states it reports back.
		 */
		esdm_selftest_run;
		esdm_selftest_crypto_passed;
		esdm_selftest_crypto_state;
		esdm_selftest_es_failures;
		esdm_selftest_es_sources;
		esdm_selftest_es_state;

		/*
		 * threading_support.h - the thread pool keeps its state in the
		 * static library, so every module linking it holds a copy.
		 * Everything the ESDM itself calls has to be named here: an
		 * unexported one resolves to this library's copy while the rest
		 * resolves to the copy of whoever links it next to us (the ESDM
		 * server does), which would put a thread into one pool and wait
		 * for it in another.
		 */
		thread_available;
		thread_get_name;
		thread_init;
		thread_release;
		thread_set_name;
		thread_start;
		thread_wait;
		thread_wait_all;
} LIBESDM_1.0;
