# Every test here drives the ESDM in process and therefore touches the
# machine-global System V names - see tests/test_ipc_ns.c.
esdm_ipc_ns = files('../test_ipc_ns.c')

# fips.c only exists in a FIPS build. It is compiled into the test rather than
# linked, so the configuration probe of its constructor can be stubbed out: a
# failing power-on self test would exit() before main() runs.
if get_option('fips140')
	esdm_fips_test = executable(
		'esdm_fips_test',
		[ files('../../esdm/fips.c'), 'esdm_fips_test.c' ],
		include_directories: [ include_dirs_server,
				       include_directories('../common') ],
		dependencies: dependencies_server,
		link_with: esdm_common_static_lib,
	)

	test('ESDM FIPS mode detection', esdm_fips_test, suite: 'core')
endif

if get_option('esdm-server').enabled()
	esdm_status_test = executable(
		'esdm_status_test',
		[ esdm_ipc_ns, 'esdm_status_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_lib,
		dependencies: dependencies_server,
	)

	esdm_status_text_test = executable(
		'esdm_status_text_test',
		[ 'esdm_status_text_test.c' ],
		include_directories: [ include_dirs_server,
				       include_directories('../common') ],
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	esdm_version_test = executable(
		'esdm_version_test',
		[ esdm_ipc_ns, 'esdm_version_test.c' ],
		c_args: [
			'-DESDM_TEST_DRG3=' + get_option('ais2031_drg3').to_string('1', '0'),
			'-DESDM_TEST_DRG4=' + get_option('ais2031_drg4').to_string('1', '0'),
			'-DESDM_TEST_OSR=' + sp80090c.to_string('1', '0'),
		],
		include_directories: include_dirs_server,
		link_with: esdm_lib,
		dependencies: dependencies_server,
	)

	esdm_get_random_bytes_full_test = executable(
		'esdm_get_random_bytes_full_test',
		[ esdm_ipc_ns, 'esdm_get_random_bytes_full_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_lib,
		dependencies: dependencies_server,
	)

	esdm_fork_test = executable(
		'esdm_fork_test',
		[ esdm_ipc_ns, 'esdm_fork_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_lib,
		dependencies: dependencies_server,
	)

	esdm_get_random_bytes_test = executable(
		'esdm_get_random_bytes_test',
		[ esdm_ipc_ns, 'esdm_get_random_bytes_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_lib,
		dependencies: dependencies_server,
	)

	esdm_drng_mgr_max_wo_reseed_test = executable(
		'esdm_drng_mgr_max_wo_reseed_test',
		[ esdm_ipc_ns, 'esdm_drng_mgr_max_wo_reseed_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	esdm_drng_mgr_throughput_test = executable(
		'esdm_drng_mgr_throughput_test',
		[ esdm_ipc_ns, 'esdm_drng_mgr_throughput_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	esdm_drng_mgr_max_wo_reseed_bits_test = executable(
		'esdm_drng_mgr_max_wo_reseed_bits_test',
		[ esdm_ipc_ns, 'esdm_drng_mgr_max_wo_reseed_bits_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	esdm_drng_seed_entropy_test = executable(
		'esdm_drng_seed_entropy_test',
		[ esdm_ipc_ns, 'esdm_drng_seed_entropy_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	esdm_get_seed_test = executable(
		'esdm_get_seed_test',
		[ esdm_ipc_ns, 'esdm_get_seed_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	esdm_reseed_worker_test = executable(
		'esdm_reseed_worker_test',
		[ esdm_ipc_ns, 'esdm_reseed_worker_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	esdm_weak_source_reseed_test = executable(
		'esdm_weak_source_reseed_test',
		[ esdm_ipc_ns, 'esdm_weak_source_reseed_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	esdm_reseed_no_worker_test = executable(
		'esdm_reseed_no_worker_test',
		[ esdm_ipc_ns, 'esdm_reseed_no_worker_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	esdm_ntg1_seeding_test = executable(
		'esdm_ntg1_seeding_test',
		[ esdm_ipc_ns, 'esdm_ntg1_seeding_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	esdm_ntg1_one_source_test = executable(
		'esdm_ntg1_one_source_test',
		[ esdm_ipc_ns, 'esdm_ntg1_one_source_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	test('ESDM API call esdm_status', esdm_status_test, suite: 'core')
	test('ESDM status text', esdm_status_text_test, suite: 'core')
	test('ESDM API call esdm_version', esdm_version_test, suite: 'core')
	test('ESDM API call esdm_get_random_bytes_full', esdm_get_random_bytes_full_test,
		suite: 'core')
	test('ESDM in a forked process', esdm_fork_test, suite: 'core')
	test('ESDM API call esdm_get_random_bytes', esdm_get_random_bytes_test,
		suite: 'core')
	test('ESDM DRNG manager max w/o reseed - 1 DRNG', esdm_drng_mgr_max_wo_reseed_test,
		args : [ '1' ],
		suite: 'core')
	test('ESDM DRNG manager max w/o reseed - 2 DRNG', esdm_drng_mgr_max_wo_reseed_test,
		args : [ '2' ],
		suite: 'core')
	test('ESDM DRNG manager max w/o reseed - reseed interval of zero', esdm_drng_mgr_max_wo_reseed_test,
		args : [ 'interval0' ],
		suite: 'core')

	test('ESDM 4 GiB read with a limited output budget', esdm_drng_mgr_max_wo_reseed_bits_test,
		args: [ 'large' ], suite: 'core')
	test('ESDM DRNG manager max w/o reseed bits - 1 DRNG', esdm_drng_mgr_max_wo_reseed_bits_test,
		args : [ '1' ],
		suite: 'core')
	test('ESDM DRNG manager max w/o reseed bits - 2 DRNG', esdm_drng_mgr_max_wo_reseed_bits_test,
		args : [ '2' ],
		suite: 'core')
	test('ESDM DRNG manager max w/o reseed bits crossed by a request', esdm_drng_mgr_max_wo_reseed_bits_test,
		args : [ '2', 'crossing' ],
		suite: 'core')

	# Serial: it reports a rate, and a rate measured while the rest of the
	# suite has the machine says more about the suite than about the ESDM.
	test('ESDM DRNG manager sustained generation', esdm_drng_mgr_throughput_test,
		timeout: 300,
		is_parallel: false,
		priority: -10,
		suite: 'core')

	test('ESDM seed entropy - all ES, no FIPS', esdm_drng_seed_entropy_test,
		args : [ '0', '0' ],
		timeout: 300,
		suite: 'core')
	test('ESDM seed entropy - all ES, FIPS', esdm_drng_seed_entropy_test,
		args : [ '1', '0' ],
		timeout: 300,
		suite: 'core')
	test('ESDM seed entropy - JENT ES, no FIPS', esdm_drng_seed_entropy_test,
		args : [ '0', '1' ],
		timeout: 300,
		suite: 'core')
	test('ESDM seed entropy - JENT ES, FIPS', esdm_drng_seed_entropy_test,
		args : [ '1', '1' ],
		timeout: 300,
		suite: 'core')
	test('ESDM seed entropy - CPU ES, no FIPS', esdm_drng_seed_entropy_test,
		args : [ '0', '2' ],
		timeout: 300,
		suite: 'core')
	test('ESDM seed entropy - CPU ES, FIPS', esdm_drng_seed_entropy_test,
		args : [ '1', '2' ],
		timeout: 300,
		suite: 'core')
	test('ESDM seed entropy - KRNG ES, no FIPS', esdm_drng_seed_entropy_test,
		args : [ '0', '3' ],
		timeout: 300,
		suite: 'core')
	# This test will never work as KRNG will provide 0 bits of entropy, skip it
	#test('ESDM seed entropy - KRNG ES, FIPS', esdm_drng_seed_entropy_test,
	#     args : [ '1', '3' ],
	#     timeout: 300)
	test('ESDM seed entropy - Sched ES, no FIPS', esdm_drng_seed_entropy_test,
		args : [ '0', '4' ],
		timeout: 300,
		suite: 'core')
	test('ESDM seed entropy - Sched ES, FIPS', esdm_drng_seed_entropy_test,
		args : [ '1', '4' ],
		timeout: 300,
		suite: 'core')

	test('ESDM get seed - all ES, no FIPS', esdm_get_seed_test,
		args : [ '0' ],
		timeout: 300,
		suite: 'core')
	test('ESDM get seed - all ES, FIPS', esdm_get_seed_test,
		args : [ '1' ],
		timeout: 300,
		suite: 'core')

	test('ESDM NTG.1 seeding by the Jitter RNG', esdm_ntg1_seeding_test,
		suite: 'core')

	# Skips unless the build has the test mode and the Jitter RNG in its
	# NTG.1 mode.
	test('ESDM NTG.1 seeding with another entropy source that delivers',
		esdm_ntg1_one_source_test, timeout: 120, suite: 'core')

	test('ESDM asynchronous reseed worker', esdm_reseed_worker_test,
		timeout: 120,
		suite: 'core')

	test('ESDM reseed with a single source below a full seed',
		esdm_weak_source_reseed_test, timeout: 120, suite: 'core')

	test('ESDM reseed of node DRNGs without a worker',
		esdm_reseed_no_worker_test, suite: 'core')

	esdm_es_events_test = executable(
		'esdm_es_events_test',
		[ esdm_ipc_ns, 'esdm_es_events_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	test('ESDM system events of the kernel module',
		esdm_es_events_test, timeout: 120, suite: 'core')

	esdm_aux_xdrbg_test = executable(
		'esdm_aux_xdrbg_test',
		[ esdm_ipc_ns, 'esdm_aux_xdrbg_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	test('ESDM aux pool XDRBG-256', esdm_aux_xdrbg_test, timeout: 120,
		suite: 'core')

	esdm_aux_xof_failure_test = executable(
		'esdm_aux_xof_failure_test',
		[ esdm_ipc_ns, 'esdm_aux_xof_failure_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	test('ESDM aux pool XOF failure', esdm_aux_xof_failure_test,
		suite: 'core')

	esdm_aux_hash_failure_test = executable(
		'esdm_aux_hash_failure_test',
		[ esdm_ipc_ns, 'esdm_aux_hash_failure_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	test('ESDM aux pool hash failure', esdm_aux_hash_failure_test,
		suite: 'core')

	esdm_aux_need_test = executable(
		'esdm_aux_need_test',
		[ esdm_ipc_ns, 'esdm_aux_need_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	test('ESDM aux pool need for entropy', esdm_aux_need_test,
		suite: 'core')

	esdm_lifecycle_test = executable(
		'esdm_lifecycle_test',
		[ esdm_ipc_ns, 'esdm_lifecycle_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	test('ESDM non-blocking getters, node count, re-init',
		esdm_lifecycle_test,
		timeout: 120,
		suite: 'core')

	esdm_shm_sem_owner_test = executable(
		'esdm_shm_sem_owner_test',
		[ esdm_ipc_ns, 'esdm_shm_sem_owner_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	test('ESDM status semaphore with a wide mode',
		esdm_shm_sem_owner_test,
		suite: 'core')
	# Need root and a second user ID; skipped (77) without. The first
	# plants a status segment of the mode 0600 as well, the second one of
	# the mode 0666.
	test('ESDM status semaphores of another user',
		esdm_shm_sem_owner_test,
		args: [ 'other-user' ],
		suite: 'core')
	test('ESDM status segment of another user with a wide mode',
		esdm_shm_sem_owner_test,
		args: [ 'other-user-wide' ],
		suite: 'core')
	test('ESDM status segment that cannot be removed',
		esdm_shm_sem_owner_test,
		args: [ 'unremovable' ],
		suite: 'core')

	esdm_fini_output_test = executable(
		'esdm_fini_output_test',
		[ esdm_ipc_ns, 'esdm_fini_output_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	test('ESDM output calls after esdm_fini', esdm_fini_output_test,
		timeout: 120,
		suite: 'core')
	test('ESDM output calls waiting during esdm_fini',
		esdm_fini_output_test,
		args : [ 'waiting' ],
		timeout: 120,
		suite: 'core')

	esdm_wait_retry_test = executable(
		'esdm_wait_retry_test',
		[ esdm_ipc_ns, 'esdm_wait_retry_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	test('ESDM waiting request without worker and monitor',
		esdm_wait_retry_test,
		timeout: 120,
		suite: 'core')

	# Skips unless the build has the test mode, which fails the seed
	# operation of a DRNG.
	esdm_seed_fail_test = executable(
		'esdm_seed_fail_test',
		[ esdm_ipc_ns, 'esdm_seed_fail_test.c' ],
		include_directories: include_dirs_server,
		link_with: esdm_static_lib,
		dependencies: dependencies_server,
	)

	test('ESDM seeding with a seed operation that fails',
		esdm_seed_fail_test,
		timeout: 120,
		suite: 'core')

	# The prediction resistance DRNG. The entropy of every reseed is read
	# from the test mode, which also fails the CPU RNG and the seed
	# operation of a DRNG and replaces the device of the hwrng entropy
	# source.
	if get_option('testmode').enabled()
		esdm_pr_reseed_test = executable(
			'esdm_pr_reseed_test',
			[ esdm_ipc_ns, 'esdm_pr_reseed_test.c' ],
			include_directories: include_dirs_server,
			link_with: esdm_static_lib,
			dependencies: dependencies_server,
		)

		test('ESDM PR request bounded by its reseed',
			esdm_pr_reseed_test,
			timeout: 120,
			suite: 'core')

		esdm_pr_forced_test = executable(
			'esdm_pr_forced_test',
			[ esdm_ipc_ns, 'esdm_pr_forced_test.c' ],
			include_directories: include_dirs_server,
			link_with: esdm_static_lib,
			dependencies: dependencies_server,
		)

		test('ESDM PR request with a forced reseed below the seed size',
			esdm_pr_forced_test,
			timeout: 120,
			suite: 'core')
		test('ESDM PR request with a forced reseed below the seed size, non-blocking',
			esdm_pr_forced_test,
			args : [ 'nonblock' ],
			timeout: 120,
			suite: 'core')

		if get_option('es_cpu').enabled()
			esdm_pr_partial_test = executable(
				'esdm_pr_partial_test',
				[ esdm_ipc_ns, 'esdm_pr_partial_test.c' ],
				include_directories: include_dirs_server,
				link_with: esdm_static_lib,
				dependencies: dependencies_server,
			)

			test('ESDM PR request with a reseed below the seed size',
				esdm_pr_partial_test,
				timeout: 120,
				suite: 'core')
		endif

		if get_option('es_hwrand').enabled()
			esdm_pr_concurrent_test = executable(
				'esdm_pr_concurrent_test',
				[ esdm_ipc_ns, 'esdm_pr_concurrent_test.c' ],
				include_directories: include_dirs_server,
				link_with: esdm_static_lib,
				dependencies: dependencies_server,
			)

			test('ESDM PR request during another PR request',
				esdm_pr_concurrent_test,
				timeout: 120,
				suite: 'core')
		endif
	endif
endif

# The version nodes are part of the ABI of libesdm.so: esdm/version.lds.
nm = find_program('nm', required: false)
python_symbols = find_program('python3', required: false)
if nm.found() and python_symbols.found()
	test('libesdm symbol versions', python_symbols,
		args: [ files('symbol_version_test.py'), nm.full_path(),
			esdm_lib ],
		suite: 'core')
endif
