# The SP800-90B health tests of the kernel module esdm_es on time stamp
# sequences with known results: kernel/esdm_es/esdm_health.c itself, compiled
# for user space against the kernel interfaces of shim/, so that the test
# needs neither a kernel build nor the module loaded.
#
# The oversampling rate is a compile time setting of the module (ESDM_ES_OSR
# of kernel/esdm_es/Makefile, 1 to 25): one build and one test per rate. The
# APT cutoffs are tabulated for 1 to 15 and those of 15 hold above, the RCT
# cutoffs grow with every rate.
kernel_health_includes = [
	# Ahead of the others: stands for the <linux/...> headers
	include_directories('shim'),
	include_directories('../../kernel/esdm_es'),
	include_directories('../../kernel/shared'),
	# esdm_seed_sizes.h and the health tests of the eBPF entropy sources,
	# which the test runs next to those of the module
	include_directories('../../esdm/drng'),
	include_directories('../../esdm'),
	include_directories('../common'),
]

kernel_health_libm = meson.get_compiler('c').find_library('m')

foreach osr : [ '1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12',
		'13', '14', '15', '16', '20', '25' ]
	# As kernel/esdm_es/Makefile builds esdm_health.o with both entropy
	# sources
	kernel_health_args = [
		'-DESDM_ES_OSR=' + osr,
		'-DESDM_ES_IRQ',
		'-DESDM_ES_SCHED',
		'-DKBUILD_MODNAME="esdm_es"',
	]

	# The file of the module, with the warnings it is written for: the
	# kernel build has none of the three the ESDM adds here
	kernel_health_lib = static_library(
		'esdm_es_health_osr' + osr,
		[ '../../kernel/esdm_es/esdm_health.c' ],
		c_args: kernel_health_args + [
			'-Wno-conversion',
			'-Wno-sign-conversion',
			'-Wno-unused-parameter',
		],
		include_directories: kernel_health_includes,
	)

	kernel_health_tester = executable(
		'esdm_es_health_tester_osr' + osr,
		[ 'esdm_es_health_test.c' ],
		c_args: kernel_health_args,
		include_directories: kernel_health_includes,
		dependencies: kernel_health_libm,
		link_with: kernel_health_lib,
	)

	test('esdm_es health tests OSR ' + osr, kernel_health_tester,
	     suite: 'kernel_health')
endforeach

# The raw entropy interface of the kernel module esdm_es, the debugfs files
# of kernel/esdm_es/esdm_testing.c: the file itself, compiled for user space
# like esdm_health.c above, read with events of known values. One build per
# entropy source, as kernel/esdm_es/Makefile selects the files and thereby
# how a reader waits: on a wait queue with the interrupt entropy source alone,
# polling with the scheduler entropy source.
foreach es : [ 'irq', 'sched' ]
	kernel_testing_args = [
		'-D_GNU_SOURCE',
		'-DESDM_TESTING',
		'-DKBUILD_MODNAME="esdm_es"',
	]
	if es == 'irq'
		kernel_testing_args += [
			'-DCONFIG_ESDM_RAW_HIRES_ENTROPY',
			'-DCONFIG_ESDM_IRQ_PERF',
		]
	else
		kernel_testing_args += [
			'-DTEST_SCHED',
			'-DCONFIG_ESDM_RAW_SCHED_HIRES_ENTROPY',
			'-DCONFIG_ESDM_SCHED_PERF',
		]
	endif

	kernel_testing_lib = static_library(
		'esdm_es_testing_' + es,
		[ '../../kernel/esdm_es/esdm_testing.c' ],
		c_args: kernel_testing_args + [
			'-Wno-conversion',
			'-Wno-sign-conversion',
			'-Wno-unused-parameter',
		],
		include_directories: kernel_health_includes,
	)

	kernel_testing_tester = executable(
		'esdm_es_testing_tester_' + es,
		[ 'esdm_es_testing_test.c' ],
		# esdm_testing.h has stubs for the files not built
		c_args: kernel_testing_args + [ '-Wno-unused-parameter' ],
		include_directories: kernel_health_includes,
		link_with: kernel_testing_lib,
	)

	test('esdm_es raw entropy interface ' + es, kernel_testing_tester,
	     suite: 'kernel_health')
endforeach
