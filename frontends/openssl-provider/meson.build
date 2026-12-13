# Shared by every provider below, whatever its backend is.
openssl_provider_shared_src = [
	'prov_error.c'
]

# The RPC based providers additionally share their whole implementation; only
# the table of offered algorithms differs between them.
openssl_provider_src = [
	'common.c'
] + openssl_provider_shared_src

if get_option('esdm-server-rpc').enabled()
	esdm_openssl_rng_provider_lib = library(
		'esdm-rng-provider',
		[
			'rng-provider.c',
			openssl_provider_src
		],
		version: meson.project_version(),
		soversion:version_array[0],
		include_directories: include_dirs_client,
		dependencies: [ dependencies_client, openssl_dep ],
		link_with: esdm_rpc_client_lib,
		install: true
	)
	pkgconfig.generate(esdm_openssl_rng_provider_lib)

	# Variant that defaults all generate / get_seed calls to the prediction
	# resistance RPC (esdm_rpcc_get_random_bytes_pr) regardless of the
	# prediction_resistance flag passed in by OpenSSL.
	esdm_openssl_rng_provider_pr_lib = library(
		'esdm-rng-provider-pr',
		[
			'rng-provider.c',
			openssl_provider_src
		],
		c_args: [
			'-DESDM_OSSL_PROV_FORCE_PR=1',
			'-DESDM_PROV_NAME="ESDM RNG Provider (PR)"',
		],
		version: meson.project_version(),
		soversion:version_array[0],
		include_directories: include_dirs_client,
		dependencies: [ dependencies_client, openssl_dep ],
		link_with: esdm_rpc_client_lib,
		install: true
	)
	pkgconfig.generate(esdm_openssl_rng_provider_pr_lib)

	esdm_openssl_seed_src_provider_lib = library(
		'esdm-seed-src-provider',
		[
			'seed-src-provider.c',
			openssl_provider_src
		],
		version: meson.project_version(),
		soversion:version_array[0],
		include_directories: include_dirs_client,
		dependencies: [ dependencies_client, openssl_dep ],
		link_with: esdm_rpc_client_lib,
		install: true
	)
	pkgconfig.generate(esdm_openssl_seed_src_provider_lib)
endif

if get_option('esdm-server-egd').enabled()
	# Variant talking the EGD protocol instead of the ESDM RPC: a single Unix
	# domain stream socket, neither the RPC client library nor the two RPC sockets,
	# which makes it usable where the RPC interface cannot be reached. Its
	# algorithms carry "provider=esdm-egd" to tell them apart from the RPC ones.
	esdm_openssl_egd_provider_lib = library(
		'esdm-egd-provider',
		[
			'egd-provider.c',
			openssl_provider_shared_src
		],
		version: meson.project_version(),
		soversion:version_array[0],
		include_directories: include_dirs_client,
		dependencies: [ dependencies_client, openssl_dep ],
		# The EGD client, not the RPC client the other providers pull in.
		link_with: esdm_egd_client_lib.get_static_lib(),
		install: true
	)
	pkgconfig.generate(esdm_openssl_egd_provider_lib)

	# Variant for prediction resistance. The read commands of EGD cannot ask for
	# it, so this one sends every request as the read command of the ESDM for it,
	# which is served so on either socket, and defaults to the prediction
	# resistance EGD socket. Its algorithms carry "provider=esdm-egd-pr".
	esdm_openssl_egd_provider_pr_lib = library(
		'esdm-egd-provider-pr',
		[
			'egd-provider.c',
			openssl_provider_shared_src
		],
		c_args: [
			'-DESDM_EGD_PROV_FORCE_PR=1',
		],
		version: meson.project_version(),
		soversion:version_array[0],
		include_directories: include_dirs_client,
		dependencies: [ dependencies_client, openssl_dep ],
		link_with: esdm_egd_client_lib.get_static_lib(),
		install: true
	)
	pkgconfig.generate(esdm_openssl_egd_provider_pr_lib)
endif
