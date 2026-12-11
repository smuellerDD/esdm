#import "../template.typ": *

= Build Options <sec:build-options>

This chapter lists every option of the meson build with its type, its default
and its description. Its sections follow the comment banners of
`meson_options.txt` in their order, under headings of their own. `meson
configure` shows the same information for a build directory. An option is set
when the build is configured, or changed afterwards:

```sh
meson setup build -Dcrypto_backend=openssl -Des_cpu_entropy_rate=0
meson configure build -Dais2031_drg4=true
```

A feature takes `enabled` or `disabled`, a boolean `true` or `false`, an
integer a number in its range, a combo one of its choices. Entropy rates are
stated in bits per 256 bits of data; 0 keeps a source in use without
crediting it. Several options determine a compliance claim – the entropy
rates, `sp80090c`, `fips140`, `ais2031_*`, the reseeding limits; chapter
@sec:configurations gives the combinations that meet a standard, and section
@sec:examples complete command lines. Some options only set defaults: the server's command
line overrides the paths of the #ac("EGD") sockets and of the external entropy
source (section @sec:tool-esdm-server). The call that overrides the entropy
rates works only in a build with `testmode` or of the build type `debug`\; any
other build answers it with `-EOPNOTSUPP`.

The reference below is generated from `meson_options.txt` by
`doc/tools/gen_meson_options.py`; its check (`make check-options` in
`doc/typst`, run by #ac("CI")) fails when the two differ. Color marks the type of an
option and whether its default enables.

#include "build-options-list.typ"
