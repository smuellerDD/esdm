"""Check the version nodes of the symbols that libesdm.so exports."""

import subprocess
import sys

NM, LIBRARY = sys.argv[1:3]
# esdm/version.lds: the API and what only the programs of this tree use.
NODES = {"LIBESDM_1.0", "LIBESDM_PRIVATE_1.0"}

listing = subprocess.run(
    [NM, "-D", "--defined-only", LIBRARY], capture_output=True, text=True
).stdout
symbols = [line.split()[-1] for line in listing.splitlines() if "@" in line]
if not symbols:
    print("no versioned symbols: a static library, or a linker or an nm without them")
    sys.exit(77)

stray = sorted(s for s in symbols if s.rsplit("@", 1)[1] not in NODES)
for symbol in stray:
    print("unexpected version node:", symbol)
sys.exit(1 if stray else 0)
