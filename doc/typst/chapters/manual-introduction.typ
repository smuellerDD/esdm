#import "../template.typ": *

= Introduction <sec:manual-introduction>

This manual addresses administrators, packagers, integrators and developers.
It explains how to build, run, use and extend the #ac("ESDM"). The design,
the attacker model, the compliant configurations and the tests are the
subject of the design document. The formal verification report covers the
model checking.

== The Documents of the ESDM <sec:manual-document-set>

#include "document-set.typ"

== Structure of the Manual <sec:manual-structure>

- Chapter @sec:building-installing describes the requirements, the build, the
  installed files, the kernel modules and the packages; chapter
  @sec:build-options lists every build option.

- Chapter @sec:usage explains how to start, operate and harden the
  #ac("ESDM")\; chapter @sec:tools documents the command line of every program.

- Chapter @sec:integrations describes the integrations with OpenSSL,
  Botan, libgcrypt, OpenSSH, strongSwan and the #ac("EGD") protocol, and with
  #ac("HSM", pl: true) and smart cards.

- Chapter @sec:development addresses developers: the code structure, the
  processes, the entropy source and #ac("DRNG") managers, the client
  libraries and how to add an entropy source, a crypto backend, a build
  option or a call of the #ac("RPC") interface.
