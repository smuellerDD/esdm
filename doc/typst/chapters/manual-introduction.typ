#import "../template.typ": *

= Introduction <sec:manual-introduction>

This manual addresses administrators, packagers, integrators and developers.
It explains how to build, run, use and extend the #ac("ESDM"). The design,
the attacker model, the compliant configurations and the tests are the
subject of the design document (chapters @sec:design, @sec:configurations
and @sec:testing), the model checking that of the formal verification
report (chapter @sec:formal-verification).

== The Documents of the ESDM <sec:manual-document-set>

#include "document-set.typ"

== Structure of the Manual <sec:manual-structure>

- Chapter @sec:building-installing gives the requirements, the build, the
  installed files, the kernel modules and the packages, chapter
  @sec:build-options every build option.

- Chapter @sec:usage explains how to start, operate and harden the #ac("ESDM"),
  chapter @sec:tools the command line of every program.

- Chapter @sec:integrations describes the integrations with OpenSSL,
  Botan, libgcrypt, OpenSSH, strongSwan and the #ac("EGD") protocol, and with
  #ac("HSM", pl: true) and smart cards.

- Chapter @sec:development is for developers: the code structure, the
  processes, the entropy source and #ac("DRNG") managers, the client
  libraries, and how to add an entropy source, a crypto backend, an #ac("RPC")
  call or a build option.

- The appendices hold the acronyms, the references and the license.

#par(first-line-indent: 0pt)[Where to start:]

/ Administrators and users: chapters @sec:building-installing, @sec:usage,
  @sec:tools and @sec:integrations, and the interfaces of section
  @sec:interfaces.

/ Developers: chapter @sec:development, then the architecture and the data
  processing of chapter @sec:design, chapter @sec:testing and the test
  interfaces of section @sec:test-interfaces.
