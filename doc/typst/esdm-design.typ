#import "template.typ": *

#import "docset.typ": *

#show: esdm-doc.with(
  id: "design",
  kind: [Design Document],
  title: esdm-title,
  authors: esdm-authors,
  release: esdm-release,
  abstract: [
    Almost all parts of cryptography rest on a random number generator
    which produces data that are indistinguishable from a perfect generator.
    This also implies that the random number generator is seeded with
    sufficient entropy and the entropy is maintained during processing. Also
    a reseed at proper intervals is important to maintain the security
    strength. Finally, different users and use cases have different
    requirements regarding seeding and the deterministic processing. All
    these tasks are non-trivial in nature. The #ac("ESDM") provides a
    flexible and extensible framework. The #ac("ESDM") also provides a set
    of well-known interfaces: an #ac("API") and #ac("ABI") compliant
    drop-in replacement for Linux /dev/random, /dev/urandom and
    getrandom(2) system call as well as for an #ac("EGD").
  ],
)

#include "chapters/introduction.typ"
#include "chapters/design.typ"
#include "chapters/kernel-es-assessment.typ"
#include "chapters/ebpf-assessment.typ"
#include "chapters/configurations.typ"
#include "chapters/hardening.typ"
#include "chapters/interface-specification.typ"
#include "chapters/testing.typ"

#show: appendix
#include "chapters/appendix-project.typ"
#include "chapters/measurements.typ"
#include "chapters/ais2031-requirements.typ"
#include "chapters/glossary.typ"
#include "chapters/acronyms-list.typ"
#include "chapters/symbols.typ"
#include "chapters/references-license.typ"
#include "chapters/changelog.typ"
