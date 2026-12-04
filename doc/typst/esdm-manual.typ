#import "template.typ": *
#import "docset.typ": *

#show: esdm-doc.with(
  id: "manual",
  kind: [Manual],
  title: esdm-title,
  authors: esdm-authors,
  date: esdm-date,
  abstract: [
    This manual explains how to build, install, configure and operate the
    #ac("ESDM"), the command line of its programs, its integration with
    cryptographic libraries and applications, and how to develop with it
    and extend it. The design, the entropy assessments, the compliant
    configurations and the tests are the subject of the design document, the
    model checking that of the formal verification report.
  ],
)

#include "chapters/manual-introduction.typ"
#include "chapters/building.typ"
#include "chapters/build-options.typ"
#include "chapters/usage.typ"
#include "chapters/tools.typ"
#include "chapters/integrations.typ"
#include "chapters/development.typ"

#show: appendix
#include "chapters/acronyms-list.typ"
#include "chapters/references-license.typ"
