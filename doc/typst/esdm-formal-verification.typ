#import "template.typ": *
#import "docset.typ": *

#show: esdm-doc.with(
  id: "formal-verification",
  kind: [Formal Verification],
  title: esdm-title,
  authors: esdm-authors,
  date: esdm-date,
  abstract: [
    This report documents the model checking of the concurrent parts of the
    #ac("ESDM"): the models, the properties checked, the scope and the
    limits of the method, and the findings. The design the models describe
    and the tests are the subject of the design document.
  ],
)

#include "chapters/formal-verification-introduction.typ"
#include "chapters/formal-verification.typ"

#show: appendix
#include "chapters/acronyms-list.typ"
#include "chapters/references-license.typ"
