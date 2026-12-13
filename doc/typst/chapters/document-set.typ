#import "../template.typ": *

// The documents of the ESDM, stated once and included by the introduction
// of each of them.

The documentation of the #ac("ESDM") consists of three documents. They are
built from one source tree and carry the same version:

/ Design Document: what the #ac("ESDM") is and why: the goals, the attacker
  model, the design with its decisions, the #ac("SP") 800-90B assessments
  of the entropy sources with their measurements, the compliant
  configurations, the hardening, the specification of the interfaces and
  the tests, with the relation of the necessary to the existing
  verification. It holds the glossary and the requirements of #acs("AIS")
  20/31.

/ Formal Verification: the model checking of the concurrent parts in
  detail: the models, the properties, the scope and the findings. It is a
  preview and work in progress, not fully reviewed and subject to change.

/ Manual: how to build, install, operate and integrate the #ac("ESDM"), the
  command line of its programs and how to develop with it.

#par(first-line-indent: 0pt)[A reference to a part of another document
gives the number in that document, followed by its name in parentheses: section
3.2~(Design), table 12~(Formal Verification), chapter 4~(Manual). A
reference without such a name refers to the present document. The numbers
are valid for the documents of the same version.]
