// Input of doc/typst/Makefile shared by all documents: the version of
// meson.build. The documents belong to it and show no date; the one in the
// PDF metadata is pinned by the Makefile and nix (SOURCE_DATE_EPOCH).
#let esdm-version = sys.inputs.at("version", default: "(unversioned)")
