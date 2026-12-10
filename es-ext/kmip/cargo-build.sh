#!/bin/sh
# Build esdm-es-kmip with cargo for meson:
#   cargo-build.sh CARGO MANIFEST TARGET_DIR LIB_DIR INCLUDE_DIR OUTPUT
# LIB_DIR holds libesdm_es_ext of this build and INCLUDE_DIR esdm_es_ext.h,
# see build.rs.
set -e

cargo=$1
manifest=$2
target=$3
libdir=$4
incdir=$5
output=$6

ESDM_ES_EXT_LIB_DIR=$libdir ESDM_ES_EXT_INCLUDE_DIR=$incdir "$cargo" build --release --locked \
	--manifest-path "$manifest" --target-dir "$target"
cp "$target/release/esdm-es-kmip" "$output"
