#!/usr/bin/env bash
#
# mayhem/build.sh — build zimg's fuzz harnesses and its unit-test suite.
#
# zimg uses autotools. Both builds run out of tree from the one autogen'd source tree:
#   mayhem/build/fuzz  sanitized + SanCov-instrumented libzimg_internal, libtestcommon and testapp
#                      objects; the four harnesses link against them -> mayhem/out/<harness>{,-standalone}
#   mayhem/build/test  upstream's googletest unit suite (--enable-unit-test), NORMAL flags -> test.sh runs it
# The graphengine and googletest submodules are part of the checkout (CI checks out submodules), so
# nothing is fetched: the build is offline and re-runnable.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
[ -f graphengine/include/graphengine/filter.h ] || { echo "graphengine submodule missing (git submodule update --init)" >&2; exit 1; }

# Generate configure in-tree (all of its outputs are in upstream's .gitignore).
[ -x configure ] || ./autogen.sh

FUZZ_DIR="$SRC/mayhem/build/fuzz"
TEST_DIR="$SRC/mayhem/build/test"
OUT="$SRC/mayhem/out"
mkdir -p "$FUZZ_DIR" "$TEST_DIR" "$OUT"

# 1) Sanitized library. configure runs with plain flags (its link probes need no fuzzer runtime); the
#    instrumentation goes on the make line. -fsanitize=fuzzer-no-link gives the library SanCov edges.
#    DEBUGCFLAGS= clears the -DNDEBUG configure adds without --enable-debug (Makefile.am puts it in
#    AM_CXXFLAGS), so the fuzzed code keeps its assert()s and zassert_d checks instead of assume hints.
FUZZ_FLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
cd "$FUZZ_DIR"
[ -f Makefile ] || "$SRC/configure" --enable-testapp --disable-shared --disable-dependency-tracking
TESTAPP_OBJS=""
for f in colorspaceapp cpuinfoapp depthapp frame graphapp resizeapp table unresizeapp utils; do
  TESTAPP_OBJS="$TESTAPP_OBJS src/testapp/testapp-$f.o"
done
make -j"$MAYHEM_JOBS" DEBUGCFLAGS= CFLAGS="$FUZZ_FLAGS" CXXFLAGS="$FUZZ_FLAGS" libzimg_internal.la libtestcommon.la $TESTAPP_OBJS

# 2) Harnesses: libFuzzer binary + standalone reproducer each.
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$FUZZ_DIR/standalone_main.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$FUZZ_DIR/lsan_off.o"
INC="-I$SRC/src/zimg -I$SRC/src/zimg/api -I$SRC/src/testcommon -I$SRC/src/testapp -I$SRC/graphengine/include -DGRAPHENGINE_IMPL_NAMESPACE=zimg"
LIBS="$FUZZ_DIR/.libs/libtestcommon.a $FUZZ_DIR/.libs/libzimg_internal.a -pthread"
build_harness() {  # <out name> <harness source> [extra objects]
  local name="$1" src="$2"; shift 2
  $CXX -std=c++17 $FUZZ_FLAGS $INC -c "$src" -o "$FUZZ_DIR/$name.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$FUZZ_DIR/$name.o" "$@" "$FUZZ_DIR/lsan_off.o" $LIBS -o "$OUT/$name"
  $CXX $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS "$FUZZ_DIR/standalone_main.o" "$FUZZ_DIR/$name.o" "$@" \
       "$FUZZ_DIR/lsan_off.o" $LIBS -o "$OUT/$name-standalone"
}
# testapp's main.cpp also defines the option decoders the apps use (arg_decode_cpu/arg_decode_pixfmt);
# compile it with its main() renamed so it links next to libFuzzer's main.
$CXX -std=c++17 $FUZZ_FLAGS $INC -Dmain=zimg_testapp_main -c "$SRC/src/testapp/main.cpp" -o "$FUZZ_DIR/testapp_main.o"
APP_OBJS="$FUZZ_DIR/testapp_main.o"
for o in $TESTAPP_OBJS; do APP_OBJS="$APP_OBJS $FUZZ_DIR/$o"; done
build_harness fuzz_zimg_api       "$SRC/mayhem/fuzz_zimg_api.cpp"
build_harness fuzz_parse_document "$SRC/mayhem/fuzz_parse_document.cpp"
build_harness fuzz_testapp_graph  "$SRC/mayhem/fuzz_testapp_graph.cpp" $APP_OBJS
build_harness fuzz_testapp_bmp    "$SRC/mayhem/fuzz_testapp_bmp.cpp" $APP_OBJS

# 3) Upstream's unit-test suite with the project's NORMAL flags (googletest is the bundled submodule).
cd "$TEST_DIR"
[ -f Makefile ] || env -u CFLAGS -u CXXFLAGS -u LDFLAGS "$SRC/configure" --enable-unit-test --disable-shared \
  --disable-dependency-tracking CFLAGS="$COVERAGE_FLAGS" CXXFLAGS="$COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS"
make -j"$MAYHEM_JOBS" test/unit_test
