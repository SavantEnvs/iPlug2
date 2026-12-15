#!/usr/bin/env bash
#
# mayhem/build.sh — build iPlug2's fuzz harnesses and the known-answer self-test.
#
# iPlug2 has no Linux library build (its CMake drives plug-in SDK targets), so the parsers that read
# untrusted data are compiled straight from source: WDL's EEL2 compiler, metadata/XML/JSON/project
# readers, the pin mapper, LICE image loaders with the vendored libpng/zlib/jpeglib/giflib, NanoSVG,
# and IPlug's OSC reader. All project code is built with $SANITIZER_FLAGS + coverage, so the fuzzed
# code itself is instrumented. Re-runnable and offline: it only reads the checkout.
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
W="$SRC/WDL"
H="$SRC/mayhem/harnesses"
OUT="$SRC/mayhem/out"          # gitignored (mayhem/.gitignore)
BIN="$OUT/bin"
mkdir -p "$BIN"

# Instrument project objects for coverage only when building with libFuzzer.
COV=""
case "$LIB_FUZZING_ENGINE" in *fuzzer*) COV="-fsanitize=fuzzer-no-link" ;; esac

# UBSan checks relaxed because they fire on valid inputs through benign idioms (each would stop the
# fuzzer on its first seed); ASan and every other UBSan check stay on and halting:
#  - alignment: WDL reads ints/uint64s straight out of byte buffers (metadata.h Vorbis comments,
#    audiobuffercontainer.cpp pin state, EEL2 bytecode) — fine on x86/arm64.
#  - shift-base: signed left shifts into the sign bit (jpeglib jdhuff.c bit buffer, NanoSVG colour
#    packing `a << 24`).
UB_RELAX="-fno-sanitize=alignment,shift-base"
# EEL2 only, all by design: its portable interpreter (glue_port.h) starts the FP stack pointer at
# fpstack-1 (array-bounds), the compiler's sizing pass offsets a NULL output buffer (pointer-overflow),
# builtins registered with NSEEL_addfunc_varparm are called through a punned pointer type (function),
# the code generator memcpy()s zero-length NULL stubs (nonnull-attribute), and bitwise/integer
# operators convert script-supplied doubles to int, which is the language semantics (float-cast-overflow).
EEL_RELAX="-fno-sanitize=array-bounds,pointer-overflow,function,nonnull-attribute,float-cast-overflow"
EEL_DEFS="-DWDL_FFT_REALSIZE=8 -DEEL_TARGET_PORTABLE -DNSEEL_LOOPFUNC_SUPPORT_MAXLEN=100000 -D_FILE_OFFSET_BITS=64"
WARN="-w"
CPPDEFS="-DNOMINMAX -D_LICE_NO_SYSBITMAPS_ -DOS_LINUX -DNO_IGRAPHICS"

EEL_SRCS="eel2/nseel-caltab.c eel2/nseel-compiler.c eel2/nseel-eval.c eel2/nseel-lextab.c eel2/nseel-ram.c eel2/nseel-yylex.c eel2/nseel-cfunc.c fft.c"
PNG_SRCS="png.c pngerror.c pngget.c pngmem.c pngpread.c pngread.c pngrio.c pngrtran.c pngrutil.c pngset.c pngtrans.c pngwio.c pngwrite.c pngwtran.c pngwutil.c"
ZLIB_SRCS="adler32.c compress.c crc32.c deflate.c infback.c inffast.c inflate.c inftrees.c trees.c uncompr.c zutil.c"
JPG_SRCS="jcomapi.c jdapimin.c jdapistd.c jdatasrc.c jdcoefct.c jdcolor.c jddctmgr.c jdhuff.c jdinput.c jdmainct.c jdmarker.c jdmaster.c jdmerge.c jdphuff.c jdpostct.c jdsample.c jdtrans.c jerror.c jidctflt.c jidctfst.c jidctint.c jidctred.c jmemmgr.c jmemnobs.c jquant1.c jquant2.c jutils.c"
GIF_SRCS="dgif_lib.c gifalloc.c"
PLUSH_SRCS="pl_read_3ds.cpp pl_read_cob.cpp pl_read_jaw.cpp pl_obj.cpp pl_math.cpp pl_make.cpp"
IPLUG_SRCS="IPlugAPIBase.cpp IPlugParameter.cpp IPlugPaths.cpp IPlugPluginBase.cpp IPlugProcessor.cpp IPlugTimer.cpp"
IPLUG_FLAGS="-std=c++17 $CPPDEFS -include $SRC/IPlug/IPlugLinuxHeaders.h -I$SRC/IPlug -I$W -I$SRC/IPlug/Extras -I$SRC/IPlug/Extras/OSC -I$SRC/Tests/Automated/IPlug/Harness"
LICE_SRCS="lice.cpp lice_png.cpp lice_jpg.cpp lice_gif.cpp lice_pcx.cpp lice_lvg.cpp lice_line.cpp lice_arc.cpp"

# build_objs <outdir> <cflags> <cxxflags>: compile every project source into <outdir>.
build_objs() {
  local o="$1" cf="$2" cxf="$3"
  rm -rf "$o" && mkdir -p "$o"
  {
    for s in $EEL_SRCS; do echo "$CC $cf $EEL_RELAX $EEL_DEFS -c $W/$s -o $o/eel_$(basename "$s" .c).o"; done
    for s in $PNG_SRCS; do echo "$CC $cf -I$W/zlib -I$W/libpng -c $W/libpng/$s -o $o/png_${s%.c}.o"; done
    for s in $ZLIB_SRCS; do echo "$CC $cf -I$W/zlib -c $W/zlib/$s -o $o/z_${s%.c}.o"; done
    for s in $JPG_SRCS; do echo "$CC $cf -I$W/jpeglib -c $W/jpeglib/$s -o $o/jpg_${s%.c}.o"; done
    for s in $GIF_SRCS; do echo "$CC $cf -DHAVE_CONFIG_H -I$W/giflib -c $W/giflib/$s -o $o/gif_${s%.c}.o"; done
    for s in $LICE_SRCS; do echo "$CXX $cxf $CPPDEFS -I$W -c $W/lice/$s -o $o/lice_${s%.cpp}.o"; done
    echo "$CXX $cxf -I$W -c $W/audiobuffercontainer.cpp -o $o/abc.o"
    echo "$CXX $cxf -I$W -c $W/projectcontext.cpp -o $o/projectcontext.o"
    for s in $PLUSH_SRCS; do echo "$CXX $cxf $CPPDEFS -I$W -c $W/plush2/$s -o $o/plush_${s%.cpp}.o"; done
    echo "$CXX $cxf $IPLUG_FLAGS -c $SRC/IPlug/Extras/OSC/IPlugOSC_msg.cpp -o $o/osc_msg.o"
    for s in $IPLUG_SRCS; do echo "$CXX $cxf $IPLUG_FLAGS -c $SRC/IPlug/$s -o $o/iplug_${s%.cpp}.o"; done
  } | xargs -P "$MAYHEM_JOBS" -I{} sh -c '{}'
}

# 1) Project objects, sanitized + coverage-instrumented, DWARF 3.
FZ_C="$SANITIZER_FLAGS $UB_RELAX $DEBUG_FLAGS $COV -O1 $WARN"
FZ_CXX="$FZ_C -fpermissive"
O="$OUT/obj-fuzz"
build_objs "$O" "$FZ_C" "$FZ_CXX"

EEL_O="$(ls "$O"/eel_*.o)"
IMG_O="$(ls "$O"/png_*.o "$O"/z_*.o "$O"/jpg_*.o "$O"/gif_*.o "$O"/lice_*.o)"

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$H/lsan_off.cc" -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

# link_target <name> <harness-object> <project objects...>
link_target() {
  local name="$1" hobj="$2"; shift 2
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$hobj" "$@" "$OUT/lsan_off.o" -lm -lpthread -o "$BIN/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/standalone_main.o" "$hobj" "$@" "$OUT/lsan_off.o" -lm -lpthread -o "$BIN/$name-standalone"
}

HC="$SANITIZER_FLAGS $UB_RELAX $DEBUG_FLAGS $COV -O1 $WARN -I$H"
HX="$HC -fpermissive"
HO="$OUT/obj-harness"; mkdir -p "$HO"
$CC  $HC $EEL_RELAX -I$W/eel2 $EEL_DEFS -c "$H/fuzz_eel2.c" -o "$HO/fuzz_eel2.o"
$CXX $HX $EEL_RELAX -I$W/eel2 $EEL_DEFS -c "$H/fuzz_eel_pp.cpp" -o "$HO/fuzz_eel_pp.o"
$CXX $HX -I$W -c "$H/fuzz_metadata.cpp" -o "$HO/fuzz_metadata.o"
$CXX $HX -I$W -c "$H/fuzz_pinmapper.cpp" -o "$HO/fuzz_pinmapper.o"
$CXX $HX -I$W -c "$H/fuzz_xml.cpp" -o "$HO/fuzz_xml.o"
$CXX $HX -I$W -c "$H/fuzz_json.cpp" -o "$HO/fuzz_json.o"
$CXX $HX -I$W -c "$H/fuzz_projectcontext.cpp" -o "$HO/fuzz_projectcontext.o"
for f in png jpg gif pcx lvg; do
  $CXX $HX $CPPDEFS -I$W -c "$H/fuzz_lice_$f.cpp" -o "$HO/fuzz_lice_$f.o"
done
$CC  $HC -I$SRC/Dependencies/IGraphics/NanoSVG/src -c "$H/fuzz_nanosvg.c" -o "$HO/fuzz_nanosvg.o"
$CXX $HX $IPLUG_FLAGS -c "$H/fuzz_osc.cpp" -o "$HO/fuzz_osc.o"
$CXX $HX $IPLUG_FLAGS -c "$H/fuzz_iplug_state.cpp" -o "$HO/fuzz_iplug_state.o"
$CXX $HX -I$W -c "$H/fuzz_turtle.cpp" -o "$HO/fuzz_turtle.o"
$CXX $HX -I$W -c "$H/fuzz_scala.cpp" -o "$HO/fuzz_scala.o"
$CXX $HX $CPPDEFS -I$W -c "$H/fuzz_plush.cpp" -o "$HO/fuzz_plush.o"

link_target fuzz_eel2          "$HO/fuzz_eel2.o" $EEL_O
link_target fuzz_eel_pp        "$HO/fuzz_eel_pp.o" $EEL_O
link_target fuzz_metadata      "$HO/fuzz_metadata.o"
link_target fuzz_pinmapper     "$HO/fuzz_pinmapper.o" "$O/abc.o"
link_target fuzz_xml           "$HO/fuzz_xml.o"
link_target fuzz_json          "$HO/fuzz_json.o"
link_target fuzz_projectcontext "$HO/fuzz_projectcontext.o" "$O/projectcontext.o"
for f in png jpg gif pcx; do link_target "fuzz_lice_$f" "$HO/fuzz_lice_$f.o" $IMG_O; done
link_target fuzz_lice_lvg      "$HO/fuzz_lice_lvg.o" $IMG_O "$O/projectcontext.o"
link_target fuzz_nanosvg       "$HO/fuzz_nanosvg.o"
link_target fuzz_osc           "$HO/fuzz_osc.o" "$O/osc_msg.o"
link_target fuzz_iplug_state   "$HO/fuzz_iplug_state.o" $(ls "$O"/iplug_*.o) -ldl
link_target fuzz_turtle        "$HO/fuzz_turtle.o"
link_target fuzz_scala         "$HO/fuzz_scala.o"
link_target fuzz_plush         "$HO/fuzz_plush.o" $(ls "$O"/plush_*.o) $IMG_O

# 2) Known-answer self-test, built from the same sources with normal flags (no sanitizers).
T="$OUT/obj-test"
build_objs "$T" "-O1 $WARN $COVERAGE_FLAGS" "-O1 $WARN -fpermissive $COVERAGE_FLAGS"
$CXX -O1 -g $WARN -fpermissive -std=c++17 $COVERAGE_FLAGS $CPPDEFS $EEL_DEFS \
  -include $SRC/IPlug/IPlugLinuxHeaders.h -I$W -I$W/eel2 -I$SRC/IPlug -I$SRC/IPlug/Extras/OSC -I$H \
  -I$SRC/Dependencies/IGraphics/NanoSVG/src \
  "$SRC/mayhem/tests/selftest.cpp" $(ls "$T"/*.o) -lm -lpthread -o "$BIN/wdl_selftest"

echo "build.sh: built $(ls "$BIN" | wc -l) binaries in $BIN"
