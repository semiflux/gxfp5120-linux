#!/usr/bin/env bash
# run.sh — build the AlgoChicago oracle harness and run it under Wine.
#
# Needs: wine, a Windows x86-64 C compiler, and AlgoChicago.dll (not in
# this repository; it is a vendor binary).
#
# Two build paths:
#   - default: $MINGW_GCC (default x86_64-w64-mingw32-gcc)
#   - clang: set MINGW_ROOT to a MinGW-w64 prefix; clang then cross-compiles
#     against its headers and import libraries with lld
#
# usage: ./run.sh ver
#        ./run.sh run <base.raw> <ngal> <frames...>
#
# The DLL is looked up in the current directory or through ALGO_DLL.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXE="${ALGO_ORACLE_EXE:-$HERE/algo_oracle.exe}"

build() {
    if [ -n "${MINGW_ROOT:-}" ]; then
        local gl=""
        for d in "$MINGW_ROOT"/lib/gcc/x86_64-w64-mingw32/*/; do
            if [ -f "$d/libgcc.a" ]; then gl="$d"; fi
        done
        [ -n "$gl" ] || { echo "no libgcc.a under $MINGW_ROOT" >&2; exit 1; }
        clang --target=x86_64-w64-windows-gnu \
            -isystem "$MINGW_ROOT/x86_64-w64-mingw32/include" \
            -L "$MINGW_ROOT/x86_64-w64-mingw32/lib" -L "$gl" \
            -fuse-ld=lld -O2 "$HERE/algo_oracle.c" -o "$EXE"
    else
        "${MINGW_GCC:-x86_64-w64-mingw32-gcc}" -O2 "$HERE/algo_oracle.c" -o "$EXE"
    fi
}

if [ ! -x "$EXE" ] || [ "$HERE/algo_oracle.c" -nt "$EXE" ]; then
    build
fi
exec env WINEDEBUG="${WINEDEBUG:--all}" \
    WINEDLLOVERRIDES="${WINEDLLOVERRIDES:-mscoree,mshtml=}" \
    wine "$EXE" "$@"
