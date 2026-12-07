#!/bin/sh
# Confirm the release binaries (dhxpro and dhxtool) are static 32-bit ARM ELFs
# with no interpreter and no shared-library dependencies.
#
# Usage: scripts/check-static-arm.sh [binary...]
# Without arguments both binaries of the ARM release build are checked.
set -eu
cd "$(dirname "$0")/.."
release_dir="target/armv7-unknown-linux-musleabihf/release"

if [ "$#" -eq 0 ]; then
    set -- "${release_dir}/dhxpro" "${release_dir}/dhxtool"
fi

check_binary() {
    bin="$1"

    if [ ! -f "${bin}" ]; then
        echo "missing ${bin}; run scripts/arm-release.sh first" >&2
        exit 1
    fi

    file "${bin}"
    machine="$(readelf -h "${bin}" | awk '/Machine:/ { print $2 }')"
    class="$(readelf -h "${bin}" | awk '/Class:/ { print $2 }')"
    if [ "${class}" != "ELF32" ] || [ "${machine}" != "ARM" ]; then
        echo "expected ELF32 ARM, found class=${class} machine=${machine}" >&2
        exit 1
    fi

    if readelf -l "${bin}" | grep -q ' INTERP'; then
        echo "dynamic interpreter is present in ${bin}" >&2
        readelf -l "${bin}"
        exit 1
    fi

    if readelf -d "${bin}" 2>/dev/null | grep -q '(NEEDED)'; then
        echo "shared library dependencies are present in ${bin}" >&2
        readelf -d "${bin}"
        exit 1
    fi

    echo "static ELF32 ARM binary: ${bin}"
}

for bin in "$@"; do
    check_binary "${bin}"
done
