#!/usr/bin/env bash
# Enforce the kernel purity contract: no_std + alloc + forbid(unsafe_code), no dependencies, no std/I/O or unsafe.
set -euo pipefail

ROOT="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
cd "$ROOT"

KERNEL_DIR="crates/patrol-kernel"
LIB_RS="$KERNEL_DIR/src/lib.rs"
MANIFEST="$KERNEL_DIR/Cargo.toml"

fail() {
    echo "kernel purity: $*" >&2
    exit 1
}

[ -f "$LIB_RS" ] || fail "missing $LIB_RS"
[ -f "$MANIFEST" ] || fail "missing $MANIFEST"

grep -Fq '#![no_std]' "$LIB_RS" || fail "missing #![no_std] in $LIB_RS"
grep -Fq '#![forbid(unsafe_code)]' "$LIB_RS" || fail "missing #![forbid(unsafe_code)] in $LIB_RS"
grep -Fq 'extern crate alloc;' "$LIB_RS" || fail "missing extern crate alloc; in $LIB_RS"

if ! awk '
    BEGIN { bad = 0 }
    /^[[:space:]]*\[/ {
        section = $0
        gsub(/[[:space:]]/, "", section)
        next
    }
    section ~ /dependencies\]$/ {
        line = $0
        sub(/^[[:space:]]+/, "", line)
        if (line != "" && substr(line, 1, 1) != "#") {
            print "kernel purity: dependency declared in Cargo.toml: " $0 > "/dev/stderr"
            bad = 1
        }
    }
    END { exit bad ? 1 : 0 }
' "$MANIFEST"; then
    fail "kernel Cargo.toml must not declare dependencies"
fi

source_files="$(find "$KERNEL_DIR/src" -type f -name '*.rs' -print | sort)"
[ -n "$source_files" ] || fail "no kernel source files found"

while IFS= read -r file; do
    code="$(sed 's://.*$::' "$file")"
    if printf '%s\n' "$code" | grep -En '(^|[^[:alnum:]_])unsafe([^[:alnum:]_]|$)' >/dev/null; then
        fail "unsafe token found in $file"
    fi
    if printf '%s\n' "$code" | grep -En '(^|[^[:alnum:]_])(use[[:space:]]+std|extern[[:space:]]+crate[[:space:]]+std|std::|::std::)' >/dev/null; then
        fail "std/I/O reference found in $file"
    fi
done <<< "$source_files"

echo "kernel purity: ok (no_std + alloc + forbid(unsafe_code), no dependencies, no std/I/O or unsafe)"
