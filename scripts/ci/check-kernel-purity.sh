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

if [ -n "$(find "$KERNEL_DIR" -type f -name 'build.rs' -print -quit)" ]; then
    fail "build.rs is not allowed in $KERNEL_DIR"
fi

# Remove Rust line comments, nested block comments and string literals while preserving line structure.
strip_rust_comments() {
    awk '
        BEGIN { block = 0; in_string = 0; escaped = 0 }
        {
            line = $0
            out = ""
            i = 1
            n = length(line)
            while (i <= n) {
                c = substr(line, i, 1)
                two = substr(line, i, 2)
                if (block > 0) {
                    if (two == "/*") { block++; i += 2; continue }
                    if (two == "*/") { block--; i += 2; continue }
                    i++
                    continue
                }
                if (in_string) {
                    out = out c
                    if (escaped) {
                        escaped = 0
                    } else if (c == "\\") {
                        escaped = 1
                    } else if (c == "\"") {
                        in_string = 0
                    }
                    i++
                    continue
                }
                if (two == "//") break
                if (two == "/*") { block = 1; i += 2; continue }
                if (c == "\"") { in_string = 1; out = out c; i++; continue }
                out = out c
                i++
            }
            print out
        }
    ' "$1"
}

strip_toml_comment() {
    awk '
        {
            line = $0
            out = ""
            quote = ""
            escaped = 0
            for (i = 1; i <= length(line); i++) {
                c = substr(line, i, 1)
                if (quote != "") {
                    out = out c
                    if (escaped) {
                        escaped = 0
                    } else if (c == "\\") {
                        escaped = 1
                    } else if (c == quote) {
                        quote = ""
                    }
                    continue
                }
                q = sprintf("%c", 39)
                if (c == "\"" || c == q) { quote = c; out = out c; continue }
                if (c == "#") break
                out = out c
            }
            print out
        }
    ' "$1"
}

lib_code="$(strip_rust_comments "$LIB_RS")"
printf '%s\n' "$lib_code" | grep -Eq '^[[:space:]]*#!\[no_std\][[:space:]]*$' \
    || fail "missing active #![no_std] in $LIB_RS"
printf '%s\n' "$lib_code" | grep -Eq '^[[:space:]]*#!\[forbid\(unsafe_code\)\][[:space:]]*$' \
    || fail "missing active #![forbid(unsafe_code)] in $LIB_RS"
printf '%s\n' "$lib_code" | grep -Eq '^[[:space:]]*extern crate alloc;[[:space:]]*$' \
    || fail "missing active extern crate alloc; in $LIB_RS"

# Reject dependency entries in any Cargo dependency table: plain, dotted/table, quoted, target/dev/build.
manifest_code="$(strip_toml_comment "$MANIFEST")"
if ! printf '%s\n' "$manifest_code" | awk '
    function is_build_key(trimmed, quote, single_quoted) {
        quote = sprintf("%c", 39)
        if (trimmed ~ /^("build"|build)[[:space:]]*(=|\.)/) return 1
        single_quoted = quote "build" quote
        if (substr(trimmed, 1, length(single_quoted)) == single_quoted) {
            if (substr(trimmed, length(single_quoted) + 1) ~ /^[[:space:]]*(=|\.)/) return 1
        }
        return 0
    }
    BEGIN { bad = 0 }
    {
        trimmed = $0
        sub(/^[[:space:]]+/, "", trimmed)
        sub(/[[:space:]]+$/, "", trimmed)
        if (is_build_key(trimmed)) {
            print "kernel purity: build key is not allowed in kernel Cargo.toml: " trimmed > "/dev/stderr"
            bad = 1
        }
    }
    END { exit bad ? 1 : 0 }
'; then
    fail "kernel Cargo.toml must not declare a build script key (build = ...)"
fi
if ! printf '%s\n' "$manifest_code" | awk '
    function dependency_table(header,   inner, normalized, parts, count, i, ch, quote) {
        inner = substr(header, 2, length(header) - 2)
        normalized = ""
        quote = sprintf("%c", 39)
        for (i = 1; i <= length(inner); i++) {
            ch = substr(inner, i, 1)
            if (ch == " " || ch == "\t" || ch == "\"" || ch == quote) continue
            normalized = normalized ch
        }
        count = split(normalized, parts, ".")
        for (i = 1; i <= count; i++) {
            if (parts[i] == "dependencies" || parts[i] == "dev-dependencies" ||
                parts[i] == "dev_dependencies" || parts[i] == "build-dependencies" ||
                parts[i] == "build_dependencies") {
                return 1
            }
        }
        return 0
    }
    BEGIN { bad = 0; in_dependencies = 0 }
    {
        line = $0
        sub(/^[[:space:]]+/, "", line)
        sub(/[[:space:]]+$/, "", line)
        if (line == "") next
        if (substr(line, 1, 1) == "[") {
            if (substr(line, 1, 2) != "[[" && substr(line, length(line), 1) == "]") {
                in_dependencies = dependency_table(line)
            } else {
                in_dependencies = 0
            }
            next
        }
        if (in_dependencies) {
            print "kernel purity: dependency table entry in Cargo.toml: " line > "/dev/stderr"
            bad = 1
            next
        }
        if (line ~ /^(dependencies|dev-dependencies|dev_dependencies|build-dependencies|build_dependencies)[[:space:]]*=/) {
            print "kernel purity: dependency declaration in Cargo.toml: " line > "/dev/stderr"
            bad = 1
        }
    }
    END { exit bad ? 1 : 0 }
'; then
    fail "kernel Cargo.toml must not declare dependencies"
fi

# Verify with Cargo's own resolver that the kernel has no dependencies (any table/target/kind).
command -v cargo >/dev/null 2>&1 || fail "cargo is not available to verify patrol-kernel dependencies"
if ! tree_output="$(cargo tree -p patrol-kernel --locked --target all --edges all 2>&1)"; then
    fail "cargo tree failed for patrol-kernel: $tree_output"
fi
if printf '%s\n' "$tree_output" | grep -Eq '├|└|│'; then
    fail "patrol-kernel declares dependencies: $tree_output"
fi
if [ "$(printf '%s\n' "$tree_output" | grep -Ec '^[^[:space:]]+ v')" -ne 1 ]; then
    fail "patrol-kernel dependency tree must contain exactly one package: $tree_output"
fi

source_files="$(find "$KERNEL_DIR/src" -type f -name '*.rs' -print | sort)"
[ -n "$source_files" ] || fail "no kernel source files found"

while IFS= read -r file; do
    code="$(strip_rust_comments "$file")"
    if printf '%s\n' "$code" | grep -En '(^|[^[:alnum:]_])unsafe([^[:alnum:]_]|$)' >/dev/null; then
        fail "unsafe token found in $file"
    fi
    if printf '%s\n' "$code" | grep -En '(^|[^[:alnum:]_])(use[[:space:]]+std|extern[[:space:]]+crate[[:space:]]+std|std::|::std::|println!|eprintln!|dbg!|print!|eprint!)' >/dev/null; then
        fail "std/I/O reference found in $file"
    fi
    if printf '%s\n' "$code" | grep -En '(^|[^[:alnum:]_])r#std([^[:alnum:]_]|$)' >/dev/null; then
        fail "raw std identifier r#std found in $file"
    fi
    if printf '%s\n' "$code" | grep -En '(^|[^[:alnum:]_])use[[:space:]]+(::)?(r#)?std([^[:alnum:]_]|$)' >/dev/null; then
        fail "std use import found in $file"
    fi
    if ! printf '%s\n' "$code" | awk '
        {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (line ~ /(^|[^[:alnum:]_])extern[[:space:]]+crate([^[:alnum:]_]|$)/ && line != "extern crate alloc;") {
                print "kernel purity: disallowed extern crate in source: " line > "/dev/stderr"
                bad = 1
            }
        }
        END { exit bad ? 1 : 0 }
    '; then
        fail "only extern crate alloc; is allowed in kernel sources: $file"
    fi
done <<< "$source_files"

echo "kernel purity: ok (no_std + alloc + forbid(unsafe_code), no dependencies, no std/I/O or unsafe)"
