#!/usr/bin/env bash
# Scan the working tree for machine-specific paths and forbidden extension/module names in this public repo.
# Patterns are assembled at runtime so this script does not match itself.
set -euo pipefail

ROOT="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
cd "$ROOT"

home_user="/$(printf '%s' 'Users')/"
home_unix="/$(printf '%s' 'home')/"
private_tmp="/$(printf '%s' 'private')/$(printf '%s' 'tmp')/"
var_folders="/$(printf '%s' 'var')/$(printf '%s' 'folders')/"
shared_tmp="/$(printf '%s' 'tmp')/"
root_home="/$(printf '%s' 'root')/"

forbidden_a="$(printf '%s%s' 'omni' 'patrol')"
forbidden_b="$(printf '%s%s' 'context' 'patrol')"
forbidden_c="$(printf '%s%s' 'trace' 'patrol')"

path_pattern="$home_user|$home_unix|$root_home|$private_tmp|$var_folders|$shared_tmp"
name_pattern="$forbidden_a|$forbidden_b|$forbidden_c"

findings=0
scanned=0

report() {
    local label="$1"
    local file="$2"
    local line="$3"
    printf '%s: %s:%s\n' "$label" "$file" "$line" >&2
    findings=$((findings + 1))
}

while IFS= read -r -d '' file; do
    display="${file#./}"
    candidate="./$display"
    if printf '%s\n' "$candidate" | grep -Eqi -- "$path_pattern"; then
        report "machine path in file name" "$display" "1"
    fi
    if printf '%s\n' "$candidate" | grep -Eqi -- "$name_pattern"; then
        report "forbidden name in file path" "$display" "1"
    fi
    if ! grep -Iq . "$file" 2>/dev/null; then
        continue
    fi
    scanned=$((scanned + 1))
    if matches="$(grep -Eni -- "$path_pattern" "$file" 2>/dev/null || true)"; then
        if [ -n "$matches" ]; then
            while IFS= read -r line; do report "machine path" "$display" "$line"; done <<< "$matches"
        fi
    fi
    if matches="$(grep -Eni -- "$name_pattern" "$file" 2>/dev/null || true)"; then
        if [ -n "$matches" ]; then
            while IFS= read -r line; do report "forbidden name" "$display" "$line"; done <<< "$matches"
        fi
    fi
done < <(find . \( -path './.git' -o -path './target' \) -prune -o -type f -print0)

if [ "$scanned" -eq 0 ]; then
    echo "machine paths: no text file scanned" >&2
    exit 1
fi

echo "machine paths: $scanned files scanned, $findings findings"
if [ "$findings" -ne 0 ]; then
    exit 1
fi
