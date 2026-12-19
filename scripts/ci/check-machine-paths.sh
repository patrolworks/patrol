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

# Narrow exception (R6.3.2, docs/STANDARDS.md): only the exact, case-sensitive wire tokens of the
# receiver `patrol.v1` profile contract are removed before the name scan. Any other use of the
# forbidden names (another suffix, other case, the bare name, the same line with a bare name) is
# still a finding. Path patterns are not relaxed.
wire_suffixes='profile|visibility|card_ref|stage|run_id|project|repository|issue|pr|step|token[.]type'
export CHECK_WIRE_PREFIX="$forbidden_c" CHECK_WIRE_SUFFIXES="$wire_suffixes" CHECK_NAME_PATTERN="$name_pattern"
command -v perl >/dev/null 2>&1 || { echo "machine paths: perl is required" >&2; exit 1; }
name_matches() {
    perl -ne '
        BEGIN { $p = $ENV{CHECK_WIRE_PREFIX}; $s = $ENV{CHECK_WIRE_SUFFIXES}; $n = $ENV{CHECK_NAME_PATTERN}; }
        s/(?<![A-Za-z0-9_])\Q$p\E[.](?:$s)(?![A-Za-z0-9_.\/-])//g;
        s/(?<![A-Za-z0-9_])\Q$p\E[.]capabilities\/1(?![0-9A-Za-z_.])//g;
        print "$.:$_" if /$n/i;
    ' "$1"
}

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
    if matches="$(name_matches "$file")"; then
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
