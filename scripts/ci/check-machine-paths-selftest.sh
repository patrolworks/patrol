#!/usr/bin/env bash
# Self-test for the narrow wire-token exception of check-machine-paths.sh (R6.3.2): exact patrol.v1
# wire tokens pass; any other use of the forbidden names still fails. Names are assembled at runtime.
set -euo pipefail

script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/check-machine-paths.sh"
name="$(printf '%s%s' 'trace' 'patrol')"
other="$(printf '%s%s' 'omni' 'patrol')"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0

expect() {
    local outcome="$1" label="$2" content="$3"
    rm -rf "$work/tree"
    mkdir "$work/tree"
    printf '%s\n' "$content" > "$work/tree/sample.txt"
    if bash "$script" "$work/tree" >/dev/null 2>&1; then got=pass; else got=fail; fi
    if [ "$got" != "$outcome" ]; then
        echo "selftest: $label expected $outcome, got $got" >&2
        failures=$((failures + 1))
    fi
}

expect pass "all wire tokens" "\"$name.profile\" \"$name.visibility\" \"$name.card_ref\" \"$name.stage\" \"$name.run_id\" \"$name.project\" \"$name.repository\" \"$name.issue\" \"$name.pr\" \"$name.step\" \"$name.token.type\" \"$name.capabilities/1\""
expect pass "token in backticks" "attributes \`$name.stage\` and \`$name.run_id\`."
expect fail "bare name" "the $name receiver"
expect fail "allowed token plus bare name" "\"$name.stage\" from $name"
expect fail "unlisted suffix" "\"$name.secret\""
expect fail "suffix extension" "\"$name.profiles\""
expect fail "prefix of token" "\"$name.prx\""
expect fail "nested suffix" "\"$name.stage.extra\""
expect fail "upper case token" "\"$(printf '%s' "$name" | tr '[:lower:]' '[:upper:]').stage\""
expect fail "capabilities other version" "\"$name.capabilities/2\""
expect fail "other forbidden name" "\"$other.stage\""
expect fail "glued prefix" "\"x$name.stage\""
expect fail "machine path" "$(printf '/%s/%s/x' 'Users' 'someone')"

if [ "$failures" -ne 0 ]; then
    echo "machine paths selftest: $failures failures" >&2
    exit 1
fi
echo "machine paths selftest: ok"
