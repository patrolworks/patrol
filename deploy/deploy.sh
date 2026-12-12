#!/bin/bash
# `deploy.sh <command>`: loads the installation's secrets when there are any and runs main.ts with a minimal environment.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd -P)
SECRETS=${PATROL_SECRETS:-$HOME/.config/patrol/secrets.env}
perm_owner() {
  stat -c '%a %u' "$1" 2>/dev/null || stat -f '%Lp %u' "$1"
}
vars=()
# The private file of the installation: runtime secrets, and the GitHub App when this installation has one. A public
# installation was given no App and no file at all, and the reads it makes — the clone, the fetch, the gate — need
# neither; what does need the App says so itself when it is reached.
load_secrets() {
  [ -f "$SECRETS" ] || { echo "ERROR: $SECRETS does not exist" >&2; exit 78; }
  [ "$(perm_owner "$SECRETS")" = "600 $(id -u)" ] || { echo "ERROR: $SECRETS must be owned by you and have mode 0600" >&2; exit 78; }
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    [[ $line =~ ^PATROL_[A-Z_]+=[^[:space:]]+$ ]] || { echo "ERROR: invalid line in $SECRETS" >&2; exit 78; }
    case "$line" in PATROL_SERVICE_MANAGER=*) [ "$line" = "PATROL_SERVICE_MANAGER=foreground" ] || continue ;; esac
    vars+=("$line")
  done < "$SECRETS"
}
case "${1:-}" in
  install|deploy|run-pending|setup)
    # A file that is there is loaded by one rule, whoever asks for it; a file that is not there is a public installation.
    if [ -f "$SECRETS" ]; then load_secrets; fi
    ;;
esac
# The check job of a release run records, in the CI home, the tree it proved. The file is the one carrier that survives
# the step's minimal environment and this wrapper's own filter; an absent, foreign or malformed file proves nothing.
PROVEN=$HOME/.config/patrol/check-proven.env
load_proven() {
  # The file is transport, never authorization: a valid marker alone does not make this a GitHub Actions release lane.
  [ "${GITHUB_ACTIONS:-}" = "true" ] || return 0
  [ -f "$PROVEN" ] || return 0
  [ "$(perm_owner "$PROVEN")" = "600 $(id -u)" ] || return 0
  local github="" release="" tree=""
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      GITHUB_ACTIONS=true) github=$line ;;
      PATROL_LINUX_RELEASE=1) release=$line ;;
      PATROL_CHECK_PROVEN_TREE=*) tree=${line#*=} ;;
      ''|'#'*) continue ;;
      *) return 0 ;;
    esac
  done < "$PROVEN"
  [ -n "$github" ] && [ -n "$release" ] || return 0
  [[ $tree =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] || return 0
  vars+=("$github" "$release" "PATROL_CHECK_PROVEN_TREE=$tree")
}
case "${1:-}" in
  install|deploy|run-pending|setup) load_proven ;;
esac
[ "${PATROL_SERVICE_MANAGER:-}" = "foreground" ] && vars+=("PATROL_SERVICE_MANAGER=foreground")
# What the deploy service says was asked.
for name in PATROL_REPO PATROL_SHA PATROL_CARD PATROL_CONFIRM PATROL_INSTALL_HEAD; do
  [ -n "${!name:-}" ] && vars+=("$name=${!name}")
done
# A release lane's proof of the suite travels with the environment as well, when the harness passed it through.
for name in GITHUB_ACTIONS PATROL_LINUX_RELEASE PATROL_CHECK_PROVEN_TREE; do
  [ -n "${!name:-}" ] && vars+=("$name=${!name}")
done
# A development lane installs the revision it is testing from a checkout instead of github.com: PATROL_INSTALL_REMOTE_<ID>.
for name in ${!PATROL_INSTALL_REMOTE_@}; do
  [ -n "${!name:-}" ] && vars+=("$name=${!name}")
done
BUN=${PATROL_BUN:-$(PATH="$HOME/.bun/bin:/opt/homebrew/bin:/usr/local/bin:$PATH" command -v bun)} || true
[ -x "${BUN:-}" ] || { echo "ERROR: bun not found" >&2; exit 78; }
exec env -i HOME="$HOME" USER="$(id -un)" PATH="$(dirname "$BUN"):/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin" LC_ALL=en_US.UTF-8 \
  ${vars[@]+"${vars[@]}"} "$BUN" "$ROOT/main.ts" "$@"
