#!/bin/bash
# `bun run check:ci-like`: the suite in the environment a hosted runner gives it — Ubuntu 24.04, two CPUs, an empty
# home, a PostgreSQL 17 of its own, and the default test port already taken by another listener. It is the condition a
# hosted run meets and a developer's machine does not, and it is not part of the release gate: it is for proving a change
# before a push.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
if command -v container >/dev/null 2>&1; then
  ENGINE=(container run --rm --cpus 2)
elif command -v docker >/dev/null 2>&1; then
  ENGINE=(docker run --rm --cpus 2)
else
  echo "ERROR: no container engine (container or docker) to run an Ubuntu 24.04" >&2
  exit 78
fi
INNER=$(mktemp "${TMPDIR:-/tmp}/ci-like.XXXXXX")
# The tree the job would check out: the commit, not a working copy — a worktree's `.git` is a file pointing outside it,
# and a test that reads `git ls-files` must find a repository, as it does on a runner.
SNAP=$(mktemp -d "${TMPDIR:-/tmp}/ci-like-tree.XXXXXX")
trap 'rm -rf "$INNER" "$SNAP"' EXIT
git -C "$ROOT" archive HEAD | tar -x -C "$SNAP"
cat >"$INNER" <<'SCRIPT'
set -u
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl git ca-certificates unzip gnupg lsb-release software-properties-common >/dev/null 2>&1
add-apt-repository -y ppa:git-core/ppa >/dev/null 2>&1 || true
apt-get update -qq && apt-get install -y -qq git >/dev/null 2>&1
curl -fsSL https://bun.sh/install -o /tmp/bun.sh
BUN_INSTALL=/opt/bun bash /tmp/bun.sh bun-v1.4.0 >/dev/null 2>&1
apt-get install -y -qq postgresql-common >/dev/null 2>&1
yes | /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh >/dev/null 2>&1 || true
apt-get install -y -qq postgresql-17 >/dev/null 2>&1
pg_ctlcluster 17 main start
su postgres -c "psql -q -c \"alter user postgres password 'ci-like'\""
echo "git $(git --version | cut -d' ' -f3), bun $(/opt/bun/bin/bun --version), $(su postgres -c 'psql -tAc "show server_version"')"
# The hostile part: the default test port is taken by something that is not the disposable database.
/opt/bun/bin/bun -e 'Bun.listen({ hostname: "127.0.0.1", port: 55432, socket: { data() {} } }); setInterval(() => {}, 1000)' &
sleep 1
export PATH=/opt/bun/bin:$PATH
export HOME=/ci-like-home
mkdir -p "$HOME"
cd /w
bun install --frozen-lockfile >/dev/null 2>&1
PATROL_TEST_POSTGRES_URL="postgres://postgres:ci-like@127.0.0.1:5432/postgres" bun run check
SCRIPT
exec "${ENGINE[@]}" --volume "$SNAP:/w" --volume "$INNER:/ci-like.sh" ubuntu:24.04 bash /ci-like.sh
