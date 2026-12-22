#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# != 1 ]]; then
    printf 'Usage: bash prepare.sh APPROVED_RC1_ZIP\n' >&2
    exit 2
fi

archive=$(realpath -- "$1")
expected=b43cf33936065b035ec72bc18e8d84739203514bec9f6865fec17c26ce14e9e3
actual=$(sha256sum < "$archive")
if [[ ${actual%% *} != "$expected" ]]; then
    printf 'The RC1 archive does not match the approved WEB-001 pin.\n' >&2
    exit 2
fi

prepared=$(mktemp -d /tmp/sql-sentinel-web.XXXXXXXX)
trap 'rm -rf -- "$prepared"' EXIT
export TMPDIR=/tmp LC_ALL=C DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_OPTIONAL_LOCKS=0 GIT_ALLOW_PROTOCOL=file
unzip -q "$archive" -d "$prepared/rc1"
(
    cd "$prepared/rc1"
    sha256sum --check --quiet SHA256SUMS
    sha256sum --check --quiet docs/release/inputs.sha256
    (cd runtime && sha256sum --check --quiet ../docs/release/artifacts.sha256)
    python3 -B scripts/verify-workflow.py toolchain --servicing T05.1 >&2
)
mkdir "$prepared/inputs"
python3 -B "$prepared/rc1/reference/orderflow-consolidated/materialize.py" "$prepared/inputs/pair" >&2
git -c init.defaultBranch=workspace init --quiet --template= --object-format=sha1 "$prepared/inputs/r01"
git -C "$prepared/inputs/r01" fetch --quiet --no-tags \
    "$prepared/rc1/reference/orderflow-r01/orderflow-r01.bundle" refs/heads/main:refs/heads/main
chmod -R a-w "$prepared/rc1" "$prepared/inputs"
trap - EXIT
printf '%s\n' "$prepared"
