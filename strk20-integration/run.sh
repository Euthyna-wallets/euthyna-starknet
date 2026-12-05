#!/usr/bin/env bash
# Runs Euthyna's STRK20 integration tests inside StarkWare's privacy pool test crate.
#
# Upstream pins its toolchain (.tool-versions): Scarb 2.18.0 + Starknet Foundry 0.63.0.
# Override with SCARB_BIN_DIR / SNFORGE_BIN_DIR if they are not first in PATH.
set -euo pipefail
UPSTREAM_REPO="https://github.com/starkware-libs/starknet-privacy"
UPSTREAM_COMMIT="11664fbc19c92457b8b08219a2c0276fa8c187d6" # tag PRIVACY-0.14.4-RC.2
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$HERE/.work/starknet-privacy"

if [ ! -d "$WORK/.git" ]; then
  mkdir -p "$HERE/.work"
  git init -q "$WORK"
  git -C "$WORK" remote add origin "$UPSTREAM_REPO"
fi
git -C "$WORK" fetch -q --depth 1 origin "$UPSTREAM_COMMIT"
git -C "$WORK" checkout -q --force FETCH_HEAD
git -C "$WORK" clean -qfd packages/privacy/src/tests

PKG="$WORK/packages/privacy"
cp "$HERE/test_euthyna_strk20.cairo" "$PKG/src/tests/"
if [ "${SUITE:-euthyna}" = "upstream-e2e" ]; then
  # Sanity check of the toolchain with StarkWare's own e2e tests.
  sed 's/^pub mod test_euthyna_strk20;$/pub mod test_e2e;/' "$HERE/tests.cairo" > "$PKG/src/tests.cairo"
else
  cp "$HERE/tests.cairo" "$PKG/src/tests.cairo"
fi
python3 - "$PKG/Scarb.toml" "$HERE/../cairo" <<'PY'
import sys
path, euthyna = sys.argv[1], sys.argv[2]
s = open(path).read()
s = s.replace('[dev-dependencies]\n', f'[dev-dependencies]\neuthyna_starknet = {{ path = "{euthyna}" }}\n', 1)
s = s.replace('build-external-contracts = [\n',
              'build-external-contracts = [\n    "euthyna_starknet::private_role_account::PrivateRoleAccount",\n    "euthyna_starknet::vault::EuthynaVault",\n', 1)
open(path, 'w').write(s)
PY

export PATH="${SNFORGE_BIN_DIR:-/opt/foundry-0.63/bin}:${SCARB_BIN_DIR:-/opt/scarb-2.18/bin}:$PATH"
scarb --version | head -1
snforge --version
cd "$PKG"
snforge test "$@"
