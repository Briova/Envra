#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ -f scripts/export-relay.sh ]]; then
  stage="$(mktemp -d "${TMPDIR:-/tmp}/envra-check.XXXXXXXX")"
  trap 'rm -rf -- "$stage"' EXIT
  bash scripts/export-relay.sh "$stage/first"
  bash scripts/export-relay.sh "$stage/second"
  cmp "$stage/first/envra-relay.tar.gz" "$stage/second/envra-relay.tar.gz"
  cd "$stage"
  python3 - <<'PY'
import hashlib, pathlib, sys
path = pathlib.Path("first/envra-relay.tar.gz")
if (path.parent / "SHA256SUMS").read_text() != hashlib.sha256(path.read_bytes()).hexdigest() + "  " + path.name + "\n":
    sys.exit("Relay archive checksum mismatch")
PY
  tar -xzf first/envra-relay.tar.gz
  diff -r first/envra-relay envra-relay
  cd envra-relay
fi

# From here on, the same checks run in the standalone repository's CI.
diff -u <(printf 'name = "envra-%s"\n' crypto proto server) <(grep '^name = "envra-' Cargo.lock)
bash -n scripts/install.sh
bash -n deploy/check-docker.sh
if docker compose version >/dev/null 2>&1; then
  docker compose -f deploy/docker-compose.yml --profile tls config --quiet
elif command -v docker-compose >/dev/null; then
  docker-compose -f deploy/docker-compose.yml --profile tls config --quiet
fi
cargo test --locked -p envra-server
cargo build --locked -p envra-server
target_dir="$(cargo metadata --format-version 1 --no-deps --locked | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')"
python3 scripts/smoke-relay.py "$target_dir/debug/envra-server"
if [[ "${ENVRA_CHECK_DOCKER:-0}" == 1 ]]; then
  bash deploy/check-docker.sh
fi
cd deploy/cloudflare
npm ci --ignore-scripts --no-audit --no-fund
npm run typecheck
npm test
npm run test:local
node --input-type=module --check < dist/envra-worker.js
if grep -Eq 'install-cli\.sh|/downloads/cli|ENVRA_CLI_|envra-cli' src/index.ts dist/envra-worker.js; then
  echo "Unexpected alpha distribution route" >&2
  exit 1
fi
