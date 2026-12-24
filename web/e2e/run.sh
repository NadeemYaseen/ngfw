#!/usr/bin/env bash
# Runs the end-to-end tests in the Playwright container whose version matches
# @playwright/test, so fonts and browser builds, and therefore screenshots, are the same on every
# machine. Arguments go to `playwright test` (e.g. --update-snapshots, -g <title>).
# Needs bin/gencore-agent with the UI embedded (make appliance) and web/node_modules.
set -euo pipefail
web=$(cd "$(dirname "$0")/.." && pwd)
repo=$(cd "$web/.." && pwd)
version=$(node -p "require('$web/node_modules/@playwright/test/package.json').version")
exec docker run --rm --init --ipc=host --network host \
  --user "$(id -u):$(id -g)" -e CI="${CI:-}" -e HOME=/tmp \
  -v "$repo:/work" -w /work/web \
  "mcr.microsoft.com/playwright:v${version}-noble" \
  npx playwright test "$@"
