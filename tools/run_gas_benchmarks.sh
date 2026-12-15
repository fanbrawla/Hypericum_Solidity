#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [[ ! -f test/vectors/qapp_example_m25620.json ]]; then
  echo "Missing QApp example fixture. Run tools/run_full_validation.sh first." >&2
  exit 2
fi
mkdir -p artifacts
FOUNDRY_PROFILE=integration forge test -vv --gas-report 2>&1 | tee artifacts/forge_integration_gas_report.log
if [[ -f artifacts/qapp_offchain_reference_bench.json ]]; then
  cp artifacts/qapp_offchain_reference_bench.json artifacts/qapp_keygen_sign_cpu_bench.json
fi
