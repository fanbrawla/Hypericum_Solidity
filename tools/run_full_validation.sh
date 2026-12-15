#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QAPP_DIR="${1:-${QAPP_DIR:-}}"
if [[ -z "$QAPP_DIR" || ! -f "$QAPP_DIR/CMakeLists.txt" ]]; then
  echo "Usage: $0 /path/to/hypericum_tc26" >&2
  exit 2
fi
for tool in cmake forge python3; do
  command -v "$tool" >/dev/null || { echo "Missing required tool: $tool" >&2; exit 2; }
done

mkdir -p "$ROOT/artifacts" "$ROOT/test/integration"
cd "$ROOT"
python3 tools/qapp_example_to_fixture.py "$QAPP_DIR" | tee artifacts/qapp_example_generation.log

QAPP_BUILD="$QAPP_DIR/build-hypericum-solidity-m25620"
cmake --build "$QAPP_BUILD" --target PQCgenKAT_sign --parallel
(
  cd "$QAPP_BUILD"
  ./PQCgenKAT_sign
)
python3 tools/qapp_kat_to_fixture.py "$QAPP_BUILD/PQCsignKAT_128.rsp" | tee artifacts/qapp_kat_generation.log
rm -f "$QAPP_BUILD/PQCsignKAT_128.req" "$QAPP_BUILD/PQCsignKAT_128.rsp"

forge clean
forge build --sizes 2>&1 | tee artifacts/forge_build_sizes.log
forge test -vv 2>&1 | tee artifacts/forge_unit_test.log
FOUNDRY_PROFILE=integration forge test -vv --gas-report 2>&1 | tee artifacts/forge_integration_gas_report.log

echo
echo "Validation completed. Reports are in: $ROOT/artifacts"
echo "QApp off-chain CPU timings: artifacts/qapp_offchain_reference_bench.json"
echo "On-chain full-verification gas: artifacts/forge_integration_gas_report.log"
