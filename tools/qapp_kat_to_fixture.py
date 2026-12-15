#!/usr/bin/env python3
from __future__ import annotations
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SIG_BYTES = 13_484
PK_BYTES = 64


def parse_records(text: str) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            if current:
                records.append(current)
                current = {}
            continue
        match = re.match(r"^([A-Za-z0-9_]+)\s*=\s*(.*)$", line)
        if match:
            key, value = match.groups()
            current[key] = value.strip()
    if current:
        records.append(current)
    return records


def hex_field(record: dict[str, str], key: str) -> bytes:
    if key not in record:
        raise ValueError(f"missing `{key}` field in KAT record")
    value = re.sub(r"\s+", "", record[key])
    if value.startswith("0x") or value.startswith("0X"):
        value = value[2:]
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"invalid hexadecimal `{key}` field") from exc


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    source = Path(sys.argv[1])
    records = parse_records(source.read_text(encoding="utf-8", errors="strict"))
    record = next((r for r in records if r.get("count") == "0"), None)
    if record is None:
        raise SystemExit("No `count = 0` KAT record found")

    public_key = hex_field(record, "pk")
    message = hex_field(record, "msg")
    signed_message = hex_field(record, "sm")
    if len(public_key) != PK_BYTES:
        raise SystemExit(f"m_256_20 public key must be {PK_BYTES} bytes, got {len(public_key)}")
    if "mlen" in record and int(record["mlen"]) != len(message):
        raise SystemExit("KAT `mlen` does not match the decoded `msg` length")
    if "smlen" in record and int(record["smlen"]) != len(signed_message):
        raise SystemExit("KAT `smlen` does not match the decoded `sm` length")
    if len(signed_message) != SIG_BYTES + len(message):
        raise SystemExit(
            f"signed message must be {SIG_BYTES + len(message)} bytes, "
            f"got {len(signed_message)}; confirm this is the m_256_20 KAT"
        )
    signature, recovered_message = signed_message[:SIG_BYTES], signed_message[SIG_BYTES:]
    if recovered_message != message:
        raise SystemExit("KAT `sm` does not end with the supplied `msg`; refusing to create fixture")

    fixture = {
        "source": "QApp PQCgenKAT_sign; parameter set m_256_20; count=0",
        "count": 0,
        "publicKey": "0x" + public_key.hex(),
        "message": "0x" + message.hex(),
        "signature": "0x" + signature.hex(),
    }
    fixture_path = ROOT / "test" / "vectors" / "qapp_m25620.json"
    fixture_path.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")

    test_path = ROOT / "test" / "integration" / "HypericumQAppKAT.generated.t.sol"
    test_path.parent.mkdir(parents=True, exist_ok=True)
    test_path.write_text("""// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {TestBase} from \"../unit/TestBase.sol\";
import {StreebogHash} from \"../../src/StreebogHash.sol\";
import {HypericumHashPrimitives} from \"../../src/HypericumHashPrimitives.sol\";
import {HypericumVerifierM25620} from \"../../src/HypericumVerifierM25620.sol\";

contract HypericumQAppKATGeneratedTest is TestBase {
    event GasMeasured(string operation, uint256 gasUsed);
    function test_QAppKAT_Count0_AcceptedBySolidityVerifier() public {
        string memory json = vm.readFile(\"test/vectors/qapp_m25620.json\");
        bytes memory publicKey = vm.parseJsonBytes(json, \".publicKey\");
        bytes memory message = vm.parseJsonBytes(json, \".message\");
        bytes memory signature = vm.parseJsonBytes(json, \".signature\");

        StreebogHash streebog = new StreebogHash();
        HypericumHashPrimitives primitives = new HypericumHashPrimitives(address(streebog));
        HypericumVerifierM25620 verifier = new HypericumVerifierM25620(address(primitives));
        uint256 gasBefore = gasleft();
        (bool valid,,,,,,, bytes32 computedRoot) =
            verifier.verifyDetailed(publicKey, message, signature);
        emit GasMeasured("HypericumVerifierM25620.verifyDetailed.KAT", gasBefore - gasleft());
        assertTrue(valid);
        bytes32 expectedRoot;
        assembly ("memory-safe") {
            expectedRoot := mload(add(publicKey, 64))
        }
        assertEq(computedRoot, expectedRoot);
    }
}
""", encoding="utf-8")

    print(f"Created {fixture_path}")
    print(f"Created {test_path}")
    print("Run: FOUNDRY_PROFILE=integration forge test --match-contract HypericumQAppKATGeneratedTest -vv")


if __name__ == "__main__":
    main()
