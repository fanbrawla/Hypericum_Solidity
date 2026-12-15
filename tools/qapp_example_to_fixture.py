#!/usr/bin/env python3
from __future__ import annotations

import json
import re
import subprocess
import sys
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MESSAGE_TEXT = "HYPERICUM_USEROP_HASH_VECTOR_00"
MESSAGE = MESSAGE_TEXT.encode("ascii") + b"\x00"
assert len(MESSAGE) == 32


def run(cmd: list[str], *, cwd: Path | None = None) -> str:
    print("+", " ".join(map(str, cmd)), flush=True)
    result = subprocess.run(cmd, cwd=cwd, check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return result.stdout


def find_hex_line(output: str, label: str, occurrence: int = 0) -> bytes:
    matches = re.findall(rf"(?m)^\s*{re.escape(label)}:\s*((?:0x[0-9a-fA-F]{{2}}\s*)+)\s*$", output)
    if len(matches) <= occurrence:
        raise ValueError(f"QApp intermediate output missing `{label}` occurrence {occurrence}; found {len(matches)}")
    return bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", matches[occurrence]))


def find_int_line(output: str, label: str, occurrence: int = 0) -> int:
    matches = re.findall(rf"(?m)^\s*{re.escape(label)}:\s*(\d+)\s*$", output)
    if len(matches) <= occurrence:
        raise ValueError(f"QApp intermediate output missing `{label}` occurrence {occurrence}")
    return int(matches[occurrence])


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    qapp = Path(sys.argv[1]).resolve()
    example_c = qapp / "example.c"
    if not example_c.is_file() or not (qapp / "CMakeLists.txt").is_file():
        raise SystemExit(f"Not a QApp hypericum_tc26 checkout: {qapp}")

    original = example_c.read_text(encoding="utf-8")
    patched, count = re.subn(
        r'unsigned char\s+msg\[\]\s*=\s*[^;]+;',
        f'unsigned char msg[] = "{MESSAGE_TEXT}";',
        original,
        count=1,
    )
    if count != 1:
        raise SystemExit("Could not find the expected `unsigned char msg[] = \"...\";` in QApp example.c")

    if "#include <time.h>" not in patched:
        patched = patched.replace("#include <stdlib.h>", "#include <stdlib.h>\n#include <time.h>", 1)
    timed_calls = [
        ("ret = crypto_sign_keypair(pk, sk);", "keygen"),
        ("ret = crypto_sign(sm, &smlen, msg, mlen, sk);", "sign"),
        ("ret = crypto_sign_open(msg1, &mlen1, sm, smlen, pk);", "verify"),
    ]
    for statement, label in timed_calls:
        replacement = (
            f"clock_t qapp_{label}_start = clock();\n"
            f"    {statement}\n"
            f"    printf(\"QAPP_{label.upper()}_CPU_MS=%.3f\\n\", "
            f"1000.0 * (double)(clock() - qapp_{label}_start) / CLOCKS_PER_SEC);"
        )
        if statement not in patched:
            raise SystemExit(f"Could not instrument expected QApp call: {statement}")
        patched = patched.replace(statement, replacement, 1)

    build_dir = qapp / "build-hypericum-solidity-m25620"
    try:
        example_c.write_text(patched, encoding="utf-8")
        run(["cmake", "-S", str(qapp), "-B", str(build_dir), "-DPARAMSET=m_256_20", "-DSHOW_INTERMEDIATE_OUTPUT=ON", "-DGOST_OPTIMIZATION=0"])
        run(["cmake", "--build", str(build_dir), "--target", "hypericum_example", "--parallel"])
    finally:
        example_c.write_text(original, encoding="utf-8")

    executable = build_dir / "hypericum_example"
    repeats = max(1, int(__import__("os").environ.get("QAPP_BENCH_REPEATS", "1")))
    outputs = [run([str(executable)], cwd=build_dir) for _ in range(repeats)]
    output = outputs[-1]
    (ROOT / "artifacts").mkdir(exist_ok=True)
    safe_output = re.sub(r"(?m)^\s*SK\.(?:seed|prf):.*$", "SK.<redacted>", output)
    (ROOT / "artifacts" / "qapp_example_intermediate.log").write_text(safe_output, encoding="utf-8")
    metrics: dict[str, dict[str, float]] = {}
    for key in ("KEYGEN", "SIGN", "VERIFY"):
        values = []
        for item in outputs:
            found = re.search(rf"(?m)^QAPP_{key}_CPU_MS=([0-9]+(?:\.[0-9]+)?)$", item)
            if not found:
                raise SystemExit(f"Missing QApp {key} timing output")
            values.append(float(found.group(1)))
        metrics[key.lower()] = {
            "samples_ms": values,
            "min_ms": min(values),
            "median_ms": statistics.median(values),
            "mean_ms": statistics.mean(values),
            "max_ms": max(values),
        }
    bench_path = ROOT / "artifacts" / "qapp_offchain_reference_bench.json"
    bench_path.write_text(json.dumps({
        "source": "QApp C reference implementation; deterministic example entropy; local CPU time; not production signer benchmark",
        "repeats": repeats,
        "parameterSet": "m_256_20",
        "messageBytes": len(MESSAGE),
        "operations": metrics,
    }, indent=2) + "\n", encoding="utf-8")

    pk_seed = find_hex_line(output, "PK.seed")
    pk_root = find_hex_line(output, "PK.root")
    rnd = find_hex_line(output, "R")
    salt = find_hex_line(output, "s")
    digest = find_hex_line(output, "digest")
    fors_sig = find_hex_line(output, "SIG_FORS")
    fors_pk = find_hex_line(output, "PK_FORS")
    xmss_roots = re.findall(
        r"(?m)^\s*XMSS_PK:\s*((?:0x[0-9a-fA-F]{2}\s*)+)\s*$", output
    )
    xmss_roots_bytes = [bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", item)) for item in xmss_roots]
    ht_layers: dict[int, bytes] = {}
    for layer, body in re.findall(r"(?m)^\s*layer\s+(\d+):\s*((?:0x[0-9a-fA-F]{2}\s*)+)\s*$", output):
        ht_layers[int(layer)] = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", body))

    if "Hypericum Signature is valid. Result is 0" not in output:
        raise SystemExit("QApp example did not report a valid signature; see artifacts/qapp_example_intermediate.log")
    if len(pk_seed) != 32 or len(pk_root) != 32 or len(rnd) != 32 or len(salt) != 4:
        raise SystemExit("Unexpected QApp public-key or signature component length")
    if len(digest) != 64 or len(fors_sig) != 8512 or len(fors_pk) != 32:
        raise SystemExit("Unexpected QApp digest or FORS component length")
    if set(ht_layers) != {0, 1} or any(len(v) != 2468 for v in ht_layers.values()):
        raise SystemExit(f"Unexpected XMSSMT layer output: {[ (k, len(v)) for k, v in ht_layers.items() ]}")
    if len(xmss_roots_bytes) != 2 or any(len(v) != 32 for v in xmss_roots_bytes):
        raise SystemExit("Expected two 32-byte XMSS_PK values in QApp verification output")

    tree_index = find_int_line(output, "idx_tree")
    leaf_index = find_int_line(output, "idx_leaf")
    if find_hex_line(output, "R", 1) != rnd or find_hex_line(output, "s", 1) != salt:
        raise SystemExit("QApp signing and verification disagree on R or s")
    if find_hex_line(output, "digest", 1) != digest:
        raise SystemExit("QApp signing and verification disagree on H_msg digest")
    if find_int_line(output, "idx_tree", 1) != tree_index or find_int_line(output, "idx_leaf", 1) != leaf_index:
        raise SystemExit("QApp signing and verification disagree on tree/leaf indexes")
    if xmss_roots_bytes[1] != pk_root:
        raise SystemExit("QApp verification's final XMSS root does not match PK.root")
    signature = rnd + salt + fors_sig + ht_layers[0] + ht_layers[1]
    public_key = pk_seed + pk_root
    if len(signature) != 13_484:
        raise SystemExit(f"Assembled signature has {len(signature)} bytes, expected 13484")

    fixture = {
        "source": "QApp hypericum_tc26 hypericum_example; m_256_20; deterministic example entropy; test-only",
        "message": "0x" + MESSAGE.hex(),
        "publicKey": "0x" + public_key.hex(),
        "signature": "0x" + signature.hex(),
        "rnd": "0x" + rnd.hex(),
        "s": "0x" + salt.hex(),
        "hMsgDigest": "0x" + digest.hex(),
        "treeIndex": tree_index,
        "leafIndex": leaf_index,
        "forsPublicKey": "0x" + fors_pk.hex(),
        "layer0Root": "0x" + xmss_roots_bytes[0].hex(),
        "finalRoot": "0x" + xmss_roots_bytes[1].hex(),
        "qappReportedValid": True,
        "secretKeyIncluded": False,
    }
    fixture_path = ROOT / "test" / "vectors" / "qapp_example_m25620.json"
    fixture_path.parent.mkdir(parents=True, exist_ok=True)
    fixture_path.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")

    test_path = ROOT / "test" / "integration" / "HypericumQAppExampleKAT.generated.t.sol"
    test_path.parent.mkdir(parents=True, exist_ok=True)
    test_path.write_text(GENERATED_TEST, encoding="utf-8")
    print(f"Created {fixture_path.relative_to(ROOT)}")
    print(f"Created {test_path.relative_to(ROOT)}")
    print("The fixture contains only public key, signature, message and QApp verification intermediates; SK is not saved.")


GENERATED_TEST = r'''// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {TestBase} from "../unit/TestBase.sol";
import {StreebogHash} from "../../src/StreebogHash.sol";
import {HypericumHashPrimitives} from "../../src/HypericumHashPrimitives.sol";
import {HypericumVerifierM25620} from "../../src/HypericumVerifierM25620.sol";
import {HypericumSmartAccount4337} from "../../src/HypericumSmartAccount4337.sol";
import {PackedUserOperation} from "../../src/PackedUserOperation.sol";

contract HypericumQAppExampleKATGeneratedTest is TestBase {
    event GasMeasured(string operation, uint256 gasUsed);
    address private constant ENTRY_POINT = address(0xE770);
    uint256 private constant OWNER_PRIVATE_KEY = 0xA11CE;

    function _fixture() internal returns (
        bytes memory publicKey,
        bytes memory message,
        bytes memory signature,
        string memory json
    ) {
        json = vm.readFile("test/vectors/qapp_example_m25620.json");
        publicKey = vm.parseJsonBytes(json, ".publicKey");
        message = vm.parseJsonBytes(json, ".message");
        signature = vm.parseJsonBytes(json, ".signature");
    }

    function _b32(bytes memory data, uint256 offset) internal pure returns (bytes32 value) {
        assembly ("memory-safe") { value := mload(add(add(data, 32), offset)) }
    }

    function _deploy(bytes memory publicKey)
        internal
        returns (StreebogHash streebog, HypericumHashPrimitives primitives, HypericumVerifierM25620 verifier)
    {
        streebog = new StreebogHash();
        primitives = new HypericumHashPrimitives(address(streebog));
        verifier = new HypericumVerifierM25620(address(primitives));
        assertEq(publicKey.length, 64);
    }

    function test_QAppExample_FullSignatureAndEveryVerifierIntermediate() public {
        (bytes memory pk, bytes memory message, bytes memory signature, string memory json) = _fixture();
        assertEq(message.length, 32);
        assertEq(signature.length, 13_484);
        (,, HypericumVerifierM25620 verifier) = _deploy(pk);

        bool valid;
        bytes32 digest0;
        bytes32 digest1;
        uint64 treeIndex;
        uint32 leafIndex;
        bytes32 forsPublicKey;
        bytes32 layer0Root;
        bytes32 computedRoot;
        uint256 gasBefore = gasleft();
        (
            valid,
            digest0,
            digest1,
            treeIndex,
            leafIndex,
            forsPublicKey,
            layer0Root,
            computedRoot
        ) = verifier.verifyDetailed(pk, message, signature);
        emit GasMeasured("HypericumVerifierM25620.verifyDetailed", gasBefore - gasleft());

        bytes memory expectedDigest = vm.parseJsonBytes(json, ".hMsgDigest");
        bytes memory expectedForsPk = vm.parseJsonBytes(json, ".forsPublicKey");
        bytes memory expectedLayer0 = vm.parseJsonBytes(json, ".layer0Root");
        bytes memory expectedFinal = vm.parseJsonBytes(json, ".finalRoot");
        assertTrue(valid);
        assertEq(abi.encodePacked(digest0, digest1), expectedDigest);
        assertEq(uint256(treeIndex), vm.parseJsonUint(json, ".treeIndex"));
        assertEq(uint256(leafIndex), vm.parseJsonUint(json, ".leafIndex"));
        assertEq(forsPublicKey, _b32(expectedForsPk, 0));
        assertEq(layer0Root, _b32(expectedLayer0, 0));
        assertEq(computedRoot, _b32(expectedFinal, 0));
        assertEq(computedRoot, _b32(pk, 32));
    }

    function test_QAppExample_ERC4337ValidateUserOp_AcceptsValidHypericumSignature() public {
        (bytes memory pk, bytes memory message, bytes memory signature,) = _fixture();
        assertEq(message.length, 32);
        StreebogHash streebog = new StreebogHash();
        HypericumHashPrimitives primitives = new HypericumHashPrimitives(address(streebog));
        HypericumVerifierM25620 verifier = new HypericumVerifierM25620(address(primitives));
        address owner = vm.addr(OWNER_PRIVATE_KEY);
        HypericumSmartAccount4337 account = new HypericumSmartAccount4337(
            ENTRY_POINT, address(verifier), _b32(pk, 0), _b32(pk, 32), owner
        );
        PackedUserOperation memory userOp;
        bytes32 userOpHash = _b32(message, 0);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_PRIVATE_KEY, userOpHash);
        userOp.signature = bytes.concat(abi.encodePacked(r, s, v), signature);
        vm.prank(ENTRY_POINT);
        uint256 gasBefore = gasleft();
        uint256 validationData = account.validateUserOp(userOp, userOpHash, 0);
        emit GasMeasured("HypericumSmartAccount4337.validateUserOp", gasBefore - gasleft());
        assertEq(validationData, 0);
    }
}
'''

if __name__ == "__main__":
    main()
