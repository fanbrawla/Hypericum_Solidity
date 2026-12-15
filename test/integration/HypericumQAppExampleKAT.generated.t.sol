// SPDX-License-Identifier: GPL-3.0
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
