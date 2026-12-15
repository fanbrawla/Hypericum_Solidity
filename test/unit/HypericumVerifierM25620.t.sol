// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {TestBase} from "./TestBase.sol";
import {StreebogHash} from "../../src/StreebogHash.sol";
import {HypericumHashPrimitives} from "../../src/HypericumHashPrimitives.sol";
import {HypericumVerifierM25620} from "../../src/HypericumVerifierM25620.sol";

contract HypericumVerifierM25620Test is TestBase {
    StreebogHash private streebog;
    HypericumHashPrimitives private hashPrimitives;
    HypericumVerifierM25620 private verifier;

    function setUp() public {
        streebog = new StreebogHash();
        hashPrimitives = new HypericumHashPrimitives(address(streebog));
        verifier = new HypericumVerifierM25620(address(hashPrimitives));
    }

    function test_ProfileSignatureAndPublicKeyLengths() public view {
        assertEq(verifier.PUBLIC_KEY_BYTES(), 64);
        assertEq(verifier.SIGNATURE_BYTES(), 13_484);
        assertEq(verifier.SIG_FORS_OFFSET(), 36);
        assertEq(verifier.SIG_HT_OFFSET(), 8548);
        assertEq(verifier.HMSG_BYTES(), 64);
    }

    function test_VerifyRejectsWrongPublicKeyLength() public view {
        bytes memory signature = new bytes(13_484);
        assertFalse(verifier.verify(new bytes(63), bytes("m"), signature));
    }

    function test_VerifyRejectsWrongSignatureLength() public view {
        bytes memory publicKey = abi.encodePacked(bytes32(uint256(1)), bytes32(uint256(2)));
        assertFalse(verifier.verify(publicKey, bytes("m"), new bytes(13_483)));
    }

    function test_VerifyDetailed_MatchesStreebog512HMsgFixtureAndRejectsBadDigestSuffix()
        public
        view
    {
        bytes32 pkSeed =
            0x1111111111111111111111111111111111111111111111111111111111111111;
        bytes32 pkRoot =
            0x2222222222222222222222222222222222222222222222222222222222222222;
        bytes memory publicKey = abi.encodePacked(pkSeed, pkRoot);
        bytes memory signature = new bytes(13_484);
        bytes32 rnd =
            0x3333333333333333333333333333333333333333333333333333333333333333;
        for (uint256 i; i < 32; ++i) signature[i] = rnd[i];
        signature[32] = 0x01;
        signature[33] = 0x02;
        signature[34] = 0x03;
        signature[35] = 0x04;
        bytes memory message = bytes("Hypericum full verifier invalid fixture");

        (
            bool valid,
            bytes32 digest0,
            bytes32 digest1,
            uint64 treeIndex,
            uint32 leafIndex,
            bytes32 forsPublicKey,
            bytes32 layer0Root,
            bytes32 computedRoot
        ) = verifier.verifyDetailed(publicKey, message, signature);

        assertFalse(valid);
        assertEq(
            abi.encodePacked(digest0, digest1),
            hex"ce7a85e0e4d71ae214b04664dbcc6c600cfeb165da3700111957d179e80b3c4d697b52e93c6dc6915a0fbff9f5e7509b0c94d0eaffd6685a90451610178dee87"
        );
        assertEq(treeIndex, 0);
        assertEq(leafIndex, 0);
        assertEq(forsPublicKey, bytes32(0));
        assertEq(layer0Root, bytes32(0));
        assertEq(computedRoot, bytes32(0));
    }

    function test_VerifyDetailed_RejectsSignatureWithBadDigestSuffixBeforeFORS() public view {
        bytes memory publicKey = abi.encodePacked(bytes32(uint256(0x11)), bytes32(uint256(0x22)));
        bytes memory signature = new bytes(13_484);
        bytes memory message = bytes("bad suffix");
        (bool valid,,,,,,,) = verifier.verifyDetailed(publicKey, message, signature);
        assertFalse(valid);
    }
}
