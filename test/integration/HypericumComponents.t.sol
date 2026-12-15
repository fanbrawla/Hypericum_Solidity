// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {TestBase} from "../unit/TestBase.sol";
import {StreebogHash} from "../../src/StreebogHash.sol";
import {HypericumHashPrimitives} from "../../src/HypericumHashPrimitives.sol";
import {HypericumWotsCVerifier} from "../../src/HypericumWotsCVerifier.sol";
import {HypericumForsCVerifier} from "../../src/HypericumForsCVerifier.sol";
import {HypericumXMSSMTVerifier} from "../../src/HypericumXMSSMTVerifier.sol";

contract HypericumComponentsTest is TestBase {
    StreebogHash private streebog;
    HypericumHashPrimitives private hashPrimitives;
    HypericumWotsCVerifier private wots;
    HypericumForsCVerifier private fors;
    HypericumXMSSMTVerifier private xmssmt;

    bytes32 private constant PK_SEED =
        0x1111111111111111111111111111111111111111111111111111111111111111;
    bytes32 private constant WOTS_MESSAGE =
        0x2222222222222222222222222222222222222222222222222222222222222222;
    uint64 private constant TREE_ADDRESS = 0x0102030405060708;
    uint32 private constant KEYPAIR_ADDRESS = 0x090a0b0c;

    function setUp() public {
        streebog = new StreebogHash();
        hashPrimitives = new HypericumHashPrimitives(address(streebog));
        wots = new HypericumWotsCVerifier(address(hashPrimitives));
        fors = new HypericumForsCVerifier(address(hashPrimitives));
        xmssmt = new HypericumXMSSMTVerifier(address(hashPrimitives));
    }

    function test_WotsC_StreebogVector_ReconstructsLeaf() public view {
        bytes memory signature = _wotsSignature(hex"00000003");
        (bool valid, bytes32 leaf) = wots.pkFromSig(
            WOTS_MESSAGE, PK_SEED, 0, TREE_ADDRESS, KEYPAIR_ADDRESS, signature
        );
        assertTrue(valid);
        assertEq(
            leaf,
            0xcd1ae665c7000d2aaf4973e43237f4c45183f335bed6f4d94df69b9a7add44ba
        );
    }

    function test_WotsC_RejectsWrongChecksum() public view {
        bytes memory signature = _wotsSignature(hex"00000000");
        (bool valid, bytes32 leaf) = wots.pkFromSig(
            WOTS_MESSAGE, PK_SEED, 0, TREE_ADDRESS, KEYPAIR_ADDRESS, signature
        );
        assertFalse(valid);
        assertEq(leaf, bytes32(0));
    }

    function test_WotsC_RejectsMalformedSignatureLength() public view {
        bytes memory signature = new bytes(2051);
        (bool valid, bytes32 leaf) = wots.pkFromSig(
            WOTS_MESSAGE, PK_SEED, 0, TREE_ADDRESS, KEYPAIR_ADDRESS, signature
        );
        assertFalse(valid);
        assertEq(leaf, bytes32(0));
    }

    function test_ForsC_StreebogVector_ReconstructsPublicKey() public view {
        bytes32 digest =
            0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef;
        bytes memory signature = new bytes(8512);
        for (uint256 i; i < signature.length; ++i) {
            signature[i] = bytes1(uint8((i * 13 + 7) & 0xff));
        }

        (bool valid, bytes32 pkFors) = fors.pkFromSig(
            digest, PK_SEED, 0, TREE_ADDRESS, KEYPAIR_ADDRESS, signature
        );
        assertTrue(valid);
        assertEq(
            pkFors,
            0x0e3513c8725f7aed47e04c0f8030026c372c5cd9acd89711c03500643d0df911
        );
    }

    function test_ForsC_RejectsMalformedSignatureLength() public view {
        bytes32 digest = bytes32(uint256(1));
        bytes memory signature = new bytes(8511);
        (bool valid, bytes32 pkFors) = fors.pkFromSig(
            digest, PK_SEED, 0, TREE_ADDRESS, KEYPAIR_ADDRESS, signature
        );
        assertFalse(valid);
        assertEq(pkFors, bytes32(0));
    }

    function test_XmssLayer_StreebogVector_ReconstructsRoot() public view {
        uint32 leafIndex = 0x1234;
        bytes memory signature = _xmssLayerSignature(hex"000000e0");
        (bool valid, bytes32 root) = xmssmt.xmssPkFromSig(
            PK_SEED, WOTS_MESSAGE, 0, TREE_ADDRESS, leafIndex, signature
        );
        assertTrue(valid);
        assertEq(
            root,
            0x3e0c16b58a69858f8b46161f2abd9d20971e6696272a895d8b168869399c50bc
        );
    }

    function test_XmssLayer_RejectsOutOfRangeLeaf() public view {
        bytes memory signature = _xmssLayerSignature(hex"000000e0");
        (bool valid, bytes32 root) = xmssmt.xmssPkFromSig(
            PK_SEED, WOTS_MESSAGE, 0, TREE_ADDRESS, 8192, signature
        );
        assertFalse(valid);
        assertEq(root, bytes32(0));
    }

    function test_XmssMt_RejectsMalformedSignatureLength() public view {
        bytes memory signature = new bytes(4935);
        (bool valid, bytes32 root0, bytes32 root) = xmssmt.verify(
            PK_SEED, bytes32(uint256(1)), WOTS_MESSAGE, 0, 0, signature
        );
        assertFalse(valid);
        assertEq(root0, bytes32(0));
        assertEq(root, bytes32(0));
    }

    function _wotsSignature(bytes4 salt) private pure returns (bytes memory signature) {
        signature = new bytes(2052);
        for (uint256 i; i < 2048; ++i) {
            signature[i] = bytes1(uint8(i / 32));
        }
        signature[2048] = salt[0];
        signature[2049] = salt[1];
        signature[2050] = salt[2];
        signature[2051] = salt[3];
    }

    function _xmssLayerSignature(bytes4 salt)
        private
        pure
        returns (bytes memory signature)
    {
        signature = new bytes(2468);
        for (uint256 i; i < 2048; ++i) {
            signature[i] = bytes1(uint8(i / 32));
        }
        signature[2048] = salt[0];
        signature[2049] = salt[1];
        signature[2050] = salt[2];
        signature[2051] = salt[3];
        for (uint256 level; level < 13; ++level) {
            bytes1 authByte = bytes1(uint8(0xa0 + level));
            uint256 offset = 2052 + level * 32;
            for (uint256 j; j < 32; ++j) {
                signature[offset + j] = authByte;
            }
        }
    }
}
