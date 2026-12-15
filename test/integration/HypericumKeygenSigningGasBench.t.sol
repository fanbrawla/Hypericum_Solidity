// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {TestBase} from "../unit/TestBase.sol";
import {StreebogHash} from "../../src/StreebogHash.sol";
import {HypericumHashPrimitives} from "../../src/HypericumHashPrimitives.sol";
import {HypericumKeygenGasBenchmarkM25620} from "../../src/HypericumKeygenGasBenchmarkM25620.sol";
import {HypericumSigningGasBenchmarkM25620} from "../../src/HypericumSigningGasBenchmarkM25620.sol";
import {HypericumGasModelM25620} from "../../src/HypericumGasModelM25620.sol";
import {HypericumWotsCVerifier} from "../../src/HypericumWotsCVerifier.sol";

contract HypericumKeygenSigningGasBenchTest is TestBase {
    event GasMeasured(string operation, uint256 gasUsed);

    bytes32 private constant SK_SEED =
        0x1111111111111111111111111111111111111111111111111111111111111111;
    bytes32 private constant SK_PRF =
        0x2222222222222222222222222222222222222222222222222222222222222222;
    bytes32 private constant PK_SEED =
        0x3333333333333333333333333333333333333333333333333333333333333333;
    bytes32 private constant MESSAGE =
        0x4444444444444444444444444444444444444444444444444444444444444444;

    StreebogHash private streebog;
    HypericumHashPrimitives private primitives;
    HypericumKeygenGasBenchmarkM25620 private keygen;
    HypericumSigningGasBenchmarkM25620 private signer;
    HypericumGasModelM25620 private model;

    function setUp() public {
        streebog = new StreebogHash();
        primitives = new HypericumHashPrimitives(address(streebog));
        keygen = new HypericumKeygenGasBenchmarkM25620(address(primitives));
        signer = new HypericumSigningGasBenchmarkM25620(address(primitives));
        model = new HypericumGasModelM25620();
    }

    function test_Gas_PrimitiveCosts() public {
        bytes memory adrs = abi.encodePacked(
            uint32(0), uint64(0), uint32(0), uint32(0), uint32(0), uint32(0)
        );
        bytes memory wotsElements = new bytes(64 * 32);
        bytes memory forsRoots = new bytes(14 * 32);
        bytes memory message = abi.encodePacked(MESSAGE);
        uint256 beforeGas;
        bytes32 digest;
        bytes32 digest1;

        beforeGas = gasleft();
        digest = primitives.gost256(
            abi.encodePacked(SK_SEED, bytes32(0), PK_SEED, adrs)
        );
        emit GasMeasured("primitive.prf_gost256_124B", beforeGas - gasleft());

        beforeGas = gasleft();
        digest = primitives.f(PK_SEED, adrs, MESSAGE);
        emit GasMeasured("primitive.f", beforeGas - gasleft());

        beforeGas = gasleft();
        digest = primitives.hNode(PK_SEED, adrs, SK_SEED, MESSAGE);
        emit GasMeasured("primitive.hNode", beforeGas - gasleft());

        beforeGas = gasleft();
        digest = primitives.thL(PK_SEED, adrs, wotsElements);
        emit GasMeasured("primitive.thL_2048B", beforeGas - gasleft());

        beforeGas = gasleft();
        digest = primitives.thK(PK_SEED, adrs, forsRoots);
        emit GasMeasured("primitive.thK_448B", beforeGas - gasleft());

        beforeGas = gasleft();
        digest = primitives.hSelect(PK_SEED, adrs, bytes4(0), MESSAGE);
        emit GasMeasured("primitive.hSelect", beforeGas - gasleft());

        beforeGas = gasleft();
        digest = primitives.gost256(
            abi.encodePacked(SK_PRF, bytes32(0), PK_SEED, bytes32(uint256(1)), message)
        );
        emit GasMeasured("primitive.prfMsg_160B", beforeGas - gasleft());

        beforeGas = gasleft();
        (digest, digest1) = primitives.hMsg(
            MESSAGE, PK_SEED, SK_SEED, bytes4(0), message
        );
        emit GasMeasured("primitive.hMsg_164B", beforeGas - gasleft());
        assertTrue(digest != bytes32(0) || digest1 != bytes32(0));
    }

    function test_Gas_Keygen_OneCompleteWotsPublicLeaf() public {
        uint256 beforeGas = gasleft();
        bytes32 leaf = keygen.generateWotsLeaf(SK_SEED, PK_SEED, 1, 0, 0);
        uint256 used = beforeGas - gasleft();
        emit GasMeasured("keygen.wots_public_leaf", used);
        assertTrue(leaf != bytes32(0));
    }

    function test_Signing_WotsCSignatureReconstructsTheGeneratedLeaf() public {
        HypericumWotsCVerifier wotsVerifier =
            new HypericumWotsCVerifier(address(primitives));
        (bytes memory signature,) = signer.signWots(
            SK_SEED, PK_SEED, MESSAGE, 1, 0, 7
        );
        (bool valid, bytes32 recoveredLeaf) = wotsVerifier.pkFromSig(
            MESSAGE, PK_SEED, 1, 0, 7, signature
        );
        bytes32 generatedLeaf = keygen.generateWotsLeaf(
            SK_SEED, PK_SEED, 1, 0, 7
        );
        assertTrue(valid);
        assertEq(recoveredLeaf, generatedLeaf);
    }

    function test_Gas_Signing_OneWotsSignature() public {
        uint256 beforeGas = gasleft();
        (bytes memory signature, uint32 saltAttempts) = signer.signWots(
            SK_SEED, PK_SEED, MESSAGE, 0, 0, 7
        );
        uint256 used = beforeGas - gasleft();
        emit GasMeasured("signing.wots_signature", used);
        assertEq(signature.length, 2052);
        assertTrue(saltAttempts > 0);
    }

    function test_Gas_Signing_OneSmallForsAuthenticationSubtree() public {
        uint256 beforeGas = gasleft();
        bytes32 node = signer.signForsAuthNode(
            SK_SEED, PK_SEED, 0, 0, 0, 0, 123, 3
        );
        uint256 used = beforeGas - gasleft();
        emit GasMeasured("signing.fors_auth_subtree_height_3", used);
        assertTrue(node != bytes32(0));
    }

    function test_Model_ReportedVerificationHashCount() public view {
        assertEq(model.VERIFICATION_HASH_CALLS(), 1302);
        assertEq(model.estimateVerificationGas(272443), 354720786);
    }

    function test_Model_KeygenHashCallsAreExactForFullProfile() public view {
        HypericumGasModelM25620.PrimitiveCounts memory c = model.keygenCounts();
        assertEq(c.prf, 524288);
        assertEq(c.f, 7864320);
        assertEq(c.thL, 8192);
        assertEq(c.hNode, 8191);
        assertEq(c.prf + c.f + c.thL + c.hNode, 8404991);
    }

    function test_Model_ExpectedSigningHashCalls() public view {
        HypericumGasModelM25620.PrimitiveCounts memory c =
            model.expectedSigningCounts();
        assertEq(c.prf, 4718592);
        assertEq(c.f, 19398176);
        assertEq(c.hNode, 3686371);
        assertEq(c.thL, 16383);
        assertEq(c.thK, 1);
        assertEq(c.hSelect, 187);
        assertEq(c.prfMsg, 1);
        assertEq(c.hMsg, 262144);
        assertEq(
            c.prf + c.f + c.hNode + c.thL + c.thK + c.hSelect + c.prfMsg + c.hMsg,
            28081855
        );
    }
}
