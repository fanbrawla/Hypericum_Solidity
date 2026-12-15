// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {TestBase} from "./TestBase.sol";
import {StreebogHash} from "../../src/StreebogHash.sol";
import {HypericumHashPrimitives} from "../../src/HypericumHashPrimitives.sol";
import {IHypericumHash} from "../../src/IHypericumHash.sol";
import {HypericumSecretPrimitives} from "../../src/HypericumSecretPrimitives.sol";
import {HypericumDRBG} from "../../src/HypericumDRBG.sol";
import {HypericumParamsM25620} from "../../src/HypericumParamsM25620.sol";

contract HypericumHashPrimitivesTest is TestBase {
    StreebogHash private streebog;
    HypericumHashPrimitives private hypericum;

    function setUp() public {
        streebog = new StreebogHash();
        hypericum = new HypericumHashPrimitives(address(streebog));
    }

    function test_Streebog256_M1() public view {
        bytes memory message = hex"323130393837363534333231303938373635343332313039383736353433323130393837363534333231303938373635343332313039383736353433323130";
        assertEq(message.length, 63);
        (bytes32 digest, ) = streebog.hash(message, false);
        assertEq(
            digest,
            0x00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d
        );
    }

    function test_Streebog256_M2() public view {
        bytes memory message = hex"fbeafaebef20fffbf0e1e0f0f520e0ed20e8ece0ebe5f0f2f120fff0eeec20f120faf2fee5e2202ce8f6f3ede220e8e6eee1e8f0f2d1202ce8f0f2e5e220e5d1fbe2e5f0eee3c820";
        assertEq(message.length, 72);
        (bytes32 digest, ) = streebog.hash(message, false);
        assertEq(
            digest,
            0x508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d
        );
    }

    function test_Streebog512_M1_RFC6986() public view {
        bytes memory message = hex"323130393837363534333231303938373635343332313039383736353433323130393837363534333231303938373635343332313039383736353433323130";
        (bytes32 digest0, bytes32 digest1) = streebog.hash(message, true);
        assertEq(
            abi.encodePacked(digest0, digest1),
            hex"486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00fa1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b"
        );
    }

    function test_Streebog512_M2_RFC6986() public view {
        bytes memory message = hex"fbeafaebef20fffbf0e1e0f0f520e0ed20e8ece0ebe5f0f2f120fff0eeec20f120faf2fee5e2202ce8f6f3ede220e8e6eee1e8f0f2d1202ce8f0f2e5e220e5d1fbe2e5f0eee3c820";
        (bytes32 digest0, bytes32 digest1) = streebog.hash(message, true);
        assertEq(
            abi.encodePacked(digest0, digest1),
            hex"28fbc9bada033b1460642bdcddb90c3fb3e56c497ccd0f62b8a2ad4935e85f037613966de4ee00531ae60f3b5a47f8dae06915d5f2f194996fcabf2622e6881e"
        );
    }

    function test_Gost256_QAppC_M1() public view {
        bytes memory message = bytes(
            "012345678901234567890123456789012345678901234567890123456789012"
        );
        assertEq(
            hypericum.gost256(message),
            0x9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500
        );
    }

    function test_Gost256_QAppC_M2() public view {
        bytes memory message = hex"d1e520e2e5f2f0e82c20d1f2f0e8e1eee6e820e2edf3f6e82c20e2e5fef2fa20f120eceef0ff20f1f2f0e5ebe0ece820ede020f5f0e0e1f0fbff20efebfaeafb20c8e3eef0e5e2fb";
        assertEq(message.length, 72);
        assertEq(
            hypericum.gost256(message),
            0x9dd2fe4e90409e5da87f53976d7405b0c0cac628fc669a741d50063c557e8f50
        );
    }

    function test_Gost512_QAppC_M1() public view {
        bytes memory message = bytes(
            "012345678901234567890123456789012345678901234567890123456789012"
        );
        (bytes32 d0, bytes32 d1) = hypericum.gost512(message);
        assertEq(
            abi.encodePacked(d0, d1),
            hex"1b54d01a4af5b9d5cc3d86d68d285462b19abc2475222f35c085122be4ba1ffa00ad30f8767b3a82384c6574f024c311e2a481332b08ef7f41797891c1646f48"
        );
    }

    function test_Gost512_QAppC_M2() public view {
        bytes memory message = hex"d1e520e2e5f2f0e82c20d1f2f0e8e1eee6e820e2edf3f6e82c20e2e5fef2fa20f120eceef0ff20f1f2f0e5ebe0ece820ede020f5f0e0e1f0fbff20efebfaeafb20c8e3eef0e5e2fb";
        (bytes32 d0, bytes32 d1) = hypericum.gost512(message);
        assertEq(
            abi.encodePacked(d0, d1),
            hex"1e88e62226bfca6f9994f1f2d51569e0daf8475a3b0fe61a5300eee46d961376035fe83549ada2b8620fcd7c496ce5b33f0cb9dddc2b6460143b03dabac9fb28"
        );
    }

    function test_ThL_UsesExactCPreimageOrder() public view {
        bytes32 pkSeed = bytes32(uint256(0x11));
        bytes memory adrs = hex"00000001010203040506070800000003000000020000000700000009";
        bytes memory nodes = new bytes(64 * 32);
        for (uint256 i = 0; i < nodes.length; i++) {
            nodes[i] = bytes1(uint8(i));
        }

        bytes32 expected = hypericum.gost256(
            abi.encodePacked(pkSeed, bytes32(0), adrs, nodes)
        );
        assertEq(hypericum.thL(pkSeed, adrs, nodes), expected);
    }

    function test_ThL_RejectsWrongLength() public {
        bytes memory adrs = new bytes(28);
        bytes memory wrongLength = new bytes(2047);
        vm.expectRevert(
            abi.encodeWithSelector(
                HypericumHashPrimitives.InvalidThLLength.selector,
                wrongLength.length
            )
        );
        hypericum.thL(bytes32(0), adrs, wrongLength);
    }

    function test_ThK_UsesExactCPreimageOrder() public view {
        bytes32 pkSeed = bytes32(uint256(0x11));
        bytes memory adrs = hex"00000001010203040506070800000007000000020000000300000004";
        bytes memory nodes = new bytes(14 * 32);
        for (uint256 i = 0; i < nodes.length; i++) {
            nodes[i] = bytes1(uint8(255 - (i % 256)));
        }

        bytes32 expected = hypericum.gost256(
            abi.encodePacked(pkSeed, bytes32(0), adrs, nodes)
        );
        assertEq(hypericum.thK(pkSeed, adrs, nodes), expected);
    }

    function test_ThK_RejectsWrongProfileLength() public {
        bytes memory adrs = new bytes(28);
        bytes memory wrongLength = new bytes(15 * 32);
        vm.expectRevert(
            abi.encodeWithSelector(
                HypericumHashPrimitives.InvalidThKLength.selector,
                wrongLength.length
            )
        );
        hypericum.thK(bytes32(0), adrs, wrongLength);
    }

    function test_EncodeAdrs_WotsHashWords() public view {
        bytes memory encoded = hypericum.encodeAdrs(
            1, 0x0102030405060708, 0, 9, 10, 11
        );
        assertEq(
            encoded,
            hex"00000001010203040506070800000000000000090000000a0000000b"
        );
    }

    function test_EncodeAdrs_ForsTreeWords() public view {
        bytes memory encoded = hypericum.encodeAdrs(
            2, 0x1112131415161718, 3, 4, 5, 6
        );
        assertEq(
            encoded,
            hex"00000002111213141516171800000003000000040000000500000006"
        );
    }

    function test_EncodeAdrs_ZeroesUnusedUnionFields() public view {
        bytes memory wotsPk = hypericum.encodeAdrs(1, 2, 1, 3, 5, 6);
        assertEq(
            wotsPk,
            hex"00000001000000000000000200000001000000030000000000000000"
        );

        bytes memory keygenWots = hypericum.encodeAdrs(1, 2, 6, 3, 5, 6);
        assertEq(
            keygenWots,
            hex"00000001000000000000000200000006000000030000000500000000"
        );
    }

    function test_EncodeAdrs_RejectsUnknownType() public {
        vm.expectRevert(
            abi.encodeWithSelector(HypericumHashPrimitives.InvalidAddressType.selector, uint32(8))
        );
        hypericum.encodeAdrs(0, 0, 8, 0, 0, 0);
    }

    function test_EncodeAdrs_Is28BytesAndBigEndian() public view {
        bytes memory encoded = hypericum.encodeAdrs(
            1,
            0x0102030405060708,
            2, 
            0x11223344,
            5,
            6
        );
        assertEq(encoded.length, 28);
        assertEq(
            encoded,
            hex"00000001010203040506070800000002000000000000000500000006"
        );
    }

    function test_F_UsesExactCPreimageOrder() public view {
        bytes32 pkSeed = bytes32(uint256(0x11));
        bytes memory adrs = hex"00000001010203040506070800000000000000020000000300000004";
        bytes32 m = bytes32(uint256(0x22));

        bytes32 expected = hypericum.gost256(
            abi.encodePacked(pkSeed, bytes32(0), adrs, m)
        );
        assertEq(hypericum.f(pkSeed, adrs, m), expected);
    }

    function test_HNode_UsesExactCPreimageOrder() public view {
        bytes32 pkSeed = bytes32(uint256(0x11));
        bytes memory adrs = hex"00000001010203040506070800000002000000000000000000000001";
        bytes32 salt = bytes32(uint256(0x33));
        bytes32 m = bytes32(uint256(0x44));

        bytes32 expected = hypericum.gost256(
            abi.encodePacked(pkSeed, bytes32(0), adrs, salt, m)
        );
        assertEq(hypericum.hNode(pkSeed, adrs, salt, m), expected);
    }

    function test_HMsg_UsesStreebog512AndCFieldOrder() public view {
        bytes32 rnd = bytes32(uint256(0x55));
        bytes32 pkSeed = bytes32(uint256(0x11));
        bytes32 pkRoot = bytes32(uint256(0x66));
        bytes4 sigS = 0x01020304;
        bytes memory message = bytes("Hypericum message test");

        bytes memory preimage = abi.encodePacked(
            rnd, bytes32(0), pkSeed, pkRoot, sigS, message
        );
        (bytes32 expected0, bytes32 expected1) = hypericum.gost512(preimage);
        (bytes32 got0, bytes32 got1) =
            hypericum.hMsg(rnd, pkSeed, pkRoot, sigS, message);

        assertEq(got0, expected0);
        assertEq(got1, expected1);
    }

    function test_HSelect_UsesFourByteSaltThenMessage() public view {
        bytes32 pkSeed = bytes32(uint256(0x11));
        bytes memory adrs = hex"00000001010203040506070800000002000000000000000000000001";
        bytes4 salt = 0xa1b2c3d4;
        bytes32 m = bytes32(uint256(0x77));

        bytes32 expected = hypericum.gost256(
            abi.encodePacked(pkSeed, bytes32(0), adrs, salt, m)
        );
        assertEq(hypericum.hSelect(pkSeed, adrs, salt, m), expected);
    }


    function test_PRF_UsesExactReferencePreimageOrder() public view {
        bytes32 skSeed = bytes32(uint256(0x88));
        bytes32 pkSeed = bytes32(uint256(0x11));
        bytes memory adrs = hex"00000001010203040506070800000001000000020000000300000004";
        bytes32 expected = hypericum.gost256(
            abi.encodePacked(skSeed, bytes32(0), pkSeed, adrs)
        );
        bytes32 got = HypericumSecretPrimitives.prf(
            IHypericumHash(address(hypericum)), skSeed, pkSeed, adrs
        );
        assertEq(got, expected);
    }

    function test_PRFMsg_UsesExactReferencePreimageOrder() public view {
        bytes32 skPrf = bytes32(uint256(0x99));
        bytes32 pkSeed = bytes32(uint256(0x11));
        bytes32 nonce = bytes32(uint256(0xaa));
        bytes memory message = bytes("Hypericum signing message");
        bytes32 expected = hypericum.gost256(
            abi.encodePacked(skPrf, bytes32(0), pkSeed, nonce, message)
        );
        bytes32 got = HypericumSecretPrimitives.prfMsg(
            IHypericumHash(address(hypericum)), skPrf, pkSeed, nonce, message
        );
        assertEq(got, expected);
    }

    function test_DRBG_ExpandFreshEntropy_Uses63ByteU() public view {
        bytes32 entropy = 0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;
        bytes32 expected = hypericum.gost256(
            abi.encodePacked(entropy, bytes30(0), bytes1(0x01))
        );
        bytes32 got = HypericumDRBG.expandFreshEntropy32(
            IHypericumHash(address(hypericum)), entropy
        );
        assertEq(got, expected);
    }

    function test_DRBG_FreshEntropyMode_ThreeIndependentSamples() public view {
        bytes32 e0 = bytes32(uint256(0xbb));
        bytes32 e1 = bytes32(uint256(0xcc));
        bytes32 e2 = bytes32(uint256(0xdd));

        (bytes32 skSeed, bytes32 skPrf, bytes32 pkSeed) =
            HypericumDRBG.deriveThreeKeySeedsFromFreshEntropy(
                IHypericumHash(address(hypericum)), e0, e1, e2
            );

        assertEq(skSeed, HypericumDRBG.expandFreshEntropy32(IHypericumHash(address(hypericum)), e0));
        assertEq(skPrf, HypericumDRBG.expandFreshEntropy32(IHypericumHash(address(hypericum)), e1));
        assertEq(pkSeed, HypericumDRBG.expandFreshEntropy32(IHypericumHash(address(hypericum)), e2));
        assertTrue(skSeed != skPrf && skPrf != pkSeed && skSeed != pkSeed);
    }

    function test_DRBG_DeterministicSeedMode_ThreeOutputs() public view {
        bytes32 initialState = bytes32(uint256(0xee));
        (bytes32 skSeed, bytes32 skPrf, bytes32 pkSeed) =
            HypericumDRBG.deriveThreeKeySeeds(
                IHypericumHash(address(hypericum)), initialState
            );

        (bytes32 state1, bytes32 expectedSkSeed) =
            HypericumDRBG.nextSeeded32(IHypericumHash(address(hypericum)), initialState);
        (bytes32 state2, bytes32 expectedSkPrf) =
            HypericumDRBG.nextSeeded32(IHypericumHash(address(hypericum)), state1);
        (, bytes32 expectedPkSeed) =
            HypericumDRBG.nextSeeded32(IHypericumHash(address(hypericum)), state2);

        assertEq(skSeed, expectedSkSeed);
        assertEq(skPrf, expectedSkPrf);
        assertEq(pkSeed, expectedPkSeed);
        assertTrue(skSeed != skPrf && skPrf != pkSeed && skSeed != pkSeed);
    }

    function test_M25620_ProfileLayout() public pure {
        assertEq(HypericumParamsM25620.publicKeyBytes(), 64);
        assertEq(HypericumParamsM25620.secretKeyBytes(), 128);
        assertEq(HypericumParamsM25620.forsSignatureBytes(), 8512);
        assertEq(HypericumParamsM25620.xmssmtSignatureBytes(), 4936);
        assertEq(HypericumParamsM25620.signatureBytes(), 13484);
        assertEq(HypericumParamsM25620.sigHtOffset(), 8548);
        assertEq(HypericumParamsM25620.skSeedOffset(), 0);
        assertEq(HypericumParamsM25620.skPrfOffset(), 32);
        assertEq(HypericumParamsM25620.skPkSeedOffset(), 64);
        assertEq(HypericumParamsM25620.skPkRootOffset(), 96);
        assertEq(HypericumParamsM25620.pkSeedOffset(), 0);
        assertEq(HypericumParamsM25620.pkRootOffset(), 32);
    }

    function test_M25620_DigestCondition() public pure {
        bytes memory digest = new bytes(64);
        assertTrue(HypericumParamsM25620.digestCondition(digest));
        digest[31] = 0x10;
        assertTrue(HypericumParamsM25620.digestCondition(digest));
        digest[31] = 0x01;
        assertFalse(HypericumParamsM25620.digestCondition(digest));
        digest[31] = 0;
        digest[32] = bytes1(uint8(1));
        assertFalse(HypericumParamsM25620.digestCondition(digest));
        digest[32] = 0;
        digest[33] = 0x04;
        assertFalse(HypericumParamsM25620.digestCondition(digest));
    }

    function testFuzz_AdrsLengthMustBe28(bytes memory adrs) public {
        vm.assume(adrs.length != 28);
        vm.expectRevert(
            abi.encodeWithSelector(
                HypericumHashPrimitives.InvalidAddressLength.selector,
                adrs.length
            )
        );
        hypericum.f(bytes32(0), adrs, bytes32(0));
    }
}
