// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {IHypericumWotsHash} from "./IHypericumWotsHash.sol";

contract HypericumWotsCVerifier {
    error InvalidHashPrimitivesAddress();

    uint256 public constant N_BYTES = 32;
    uint256 public constant L = 64;
    uint256 public constant W = 16;
    uint256 public constant WOTS_SIGNATURE_BYTES = L * N_BYTES + 4;
    uint256 public constant WOTS_ELEMENTS_BYTES = L * N_BYTES;
    uint256 public constant ADRS_BYTES = 28;
    uint256 public constant WOTS_CHECKSUM_TARGET = ((W - 1) * L) >> 1; // 480

    uint32 private constant ADRS_WOTS_HASH = 0;
    uint32 private constant ADRS_WOTS_PK = 1;
    uint32 private constant ADRS_SIGN_MSG_WOTS = 5;

    IHypericumWotsHash public immutable hashPrimitives;

    constructor(address hashPrimitivesAddress) {
        if (hashPrimitivesAddress == address(0)) {
            revert InvalidHashPrimitivesAddress();
        }
        hashPrimitives = IHypericumWotsHash(hashPrimitivesAddress);
    }

    function pkFromSig(
        bytes32 message,
        bytes32 pkSeed,
        uint32 layerAddress,
        uint64 treeAddress,
        uint32 keypairAddress,
        bytes calldata signature
    ) external view returns (bool valid, bytes32 leafPublicKey) {
        if (signature.length != WOTS_SIGNATURE_BYTES) {
            return (false, bytes32(0));
        }

        bytes32 saltWord;
        assembly ("memory-safe") {
            saltWord := calldataload(add(signature.offset, 2048))
        }
        bytes4 salt = bytes4(saltWord);

        bytes memory signMsgAdrs = _newAdrs(
            layerAddress,
            treeAddress,
            ADRS_SIGN_MSG_WOTS,
            keypairAddress,
            0,
            0
        );
        bytes32 digest = hashPrimitives.hSelect(pkSeed, signMsgAdrs, salt, message);

        uint256 digitSum = 0;
        for (uint256 i; i < N_BYTES; ++i) {
            uint8 b = uint8(digest[i]);
            digitSum += uint256(b >> 4) + uint256(b & 0x0f);
        }

        if (digitSum != WOTS_CHECKSUM_TARGET) {
            return (false, bytes32(0));
        }

        bytes memory chainAdrs = _newAdrs(
            layerAddress,
            treeAddress,
            ADRS_WOTS_HASH,
            keypairAddress,
            0,
            0
        );
        bytes memory publicKeyElements = new bytes(WOTS_ELEMENTS_BYTES);

        for (uint256 i; i < L; ++i) {
            uint8 packed = uint8(digest[i >> 1]);
            uint32 digit = (i & 1) == 0 ? uint32(packed >> 4) : uint32(packed & 0x0f);

            bytes32 element;
            assembly ("memory-safe") {
                element := calldataload(add(signature.offset, mul(i, 32)))
            }

            _setAdrsWord(chainAdrs, 20, uint32(i));

            for (uint32 step = digit; step < 15; ++step) {
                _setAdrsWord(chainAdrs, 24, step);
                element = hashPrimitives.f(pkSeed, chainAdrs, element);
            }

            assembly ("memory-safe") {
                mstore(add(add(publicKeyElements, 32), mul(i, 32)), element)
            }
        }

        bytes memory wotsPkAdrs = _newAdrs(
            layerAddress,
            treeAddress,
            ADRS_WOTS_PK,
            keypairAddress,
            0,
            0
        );
        leafPublicKey = hashPrimitives.thL(pkSeed, wotsPkAdrs, publicKeyElements);
        return (true, leafPublicKey);
    }

    function _newAdrs(
        uint32 layerAddress,
        uint64 treeAddress,
        uint32 addressType,
        uint32 keypairAddress,
        uint32 suffix0,
        uint32 suffix1
    ) private pure returns (bytes memory adrs) {
        adrs = new bytes(64);
        assembly ("memory-safe") {
            mstore(adrs, 28)
            let p := add(adrs, 32)
            mstore(p, shl(224, layerAddress))
            mstore(add(p, 4), shl(192, treeAddress))
            mstore(add(p, 12), shl(224, addressType))
            mstore(add(p, 16), shl(224, keypairAddress))
            mstore(add(p, 20), shl(224, suffix0))
            mstore(add(p, 24), shl(224, suffix1))
        }
    }

    function _setAdrsWord(bytes memory adrs, uint256 byteOffset, uint32 value)
        private
        pure
    {
        assembly ("memory-safe") {
            mstore(add(add(adrs, 32), byteOffset), shl(224, value))
        }
    }
}
