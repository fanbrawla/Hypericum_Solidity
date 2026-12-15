// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {IHypericumBenchmarkHash} from "./IHypericumBenchmarkHash.sol";

library HypericumGenerationPrimitivesM25620 {
    uint256 internal constant N = 32;
    uint256 internal constant L = 64;
    uint256 internal constant W = 16;
    uint256 internal constant H_PRIME = 13;
    uint256 internal constant FORS_HEIGHT = 18;
    uint256 internal constant FORS_TREES = 14;
    uint256 internal constant WOTS_CHECKSUM_TARGET = 480;
    uint256 internal constant WOTS_MAX_SALT_SEARCH = 186731;
    bytes32 internal constant ZERO32 = bytes32(0);

    error InvalidHeight(uint256 supplied, uint256 maximum);
    error MisalignedTreeStart(uint32 startIndex, uint256 height);
    error WotsSaltNotFound();
    error InvalidForsTreeNumber(uint256 treeNo);
    error InvalidTreeRange(uint32 startIndex, uint256 width);

    function newAdrs(
        uint32 layer,
        uint64 tree,
        uint32 addressType,
        uint32 keypair,
        uint32 suffix0,
        uint32 suffix1
    ) internal pure returns (bytes memory adrs) {
        adrs = new bytes(64);
        assembly ("memory-safe") {
            mstore(adrs, 28)
            let p := add(adrs, 32)
            mstore(p, shl(224, layer))
            mstore(add(p, 4), shl(192, tree))
            mstore(add(p, 12), shl(224, addressType))
            mstore(add(p, 16), shl(224, keypair))
            mstore(add(p, 20), shl(224, suffix0))
            mstore(add(p, 24), shl(224, suffix1))
        }
    }

    function prf(
        IHypericumBenchmarkHash hasher,
        bytes32 skSeed,
        bytes32 pkSeed,
        bytes memory adrs
    ) internal view returns (bytes32) {
        return hasher.gost256(abi.encodePacked(skSeed, ZERO32, pkSeed, adrs));
    }

    function wotsPublicLeaf(
        IHypericumBenchmarkHash hasher,
        bytes32 skSeed,
        bytes32 pkSeed,
        uint32 layer,
        uint64 tree,
        uint32 leafIndex
    ) internal view returns (bytes32 leaf) {
        bytes memory elements = new bytes(L * N);
        bytes memory keygenAdrs = newAdrs(layer, tree, 6, leafIndex, 0, 0);
        bytes memory chainAdrs = newAdrs(layer, tree, 0, leafIndex, 0, 0);

        for (uint32 chain; chain < L; ++chain) {
            _setWord(keygenAdrs, 20, chain);
            bytes32 element = prf(hasher, skSeed, pkSeed, keygenAdrs);
            _setWord(chainAdrs, 20, chain);
            for (uint32 step; step < W - 1; ++step) {
                _setWord(chainAdrs, 24, step);
                element = hasher.f(pkSeed, chainAdrs, element);
            }
            assembly ("memory-safe") {
                mstore(add(add(elements, 32), mul(chain, 32)), element)
            }
        }

        bytes memory pkAdrs = newAdrs(layer, tree, 1, leafIndex, 0, 0);
        leaf = hasher.thL(pkSeed, pkAdrs, elements);
    }

    function xmssTreeHash(
        IHypericumBenchmarkHash hasher,
        bytes32 skSeed,
        bytes32 pkSeed,
        uint32 layer,
        uint64 tree,
        uint32 startIndex,
        uint8 targetHeight
    ) internal view returns (bytes32 root) {
        if (targetHeight > H_PRIME) revert InvalidHeight(targetHeight, H_PRIME);
        uint32 width = uint32(1) << targetHeight;
        if ((startIndex & (width - 1)) != 0) {
            revert MisalignedTreeStart(startIndex, targetHeight);
        }
        if (uint64(startIndex) + width > (uint64(1) << H_PRIME)) {
            revert InvalidTreeRange(startIndex, width);
        }

        bytes32[14] memory stack;
        bool[14] memory occupied;

        for (uint32 i; i < width; ++i) {
            uint32 absoluteLeaf = startIndex + i;
            bytes32 node = wotsPublicLeaf(
                hasher, skSeed, pkSeed, layer, tree, absoluteLeaf
            );
            uint8 nodeHeight;
            uint32 nodeIndex = absoluteLeaf;

            while (occupied[nodeHeight]) {
                nodeIndex >>= 1;
                bytes memory treeAdrs = newAdrs(
                    layer, tree, 2, 0, uint32(nodeHeight) + 1, nodeIndex
                );
                node = hasher.hNode(pkSeed, treeAdrs, stack[nodeHeight], node);
                occupied[nodeHeight] = false;
                ++nodeHeight;
            }
            stack[nodeHeight] = node;
            occupied[nodeHeight] = true;
        }
        root = stack[targetHeight];
    }

    function forsTreeHash(
        IHypericumBenchmarkHash hasher,
        bytes32 skSeed,
        bytes32 pkSeed,
        uint32 layer,
        uint64 tree,
        uint32 keypairIndex,
        uint32 startIndex,
        uint8 targetHeight
    ) internal view returns (bytes32 root) {
        if (targetHeight > FORS_HEIGHT) {
            revert InvalidHeight(targetHeight, FORS_HEIGHT);
        }
        uint32 width = uint32(1) << targetHeight;
        if ((startIndex & (width - 1)) != 0) {
            revert MisalignedTreeStart(startIndex, targetHeight);
        }
        uint32 withinForsTree = startIndex & ((uint32(1) << FORS_HEIGHT) - 1);
        if (
            startIndex >= FORS_TREES * (uint32(1) << FORS_HEIGHT) ||
            uint64(withinForsTree) + width > (uint64(1) << FORS_HEIGHT)
        ) {
            revert InvalidTreeRange(startIndex, width);
        }

        bytes32[19] memory stack;
        bool[19] memory occupied;
        bytes memory skAdrs = newAdrs(layer, tree, 7, keypairIndex, 0, 0);
        bytes memory forsAdrs = newAdrs(layer, tree, 3, keypairIndex, 0, 0);

        for (uint32 i; i < width; ++i) {
            uint32 absoluteLeaf = startIndex + i;
            _setWord(skAdrs, 20, 0);
            _setWord(skAdrs, 24, absoluteLeaf);
            bytes32 sk = prf(hasher, skSeed, pkSeed, skAdrs);

            _setWord(forsAdrs, 20, 0);
            _setWord(forsAdrs, 24, absoluteLeaf);
            bytes32 node = hasher.f(pkSeed, forsAdrs, sk);
            uint8 nodeHeight;
            uint32 nodeIndex = absoluteLeaf;

            while (occupied[nodeHeight]) {
                nodeIndex >>= 1;
                _setWord(forsAdrs, 20, uint32(nodeHeight) + 1);
                _setWord(forsAdrs, 24, nodeIndex);
                node = hasher.hNode(pkSeed, forsAdrs, stack[nodeHeight], node);
                occupied[nodeHeight] = false;
                ++nodeHeight;
            }
            stack[nodeHeight] = node;
            occupied[nodeHeight] = true;
        }
        root = stack[targetHeight];
    }

    function wotsSign(
        IHypericumBenchmarkHash hasher,
        bytes32 skSeed,
        bytes32 pkSeed,
        bytes32 message,
        uint32 layer,
        uint64 tree,
        uint32 keypairIndex
    ) internal view returns (bytes memory signature, uint32 saltAttempts) {
        bytes memory signMsgAdrs = newAdrs(layer, tree, 5, keypairIndex, 0, 0);
        bytes32 digest;
        uint32 salt;
        uint8[64] memory digits;
        bool found;

        for (uint32 attempt; attempt < WOTS_MAX_SALT_SEARCH; ++attempt) {
            bytes4 saltBytes = bytes4(attempt);
            digest = hasher.hSelect(pkSeed, signMsgAdrs, saltBytes, message);
            uint256 sum;
            for (uint256 i; i < 32; ++i) {
                uint8 b = uint8(digest[i]);
                uint8 hi = b >> 4;
                uint8 lo = b & 0x0f;
                digits[2 * i] = hi;
                digits[2 * i + 1] = lo;
                sum += hi + lo;
            }
            if (sum == WOTS_CHECKSUM_TARGET) {
                salt = attempt;
                saltAttempts = attempt + 1;
                found = true;
                break;
            }
        }
        if (!found) revert WotsSaltNotFound();

        signature = new bytes(64 * 32 + 4);
        bytes memory keygenAdrs = newAdrs(layer, tree, 6, keypairIndex, 0, 0);
        bytes memory chainAdrs = newAdrs(layer, tree, 0, keypairIndex, 0, 0);

        for (uint32 chain; chain < L; ++chain) {
            _setWord(keygenAdrs, 20, chain);
            bytes32 element = prf(hasher, skSeed, pkSeed, keygenAdrs);
            _setWord(chainAdrs, 20, chain);
            for (uint32 step; step < digits[chain]; ++step) {
                _setWord(chainAdrs, 24, step);
                element = hasher.f(pkSeed, chainAdrs, element);
            }
            assembly ("memory-safe") {
                mstore(add(add(signature, 32), mul(chain, 32)), element)
            }
        }
        bytes4 saltWord = bytes4(salt);
        assembly ("memory-safe") {
            mstore(add(add(signature, 32), 2048), saltWord)
        }
    }

    function _setWord(bytes memory adrs, uint256 byteOffset, uint32 value)
        private
        pure
    {
        assembly ("memory-safe") {
            mstore(add(add(adrs, 32), byteOffset), shl(224, value))
        }
    }
}
