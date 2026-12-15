// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {IHypericumBenchmarkHash} from "./IHypericumBenchmarkHash.sol";
import {HypericumGenerationPrimitivesM25620} from "./HypericumGenerationPrimitivesM25620.sol";

contract HypericumKeygenGasBenchmarkM25620 {
    uint8 public constant FULL_XMSS_HEIGHT = 13;
    uint256 public constant WOTS_HASHES_PER_LEAF = 1025;

    error InvalidHashPrimitivesAddress();
    error InvalidTreeHeight(uint256 supplied, uint256 maximum);
    error InvalidLayer(uint256 supplied);
    error InvalidLeafIndex(uint256 supplied);

    IHypericumBenchmarkHash public immutable hasher;

    constructor(address hashPrimitivesAddress) {
        if (hashPrimitivesAddress == address(0)) revert InvalidHashPrimitivesAddress();
        hasher = IHypericumBenchmarkHash(hashPrimitivesAddress);
    }

    function generateWotsLeaf(
        bytes32 skSeed,
        bytes32 pkSeed,
        uint32 layer,
        uint64 tree,
        uint32 leafIndex
    ) external view returns (bytes32) {
        if (layer >= 2) revert InvalidLayer(layer);
        if (leafIndex >= (uint32(1) << FULL_XMSS_HEIGHT)) {
            revert InvalidLeafIndex(leafIndex);
        }
        return HypericumGenerationPrimitivesM25620.wotsPublicLeaf(
            hasher, skSeed, pkSeed, layer, tree, leafIndex
        );
    }

    function generateXmssRoot(
        bytes32 skSeed,
        bytes32 pkSeed,
        uint32 layer,
        uint64 tree,
        uint32 startIndex,
        uint8 targetHeight
    ) external view returns (bytes32) {
        if (layer >= 2) revert InvalidLayer(layer);
        return HypericumGenerationPrimitivesM25620.xmssTreeHash(
            hasher, skSeed, pkSeed, layer, tree, startIndex, targetHeight
        );
    }
    function generateKeyPair(
        bytes32 skSeed,
        bytes32 skPrf,
        bytes32 pkSeed
    ) external view returns (bytes memory secretKey, bytes memory publicKey) {
        bytes32 pkRoot = HypericumGenerationPrimitivesM25620.xmssTreeHash(
            hasher, skSeed, pkSeed, 1, 0, 0, FULL_XMSS_HEIGHT
        );
        publicKey = abi.encodePacked(pkSeed, pkRoot);
        secretKey = abi.encodePacked(skSeed, skPrf, publicKey);
    }


    function operationCounts(uint8 targetHeight)
        external
        pure
        returns (
            uint256 prfCalls,
            uint256 fCalls,
            uint256 thlCalls,
            uint256 hNodeCalls,
            uint256 totalCalls
        )
    {
        (prfCalls, fCalls, thlCalls, hNodeCalls) = _operationCounts(targetHeight);
        totalCalls = prfCalls + fCalls + thlCalls + hNodeCalls;
    }

    function estimateGas(
        uint8 targetHeight,
        uint256 prfGas,
        uint256 fGas,
        uint256 thlGas,
        uint256 hNodeGas
    ) external pure returns (uint256 estimatedGas) {
        (
            uint256 prfCalls,
            uint256 fCalls,
            uint256 thlCalls,
            uint256 hNodeCalls
        ) = _operationCounts(targetHeight);
        estimatedGas = prfCalls * prfGas + fCalls * fGas +
            thlCalls * thlGas + hNodeCalls * hNodeGas;
    }

    function _operationCounts(uint8 targetHeight)
        private
        pure
        returns (
            uint256 prfCalls,
            uint256 fCalls,
            uint256 thlCalls,
            uint256 hNodeCalls
        )
    {
        if (targetHeight > FULL_XMSS_HEIGHT) {
            revert InvalidTreeHeight(targetHeight, FULL_XMSS_HEIGHT);
        }
        uint256 leaves = uint256(1) << targetHeight;
        prfCalls = leaves * 64;
        fCalls = leaves * 64 * 15;
        thlCalls = leaves;
        hNodeCalls = leaves - 1;
    }
}
