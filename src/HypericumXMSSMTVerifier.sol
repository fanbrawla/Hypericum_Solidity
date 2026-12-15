// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {IHypericumForsHash} from "./IHypericumForsHash.sol";
import {HypericumWotsCVerifier} from "./HypericumWotsCVerifier.sol";

contract HypericumXMSSMTVerifier {
    error InvalidHashPrimitivesAddress();

    uint256 public constant N_BYTES = 32;
    uint256 public constant L = 64;
    uint256 public constant H_PRIME = 13;
    uint256 public constant WOTS_SIGNATURE_BYTES = 64 * 32 + 4;
    uint256 public constant AUTH_PATH_BYTES = 13 * 32;
    uint256 public constant LAYER_SIGNATURE_BYTES = WOTS_SIGNATURE_BYTES + AUTH_PATH_BYTES;
    uint256 public constant XMSSMT_SIGNATURE_BYTES = 2 * LAYER_SIGNATURE_BYTES;

    uint32 private constant ADRS_TREE = 2;

    IHypericumForsHash public immutable hashPrimitives;
    HypericumWotsCVerifier public immutable wotsVerifier;

    constructor(address hashPrimitivesAddress) {
        if (hashPrimitivesAddress == address(0)) {
            revert InvalidHashPrimitivesAddress();
        }
        hashPrimitives = IHypericumForsHash(hashPrimitivesAddress);
        wotsVerifier = new HypericumWotsCVerifier(hashPrimitivesAddress);
    }

    function verify(
        bytes32 pkSeed,
        bytes32 expectedRoot,
        bytes32 message,
        uint64 treeIndex,
        uint32 leafIndex,
        bytes calldata signature
    ) external view returns (bool valid, bytes32 layer0Root, bytes32 computedRoot) {
        if (signature.length != XMSSMT_SIGNATURE_BYTES) {
            return (false, bytes32(0), bytes32(0));
        }

        (bool firstValid, bytes32 firstRoot) = _xmssPkFromSig(
            pkSeed,
            message,
            0,
            treeIndex,
            leafIndex,
            signature[:LAYER_SIGNATURE_BYTES]
        );
        if (!firstValid) {
            return (false, bytes32(0), bytes32(0));
        }
        layer0Root = firstRoot;

        uint32 nextLeaf = uint32(
            treeIndex & ((uint64(1) << uint64(H_PRIME)) - uint64(1))
        );
        uint64 nextTree = treeIndex >> H_PRIME;

        (bool secondValid, bytes32 secondRoot) = _xmssPkFromSig(
            pkSeed,
            firstRoot,
            1,
            nextTree,
            nextLeaf,
            signature[LAYER_SIGNATURE_BYTES:]
        );
        if (!secondValid) {
            return (false, layer0Root, bytes32(0));
        }

        computedRoot = secondRoot;
        return (computedRoot == expectedRoot, layer0Root, computedRoot);
    }

    function xmssPkFromSig(
        bytes32 pkSeed,
        bytes32 message,
        uint32 layerAddress,
        uint64 treeAddress,
        uint32 leafIndex,
        bytes calldata signature
    ) external view returns (bool valid, bytes32 root) {
        if (signature.length != LAYER_SIGNATURE_BYTES) {
            return (false, bytes32(0));
        }
        return _xmssPkFromSig(
            pkSeed, message, layerAddress, treeAddress, leafIndex, signature
        );
    }

    function _xmssPkFromSig(
        bytes32 pkSeed,
        bytes32 message,
        uint32 layerAddress,
        uint64 treeAddress,
        uint32 leafIndex,
        bytes calldata signature
    ) private view returns (bool valid, bytes32 root) {
        if (signature.length != LAYER_SIGNATURE_BYTES || leafIndex >= (1 << H_PRIME)) {
            return (false, bytes32(0));
        }

        (bool wotsValid, bytes32 node) = wotsVerifier.pkFromSig(
            message,
            pkSeed,
            layerAddress,
            treeAddress,
            leafIndex,
            signature[:WOTS_SIGNATURE_BYTES]
        );
        if (!wotsValid) {
            return (false, bytes32(0));
        }

        bytes memory treeAdrs = _newAdrs(
            layerAddress, treeAddress, ADRS_TREE, 0, 0, leafIndex
        );
        uint32 nodeIndex = leafIndex;

        for (uint256 level; level < H_PRIME; ++level) {
            bytes32 authNode;
            uint256 authOffset = WOTS_SIGNATURE_BYTES + level * N_BYTES;
            assembly ("memory-safe") {
                authNode := calldataload(add(signature.offset, authOffset))
            }

            nodeIndex >>= 1;
            _setAdrsWord(treeAdrs, 20, uint32(level + 1));
            _setAdrsWord(treeAdrs, 24, nodeIndex);

            if ((leafIndex & (uint32(1) << uint32(level))) == 0) {
                node = hashPrimitives.hNode(pkSeed, treeAdrs, node, authNode);
            } else {
                node = hashPrimitives.hNode(pkSeed, treeAdrs, authNode, node);
            }
        }

        return (true, node);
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
