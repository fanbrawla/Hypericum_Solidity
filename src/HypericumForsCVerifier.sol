// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {IHypericumForsHash} from "./IHypericumForsHash.sol";
import {HypericumParamsM25620} from "./HypericumParamsM25620.sol";

contract HypericumForsCVerifier {
    error InvalidHashPrimitivesAddress();

    uint256 public constant N_BYTES = 32;
    uint256 public constant ADRS_BYTES = 28;
    uint256 public constant TREE_COUNT = 14;
    uint256 public constant TREE_HEIGHT = 18; 
    uint256 public constant TREE_SIZE = 1 << TREE_HEIGHT;
    uint256 public constant MESSAGE_BITS = TREE_COUNT * TREE_HEIGHT; 
    uint256 public constant ROOTS_BYTES = TREE_COUNT * N_BYTES; 
    uint256 public constant BYTES_PER_TREE = (TREE_HEIGHT + 1) * N_BYTES;
    uint256 public constant FORS_SIGNATURE_BYTES = TREE_COUNT * BYTES_PER_TREE; 

    uint32 private constant ADRS_FORS_TREE = 3;
    uint32 private constant ADRS_FORS_ROOTS = 4;

    IHypericumForsHash public immutable hashPrimitives;

    constructor(address hashPrimitivesAddress) {
        if (hashPrimitivesAddress == address(0)) {
            revert InvalidHashPrimitivesAddress();
        }
        hashPrimitives = IHypericumForsHash(hashPrimitivesAddress);
    }

    function pkFromSig(
        bytes32 digest,
        bytes32 pkSeed,
        uint32 layerAddress,
        uint64 treeAddress,
        uint32 keypairAddress,
        bytes calldata signature
    ) external view returns (bool valid, bytes32 forsPublicKey) {
        if (signature.length != FORS_SIGNATURE_BYTES) {
            return (false, bytes32(0));
        }

        bytes memory roots = new bytes(ROOTS_BYTES);
        bytes memory treeAdrs = _newAdrs(
            layerAddress,
            treeAddress,
            ADRS_FORS_TREE,
            keypairAddress,
            0,
            0
        );

        for (uint256 treeNo; treeNo < TREE_COUNT; ++treeNo) {
            uint32 leafIndex = _messageToIndex(digest, treeNo);
            uint32 absoluteIndex = uint32(treeNo * TREE_SIZE) + leafIndex;


            uint256 recordOffset = treeNo * BYTES_PER_TREE;
            bytes32 secretValue;
            assembly ("memory-safe") {
                secretValue := calldataload(add(signature.offset, recordOffset))
            }

            _setAdrsWord(treeAdrs, 20, 0); 
            _setAdrsWord(treeAdrs, 24, absoluteIndex);
            bytes32 node = hashPrimitives.f(pkSeed, treeAdrs, secretValue);

            uint32 nodeIndex = absoluteIndex;
            for (uint256 level; level < TREE_HEIGHT; ++level) {
                bytes32 authNode;
                uint256 authOffset = recordOffset + (level + 1) * N_BYTES;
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

            assembly ("memory-safe") {
                mstore(add(add(roots, 32), mul(treeNo, 32)), node)
            }
        }

        bytes memory rootsAdrs = _newAdrs(
            layerAddress,
            treeAddress,
            ADRS_FORS_ROOTS,
            keypairAddress,
            0,
            0
        );
        forsPublicKey = hashPrimitives.thK(pkSeed, rootsAdrs, roots);
        return (true, forsPublicKey);
    }

    function _messageToIndex(bytes32 digest, uint256 treeNo)
        private
        pure
        returns (uint32 index)
    {
        uint256 bitOffset = treeNo * TREE_HEIGHT;
        uint256 shift = 256 - bitOffset - TREE_HEIGHT;
        uint256 mask = (uint256(1) << TREE_HEIGHT) - 1;
        index = uint32((uint256(digest) >> shift) & mask);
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
