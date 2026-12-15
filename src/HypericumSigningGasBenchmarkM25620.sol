// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {IHypericumBenchmarkHash} from "./IHypericumBenchmarkHash.sol";
import {HypericumGenerationPrimitivesM25620} from "./HypericumGenerationPrimitivesM25620.sol";

contract HypericumSigningGasBenchmarkM25620 {
    uint256 public constant SECRET_KEY_BYTES = 128;
    uint256 public constant FORS_SIGNATURE_BYTES = 8512;
    uint256 public constant XMSS_LAYER_SIGNATURE_BYTES = 2468;
    uint256 public constant XMSSMT_SIGNATURE_BYTES = 4936;
    uint256 public constant SIGNATURE_BYTES = 13484;
    uint32 public constant SIGN_MAX_ITERATIONS = 23258071;
    uint32 public constant FORS_TREE_SIZE = 1 << 18;
    uint8 public constant XMSS_HEIGHT = 13;
    uint8 public constant FORS_HEIGHT = 18;
    uint32 private constant ADRS_WOTS_HASH = 0;
    uint32 private constant ADRS_WOTS_PK = 1;
    uint32 private constant ADRS_TREE = 2;
    uint32 private constant ADRS_FORS_TREE = 3;
    uint32 private constant ADRS_FORS_ROOTS = 4;
    uint32 private constant ADRS_SIGN_MSG_WOTS = 5;
    uint32 private constant ADRS_KEYGEN_FORS = 7;
    bytes32 private constant ZERO32 = bytes32(0);
    bytes32 private constant OPT =
        0x5475726368656e6b6f7c4b5544494e4f567c477265626e65767c514150500d0a;

    error InvalidHashPrimitivesAddress();
    error InvalidSecretKeyLength(uint256 actual);
    error InvalidDigestSuffix();
    error NoHMsgSaltFound(uint32 attempts);
    error InvalidTreeNumber(uint256 treeNo);
    error InvalidWotsChecksum();
    error InvalidXmssLayer(uint256 layer);
    error InvalidXmssLeafIndex(uint256 leafIndex);
    error InvalidForsLeafIndex(uint256 leafIndex);
    error InvalidAuthLevel(uint256 level, uint256 maxExclusive);

    IHypericumBenchmarkHash public immutable hasher;

    constructor(address hashPrimitivesAddress) {
        if (hashPrimitivesAddress == address(0)) revert InvalidHashPrimitivesAddress();
        hasher = IHypericumBenchmarkHash(hashPrimitivesAddress);
    }

    function signWots(
        bytes32 skSeed,
        bytes32 pkSeed,
        bytes32 message,
        uint32 layer,
        uint64 tree,
        uint32 keypairIndex
    ) external view returns (bytes memory signature, uint32 saltAttempts) {
        if (layer >= 2) revert InvalidXmssLayer(layer);
        if (keypairIndex >= (uint32(1) << XMSS_HEIGHT)) {
            revert InvalidXmssLeafIndex(keypairIndex);
        }
        return HypericumGenerationPrimitivesM25620.wotsSign(
            hasher, skSeed, pkSeed, message, layer, tree, keypairIndex
        );
    }

    function signForsAuthNode(
        bytes32 skSeed,
        bytes32 pkSeed,
        uint32 layer,
        uint64 tree,
        uint32 keypairIndex,
        uint32 treeNo,
        uint32 leafIndex,
        uint8 level
    ) external view returns (bytes32) {
        if (treeNo >= 14) revert InvalidTreeNumber(treeNo);
        if (keypairIndex >= (uint32(1) << XMSS_HEIGHT)) {
            revert InvalidXmssLeafIndex(keypairIndex);
        }
        if (leafIndex >= FORS_TREE_SIZE) revert InvalidForsLeafIndex(leafIndex);
        if (level >= FORS_HEIGHT) revert InvalidAuthLevel(level, FORS_HEIGHT);
        uint32 siblingSubtree = (leafIndex >> level) ^ 1;
        uint32 start = treeNo * FORS_TREE_SIZE +
            (siblingSubtree << level);
        return HypericumGenerationPrimitivesM25620.forsTreeHash(
            hasher, skSeed, pkSeed, layer, tree, keypairIndex, start, level
        );
    }

    function signXmssAuthNode(
        bytes32 skSeed,
        bytes32 pkSeed,
        uint32 layer,
        uint64 tree,
        uint32 leafIndex,
        uint8 level
    ) external view returns (bytes32) {
        if (layer >= 2) revert InvalidXmssLayer(layer);
        if (leafIndex >= (uint32(1) << XMSS_HEIGHT)) {
            revert InvalidXmssLeafIndex(leafIndex);
        }
        if (level >= XMSS_HEIGHT) revert InvalidAuthLevel(level, XMSS_HEIGHT);
        uint32 siblingSubtree = (leafIndex >> level) ^ 1;
        uint32 start = siblingSubtree << level;
        return HypericumGenerationPrimitivesM25620.xmssTreeHash(
            hasher, skSeed, pkSeed, layer, tree, start, level
        );
    }

    function signFors(
        bytes32 skSeed,
        bytes32 pkSeed,
        bytes32 digest0,
        uint64 treeAddress,
        uint32 keypairIndex
    ) external view returns (bytes memory) {
        if (keypairIndex >= (uint32(1) << XMSS_HEIGHT)) {
            revert InvalidXmssLeafIndex(keypairIndex);
        }
        return _signFors(skSeed, pkSeed, digest0, treeAddress, keypairIndex);
    }

    function signXmssLayer(
        bytes32 skSeed,
        bytes32 pkSeed,
        bytes32 message,
        uint32 layer,
        uint64 treeAddress,
        uint32 leafIndex
    ) external view returns (bytes memory) {
        if (layer >= 2) revert InvalidXmssLayer(layer);
        if (leafIndex >= (uint32(1) << XMSS_HEIGHT)) {
            revert InvalidXmssLeafIndex(leafIndex);
        }
        return _signXmssLayer(
            skSeed, pkSeed, message, layer, treeAddress, leafIndex
        );
    }


    function signFromDigest(
        bytes calldata secretKey,
        bytes32 rnd,
        bytes4 salt,
        bytes32 digest0,
        bytes32 digest1
    ) external view returns (bytes memory signature) {
        if (secretKey.length != SECRET_KEY_BYTES) {
            revert InvalidSecretKeyLength(secretKey.length);
        }
        if (!_digestCondition(digest0, digest1)) revert InvalidDigestSuffix();

        bytes32 skSeed;
        bytes32 pkSeed;
        assembly ("memory-safe") {
            skSeed := calldataload(secretKey.offset)
            pkSeed := calldataload(add(secretKey.offset, 64))
        }
        signature = _signFromDigest(
            skSeed, pkSeed, rnd, salt, digest0, digest1
        );
    }


    function sign(
        bytes calldata secretKey,
        bytes calldata message,
        uint32 maxHMsgAttempts
    ) external view returns (bytes memory signature, uint32 hMsgAttempts) {
        if (secretKey.length != SECRET_KEY_BYTES) {
            revert InvalidSecretKeyLength(secretKey.length);
        }
        if (maxHMsgAttempts == 0 || maxHMsgAttempts > SIGN_MAX_ITERATIONS) {
            revert NoHMsgSaltFound(maxHMsgAttempts);
        }

        bytes32 skSeed;
        bytes32 skPrf;
        bytes32 pkSeed;
        bytes32 pkRoot;
        assembly ("memory-safe") {
            skSeed := calldataload(secretKey.offset)
            skPrf := calldataload(add(secretKey.offset, 32))
            pkSeed := calldataload(add(secretKey.offset, 64))
            pkRoot := calldataload(add(secretKey.offset, 96))
        }

        bytes32 rnd = hasher.gost256(
            abi.encodePacked(skPrf, ZERO32, pkSeed, OPT, message)
        );
        bytes4 salt;
        bytes32 digest0;
        bytes32 digest1;
        bool found;

        for (uint32 attempt; attempt < maxHMsgAttempts; ++attempt) {
            salt = bytes4(attempt);
            (digest0, digest1) = hasher.hMsg(
                rnd, pkSeed, pkRoot, salt, message
            );
            if (_digestCondition(digest0, digest1)) {
                hMsgAttempts = attempt + 1;
                found = true;
                break;
            }
        }
        if (!found) revert NoHMsgSaltFound(maxHMsgAttempts);

        signature = _signFromDigest(
            skSeed, pkSeed, rnd, salt, digest0, digest1
        );
    }

    function _signFromDigest(
        bytes32 skSeed,
        bytes32 pkSeed,
        bytes32 rnd,
        bytes4 salt,
        bytes32 digest0,
        bytes32 digest1
    ) private view returns (bytes memory signature) {
        uint64 treeIndex = _extractTreeIndex(digest1);
        uint32 leafIndex = _extractLeafIndex(digest1);

        bytes memory forsSignature = _signFors(
            skSeed, pkSeed, digest0, treeIndex, leafIndex
        );
        bytes32 forsPublicKey = _forsPkFromSig(
            digest0, pkSeed, treeIndex, leafIndex, forsSignature
        );

        bytes memory layer0 = _signXmssLayer(
            skSeed, pkSeed, forsPublicKey, 0, treeIndex, leafIndex
        );
        bytes32 layer0Root = _xmssRootFromSig(
            pkSeed, forsPublicKey, 0, treeIndex, leafIndex, layer0
        );

        uint32 layer1Leaf = uint32(
            treeIndex & ((uint64(1) << XMSS_HEIGHT) - 1)
        );
        uint64 layer1Tree = treeIndex >> XMSS_HEIGHT;
        bytes memory layer1 = _signXmssLayer(
            skSeed, pkSeed, layer0Root, 1, layer1Tree, layer1Leaf
        );

        signature = bytes.concat(
            abi.encodePacked(rnd, salt), forsSignature, layer0, layer1
        );
    }

    function _signFors(
        bytes32 skSeed,
        bytes32 pkSeed,
        bytes32 digest0,
        uint64 treeAddress,
        uint32 keypairIndex
    ) private view returns (bytes memory signature) {
        signature = new bytes(FORS_SIGNATURE_BYTES);
        bytes memory keygenAdrs = HypericumGenerationPrimitivesM25620.newAdrs(
            0, treeAddress, ADRS_KEYGEN_FORS, keypairIndex, 0, 0
        );
        uint256 offset;

        for (uint32 treeNo; treeNo < 14; ++treeNo) {
            uint32 index = _forsIndex(digest0, treeNo);
            uint32 absoluteLeaf = treeNo * FORS_TREE_SIZE + index;
            _setAdrsWord(keygenAdrs, 20, 0);
            _setAdrsWord(keygenAdrs, 24, absoluteLeaf);
            bytes32 selectedSecret = HypericumGenerationPrimitivesM25620.prf(
                hasher, skSeed, pkSeed, keygenAdrs
            );
            _storeWord(signature, offset, selectedSecret);
            offset += 32;

            for (uint8 level; level < FORS_HEIGHT; ++level) {
                uint32 siblingSubtree = (index >> level) ^ 1;
                uint32 start = treeNo * FORS_TREE_SIZE +
                    (siblingSubtree << level);
                bytes32 authNode =
                    HypericumGenerationPrimitivesM25620.forsTreeHash(
                        hasher,
                        skSeed,
                        pkSeed,
                        0,
                        treeAddress,
                        keypairIndex,
                        start,
                        level
                    );
                _storeWord(signature, offset, authNode);
                offset += 32;
            }
        }
    }

    function _forsPkFromSig(
        bytes32 digest0,
        bytes32 pkSeed,
        uint64 treeAddress,
        uint32 keypairIndex,
        bytes memory signature
    ) private view returns (bytes32 forsPublicKey) {
        bytes memory roots = new bytes(14 * 32);
        bytes memory adrs = HypericumGenerationPrimitivesM25620.newAdrs(
            0, treeAddress, ADRS_FORS_TREE, keypairIndex, 0, 0
        );
        uint256 offset;

        for (uint32 treeNo; treeNo < 14; ++treeNo) {
            uint32 index = _forsIndex(digest0, treeNo);
            uint32 nodeIndex = treeNo * FORS_TREE_SIZE + index;
            _setAdrsWord(adrs, 20, 0);
            _setAdrsWord(adrs, 24, nodeIndex);
            bytes32 secretLeaf = _loadWord(signature, offset);
            bytes32 node = hasher.f(pkSeed, adrs, secretLeaf);
            offset += 32;

            for (uint8 level; level < FORS_HEIGHT; ++level) {
                bytes32 auth = _loadWord(signature, offset);
                offset += 32;
                nodeIndex >>= 1;
                _setAdrsWord(adrs, 20, uint32(level) + 1);
                _setAdrsWord(adrs, 24, nodeIndex);
                if (((index >> level) & 1) == 0) {
                    node = hasher.hNode(pkSeed, adrs, node, auth);
                } else {
                    node = hasher.hNode(pkSeed, adrs, auth, node);
                }
            }
            _storeWord(roots, uint256(treeNo) * 32, node);
        }

        bytes memory rootsAdrs = HypericumGenerationPrimitivesM25620.newAdrs(
            0, treeAddress, ADRS_FORS_ROOTS, keypairIndex, 0, 0
        );
        forsPublicKey = hasher.thK(pkSeed, rootsAdrs, roots);
    }

    function _signXmssLayer(
        bytes32 skSeed,
        bytes32 pkSeed,
        bytes32 message,
        uint32 layer,
        uint64 treeAddress,
        uint32 leafIndex
    ) private view returns (bytes memory signature) {
        (bytes memory wotsSignature,) =
            HypericumGenerationPrimitivesM25620.wotsSign(
                hasher, skSeed, pkSeed, message, layer, treeAddress, leafIndex
            );
        bytes memory authPath = new bytes(XMSS_HEIGHT * 32);

        for (uint8 level; level < XMSS_HEIGHT; ++level) {
            uint32 siblingSubtree = (leafIndex >> level) ^ 1;
            uint32 start = siblingSubtree << level;
            bytes32 authNode =
                HypericumGenerationPrimitivesM25620.xmssTreeHash(
                    hasher,
                    skSeed,
                    pkSeed,
                    layer,
                    treeAddress,
                    start,
                    level
                );
            _storeWord(authPath, uint256(level) * 32, authNode);
        }
        signature = bytes.concat(wotsSignature, authPath);
    }

    function _xmssRootFromSig(
        bytes32 pkSeed,
        bytes32 message,
        uint32 layer,
        uint64 treeAddress,
        uint32 leafIndex,
        bytes memory signature
    ) private view returns (bytes32 node) {
        bytes memory signMsgAdrs = HypericumGenerationPrimitivesM25620.newAdrs(
            layer, treeAddress, ADRS_SIGN_MSG_WOTS, leafIndex, 0, 0
        );
        bytes32 saltWord = _loadWord(signature, 2048);
        bytes4 salt = bytes4(saltWord);
        bytes32 digest = hasher.hSelect(pkSeed, signMsgAdrs, salt, message);

        uint8[64] memory digits;
        uint256 sum;
        for (uint256 i; i < 32; ++i) {
            uint8 b = uint8(digest[i]);
            digits[2 * i] = b >> 4;
            digits[2 * i + 1] = b & 0x0f;
            sum += (b >> 4) + (b & 0x0f);
        }
        if (sum != 480) revert InvalidWotsChecksum();

        bytes memory elements = new bytes(64 * 32);
        bytes memory chainAdrs = HypericumGenerationPrimitivesM25620.newAdrs(
            layer, treeAddress, ADRS_WOTS_HASH, leafIndex, 0, 0
        );
        for (uint32 chain; chain < 64; ++chain) {
            bytes32 element = _loadWord(signature, uint256(chain) * 32);
            _setAdrsWord(chainAdrs, 20, chain);
            for (uint32 step = digits[chain]; step < 15; ++step) {
                _setAdrsWord(chainAdrs, 24, step);
                element = hasher.f(pkSeed, chainAdrs, element);
            }
            _storeWord(elements, uint256(chain) * 32, element);
        }

        bytes memory pkAdrs = HypericumGenerationPrimitivesM25620.newAdrs(
            layer, treeAddress, ADRS_WOTS_PK, leafIndex, 0, 0
        );
        node = hasher.thL(pkSeed, pkAdrs, elements);

        bytes memory treeAdrs = HypericumGenerationPrimitivesM25620.newAdrs(
            layer, treeAddress, ADRS_TREE, 0, 0, leafIndex
        );
        uint32 nodeIndex = leafIndex;
        for (uint8 level; level < XMSS_HEIGHT; ++level) {
            bytes32 auth = _loadWord(
                signature, 2052 + uint256(level) * 32
            );
            nodeIndex >>= 1;
            _setAdrsWord(treeAdrs, 20, uint32(level) + 1);
            _setAdrsWord(treeAdrs, 24, nodeIndex);
            if (((leafIndex >> level) & 1) == 0) {
                node = hasher.hNode(pkSeed, treeAdrs, node, auth);
            } else {
                node = hasher.hNode(pkSeed, treeAdrs, auth, node);
            }
        }
    }

    function _digestCondition(bytes32 digest0, bytes32 digest1)
        private
        pure
        returns (bool)
    {
        return (uint8(digest0[31]) & 0x0f) == 0 &&
            uint8(digest1[0]) == 0 &&
            (uint8(digest1[1]) & 0xfc) == 0;
    }

    function _extractTreeIndex(bytes32 digest1)
        private
        pure
        returns (uint64)
    {

        uint16 prefix =
            (uint16(uint8(digest1[2])) << 8) | uint16(uint8(digest1[3]));
        return uint64(prefix >> 3);
    }

    function _extractLeafIndex(bytes32 digest1)
        private
        pure
        returns (uint32)
    {
        uint32 prefix =
            (uint32(uint8(digest1[4])) << 24) |
            (uint32(uint8(digest1[5])) << 16) |
            (uint32(uint8(digest1[6])) << 8) |
            uint32(uint8(digest1[7]));
        return prefix >> 19;
    }

    function _forsIndex(bytes32 digest0, uint32 treeNo)
        private
        pure
        returns (uint32)
    {
        if (treeNo >= 14) revert InvalidTreeNumber(treeNo);
        uint256 bitOffset = uint256(treeNo) * 18;
        return uint32(
            (uint256(digest0) >> (256 - bitOffset - 18)) & ((uint256(1) << 18) - 1)
        );
    }

    function _setAdrsWord(bytes memory adrs, uint256 byteOffset, uint32 value)
        private
        pure
    {
        assembly ("memory-safe") {
            mstore(add(add(adrs, 32), byteOffset), shl(224, value))
        }
    }

    function _storeWord(bytes memory target, uint256 offset, bytes32 value)
        private
        pure
    {
        assembly ("memory-safe") {
            mstore(add(add(target, 32), offset), value)
        }
    }

    function _loadWord(bytes memory source, uint256 offset)
        private
        pure
        returns (bytes32 value)
    {
        assembly ("memory-safe") {
            value := mload(add(add(source, 32), offset))
        }
    }
}
