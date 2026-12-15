// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {IHypericumHMsg} from "./IHypericumHMsg.sol";
import {HypericumForsCVerifier} from "./HypericumForsCVerifier.sol";
import {HypericumXMSSMTVerifier} from "./HypericumXMSSMTVerifier.sol";

contract HypericumVerifierM25620 {
    uint256 public constant PUBLIC_KEY_BYTES = 64;
    uint256 public constant SIGNATURE_BYTES = 13_484;
    uint256 public constant SIG_R_OFFSET = 0;
    uint256 public constant SIG_S_OFFSET = 32;
    uint256 public constant SIG_FORS_OFFSET = 36;
    uint256 public constant SIG_HT_OFFSET = 8_548;
    uint256 public constant HMSG_BYTES = 64;
    uint256 public constant HYP_H_PRIME = 13;

    IHypericumHMsg public immutable hashPrimitives;
    HypericumForsCVerifier public immutable forsVerifier;
    HypericumXMSSMTVerifier public immutable xmssmtVerifier;

    error InvalidHashPrimitivesAddress();

    constructor(address hashPrimitivesAddress) {
        if (hashPrimitivesAddress == address(0)) {
            revert InvalidHashPrimitivesAddress();
        }
        hashPrimitives = IHypericumHMsg(hashPrimitivesAddress);
        forsVerifier = new HypericumForsCVerifier(hashPrimitivesAddress);
        xmssmtVerifier = new HypericumXMSSMTVerifier(hashPrimitivesAddress);
    }

    function verify(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata signature
    ) external view returns (bool) {
        (bool valid,,,,,,,) = _verifyDetailed(publicKey, message, signature);
        return valid;
    }


    function verifyDetailed(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata signature
    ) external view returns (
        bool valid,
        bytes32 digest0,
        bytes32 digest1,
        uint64 treeIndex,
        uint32 leafIndex,
        bytes32 forsPublicKey,
        bytes32 layer0Root,
        bytes32 computedRoot
    ) {
        return _verifyDetailed(publicKey, message, signature);
    }

    function _verifyDetailed(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata signature
    ) private view returns (
        bool valid,
        bytes32 digest0,
        bytes32 digest1,
        uint64 treeIndex,
        uint32 leafIndex,
        bytes32 forsPublicKey,
        bytes32 layer0Root,
        bytes32 computedRoot
    ) {
        if (publicKey.length != PUBLIC_KEY_BYTES || signature.length != SIGNATURE_BYTES) {
            return (false, 0, 0, 0, 0, 0, 0, 0);
        }

        bytes32 pkSeed;
        bytes32 pkRoot;
        bytes32 r;
        bytes4 s;
        assembly ("memory-safe") {
            pkSeed := calldataload(publicKey.offset)
            pkRoot := calldataload(add(publicKey.offset, 32))
            r := calldataload(add(signature.offset, SIG_R_OFFSET))
            s := calldataload(add(signature.offset, SIG_S_OFFSET))
        }

        (digest0, digest1) = hashPrimitives.hMsg(r, pkSeed, pkRoot, s, message);

        if (!_digestCondition(digest0, digest1)) {
            return (false, digest0, digest1, 0, 0, 0, 0, 0);
        }

        uint16 treePrefix = (uint16(uint8(digest1[2])) << 8) | uint16(uint8(digest1[3]));
        treeIndex = uint64(treePrefix >> 3);

        uint32 leafPrefix =
            (uint32(uint8(digest1[4])) << 24) |
            (uint32(uint8(digest1[5])) << 16) |
            (uint32(uint8(digest1[6])) << 8) |
            uint32(uint8(digest1[7]));
        leafIndex = leafPrefix >> 19;

        bytes calldata sigFors = signature[SIG_FORS_OFFSET:SIG_HT_OFFSET];
        (bool forsValid, bytes32 recoveredForsPk) = forsVerifier.pkFromSig(
            digest0, pkSeed, 0, treeIndex, leafIndex, sigFors
        );
        if (!forsValid) {
            return (false, digest0, digest1, treeIndex, leafIndex, 0, 0, 0);
        }
        forsPublicKey = recoveredForsPk;

        bytes calldata sigHt = signature[SIG_HT_OFFSET:];
        (bool xmssValid, bytes32 root0, bytes32 finalRoot) = xmssmtVerifier.verify(
            pkSeed, pkRoot, forsPublicKey, treeIndex, leafIndex, sigHt
        );
        layer0Root = root0;
        computedRoot = finalRoot;
        return (
            xmssValid,
            digest0,
            digest1,
            treeIndex,
            leafIndex,
            forsPublicKey,
            layer0Root,
            computedRoot
        );
    }

    function _digestCondition(bytes32 d0, bytes32 d1) private pure returns (bool) {
        return (uint8(d0[31]) & 0x0f) == 0 && uint8(d1[0]) == 0 &&
            (uint8(d1[1]) & 0xfc) == 0;
    }
}
