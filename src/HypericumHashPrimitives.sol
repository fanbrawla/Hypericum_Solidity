// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {StreebogHash} from "./StreebogHash.sol";
import {IHypericumHash} from "./IHypericumHash.sol";

contract HypericumHashPrimitives is IHypericumHash {
    error InvalidStreebogAddress();
    error InvalidAddressLength(uint256 actual);
    error InvalidAddressType(uint32 actual);
    error InvalidThLLength(uint256 actual);
    error InvalidNodeStringLength(uint256 actual);
    error InvalidThKLength(uint256 actual);

    StreebogHash public immutable streebog;

    bytes32 private constant ZERO32 = bytes32(0);
    uint256 public constant ADRS_BYTES = 28;
    uint256 public constant N_BYTES = 32;
    uint256 public constant HYP_L = 64;
    uint256 public constant HYP_K_HATCH = 14;

    uint32 public constant ADRS_WOTS_HASH = 0;
    uint32 public constant ADRS_WOTS_PK = 1;
    uint32 public constant ADRS_TREE = 2;
    uint32 public constant ADRS_FORS_TREE = 3;
    uint32 public constant ADRS_FORS_ROOTS = 4;
    uint32 public constant ADRS_SIGN_MSG_WOTS = 5;
    uint32 public constant ADRS_KEYGEN_WOTS = 6;
    uint32 public constant ADRS_KEYGEN_FORS = 7;

    constructor(address streebogAddress) {
        if (streebogAddress == address(0)) revert InvalidStreebogAddress();
        streebog = StreebogHash(streebogAddress);
    }

    function gost256(bytes calldata message) external view override returns (bytes32) {
        bytes memory copied = message;
        return _gost256(copied);
    }

    function gost512(bytes calldata message)
        external
        view
        override
        returns (bytes32 digest0, bytes32 digest1)
    {
        bytes memory copied = message;
        return _gost512(copied);
    }

    function f(bytes32 pkSeed, bytes calldata adrs, bytes32 m)
        external
        view
        returns (bytes32)
    {
        _checkAdrs(adrs);
        return _gost256(abi.encodePacked(pkSeed, ZERO32, adrs, m));
    }

    function hNode(bytes32 pkSeed, bytes calldata adrs, bytes32 salt, bytes32 m)
        external
        view
        returns (bytes32)
    {
        _checkAdrs(adrs);
        return _gost256(abi.encodePacked(pkSeed, ZERO32, adrs, salt, m));
    }

    function thL(bytes32 pkSeed, bytes calldata adrs, bytes calldata m)
        external
        view
        returns (bytes32)
    {
        _checkAdrs(adrs);
        if (m.length != HYP_L * N_BYTES) revert InvalidThLLength(m.length);
        return _gost256(abi.encodePacked(pkSeed, ZERO32, adrs, m));
    }

    function thK(bytes32 pkSeed, bytes calldata adrs, bytes calldata m)
        external
        view
        returns (bytes32)
    {
        _checkAdrs(adrs);
        if (m.length != HYP_K_HATCH * N_BYTES) revert InvalidThKLength(m.length);
        return _gost256(abi.encodePacked(pkSeed, ZERO32, adrs, m));
    }

    function hMsg(
        bytes32 rnd,
        bytes32 pkSeed,
        bytes32 pkRoot,
        bytes4 sigS,
        bytes calldata message
    ) external view returns (bytes32 digest0, bytes32 digest1) {
        return _gost512(
            abi.encodePacked(rnd, ZERO32, pkSeed, pkRoot, sigS, message)
        );
    }

    function hSelect(bytes32 pkSeed, bytes calldata adrs, bytes4 salt, bytes32 m)
        external
        view
        returns (bytes32)
    {
        _checkAdrs(adrs);
        return _gost256(abi.encodePacked(pkSeed, ZERO32, adrs, salt, m));
    }

    function encodeAdrs(
        uint32 layerAddress,
        uint64 treeAddress,
        uint32 addressType,
        uint32 keypairAddress,
        uint32 data0,
        uint32 data1
    ) external pure returns (bytes memory encoded) {
        if (addressType > ADRS_KEYGEN_FORS) revert InvalidAddressType(addressType);

        uint32 suffix0;
        uint32 suffix1;

        if (
            addressType == ADRS_WOTS_HASH ||
            addressType == ADRS_TREE ||
            addressType == ADRS_FORS_TREE ||
            addressType == ADRS_KEYGEN_FORS
        ) {
            suffix0 = data0;
            suffix1 = data1;
        } else if (addressType == ADRS_KEYGEN_WOTS) {
            suffix0 = data0;
            suffix1 = 0;
        } else {
            suffix0 = 0;
            suffix1 = 0;
        }

        if (addressType == ADRS_TREE) keypairAddress = 0;

        encoded = abi.encodePacked(
            layerAddress,
            uint32(treeAddress >> 32),
            uint32(treeAddress),
            addressType,
            keypairAddress,
            suffix0,
            suffix1
        );
        assert(encoded.length == ADRS_BYTES);
    }

    function _gost256(bytes memory message) private view returns (bytes32) {
        bytes memory canonical = _reverseEach64ByteBlock(message);
        (bytes32 digest, ) = streebog.hash(canonical, false);
        return _reverseBytes32(digest);
    }

    function _gost512(bytes memory message)
        private
        view
        returns (bytes32 digest0, bytes32 digest1)
    {
        bytes memory canonical = _reverseEach64ByteBlock(message);
        (bytes32 rfc0, bytes32 rfc1) = streebog.hash(canonical, true);
        return (_reverseBytes32(rfc1), _reverseBytes32(rfc0));
    }

    function _reverseEach64ByteBlock(bytes memory input)
        private
        pure
        returns (bytes memory output)
    {
        output = new bytes(input.length);
        assembly ("memory-safe") {
            function reverseWord(x) -> r {
                x := or(
                    shl(8, and(x, 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff)),
                    shr(8, and(x, 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00))
                )
                x := or(
                    shl(16, and(x, 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff)),
                    shr(16, and(x, 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000))
                )
                x := or(
                    shl(32, and(x, 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff)),
                    shr(32, and(x, 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000))
                )
                x := or(
                    shl(64, and(x, 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff)),
                    shr(64, and(x, 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000))
                )
                r := or(shl(128, x), shr(128, x))
            }

            let src := add(input, 32)
            let dst := add(output, 32)
            let length := mload(input)
            let fullLength := and(length, not(63))

            for { let off := 0 } lt(off, fullLength) { off := add(off, 64) } {
                let a := mload(add(src, off))
                let b := mload(add(add(src, off), 32))
                mstore(add(dst, off), reverseWord(b))
                mstore(add(add(dst, off), 32), reverseWord(a))
            }

            let remaining := sub(length, fullLength)
            for { let i := 0 } lt(i, remaining) { i := add(i, 1) } {
                let fromIndex := add(fullLength, sub(sub(remaining, 1), i))
                let value := byte(0, mload(add(src, fromIndex)))
                mstore8(add(dst, add(fullLength, i)), value)
            }
        }
    }

    function _reverseBytes32(bytes32 input) private pure returns (bytes32 output) {
        assembly ("memory-safe") {
            let x := input
            x := or(
                shl(8, and(x, 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff)),
                shr(8, and(x, 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00))
            )
            x := or(
                shl(16, and(x, 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff)),
                shr(16, and(x, 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000))
            )
            x := or(
                shl(32, and(x, 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff)),
                shr(32, and(x, 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000))
            )
            x := or(
                shl(64, and(x, 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff)),
                shr(64, and(x, 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000))
            )
            output := or(shl(128, x), shr(128, x))
        }
    }

    function _checkAdrs(bytes calldata adrs) private pure {
        if (adrs.length != ADRS_BYTES) revert InvalidAddressLength(adrs.length);
    }
}
