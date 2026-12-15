// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {IHypericumHash} from "./IHypericumHash.sol";


library HypericumSecretPrimitives {
    error InvalidAdrsLength(uint256 actual);

    bytes32 private constant ZERO32 = bytes32(0);

    function prf(
        IHypericumHash hasher,
        bytes32 skSeed,
        bytes32 pkSeed,
        bytes memory adrs
    ) internal view returns (bytes32) {
        if (adrs.length != 28) revert InvalidAdrsLength(adrs.length);
        return hasher.gost256(abi.encodePacked(skSeed, ZERO32, pkSeed, adrs));
    }

    function prfMsg(
        IHypericumHash hasher,
        bytes32 skPrf,
        bytes32 pkSeed,
        bytes32 nonce,
        bytes memory message
    ) internal view returns (bytes32) {
        return hasher.gost256(
            abi.encodePacked(skPrf, ZERO32, pkSeed, nonce, message)
        );
    }
}
