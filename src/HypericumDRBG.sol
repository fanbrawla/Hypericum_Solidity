// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {IHypericumHash} from "./IHypericumHash.sol";


library HypericumDRBG {
    function expandFreshEntropy32(IHypericumHash hasher, bytes32 entropy)
        internal
        view
        returns (bytes32)
    {
        bytes memory u = abi.encodePacked(entropy, bytes30(0), bytes1(uint8(1)));
        return hasher.gost256(u);
    }

    function nextSeeded32(IHypericumHash hasher, bytes32 entropyState)
        internal
        view
        returns (bytes32 nextState, bytes32 output)
    {
        nextState = hasher.gost256(abi.encodePacked(entropyState));
        output = expandFreshEntropy32(hasher, nextState);
    }

    function deriveThreeKeySeedsFromFreshEntropy(
        IHypericumHash hasher,
        bytes32 entropySkSeed,
        bytes32 entropySkPrf,
        bytes32 entropyPkSeed
    ) internal view returns (bytes32 skSeed, bytes32 skPrf, bytes32 pkSeed) {
        skSeed = expandFreshEntropy32(hasher, entropySkSeed);
        skPrf = expandFreshEntropy32(hasher, entropySkPrf);
        pkSeed = expandFreshEntropy32(hasher, entropyPkSeed);
    }

    function deriveThreeKeySeeds(IHypericumHash hasher, bytes32 initialState)
        internal
        view
        returns (bytes32 skSeed, bytes32 skPrf, bytes32 pkSeed)
    {
        (initialState, skSeed) = nextSeeded32(hasher, initialState);
        (initialState, skPrf) = nextSeeded32(hasher, initialState);
        (, pkSeed) = nextSeeded32(hasher, initialState);
    }
}
