// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

interface IHypericumForsHash {
    function f(bytes32 pkSeed, bytes calldata adrs, bytes32 m)
        external
        view
        returns (bytes32);

    function hNode(bytes32 pkSeed, bytes calldata adrs, bytes32 left, bytes32 right)
        external
        view
        returns (bytes32);

    function thK(bytes32 pkSeed, bytes calldata adrs, bytes calldata roots)
        external
        view
        returns (bytes32);
}
