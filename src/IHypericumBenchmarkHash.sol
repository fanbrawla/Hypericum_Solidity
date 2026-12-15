// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

interface IHypericumBenchmarkHash {
    function gost256(bytes calldata message) external view returns (bytes32);
    function gost512(bytes calldata message)
        external
        view
        returns (bytes32 digest0, bytes32 digest1);

    function f(bytes32 pkSeed, bytes calldata adrs, bytes32 m)
        external
        view
        returns (bytes32);
    function hNode(bytes32 pkSeed, bytes calldata adrs, bytes32 left, bytes32 right)
        external
        view
        returns (bytes32);
    function thL(bytes32 pkSeed, bytes calldata adrs, bytes calldata m)
        external
        view
        returns (bytes32);
    function thK(bytes32 pkSeed, bytes calldata adrs, bytes calldata m)
        external
        view
        returns (bytes32);
    function hSelect(bytes32 pkSeed, bytes calldata adrs, bytes4 salt, bytes32 m)
        external
        view
        returns (bytes32);
    function hMsg(
        bytes32 rnd,
        bytes32 pkSeed,
        bytes32 pkRoot,
        bytes4 sigS,
        bytes calldata message
    ) external view returns (bytes32 digest0, bytes32 digest1);
}
