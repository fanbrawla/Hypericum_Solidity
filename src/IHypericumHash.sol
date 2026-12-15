// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

interface IHypericumHash {
    function gost256(bytes calldata message) external view returns (bytes32);

    function gost512(bytes calldata message)
        external
        view
        returns (bytes32 digest0, bytes32 digest1);
}
