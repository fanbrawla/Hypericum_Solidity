// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

interface IHypericumHMsg {
    function hMsg(
        bytes32 rnd,
        bytes32 pkSeed,
        bytes32 pkRoot,
        bytes4 sigS,
        bytes calldata message
    ) external view returns (bytes32 digest0, bytes32 digest1);
}
