// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

interface IHypericumVerifierM25620 {
    function verify(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata signature
    ) external view returns (bool);
}
