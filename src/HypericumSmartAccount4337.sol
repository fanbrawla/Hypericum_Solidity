// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {PackedUserOperation} from "./PackedUserOperation.sol";
import {IHypericumVerifierM25620} from "./IHypericumVerifierM25620.sol";

contract HypericumSmartAccount4337 {
    uint256 public constant SIG_VALIDATION_FAILED = 1;
    uint256 public constant SIG_VALIDATION_SUCCESS = 0;
    uint256 public constant PUBLIC_KEY_BYTES = 64;
    uint256 public constant ETH_SIGNATURE_BYTES = 65;
    uint256 public constant HYPERICUM_SIGNATURE_BYTES = 13484;
    uint256 public constant USER_OP_SIGNATURE_BYTES =
        ETH_SIGNATURE_BYTES + HYPERICUM_SIGNATURE_BYTES;

    uint256 private constant SECP256K1_HALF_ORDER =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    address public immutable entryPoint;
    address public immutable owner;
    IHypericumVerifierM25620 public immutable verifier;
    bytes32 public immutable publicSeed;
    bytes32 public immutable publicRoot;

    error InvalidEntryPoint();
    error InvalidOwner();
    error InvalidVerifier();
    error InvalidTarget();
    error OnlyEntryPoint();
    error ExecutionFailed(bytes returnData);

    event Executed(address indexed target, uint256 value, bytes data, bytes result);

    constructor(
        address entryPointAddress,
        address verifierAddress,
        bytes32 publicSeed_,
        bytes32 publicRoot_,
        address ownerAddress
    ) {
        if (entryPointAddress == address(0)) revert InvalidEntryPoint();
        if (verifierAddress == address(0)) revert InvalidVerifier();
        if (ownerAddress == address(0)) revert InvalidOwner();
        entryPoint = entryPointAddress;
        owner = ownerAddress;
        verifier = IHypericumVerifierM25620(verifierAddress);
        publicSeed = publicSeed_;
        publicRoot = publicRoot_;
    }

    modifier onlyEntryPoint() {
        if (msg.sender != entryPoint) revert OnlyEntryPoint();
        _;
    }

    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external onlyEntryPoint returns (uint256 validationData) {
        if (userOp.signature.length != USER_OP_SIGNATURE_BYTES) {
            return SIG_VALIDATION_FAILED;
        }

        (bytes32 r, bytes32 s, uint8 v) = _decodeEcdsa(userOp.signature);
        if (_recoverSigner(userOpHash, r, s, v) != owner) {
            return SIG_VALIDATION_FAILED;
        }

        bytes memory publicKey = abi.encodePacked(publicSeed, publicRoot);
        bytes memory message = abi.encodePacked(userOpHash);
        bytes calldata hypericumSignature =
            userOp.signature[ETH_SIGNATURE_BYTES:];
        if (!verifier.verify(publicKey, message, hypericumSignature)) {
            return SIG_VALIDATION_FAILED;
        }

        if (missingAccountFunds != 0) {
            (bool paid,) = payable(entryPoint).call{value: missingAccountFunds}("");
            if (!paid) return SIG_VALIDATION_FAILED;
        }
        return SIG_VALIDATION_SUCCESS;
    }

    function execute(address target, uint256 value, bytes calldata data)
        external
        onlyEntryPoint
        returns (bytes memory result)
    {
        if (target == address(0)) revert InvalidTarget();
        (bool success, bytes memory returnData) = target.call{value: value}(data);
        if (!success) revert ExecutionFailed(returnData);
        emit Executed(target, value, data, returnData);
        return returnData;
    }

    receive() external payable {}

    function _decodeEcdsa(bytes calldata signature)
        private
        pure
        returns (bytes32 r, bytes32 s, uint8 v)
    {
        assembly ("memory-safe") {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
    }

    function _recoverSigner(bytes32 digest, bytes32 r, bytes32 s, uint8 v)
        private
        pure
        returns (address)
    {
        if ((v != 27 && v != 28) || uint256(s) > SECP256K1_HALF_ORDER) {
            return address(0);
        }
        return ecrecover(digest, v, r, s);
    }
}
