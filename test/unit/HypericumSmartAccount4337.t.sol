// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {TestBase} from "./TestBase.sol";
import {StreebogHash} from "../../src/StreebogHash.sol";
import {HypericumHashPrimitives} from "../../src/HypericumHashPrimitives.sol";
import {HypericumVerifierM25620} from "../../src/HypericumVerifierM25620.sol";
import {HypericumSmartAccount4337} from "../../src/HypericumSmartAccount4337.sol";
import {PackedUserOperation} from "../../src/PackedUserOperation.sol";

contract HypericumSmartAccount4337Test is TestBase {
    address private constant ENTRY_POINT = address(0xE770);
    StreebogHash private streebog;
    HypericumHashPrimitives private hashPrimitives;
    HypericumVerifierM25620 private verifier;
    HypericumSmartAccount4337 private account;

    function setUp() public {
        streebog = new StreebogHash();
        hashPrimitives = new HypericumHashPrimitives(address(streebog));
        verifier = new HypericumVerifierM25620(address(hashPrimitives));
        account = new HypericumSmartAccount4337(
            ENTRY_POINT,
            address(verifier),
            bytes32(uint256(0x11)),
            bytes32(uint256(0x22)),
            address(0xBEEF)
        );
    }

    function test_ConstructorRejectsZeroOwner() public {
        vm.expectRevert(HypericumSmartAccount4337.InvalidOwner.selector);
        new HypericumSmartAccount4337(
            ENTRY_POINT,
            address(verifier),
            bytes32(uint256(0x11)),
            bytes32(uint256(0x22)),
            address(0)
        );
    }

    function test_ConstructorStoresImmutableConfiguration() public view {
        assertEq(account.entryPoint(), ENTRY_POINT);
        assertEq(account.owner(), address(0xBEEF));
        assertEq(address(account.verifier()), address(verifier));
        assertEq(account.publicSeed(), bytes32(uint256(0x11)));
        assertEq(account.publicRoot(), bytes32(uint256(0x22)));
    }

    function test_ValidateUserOpRejectsCallerOtherThanEntryPoint() public {
        PackedUserOperation memory userOp;
        vm.expectRevert(HypericumSmartAccount4337.OnlyEntryPoint.selector);
        account.validateUserOp(userOp, bytes32(uint256(1)), 0);
    }

    function test_ExecuteRejectsCallerOtherThanEntryPoint() public {
        vm.expectRevert(HypericumSmartAccount4337.OnlyEntryPoint.selector);
        account.execute(address(this), 0, bytes(""));
    }

    function test_ExecuteRejectsZeroTarget() public {
        vm.expectRevert(HypericumSmartAccount4337.InvalidTarget.selector);
        vm.prank(ENTRY_POINT);
        account.execute(address(0), 0, bytes(""));
    }

    function test_EntryPointGetsValidationFailureForMalformedHypericumSignature() public {
        PackedUserOperation memory userOp;
        userOp.signature = new bytes(0);
        vm.prank(ENTRY_POINT);
        uint256 validationData = account.validateUserOp(userOp, bytes32(uint256(1)), 0);
        assertEq(validationData, account.SIG_VALIDATION_FAILED());
    }

    function test_ValidateUserOpRejectsInvalidEcdsaInFullEnvelope() public {
        PackedUserOperation memory userOp;
        userOp.signature = new bytes(account.USER_OP_SIGNATURE_BYTES());
        vm.prank(ENTRY_POINT);
        uint256 validationData = account.validateUserOp(
            userOp, bytes32(uint256(3)), 0
        );
        assertEq(validationData, account.SIG_VALIDATION_FAILED());
    }

    function test_ValidateUserOpRejectsWrongSignatureEnvelopeLength() public {
        PackedUserOperation memory userOp;
        userOp.signature = new bytes(account.USER_OP_SIGNATURE_BYTES() - 1);
        vm.prank(ENTRY_POINT);
        uint256 validationData = account.validateUserOp(userOp, bytes32(uint256(2)), 0);
        assertEq(validationData, account.SIG_VALIDATION_FAILED());
    }

    function test_AccountCanReceivePrefunding() public {
        vm.deal(address(this), 1 ether);
        (bool success,) = address(account).call{value: 1 ether}("");
        assertTrue(success);
        assertEq(address(account).balance, 1 ether);
    }

    receive() external payable {}
}
