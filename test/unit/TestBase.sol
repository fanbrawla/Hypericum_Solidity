// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

interface Vm {
    function assume(bool condition) external;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert(bytes4 revertSelector) external;
    function prank(address msgSender) external;
    function deal(address account, uint256 newBalance) external;
    function sign(uint256 privateKey, bytes32 digest)
        external
        returns (uint8 v, bytes32 r, bytes32 s);
    function addr(uint256 privateKey) external returns (address keyAddr);
    function readFile(string calldata path) external view returns (string memory data);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonUint(string calldata json, string calldata key) external pure returns (uint256);
}

abstract contract TestBase {
    Vm internal constant vm =
        Vm(address(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D));

    error AssertionFailed();
    error AssertionEqUint(uint256 left, uint256 right);
    error AssertionEqBytes32(bytes32 left, bytes32 right);
    error AssertionEqAddress(address left, address right);
    error AssertionEqBytesLength(uint256 left, uint256 right);
    error AssertionEqBytesAt(uint256 index, bytes1 left, bytes1 right);

    function assertTrue(bool condition) internal pure {
        if (!condition) revert AssertionFailed();
    }

    function assertFalse(bool condition) internal pure {
        if (condition) revert AssertionFailed();
    }

    function assertEq(uint256 left, uint256 right) internal pure {
        if (left != right) revert AssertionEqUint(left, right);
    }

    function assertEq(bytes32 left, bytes32 right) internal pure {
        if (left != right) revert AssertionEqBytes32(left, right);
    }

    function assertEq(address left, address right) internal pure {
        if (left != right) revert AssertionEqAddress(left, right);
    }

    function assertEq(bytes memory left, bytes memory right) internal pure {
        if (left.length != right.length) {
            revert AssertionEqBytesLength(left.length, right.length);
        }
        for (uint256 i; i < left.length; ++i) {
            if (left[i] != right[i]) {
                revert AssertionEqBytesAt(i, left[i], right[i]);
            }
        }
    }
}
