// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

interface VmDeploy {
    function envAddress(string calldata name) external view returns (address);
    function envBytes32(string calldata name) external view returns (bytes32);
    function getCode(string calldata artifactPath) external view returns (bytes memory creationCode);
    function startBroadcast() external;
    function stopBroadcast() external;
}

contract DeployHypericumM25620 {
    VmDeploy private constant vm =
        VmDeploy(address(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D));

    function run()
        external
        returns (
            address streebogAddress,
            address hashPrimitivesAddress,
            address verifierAddress,
            address smartAccountAddress
        )
    {
        address entryPoint = vm.envAddress("ENTRY_POINT");
        bytes32 pkSeed = vm.envBytes32("HYPERICUM_PK_SEED");
        bytes32 pkRoot = vm.envBytes32("HYPERICUM_PK_ROOT");
        address owner = vm.envAddress("OWNER");
        require(entryPoint != address(0), "ENTRY_POINT is zero");
        require(owner != address(0), "OWNER is zero");
        require(pkSeed != bytes32(0) && pkRoot != bytes32(0), "public key is zero");

        vm.startBroadcast();
        streebogAddress = _deploy(vm.getCode("StreebogHash.sol:StreebogHash"), new bytes(0));
        hashPrimitivesAddress = _deploy(
            vm.getCode("HypericumHashPrimitives.sol:HypericumHashPrimitives"),
            abi.encode(streebogAddress)
        );
        verifierAddress = _deploy(
            vm.getCode("HypericumVerifierM25620.sol:HypericumVerifierM25620"),
            abi.encode(hashPrimitivesAddress)
        );
        smartAccountAddress = _deploy(
            vm.getCode("HypericumSmartAccount4337.sol:HypericumSmartAccount4337"),
            abi.encode(entryPoint, verifierAddress, pkSeed, pkRoot, owner)
        );
        vm.stopBroadcast();
    }

    function _deploy(bytes memory creationCode, bytes memory constructorArgs)
        private
        returns (address deployed)
    {
        bytes memory initCode = bytes.concat(creationCode, constructorArgs);
        assembly ("memory-safe") {
            deployed := create(0, add(initCode, 32), mload(initCode))
        }
        require(deployed != address(0), "CREATE failed");
    }
}
