// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * @title Plugin
 * @dev Stand-in implementation contract whose code may be executed via delegatecall.
 */
contract Plugin {
    address public owner;

    function run(address newOwner) external {
        owner = newOwner;
    }
}

/**
 * @title VaultProxy
 * @dev Proxy-style contract used to demonstrate unauthorized delegation.
 * The delegatecall is the interesting behavior; the stronger owner-preservation
 * check is exercised directly in the Resol IR tests.
 */
contract VaultProxy {
    address public owner;
    address public impl;

    constructor(address implementation) {
        owner = msg.sender;
        impl = implementation;
    }

    function runPlugin(bytes calldata data) external returns (bool) {
        (bool ok, ) = impl.delegatecall(data);
        require(ok, "delegatecall failed");
        return ok;
    }
}