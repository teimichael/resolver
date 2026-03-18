// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * @title Vulnerable — classic reentrancy bug
 * The external call happens BEFORE the balance is updated.
 * An attacker contract can re-enter withdraw() and drain all funds.
 */
contract Vulnerable {
    mapping(address => uint256) public balances;

    function deposit() public payable {
        balances[msg.sender] = balances[msg.sender] + msg.value;
    }

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount, "Insufficient balance");

        // BUG: external call BEFORE state update (CEI violation)
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");

        // State update AFTER external call — attacker can re-enter!
        balances[msg.sender] = balances[msg.sender] - amount;
    }

    function getBalance(address user) public view returns (uint256) {
        return balances[user];
    }
}
