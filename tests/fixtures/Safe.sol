// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * @title Safe — reentrancy-safe version following CEI pattern
 * The balance is updated BEFORE the external call.
 */
contract Safe {
    mapping(address => uint256) public balances;

    function deposit() public payable {
        balances[msg.sender] = balances[msg.sender] + msg.value;
    }

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount, "Insufficient balance");

        // CORRECT: state update BEFORE external call (CEI pattern)
        balances[msg.sender] = balances[msg.sender] - amount;

        // External call AFTER state update — safe!
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");
    }

    function getBalance(address user) public view returns (uint256) {
        return balances[user];
    }
}
