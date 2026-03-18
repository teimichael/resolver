// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

interface IToken {
    function transfer(address to, uint256 amount) external returns (bool);
}

/**
 * @title Vault — cross-contract token withdrawal
 *
 * This demonstrates a modular cross-contract pattern:
 *
 *   1. User calls Vault.withdrawToken(amount)
 *   2. Vault updates deposits[msg.sender] first
 *   3. Vault calls Token.transfer(user, amount)
 *
 * The ordering follows CEI: local state effect before interaction.
 */
contract Vault {
    mapping(address => uint256) public deposits;
    IToken public token;

    constructor(address tokenAddress) {
        token = IToken(tokenAddress);
    }

    function deposit() public payable {
        deposits[msg.sender] = deposits[msg.sender] + msg.value;
    }

    function withdrawToken(uint256 amount) public {
        require(deposits[msg.sender] >= amount, "Not enough");

        // Effect first: update local accounting at π1.
        deposits[msg.sender] = deposits[msg.sender] - amount;

        // Interaction second: explicit cross-contract call at π2.
        bool success = token.transfer(msg.sender, amount);
        require(success, "Token transfer failed");
    }

    function getDeposit(address user) public view returns (uint256) {
        return deposits[user];
    }
}

/**
 * @title Token — simplified token state update
 */
contract Token {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    function mint(uint256 amount) public {
        balances[msg.sender] = balances[msg.sender] + amount;
        totalSupply = totalSupply + amount;
    }

    function transfer(address to, uint256 amount) public returns (bool) {
        require(balances[msg.sender] >= amount, "Balance too low");

        balances[msg.sender] = balances[msg.sender] - amount;
        balances[to] = balances[to] + amount;
        return true;
    }
}
