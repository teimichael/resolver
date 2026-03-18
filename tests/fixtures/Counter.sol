// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Counter {
    uint256 public count;

    constructor() {
        count = 0;
    }

    function increment() public {
        count = count + 1;
    }

    function decrement() public {
        require(count > 0, "Cannot decrement below zero");
        count = count - 1;
    }

    function get() public view returns (uint256) {
        return count;
    }

    function set(uint256 newCount) public {
        count = newCount;
    }
}
