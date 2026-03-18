// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract ControlFlow {
    uint256 public value;

    function conditionalSet(uint256 x) public {
        if (x > 10) {
            value = x;
        } else {
            value = 10;
        }
    }

    function sumUpTo(uint256 n) public {
        uint256 sum = 0;
        uint256 i = 0;
        while (i < n) {
            sum = sum + i;
            i = i + 1;
        }
        value = sum;
    }

    function forLoop(uint256 n) public {
        uint256 result = 1;
        for (uint256 i = 0; i < n; i++) {
            result = result * 2;
        }
        value = result;
    }
}
