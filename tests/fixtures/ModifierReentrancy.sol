pragma solidity 0.4.24;

contract ModifierReentrancy {
    mapping(address => uint) public balances;

    modifier externalCheck() {
        require(Hook(msg.sender).ok());
        _;
    }

    function withdraw(uint amount) public externalCheck {
        balances[msg.sender] -= amount;
    }
}

contract Hook {
    function ok() external returns (bool) {
        return true;
    }
}
