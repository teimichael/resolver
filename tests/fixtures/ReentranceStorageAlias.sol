pragma solidity 0.4.25;

contract ReentranceStorageAlias {
    struct Holder {
        uint balance;
    }

    mapping(address => Holder) public Acc;

    function collect(uint amount) public {
        var acc = Acc[msg.sender];
        if (msg.sender.call.value(amount)()) {
            acc.balance -= amount;
        }
    }
}
