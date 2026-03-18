// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

interface IToken {
  function balanceOf(address a) external view returns (uint);
  function transferFrom(address src, address dst, uint amt) external returns (bool);
}

interface IPolicy {
  function canSpend(address owner, uint amt) external view returns (bool);
}

contract Vault {
  IToken public token;
  IPolicy public policy;
  address public plugin;

  mapping(address => uint) public credit;

  function withdraw(address owner, uint amt) external {
    require(policy.canSpend(owner, amt));
    uint beforeBal = token.balanceOf(address(this));

    (bool ok, ) =
      plugin.delegatecall(
        abi.encodeWithSignature("debit(address,uint256)", owner, amt)
      );
    require(ok);

    require(token.transferFrom(address(this), owner, amt));
    uint afterBal = token.balanceOf(address(this));

    assert(afterBal + amt == beforeBal);
    assert(credit[owner] >= 0);
  }
}