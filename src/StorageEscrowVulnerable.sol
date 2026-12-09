// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// @title StorageEscrowVulnerable
/// @notice EDUCATIONAL. Contains deliberate vulnerabilities. DO NOT DEPLOY.
contract StorageEscrowVulnerable {
    address public owner;
    address public oracle;

    mapping(address => uint256) public nodeBalances;
    mapping(address => mapping(address => uint256)) public tokenDeposits; // token => user => credited amount
    uint256 public totalEthDeposits;

    event Deposited(address indexed client, uint256 amount);
    event RewardClaimed(address indexed node, uint256 amount, bytes32 proofHash);
    event PayoutWithdrawn(address indexed node, uint256 amount);
    event OracleUpdated(address indexed newOracle);

    constructor(address _oracle) {
        owner = msg.sender;
        oracle = _oracle;
    }

    // ---------------------------------------------------------------- deposits

    function depositETH() external payable {
        totalEthDeposits += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// [MEDIUM-01] credits `amount` instead of the balance actually received.
    function depositToken(address token, uint256 amount) external {
        require(IERC20(token).transferFrom(msg.sender, address(this), amount), "transferFrom failed");
        tokenDeposits[token][msg.sender] += amount;
    }

    function withdrawToken(address token, uint256 amount) external {
        require(tokenDeposits[token][msg.sender] >= amount, "insufficient deposit");
        tokenDeposits[token][msg.sender] -= amount;
        require(IERC20(token).transfer(msg.sender, amount), "transfer failed");
    }

    // ----------------------------------------------------------------- rewards

    /// [HIGH-02] The signed message has no nonce, no chainid, no contract address,
    /// and nothing is marked as used, so one valid signature can be replayed forever.
    function claimReward(uint256 amount, bytes32 proofHash, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 inner = keccak256(abi.encodePacked(msg.sender, amount, proofHash));
        bytes32 digest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", inner));
        require(ecrecover(digest, v, r, s) == oracle, "bad signature");
        nodeBalances[msg.sender] += amount;
        emit RewardClaimed(msg.sender, amount, proofHash);
    }

    /// [HIGH-01] External call happens BEFORE the balance is zeroed.
    function withdrawPayout() external {
        uint256 amount = nodeBalances[msg.sender];
        require(amount > 0, "nothing to withdraw");
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        nodeBalances[msg.sender] = 0;
        emit PayoutWithdrawn(msg.sender, amount);
    }

    // ------------------------------------------------------------------- admin

    /// [LOW-01] No zero-address validation.
    function updateOracle(address newOracle) external {
        require(msg.sender == owner, "not owner");
        oracle = newOracle;
        emit OracleUpdated(newOracle);
    }

    /// [LOW-01] No zero-address validation; single-step transfer.
    function transferOwnership(address newOwner) external {
        require(msg.sender == owner, "not owner");
        owner = newOwner;
    }
}
