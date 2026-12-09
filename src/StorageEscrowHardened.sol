// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Ownable2Step, Ownable} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @title StorageEscrowHardened
/// @notice Remediated version of StorageEscrowVulnerable.
contract StorageEscrowHardened is EIP712, ReentrancyGuard, Ownable2Step {
    using SafeERC20 for IERC20;

    bytes32 public constant CLAIM_TYPEHASH =
        keccak256("Claim(address node,uint256 amount,bytes32 proofHash,uint256 nonce)");

    error ZeroAddress();
    error ZeroAmount();
    error InvalidSignature();
    error InsufficientPool(uint256 requested, uint256 available);
    error NothingToWithdraw();
    error TransferFailed();
    error InsufficientTokenDeposit(uint256 requested, uint256 available);

    address public oracle;
    uint256 public ethPool; // deposited ETH not yet allocated to nodes
    uint256 public totalNodeBalances; // credited to nodes, not yet withdrawn

    mapping(address => uint256) public nodeBalances;
    mapping(address => uint256) public nonces;
    mapping(address => mapping(address => uint256)) public tokenDeposits; // token => user => credited (balance-delta)

    event Deposited(address indexed client, uint256 amount);
    event TokenDeposited(address indexed client, address indexed token, uint256 received);
    event TokenWithdrawn(address indexed client, address indexed token, uint256 amount);
    event RewardClaimed(address indexed node, uint256 amount, bytes32 proofHash, uint256 nonce);
    event PayoutWithdrawn(address indexed node, uint256 amount);
    event OracleUpdated(address indexed newOracle);

    constructor(address oracle_) EIP712("StorageEscrow", "1") Ownable(msg.sender) {
        if (oracle_ == address(0)) revert ZeroAddress();
        oracle = oracle_;
    }

    // ---------------------------------------------------------------- deposits

    function depositETH() external payable {
        if (msg.value == 0) revert ZeroAmount();
        ethPool += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// FIX MEDIUM-01: credit the measured balance delta, not the requested amount.
    function depositToken(IERC20 token, uint256 amount) external nonReentrant {
        if (amount == 0) revert ZeroAmount();
        uint256 beforeBal = token.balanceOf(address(this));
        token.safeTransferFrom(msg.sender, address(this), amount);
        uint256 received = token.balanceOf(address(this)) - beforeBal;
        tokenDeposits[address(token)][msg.sender] += received;
        emit TokenDeposited(msg.sender, address(token), received);
    }

    function withdrawToken(IERC20 token, uint256 amount) external nonReentrant {
        uint256 bal = tokenDeposits[address(token)][msg.sender];
        if (amount > bal) revert InsufficientTokenDeposit(amount, bal);
        tokenDeposits[address(token)][msg.sender] = bal - amount;
        token.safeTransfer(msg.sender, amount);
        emit TokenWithdrawn(msg.sender, address(token), amount);
    }

    // ----------------------------------------------------------------- rewards

    /// @notice EIP-712 digest the oracle must sign. Binds chainId and this contract via the domain separator.
    function claimDigest(address node, uint256 amount, bytes32 proofHash, uint256 nonce)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(keccak256(abi.encode(CLAIM_TYPEHASH, node, amount, proofHash, nonce)));
    }

    /// FIX HIGH-02: typed data, contract-tracked per-node nonce, signature bound to chain and contract.
    function claimReward(uint256 amount, bytes32 proofHash, bytes calldata signature) external nonReentrant {
        if (amount == 0) revert ZeroAmount();
        if (amount > ethPool) revert InsufficientPool(amount, ethPool);

        uint256 nonce = nonces[msg.sender]++;
        address signer = ECDSA.recover(claimDigest(msg.sender, amount, proofHash, nonce), signature);
        if (signer != oracle) revert InvalidSignature();

        ethPool -= amount;
        nodeBalances[msg.sender] += amount;
        totalNodeBalances += amount;
        emit RewardClaimed(msg.sender, amount, proofHash, nonce);
    }

    /// FIX HIGH-01: checks-effects-interactions plus nonReentrant.
    function withdrawPayout() external nonReentrant {
        uint256 amount = nodeBalances[msg.sender];
        if (amount == 0) revert NothingToWithdraw();

        nodeBalances[msg.sender] = 0;
        totalNodeBalances -= amount;

        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit PayoutWithdrawn(msg.sender, amount);
    }

    // ------------------------------------------------------------------- admin

    /// FIX LOW-01: owner-only, zero-address check. Ownership uses Ownable2Step (inherited).
    function updateOracle(address newOracle) external onlyOwner {
        if (newOracle == address(0)) revert ZeroAddress();
        oracle = newOracle;
        emit OracleUpdated(newOracle);
    }
}
