// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {StorageEscrowHardened} from "../src/StorageEscrowHardened.sol";
import {ReentrancyAttacker} from "./mocks/ReentrancyAttacker.sol";
import {FeeOnTransferToken} from "./mocks/FeeOnTransferToken.sol";

// =============================================================================
// Regression tests: every exploit from ExploitPoC.t.sol must FAIL on Hardened
// =============================================================================
contract HardenedRegressionTest is Test {
    StorageEscrowHardened escrow;
    uint256 constant ORACLE_PK = 0xA11CE;
    address client = makeAddr("client");
    address node = makeAddr("node");
    address attacker = makeAddr("attacker");

    function setUp() public {
        escrow = new StorageEscrowHardened(vm.addr(ORACLE_PK)); // this test contract is the owner
        vm.deal(client, 10 ether);
        vm.prank(client);
        escrow.depositETH{value: 10 ether}();
    }

    function _sig(address who, uint256 amount, bytes32 proof) internal view returns (bytes memory) {
        bytes32 digest = escrow.claimDigest(who, amount, proof, escrow.nonces(who));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ORACLE_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    // HIGH-01
    function test_Hardened_ReentrancyBlocked() public {
        ReentrancyAttacker atk = new ReentrancyAttacker(address(escrow));
        bytes32 proof = keccak256("proof");
        bytes memory sig = _sig(address(atk), 1 ether, proof);
        vm.prank(address(atk));
        escrow.claimReward(1 ether, proof, sig);

        vm.expectRevert(StorageEscrowHardened.TransferFailed.selector);
        atk.attack();

        assertEq(address(escrow).balance, 10 ether, "no funds left the vault");
        assertEq(escrow.nodeBalances(address(atk)), 1 ether, "state rolled back");
    }

    // HIGH-02 (same chain)
    function test_Hardened_ReplayRejected() public {
        bytes32 proof = keccak256("proof");
        bytes memory sig = _sig(node, 1 ether, proof);

        vm.prank(node);
        escrow.claimReward(1 ether, proof, sig); // first use is fine

        vm.expectRevert(StorageEscrowHardened.InvalidSignature.selector);
        vm.prank(node);
        escrow.claimReward(1 ether, proof, sig); // replay fails (nonce moved on)
    }

    // HIGH-02 (cross-chain)
    function test_Hardened_CrossChainReplayRejected() public {
        bytes32 proof = keccak256("proof");
        bytes memory sig = _sig(node, 1 ether, proof);

        vm.chainId(999);
        vm.expectRevert(StorageEscrowHardened.InvalidSignature.selector);
        vm.prank(node);
        escrow.claimReward(1 ether, proof, sig);
    }

    function test_Hardened_ClaimCannotExceedPool() public {
        bytes32 proof = keccak256("proof");
        bytes memory sig = _sig(node, 11 ether, proof);
        vm.expectRevert(abi.encodeWithSelector(StorageEscrowHardened.InsufficientPool.selector, 11 ether, 10 ether));
        vm.prank(node);
        escrow.claimReward(11 ether, proof, sig);
    }

    function test_Hardened_HappyPathPayout() public {
        bytes32 proof = keccak256("proof");
        bytes memory sig = _sig(node, 2 ether, proof);
        vm.prank(node);
        escrow.claimReward(2 ether, proof, sig);
        vm.prank(node);
        escrow.withdrawPayout();
        assertEq(node.balance, 2 ether);
        assertEq(address(escrow).balance, 8 ether);
    }

    function test_Hardened_RevertsOnZeroAndEmptyWithdraw() public {
        vm.expectRevert(StorageEscrowHardened.NothingToWithdraw.selector);
        vm.prank(node);
        escrow.withdrawPayout();

        vm.expectRevert(StorageEscrowHardened.ZeroAmount.selector);
        escrow.depositETH{value: 0}();

        vm.expectRevert(StorageEscrowHardened.ZeroAmount.selector);
        vm.prank(node);
        escrow.claimReward(0, bytes32(0), "");
    }

    // MEDIUM-01
    function test_Hardened_FeeOnTransferAccountedByDelta() public {
        FeeOnTransferToken token = new FeeOnTransferToken();
        address alice = makeAddr("alice");
        address bob = makeAddr("bob");
        token.mint(alice, 100e18);
        token.mint(bob, 100e18);

        vm.startPrank(alice);
        token.approve(address(escrow), 100e18);
        escrow.depositToken(IERC20(address(token)), 100e18);
        vm.stopPrank();
        vm.startPrank(bob);
        token.approve(address(escrow), 100e18);
        escrow.depositToken(IERC20(address(token)), 100e18);
        vm.stopPrank();

        assertEq(escrow.tokenDeposits(address(token), alice), 99e18, "credited what was received");
        assertEq(token.balanceOf(address(escrow)), 198e18);

        vm.prank(alice);
        escrow.withdrawToken(IERC20(address(token)), 99e18);
        vm.prank(bob);
        escrow.withdrawToken(IERC20(address(token)), 99e18); // both exit cleanly
        assertEq(token.balanceOf(address(escrow)), 0);

        vm.expectRevert(abi.encodeWithSelector(StorageEscrowHardened.InsufficientTokenDeposit.selector, 1, 0));
        vm.prank(alice);
        escrow.withdrawToken(IERC20(address(token)), 1);

        vm.expectRevert(StorageEscrowHardened.ZeroAmount.selector);
        escrow.depositToken(IERC20(address(token)), 0);
    }

    // LOW-01
    function test_Hardened_ZeroOracleRejected() public {
        vm.expectRevert(StorageEscrowHardened.ZeroAddress.selector);
        escrow.updateOracle(address(0));

        vm.expectRevert(StorageEscrowHardened.ZeroAddress.selector);
        new StorageEscrowHardened(address(0));
    }

    function test_Hardened_OnlyOwnerCanUpdateOracle() public {
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, attacker));
        vm.prank(attacker);
        escrow.updateOracle(attacker);

        address newOracle = makeAddr("newOracle");
        escrow.updateOracle(newOracle);
        assertEq(escrow.oracle(), newOracle);
    }

    function test_Hardened_OwnershipIsTwoStep() public {
        address newOwner = makeAddr("newOwner");
        escrow.transferOwnership(newOwner);
        assertEq(escrow.owner(), address(this), "still old owner until accepted");

        vm.prank(newOwner);
        escrow.acceptOwnership();
        assertEq(escrow.owner(), newOwner);
    }
}

// =============================================================================
// Stateful invariant fuzzing
// =============================================================================
contract Handler is Test {
    StorageEscrowHardened public immutable escrow;
    FeeOnTransferToken public immutable token;
    uint256 public immutable oraclePk;

    address[] public actors;
    uint256 public ghostEthDeposited;
    uint256 public ghostEthPaid;

    constructor(StorageEscrowHardened e, FeeOnTransferToken t, uint256 pk) {
        escrow = e;
        token = t;
        oraclePk = pk;
        for (uint256 i; i < 5; ++i) {
            actors.push(makeAddr(string.concat("actor", vm.toString(i))));
        }
    }

    function actorsLength() external view returns (uint256) {
        return actors.length;
    }

    function _actor(uint256 seed) internal view returns (address) {
        return actors[seed % actors.length];
    }

    function depositEth(uint256 seed, uint256 amount) external {
        address a = _actor(seed);
        amount = bound(amount, 1, 100 ether);
        vm.deal(a, amount);
        vm.prank(a);
        escrow.depositETH{value: amount}();
        ghostEthDeposited += amount;
    }

    function claim(uint256 seed, uint256 amount, bytes32 proofHash) external {
        uint256 pool = escrow.ethPool();
        if (pool == 0) return;
        address node = _actor(seed);
        amount = bound(amount, 1, pool);
        bytes32 digest = escrow.claimDigest(node, amount, proofHash, escrow.nonces(node));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(oraclePk, digest);
        vm.prank(node);
        escrow.claimReward(amount, proofHash, abi.encodePacked(r, s, v));
    }

    function withdrawPayout(uint256 seed) external {
        address node = _actor(seed);
        uint256 bal = escrow.nodeBalances(node);
        if (bal == 0) return;
        vm.prank(node);
        escrow.withdrawPayout();
        ghostEthPaid += bal;
    }

    function depositToken(uint256 seed, uint256 amount) external {
        address a = _actor(seed);
        amount = bound(amount, 1, 1_000e18);
        token.mint(a, amount);
        vm.startPrank(a);
        token.approve(address(escrow), amount);
        escrow.depositToken(IERC20(address(token)), amount);
        vm.stopPrank();
    }

    function withdrawToken(uint256 seed, uint256 amount) external {
        address a = _actor(seed);
        uint256 bal = escrow.tokenDeposits(address(token), a);
        if (bal == 0) return;
        amount = bound(amount, 1, bal);
        vm.prank(a);
        escrow.withdrawToken(IERC20(address(token)), amount);
    }
}

contract HardenedInvariantTest is StdInvariant, Test {
    StorageEscrowHardened escrow;
    FeeOnTransferToken token;
    Handler handler;
    uint256 constant ORACLE_PK = 0xA11CE;

    function setUp() public {
        escrow = new StorageEscrowHardened(vm.addr(ORACLE_PK));
        token = new FeeOnTransferToken();
        handler = new Handler(escrow, token, ORACLE_PK);
        targetContract(address(handler));
    }

    /// Contract ETH balance == everything deposited minus everything paid out,
    /// and also == unallocated pool + credited-but-unpaid node balances.
    function invariant_TotalDepositsMatchContractBalance() public view {
        assertEq(address(escrow).balance, handler.ghostEthDeposited() - handler.ghostEthPaid());
        assertEq(address(escrow).balance, escrow.ethPool() + escrow.totalNodeBalances());
    }

    function invariant_NodeBalancesSumToTotal() public view {
        uint256 sum;
        for (uint256 i; i < handler.actorsLength(); ++i) {
            sum += escrow.nodeBalances(handler.actors(i));
        }
        assertEq(sum, escrow.totalNodeBalances());
    }

    /// With balance-delta accounting, the token balance always equals total credits (no insolvency).
    function invariant_TokenBalanceMatchesCredits() public view {
        uint256 sum;
        for (uint256 i; i < handler.actorsLength(); ++i) {
            sum += escrow.tokenDeposits(address(token), handler.actors(i));
        }
        assertEq(token.balanceOf(address(escrow)), sum);
    }
}
