# Security Review: StorageEscrow (Educational Engagement)

**Prepared by:** DavidErameh   **Date:** 2026-12-09   **Commit reviewed:** `3730d09`
**Scope:** `src/StorageEscrowVulnerable.sol` (`81` lines, SHA-256 `cd6700b52c8c9696739f6073e8d1bf6315a296934b74ad13179e97135a4e117d`)   **Fix review:** `src/StorageEscrowHardened.sol`

> **Disclaimer:** Self-initiated educational review of a purpose-built contract. Not an audit of a deployed protocol and not a guarantee of security.

---

## 1. Executive Summary

`StorageEscrow` is a decentralized storage payment escrow where clients deposit ETH and ERC-20 tokens, an off-chain oracle signs proof-of-pinning claims for storage nodes, and nodes withdraw their credited ETH payouts. A manual review, Slither static analysis, and Foundry exploit suite identified **4 findings** in `StorageEscrowVulnerable.sol`: **2 High**, **1 Medium**, and **1 Low**. All four findings are reproduced with executable Foundry proofs of concept (`test/ExploitPoC.t.sol`) and remediated in `StorageEscrowHardened.sol`, verified by regression tests and stateful invariant fuzzing (`1,000` runs × `50` depth).

---

## 2. Scope & Methodology

- **In scope:** `src/StorageEscrowVulnerable.sol` (review target), `src/StorageEscrowHardened.sol` (remediation review).
- **Methodology:**
  1. Manual line-by-line review of state transitions, external calls, signature verification, token accounting, and admin controls.
  2. Static analysis via **Slither `0.11.6`** (`solc 0.8.24`, `slither . --filter-paths "lib|test|script" --checklist`).
  3. Executable exploit proofs of concept in Foundry (`test/ExploitPoC.t.sol`).
  4. Remediation verification via regression tests and stateful invariant fuzzing (`1,000` runs × depth `50`, `50,000` calls, `0` reverts) in `test/HardenedInvariant.t.sol`.
- **Out of scope:** Gas optimization, upgradeability, multisig/oracle decentralization, and ERC-777 hook callbacks.

---

## 3. Risk Classification

Findings are rated using an Impact × Likelihood matrix:

| Impact \ Likelihood | High | Medium | Low |
|---|---|---|---|
| **High** | High | High | Medium |
| **Medium** | Medium | Medium | Low |
| **Low** | Low | Low | Informational |

- **High:** Direct loss or theft of escrowed funds, or unbounded unauthorized minting/crediting of payouts.
- **Medium:** Accounting insolvency or partial loss/lockup of user deposits under non-standard but realistic token behavior.
- **Low:** Missing input validation or single-step admin controls that require an owner mistake to trigger.

---

## 4. Findings Summary

| ID | Title | Severity | Location | Status |
|---|---|---|---|---|
| HIGH-01 | Reentrancy in `withdrawPayout()` | High | `StorageEscrowVulnerable.sol:L58-L65` | Fixed in `StorageEscrowHardened.sol` |
| HIGH-02 | Signature replay in `claimReward()` | High | `StorageEscrowVulnerable.sol:L49-L55` | Fixed in `StorageEscrowHardened.sol` |
| MEDIUM-01 | Fee-on-transfer accounting mismatch | Medium | `StorageEscrowVulnerable.sol:L34-L37` | Fixed in `StorageEscrowHardened.sol` |
| LOW-01 | Missing zero-address validation (`updateOracle`, `transferOwnership`) | Low | `StorageEscrowVulnerable.sol:L70-L80` | Fixed in `StorageEscrowHardened.sol` |

---

## 5. Detailed Findings

### [HIGH-01] Reentrancy in `withdrawPayout()`

| Severity | Location | Status |
|---|---|---|
| High | `StorageEscrowVulnerable.sol:L58-L65` | Fixed in `StorageEscrowHardened.sol` |

**Description:** `withdrawPayout()` sends the caller's full `nodeBalances[msg.sender]` via a low-level ETH call (`msg.sender.call{value: amount}("")`) at `L61` before zeroing `nodeBalances[msg.sender]` at `L63`.

**Root cause:** Violation of the Checks-Effects-Interactions (CEI) pattern and absence of a reentrancy guard.

**Impact:** An attacker contract with a single valid `1 ETH` claim can re-enter `withdrawPayout()` from its `receive()` fallback and drain the entire `10 ETH` escrow pool.

**Likelihood:** High — any storage node (or smart contract acting as a node) with a non-zero payout balance can trigger it deterministically.

**Proof of Concept:** `forge test --match-test test_Exploit_ReentrancyDrainsVault -vvv`
1. Client deposits `10 ETH` into the escrow.
2. `ReentrancyAttacker` claims `1 ETH` using one valid oracle signature.
3. `atk.attack()` calls `withdrawPayout()`, and its `receive()` hook re-enters `withdrawPayout()` repeatedly until `address(escrow).balance == 0`.
4. Final assertions confirm `address(escrow).balance == 0` and `address(atk).balance == 10 ether`.

**Recommendation:**

```diff
-    function withdrawPayout() external {
+    function withdrawPayout() external nonReentrant {
         uint256 amount = nodeBalances[msg.sender];
-        require(amount > 0, "nothing to withdraw");
+        if (amount == 0) revert NothingToWithdraw();
+        nodeBalances[msg.sender] = 0;          // effects first
+        totalNodeBalances -= amount;
-        (bool ok,) = msg.sender.call{value: amount}("");
-        require(ok, "send failed");
-        nodeBalances[msg.sender] = 0;
+        (bool ok,) = msg.sender.call{value: amount}("");  // interaction last
+        if (!ok) revert TransferFailed();
         emit PayoutWithdrawn(msg.sender, amount);
     }
```

**Verification:** `test_Hardened_ReentrancyBlocked` in `test/HardenedInvariant.t.sol` confirms `atk.attack()` reverts with `TransferFailed()` and `10 ETH` remains in the vault.

---

### [HIGH-02] Signature replay in `claimReward()`

| Severity | Location | Status |
|---|---|---|
| High | `StorageEscrowVulnerable.sol:L49-L55` | Fixed in `StorageEscrowHardened.sol` |

**Description:** `claimReward()` verifies an `ecrecover` signature over `keccak256(abi.encodePacked(msg.sender, amount, proofHash))` without any nonce, `block.chainid`, `address(this)`, or spent-signature tracking.

**Root cause:** Missing replay protection (per-node nonce) and missing EIP-712 domain separation (`chainId` and `verifyingContract`).

**Impact:** A node with one valid `1 ETH` oracle signature can replay the exact same `(amount, proofHash, v, r, s)` tuple in a loop to credit itself `10 ETH` and drain the pool. The same signature is also valid across any chain or deployment sharing the oracle key.

**Likelihood:** High — any node that receives a single valid oracle signature can replay it immediately.

**Proof of Concept:** `forge test --match-test test_Exploit_SignatureReplay -vvv`
1. Oracle signs a single `1 ETH` claim for `node`.
2. `node` calls `claimReward(1 ether, proof, v, r, s)` 10 times in a loop.
3. `escrow.nodeBalances(node)` reaches `10 ether`, and `withdrawPayout()` drains `10 ether` from the contract.

**Recommendation:**

```diff
-function claimReward(uint256 amount, bytes32 proofHash, uint8 v, bytes32 r, bytes32 s) external {
-    bytes32 inner = keccak256(abi.encodePacked(msg.sender, amount, proofHash));
-    bytes32 digest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", inner));
-    require(ecrecover(digest, v, r, s) == oracle, "bad signature");
+function claimReward(uint256 amount, bytes32 proofHash, bytes calldata signature) external nonReentrant {
+    uint256 nonce = nonces[msg.sender]++;
+    address signer = ECDSA.recover(claimDigest(msg.sender, amount, proofHash, nonce), signature);
+    if (signer != oracle) revert InvalidSignature();
```

**Verification:** `test_Hardened_ReplayRejected` and `test_Hardened_CrossChainReplayRejected` in `test/HardenedInvariant.t.sol` confirm both same-chain and cross-chain replays revert with `InvalidSignature()`.

---

### [MEDIUM-01] Fee-on-transfer accounting mismatch

| Severity | Location | Status |
|---|---|---|
| Medium | `StorageEscrowVulnerable.sol:L34-L37` | Fixed in `StorageEscrowHardened.sol` |

**Description:** `depositToken(address token, uint256 amount)` calls `IERC20(token).transferFrom(msg.sender, address(this), amount)` and credits `tokenDeposits[token][msg.sender] += amount` without checking the actual balance increase.

**Root cause:** Assuming `transferFrom` delivers the full requested `amount` rather than measuring `balanceAfter - balanceBefore`.

**Impact:** For fee-on-transfer tokens (e.g., 1% burn on transfer), total credited `tokenDeposits` exceeds the contract's actual token balance (`200e18` credited vs. `198e18` held), causing the last withdrawer's `withdrawToken()` call to revert permanently.

**Likelihood:** Medium — requires a client to deposit a fee-on-transfer ERC-20 token.

**Proof of Concept:** `forge test --match-test test_Exploit_FeeOnTransferInsolvency -vvv`
1. Alice and Bob each deposit `100e18` of `FeeOnTransferToken` (1% fee burned per transfer).
2. Both are credited `100e18`, while `token.balanceOf(address(escrow))` is `198e18`.
3. Alice withdraws `100e18` successfully; Bob's `withdrawToken(address(token), 100e18)` reverts.

**Recommendation:**

```diff
-require(IERC20(token).transferFrom(msg.sender, address(this), amount), "transferFrom failed");
-tokenDeposits[token][msg.sender] += amount;
+uint256 beforeBal = token.balanceOf(address(this));
+token.safeTransferFrom(msg.sender, address(this), amount);
+uint256 received = token.balanceOf(address(this)) - beforeBal;
+tokenDeposits[address(token)][msg.sender] += received;
```

**Verification:** `test_Hardened_FeeOnTransferAccountedByDelta` and `invariant_TokenBalanceMatchesCredits` in `test/HardenedInvariant.t.sol` confirm both depositors are credited `99e18` and exit cleanly.

---

### [LOW-01] Missing zero-address validation (`updateOracle`, `transferOwnership`)

| Severity | Location | Status |
|---|---|---|
| Low | `StorageEscrowVulnerable.sol:L70-L80` | Fixed in `StorageEscrowHardened.sol` |

**Description:** Neither `updateOracle(address newOracle)` (`L70-L74`) nor `transferOwnership(address newOwner)` (`L77-L80`) checks for `address(0)`. In addition, `transferOwnership` performs a single-step overwrite of `owner`.

**Root cause:** Missing `address(0)` guards on admin setters and lack of two-step ownership transfer.

**Impact:** If the owner mistakenly calls `updateOracle(address(0))`, `ecrecover` returns `address(0)` for malformed signatures (`v = 27, r = 0, s = 0`), allowing any caller to claim rewards with a garbage signature and drain the pool. Calling `transferOwnership(address(0))` permanently bricks admin functions.

**Likelihood:** Low — both `updateOracle` and `transferOwnership` are restricted to `msg.sender == owner`, so triggering either bug requires an admin mistake. Note that if `updateOracle()` had lacked `onlyOwner` access control, any external account could have replaced the oracle and drained funds immediately, which would have been **Critical** rather than Low.

**Proof of Concept:** `forge test --match-test test_Exploit_ZeroOracleAcceptsGarbageSignature -vvv` and `forge test --match-test test_Exploit_TransferOwnershipToZeroBricksAdmin -vvv`
1. Owner calls `updateOracle(address(0))`; `attacker` submits `(10 ether, bytes32(0), 27, bytes32(0), bytes32(0))`, passes `ecrecover == address(0)`, and withdraws `10 ETH`.
2. Owner calls `transferOwnership(address(0))`; subsequent `updateOracle(...)` reverts with `"not owner"`.

**Recommendation:**

```diff
-function updateOracle(address newOracle) external {
-    require(msg.sender == owner, "not owner");
+function updateOracle(address newOracle) external onlyOwner {
+    if (newOracle == address(0)) revert ZeroAddress();
     oracle = newOracle;
```

Plus inherit OpenZeppelin `Ownable2Step` in `StorageEscrowHardened` (replacing hand-rolled `owner` and `transferOwnership`).

**Verification:** `test_Hardened_ZeroOracleRejected`, `test_Hardened_OnlyOwnerCanUpdateOracle`, and `test_Hardened_OwnershipIsTwoStep` in `test/HardenedInvariant.t.sol`.

---

## 6. Informational / Observations

1. **Inherited `renounceOwnership()`:** `Ownable2Step` inherits `renounceOwnership()` from OpenZeppelin `Ownable`. Calling it would leave `oracle` permanently unchangeable (considered intentional unless overridden to revert).
2. **Single-signer oracle centralization:** `StorageEscrowHardened` still relies on a single `oracle` EOA. Compromising that key allows signing arbitrary claims up to `ethPool`.
3. **Forced ETH via `selfdestruct`:** Sending ETH via `selfdestruct` or coinbase reward increases `address(this).balance` without incrementing `ethPool`. The invariant suite tolerates this only because `Handler` never forces ETH into the contract.

---

## 7. Static Analysis Notes

Slither `0.11.6` (`reports/slither-output.md`) reported **7 results across 5 detectors** on `src/`:
- `reentrancy-eth` (High) → mapped to **HIGH-01** (`withdrawPayout()`)
- `missing-zero-check` (Low, 3 instances: `constructor._oracle`, `updateOracle.newOracle`, `transferOwnership.newOwner`) → mapped to **LOW-01**
- `reentrancy-benign` (Low, `depositToken`)
- `reentrancy-events` (Low, `withdrawPayout`)
- `low-level-calls` (Informational, `withdrawPayout`)

**What Slither missed:** Slither did **not** flag **HIGH-02** (missing nonce / EIP-712 domain separation in `claimReward`) or **MEDIUM-01** (fee-on-transfer accounting mismatch in `depositToken`). Both are semantic/protocol-level vulnerabilities that require manual review and executable Foundry PoCs (`ExploitPoC.t.sol`) to uncover and prove.

---

## 8. Remediation Verification

| Finding | Exploit PoC (`StorageEscrowVulnerable`) | Regression Test (`StorageEscrowHardened`) | Stateful Invariant |
|---|---|---|---|
| HIGH-01 | `test_Exploit_ReentrancyDrainsVault` (PASS) | `test_Hardened_ReentrancyBlocked` (PASS) | `invariant_TotalDepositsMatchContractBalance` (PASS) |
| HIGH-02 | `test_Exploit_SignatureReplay` (PASS) | `test_Hardened_ReplayRejected`, `test_Hardened_CrossChainReplayRejected` (PASS) | `invariant_NodeBalancesSumToTotal` (PASS) |
| MEDIUM-01 | `test_Exploit_FeeOnTransferInsolvency` (PASS) | `test_Hardened_FeeOnTransferAccountedByDelta` (PASS) | `invariant_TokenBalanceMatchesCredits` (PASS) |
| LOW-01 | `test_Exploit_ZeroOracleAcceptsGarbageSignature`, `test_Exploit_TransferOwnershipToZeroBricksAdmin` (PASS) | `test_Hardened_ZeroOracleRejected`, `test_Hardened_OwnershipIsTwoStep` (PASS) | n/a |

Coverage of `src/StorageEscrowHardened.sol`: **100.00% Lines (44/44), 100.00% Statements (53/53), 100.00% Branches (10/10), 100.00% Funcs (8/8)**.

---

## Appendix A: Test Output

```text
Ran 5 tests for test/ExploitPoC.t.sol:ExploitPoC
[PASS] test_Exploit_FeeOnTransferInsolvency() (gas: 1077195)
[PASS] test_Exploit_ReentrancyDrainsVault() (gas: 371566)
[PASS] test_Exploit_SignatureReplay() (gas: 443562)
[PASS] test_Exploit_TransferOwnershipToZeroBricksAdmin() (gas: 64068)
[PASS] test_Exploit_ZeroOracleAcceptsGarbageSignature() (gas: 119183)
Suite result: ok. 5 passed; 0 failed; 0 skipped

Ran 10 tests for test/HardenedInvariant.t.sol:HardenedRegressionTest
[PASS] test_Hardened_ClaimCannotExceedPool() (gas: 57123)
[PASS] test_Hardened_CrossChainReplayRejected() (gas: 86107)
[PASS] test_Hardened_FeeOnTransferAccountedByDelta() (gas: 1188497)
[PASS] test_Hardened_HappyPathPayout() (gas: 169528)
[PASS] test_Hardened_OnlyOwnerCanUpdateOracle() (gas: 70679)
[PASS] test_Hardened_OwnershipIsTwoStep() (gas: 99704)
[PASS] test_Hardened_ReentrancyBlocked() (gas: 369825)
[PASS] test_Hardened_ReplayRejected() (gas: 176527)
[PASS] test_Hardened_RevertsOnZeroAndEmptyWithdraw() (gas: 90335)
[PASS] test_Hardened_ZeroOracleRejected() (gas: 276783)
Suite result: ok. 10 passed; 0 failed; 0 skipped

Ran 1 test for test/HardenedInvariant.t.sol:HardenedInvariantTest
[PASS] invariant_NodeBalancesSumToTotal
[PASS] invariant_TokenBalanceMatchesCredits
[PASS] invariant_TotalDepositsMatchContractBalance
 HardenedInvariantTest invariants (runs: 1000, calls: 50000, reverts: 0)

Ran 3 test suites: 16 tests passed, 0 failed, 0 skipped (16 total tests)
```

## Appendix B: Gas / Run Settings (`foundry.toml`)

```toml
[profile.default]
src = "src"
test = "test"
out = "out"
libs = ["lib"]
solc = "0.8.24"
evm_version = "cancun"
optimizer = true
optimizer_runs = 200

[fuzz]
runs = 1000

[invariant]
runs = 1000
depth = 50
fail_on_revert = false
```
