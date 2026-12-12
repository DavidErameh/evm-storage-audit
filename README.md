# evm-storage-audit

Educational, self-initiated security review of a purpose-built **Decentralized Storage Payment Escrow** (`StorageEscrowVulnerable.sol`), complete with executable Foundry exploit proofs of concept, raw Slither static analysis output, a remediated `StorageEscrowHardened.sol` contract, and stateful invariant fuzzing (`1,000` runs × `50` depth).

![ci](https://github.com/DavidErameh/evm-storage-audit/actions/workflows/ci.yml/badge.svg)

## Findings Summary

| ID | Severity | Description | PoC Test |
|---|---|---|---|
| HIGH-01 | High | Reentrancy in `withdrawPayout()` drains the full ETH pool | `test_Exploit_ReentrancyDrainsVault` |
| HIGH-02 | High | Missing nonce and domain separation allows infinite `claimReward()` replay | `test_Exploit_SignatureReplay` |
| MEDIUM-01 | Medium | `depositToken()` credits requested amount instead of received balance delta | `test_Exploit_FeeOnTransferInsolvency` |
| LOW-01 | Low | Missing zero-address validation in `updateOracle()` and `transferOwnership()` | `test_Exploit_ZeroOracleAcceptsGarbageSignature`, `test_Exploit_TransferOwnershipToZeroBricksAdmin` |

## Architecture & Finding Map

```mermaid
flowchart LR
  C[Client] -->|depositETH| E[(Escrow)]
  C -->|depositToken| E
  O[Oracle<br/>off-chain signer] -. signs proof .-> N[Storage Node]
  N -->|claimReward + signature| E
  E -->|credits nodeBalances| E
  N -->|withdrawPayout| E
  E -->|ETH| N
  A[Owner] -->|updateOracle / transferOwnership| E
```

```mermaid
flowchart TB
  subgraph Vulnerable
    F1[HIGH-01<br/>withdrawPayout<br/>reentrancy]
    F2[HIGH-02<br/>claimReward<br/>signature replay]
    F3[MEDIUM-01<br/>depositToken<br/>fee-on-transfer mismatch]
    F4[LOW-01<br/>updateOracle and transferOwnership<br/>no zero-address check]
  end
  subgraph Hardened
    X1[CEI + nonReentrant]
    X2[EIP-712 + per-node nonce + chainId + verifyingContract]
    X3[balance-delta accounting]
    X4[Ownable2Step + zero checks]
  end
  F1 --> X1
  F2 --> X2
  F3 --> X3
  F4 --> X4
```

## How to Run

```bash
# Run all tests (5 exploit PoCs + 10 hardened regression tests + 3 invariants x 1,000 runs)
forge test -vvv

# Run only the Exploit PoCs against StorageEscrowVulnerable
forge test --match-path test/ExploitPoC.t.sol -vvv

# Run stateful invariant fuzzing against StorageEscrowHardened
forge test --match-contract HardenedInvariantTest -vvv

# Run Slither static analysis
slither . --filter-paths "lib|test|script" --checklist
```

## Methodology & What Static Analysis Missed

The review combined manual line-by-line auditing, Slither `0.11.6` static analysis, Foundry exploit PoCs, and stateful invariant fuzzing (`50,000` calls with `0` reverts, achieving `100%` line/statement/branch/function coverage on `StorageEscrowHardened.sol`).

Slither detected `reentrancy-eth` (HIGH-01) and `missing-zero-check` (LOW-01), as well as `reentrancy-benign`, `reentrancy-events`, and `low-level-calls`. However, Slither did **not** detect **HIGH-02** (signature replay) or **MEDIUM-01** (fee-on-transfer accounting mismatch), underscoring why manual review and executable PoCs are essential alongside static analysis.

## Reports

- [Formal Audit Report (`reports/AUDIT_REPORT.md`)](reports/AUDIT_REPORT.md)
- [Raw Slither Output (`reports/slither-output.md`)](reports/slither-output.md)

### Verified Test Metrics

- **Exploit PoCs (`test/ExploitPoC.t.sol`):** `5` passing (`ReentrancyDrainsVault`, `SignatureReplay`, `FeeOnTransferInsolvency`, `ZeroOracleAcceptsGarbageSignature`, `TransferOwnershipToZeroBricksAdmin`)
- **Hardened regression tests:** `10` passing
- **Stateful invariants (`HardenedInvariantTest`):** `3` invariants × `1,000` runs × `50` depth (`50,000` calls, `0` reverts)

> **Warning:** `src/StorageEscrowVulnerable.sol` is intentionally broken for educational demonstration. **Never deploy it.**
