# Solana Vulnerability Checklist
# Source: Accretion (r0bre Daily Solana Tips), Helius, Zealynx, Cantina, real exploits

Comprehensive checklist of 30+ Solana-specific vulnerability classes detectable on-chain.

## Table of Contents
1. [Signature & Precompile Verification](#1-signature--precompile-verification)
2. [Account Validation](#2-account-validation)
3. [Cross-Program Invocation (CPI)](#3-cross-program-invocation-cpi)
4. [Account Lifecycle](#4-account-lifecycle)
5. [PDA & Seed Issues](#5-pda--seed-issues)
6. [Arithmetic & Data](#6-arithmetic--data)
7. [Token & Token-2022 Specific](#7-token--token-2022-specific)
8. [Off-Chain & Parsing](#8-off-chain--parsing)
9. [Governance & Authority](#9-governance--authority)
10. [Runtime Quirks](#10-runtime-quirks)

---

## 1. Signature & Precompile Verification

### V-001: Ed25519 Precompile — Missing program_id check
**Severity**: Critical | **Real case**: Wormhole ($320M)
The program reads instruction sysvar but does NOT verify the referenced instruction's
program_id is `Ed25519SigVerify111...`. Attacker substitutes a fake instruction.
**On-chain detection**: Ed25519 in tx but no `Sysvar1nstructions` in accounts.

### V-002: Ed25519 Precompile — Public key not bound
**Severity**: Critical
The program verifies *a* signature but doesn't check that the signing pubkey
matches the expected authority. Anyone can sign with their own key.
**On-chain detection**: Different signers across multiple claim txs for same program.

### V-003: Ed25519 Precompile — No replay protection
**Severity**: High
Same signature accepted multiple times. No nonce/used-set recorded on-chain.
**On-chain detection**: Identical Ed25519 data across multiple txs (same data field).

### V-004: Secp256k1 Precompile — Same issues as Ed25519
**Severity**: Critical
`KeccakSecp256k11111111111111111111111111111` has the same class of issues.
**On-chain detection**: Same pattern as V-001 through V-003.

### V-005: Ed25519 Instruction Index Manipulation
**Severity**: High | **Source**: r0bre Tip 63
If program hardcodes which index to read from instruction sysvar, attacker can
reorder instructions to make the program read a different (fake) instruction.
**On-chain detection**: Gap between Ed25519 instruction index and program instruction index.

---

## 2. Account Validation

### V-010: Missing Signer Check
**Severity**: Critical | **Real case**: Wormhole
Privileged action without verifying `is_signer` flag. Anyone can impersonate authority.
**On-chain detection**: Non-signer accounts performing authority actions across txs.

### V-011: Missing Owner Check
**Severity**: Critical | **Source**: r0bre Tips, Cantina
Account deserialized without checking `owner == expected_program_id`.
Attacker passes fake account from different program with matching data layout.
**On-chain detection**: Accounts owned by unexpected programs in instruction accounts list.

### V-012: Missing Discriminator Check (Type Cosplay)
**Severity**: High
Account of Type A passed where Type B expected — byte layouts overlap.
Anchor auto-checks discriminator, but manual deserialization skips it.
**On-chain detection**: Look for raw `AccountInfo` / `UncheckedAccount` in program accounts.

### V-013: Duplicate Mutable Accounts
**Severity**: High | **Source**: Helius Guide
Same account passed twice as different mutable params → double mutation.
**On-chain detection**: Same pubkey appearing multiple times in instruction accounts.

### V-014: Remaining Accounts Not Validated
**Severity**: High | **Source**: r0bre Tips
Programs using `ctx.remaining_accounts` without owner/discriminator checks.
**On-chain detection**: Variable account count across same instruction type.

### V-015: Owner Reassignment Phishing
**Severity**: Critical | **Source**: SlowMist Dec 2025
Attacker tricks user into signing Assign instruction that changes account owner.
**On-chain detection**: `SystemProgram::Assign` instruction changing wallet owner.

---

## 3. Cross-Program Invocation (CPI)

### V-020: Arbitrary CPI Target
**Severity**: Critical | **Source**: r0bre Tips
`invoke_signed` called with unchecked `program_id` from user input.
Attacker supplies malicious program, receives PDA signer.
**On-chain detection**: CPI to non-standard/unknown programs.

### V-021: Stale Data After CPI (Account Reloading)
**Severity**: High | **Source**: Cantina, Helius
Anchor doesn't auto-refresh account state after CPI. Program reads stale values.
**On-chain detection**: CPI followed by state read in same instruction (from logs).

### V-022: CPI Signer Extension
**Severity**: Medium | **Source**: r0bre Tips
Signers extend to CPIs — a CPI target receives the caller's PDA signatures.
If CPI target is unchecked, it can abuse those signatures.
**On-chain detection**: PDA signers passed through multi-level CPI chains.

### V-023: Lamport Modification Before CPI
**Severity**: Medium | **Source**: r0bre Tip 68
Direct lamport modification (`**info.lamports.borrow_mut()`) then CPI causes
runtime error: "sum of account balances before and after do not match."
**On-chain detection**: Transaction failure with this specific error message in logs.

### V-024: Token-2022 CPI Guard Bypass
**Severity**: Medium | **Source**: Zealynx Checklist
Token-2022 CPI Guard prevents certain token operations from within CPI.
Program must check if guard is enabled before attempting CPI token operations.
**On-chain detection**: CPI token operations failing on Token-2022 accounts.

---

## 4. Account Lifecycle

### V-030: Account Revival
**Severity**: High | **Source**: r0bre Tips (Account Revivals)
Program closes account by zeroing lamports, but attacker refunds before tx ends.
Account survives GC. One-time-use tickets can be reused.
**On-chain detection**: Account closed then interacted with in subsequent slot.

### V-031: Incomplete Account Closure
**Severity**: High
Account lamports zeroed but data not zeroed and discriminator not set to CLOSED.
Account can be deserialized with stale data after revival.
**On-chain detection**: Close instruction without data zeroing (no CLOSED_ACCOUNT_DISCRIMINATOR).

### V-032: Reinitialization
**Severity**: High
`initialize` instruction can be called multiple times — admin/authority overwritten.
**On-chain detection**: Same account initialized more than once (multiple init txs).

### V-033: ATA Init Blocking (DoS)
**Severity**: Medium | **Source**: r0bre Tip
Using `init` instead of `init_if_needed` for ATAs. Anyone can pre-create ATA,
blocking the victim's init call. Use `CreateIdempotent` instead.
**On-chain detection**: Failed ATA creation txs ("account already exists" in logs).

### V-034: Rent Exemption Exploits
**Severity**: Medium
Account left with lamports below rent-exempt minimum — GC will eventually delete it.
Or: attacker force-fills account to prevent deletion.
**On-chain detection**: Account with lamports just above 0 but below rent-exempt threshold.

---

## 5. PDA & Seed Issues

### V-040: PDA Seed Collision
**Severity**: High
Insufficient seeds → different logical entities map to same PDA.
**On-chain detection**: Same PDA used in different logical contexts.

### V-041: Non-Canonical Bump (User-Provided Bump)
**Severity**: Medium | **Source**: Zealynx Checklist
Program accepts user-provided bump instead of deriving canonical bump.
Multiple valid PDAs for same seeds → breaks uniqueness.
**On-chain detection**: Instruction data contains bump parameter.

### V-042: Missing User Pubkey in Seeds
**Severity**: Medium
PDA derived without user's pubkey → global PDA instead of per-user.
**On-chain detection**: Same PDA accessed by different signers.

### V-043: Account Squatting via create_account
**Severity**: Medium | **Source**: r0bre Tips
Attacker sends 1 lamport to predicted PDA address, making `create_account` fail.
Fix: use `allocate` + `assign` manually, or Anchor's init_if_needed.
**On-chain detection**: Failed create_account with "account already in use" error.

---

## 6. Arithmetic & Data

### V-050: Integer Overflow (Rust Release Mode)
**Severity**: Critical | **Source**: Zealynx Checklist
Rust release builds DON'T panic on overflow — they wrap silently.
`u64::MAX + 1 = 0`. Token calculations can produce wildly wrong results.
**On-chain detection**: Extremely large or zero values in token operations.

### V-051: Precision Loss / Rounding Errors
**Severity**: Medium
Integer division truncates. `1000 / 3 * 3 = 999`, not 1000.
Can be exploited in reward/share calculations.
**On-chain detection**: Small repeated operations draining dust amounts.

### V-052: Borsh Deserialization Mismatch
**Severity**: Medium
Account data layout changed but old data not migrated. Deserialization reads
wrong fields from stale layout.
**On-chain detection**: Program errors during account deserialization in logs.

---

## 7. Token & Token-2022 Specific

### V-060: Active Mint Authority
**Severity**: Medium
`mintAuthority != None` → supply can be inflated at any time.
**On-chain detection**: `getAccountInfo` on mint → check mintAuthority field.

### V-061: Active Freeze Authority
**Severity**: Medium
`freezeAuthority != None` → user token accounts can be frozen.
**On-chain detection**: `getAccountInfo` on mint → check freezeAuthority field.

### V-062: Permanent Delegate (Token-2022)
**Severity**: High | **Source**: Zealynx Checklist
Token-2022 permanent delegate can transfer/burn from ANY token account.
**On-chain detection**: Token-2022 mint with permanent delegate extension.

### V-063: Closeable Mint (Token-2022)
**Severity**: Medium | **Source**: Zealynx Checklist
Token-2022 mints can be closed (unlike SPL Token). Tokens become worthless.
**On-chain detection**: Token-2022 close_mint instruction in tx history.

### V-064: Default Frozen Accounts (Token-2022)
**Severity**: Low
`default_account_state` extension can make new token accounts frozen by default.
**On-chain detection**: Check mint extensions for default_account_state.

### V-065: Share Inflation (First Depositor Attack)
**Severity**: High
First depositor mints 1 share, donates tokens to inflate share price,
subsequent depositors get 0 shares due to rounding.
**On-chain detection**: Very small first deposit followed by large direct transfer.

---

## 8. Off-Chain & Parsing

### V-070: Log Injection
**Severity**: Medium | **Source**: r0bre Tips
Attacker injects newlines/fake log lines via user-controlled input in `msg!()`.
Off-chain parser reads fake deposit amount.
**On-chain detection**: Unusual characters or patterns in program log messages.

### V-071: Failed Transaction Log Confusion
**Severity**: Medium | **Source**: r0bre Tips
Transaction fails but logs are still emitted. Parser records "deposit" that never happened.
**On-chain detection**: Logs present in failed (err != null) transactions.

### V-072: CPI Log Spoofing
**Severity**: Medium | **Source**: r0bre Tips
Attacker calls target program via CPI and emits similar-looking logs from caller.
Parser picks up caller logs as if they were from the target program.
**On-chain detection**: Similar log patterns from different program invocation depths.

### V-073: Log Truncation
**Severity**: Low | **Source**: r0bre Tips
Logs over 10KB get truncated. Critical events at the end may be lost.
**On-chain detection**: Truncated log output in complex transactions.

---

## 9. Governance & Authority

### V-080: Upgradeable Program with Active Authority
**Severity**: Medium
Program upgrade authority still active → code can be changed.
**On-chain detection**: Check program data account's authority field.

### V-081: Inactive DAO Governance Attack
**Severity**: High | **Real case**: Synthetify DAO ($230K)
Low participation DAOs vulnerable to hostile proposals that go unnoticed.
**On-chain detection**: Governance proposals with very few votes passing.

### V-082: Multisig with Low Threshold
**Severity**: Medium | **Real case**: Saga DAO
Low confirmation threshold (e.g., 1-of-N) allows single signer to drain.
**On-chain detection**: Multisig txs approved by single signer.

---

## 10. Runtime Quirks

### V-090: ZK Proof Validation Bug (Token-2022 Confidential Transfers)
**Severity**: Critical | **Real case**: April 2025 Solana patch
Missing algebraic components in Fiat-Shamir transform hash. Could allow
forging ZK proofs to mint unlimited tokens or steal assets.
**On-chain detection**: Confidential transfer instructions with unusual proof sizes.

### V-091: Transaction Size Limits / Compute Budget Exhaustion
**Severity**: Low
Complex operations exceed 200K CU default limit. Program may
partially execute if not properly gated.
**On-chain detection**: Transactions failing with "exceeded CU limit" errors.

### V-092: Clock/Slot Dependence
**Severity**: Low
Programs using `Clock::get()?.unix_timestamp` for critical logic.
Timestamp can be slightly manipulated by validators.
**On-chain detection**: Programs with time-sensitive logic in instructions.

---

## On-Chain Detection Priority Matrix

| Detection Method | Vuln Classes Covered | Effort |
|------------------|---------------------|--------|
| Account list inspection | V-001,010,011,013,015,020 | Low |
| Instruction pattern frequency | V-003,032,033,043,065 | Low |
| Log message analysis | V-021,023,030,050,070-073 | Medium |
| Token mint metadata check | V-060,061,062,063,064 | Low |
| Program authority check | V-080,082 | Low |
| Cross-tx signature analysis | V-002,003 | Medium |
| Failed tx analysis | V-033,043,071,091 | Medium |
| Ed25519 data comparison | V-003,005 | High |
