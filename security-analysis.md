# Security Analysis Guide

How to use Solscan data to identify potential vulnerabilities in Solana programs.

## Table of Contents
1. [Analysis Workflow](#1-analysis-workflow)
2. [Ed25519 Verification Analysis](#2-ed25519-verification-analysis)
3. [Instruction Pattern Analysis](#3-instruction-pattern-analysis)
4. [Authority & Signer Analysis](#4-authority--signer-analysis)
5. [Token Flow Analysis](#5-token-flow-analysis)
6. [Automated Red Flags](#6-automated-red-flags)

---

## 1. Analysis Workflow

```
Step 1: Identify the program
  → account/detail → check if executable == true
  → Note the owner (BPFLoaderUpgradeab1e = upgradeable program)

Step 2: Get transaction samples
  → account/transactions → fetch 50-100 recent transactions
  → transaction/detail → parse instruction patterns

Step 3: Map instruction types
  → For each tx, extract: program_id, instruction_data, accounts list
  → Group by instruction discriminator (first 8 bytes)
  → Identify Ed25519/secp256k1 precompile usage

Step 4: Analyze account relationships
  → Map which accounts appear as signers vs non-signers
  → Identify PDA derivation patterns from seeds
  → Check for shared accounts across instructions

Step 5: Check authority patterns
  → token/meta → is mintAuthority/freezeAuthority set or null?
  → Is the program upgradeable? (check program data account)
  → Who controls the upgrade authority?

Step 6: Report findings
```

---

## 2. Ed25519 Verification Analysis

### What to look for

Programs that use `Ed25519SigVerify111111111111111111111111111` precompile verify
off-chain signatures on-chain. Common in: airdrops, bridge verifications, oracle updates.

### Detection via Solscan/RPC

```bash
# Find transactions with Ed25519 precompile
# In transaction detail, look for:
#   instruction.programId == "Ed25519SigVerify111111111111111111111111111"

# RPC method:
curl -s https://api.mainnet-beta.solana.com \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getTransaction",
       "params":["TX_SIG",{"encoding":"jsonParsed",
       "maxSupportedTransactionVersion":0}]}'
# Then check: result.transaction.message.instructions[].programId
```

### Vulnerability Checks

1. **Program ID validation**: Does the program verify the Ed25519 instruction's
   `program_id` is actually `Ed25519SigVerify111...`?
   - Check: Is there a `Sysvar1nstructions1111111111111111111111111` account
     in the instruction accounts list? (needed to read instruction sysvar)
   - Red flag: If no instruction sysvar → program may not validate at all

2. **Instruction index**: Does the program hardcode which instruction index to read?
   - Red flag: If it always reads index 0 or index N-1, attacker can manipulate
     by reordering instructions

3. **Public key binding**: Does the program verify the pubkey in the Ed25519 data
   matches an expected authority?
   - Red flag: If any pubkey is accepted, attacker can sign with their own key

4. **Message binding**: Does the program verify the signed message matches the
   expected data (e.g., claim parameters)?
   - Red flag: If message isn't checked, attacker can reuse signatures

5. **Replay protection**: Is there a nonce, timestamp, or used-signature record?
   - Red flag: Same transaction pattern repeated many times (check tx history count)

### Analysis Script Usage
```bash
python3 {baseDir}/scripts/analyze.py ed25519-check <address> --tx-count 20
```

---

## 3. Instruction Pattern Analysis

### Mapping instruction types

For each transaction, extract the instruction discriminator:
```python
# Anchor programs use 8-byte discriminator = sha256("global:<instruction_name>")[:8]
# Native programs use custom encoding

# From transaction logs, look for:
#   "Program log: Instruction: <InstructionName>"
```

### Common dangerous patterns

| Log message              | Risk                                      |
|--------------------------|--------------------------------------------|
| `Instruction: Initialize` repeated | Reinitialization attack possible  |
| No `Sysvar1nstructions` in accounts | Ed25519 not properly verified    |
| `invoke [2]`+ unknown program | Unchecked CPI target                  |
| Large lamport transfers to new accounts | Possible drain                |

### Frequency analysis
```bash
# Get all tx signatures, then batch-fetch details
# Count instruction types over time
python3 {baseDir}/scripts/analyze.py pattern-scan <address> --tx-count 100
```

---

## 4. Authority & Signer Analysis

### Check mint authority
```bash
# Via Solscan
bash {baseDir}/scripts/solscan.sh token-meta <MINT_ADDRESS>
# Look for: mintAuthority, freezeAuthority

# Via RPC
curl -s https://api.mainnet-beta.solana.com \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getAccountInfo",
       "params":["MINT_ADDRESS",{"encoding":"jsonParsed"}]}'
# Check: result.value.data.parsed.info.mintAuthority
```

- `mintAuthority: null` → supply is fixed (safer)
- `mintAuthority: <address>` → who controls this? Is it a PDA or EOA?
- `freezeAuthority: <address>` → can freeze user accounts (centralization risk)

### Check program upgrade authority
```bash
# Get the program's data account
curl -s https://api.mainnet-beta.solana.com \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getAccountInfo",
       "params":["PROGRAM_ID",{"encoding":"jsonParsed"}]}'
# If owner == BPFLoaderUpgradeab1e:
#   result.value.data.parsed.info.programData → fetch this account
#   → check authority field (who can upgrade the program?)
```

- Upgradeable with active authority → program logic can change
- Authority set to null → program is immutable (safer)

---

## 5. Token Flow Analysis

### Track fund sources
```bash
# Get transfer history
bash {baseDir}/scripts/solscan.sh account-transfers <ADDRESS> --limit 50

# Look for:
# - Where did initial funds come from?
# - Circular transfers (A → B → C → A)
# - Large single-direction flows
# - Interactions with known mixer/bridge programs
```

### Airdrop claim pattern detection
```bash
# Indicators of airdrop farming / exploit:
# 1. Many claims in short time window
# 2. All claims from same program
# 3. Immediate token transfer out after claim
# 4. Account created, claimed, closed in same session

python3 {baseDir}/scripts/analyze.py claim-pattern <ADDRESS>
```

---

## 6. Automated Red Flags

The `analyze.py` script checks for these automatically:

| Flag | Severity | Description |
|------|----------|-------------|
| `ED25519_NO_SYSVAR` | Critical | Ed25519 used but no instruction sysvar in accounts |
| `REPEATED_INIT` | High | Initialize instruction called multiple times |
| `UNCHECKED_CPI` | High | CPI to non-standard program without validation |
| `MINT_AUTHORITY_ACTIVE` | Medium | Token mint authority still active |
| `UPGRADE_AUTHORITY_ACTIVE` | Medium | Program can be upgraded |
| `RAPID_CLAIMS` | Medium | Many identical claims in short window |
| `IMMEDIATE_CLOSE` | Low | Accounts closed immediately after use |
| `NO_REPLAY_PROTECTION` | High | Same Ed25519 signature accepted multiple times |
| `LARGE_OUTFLOW` | Info | Significant SOL/token outflow detected |
