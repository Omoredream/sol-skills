---
name: solscan-explorer
description: >
  Query Solana blockchain data via Solscan Pro API and Solana RPC. Fetch account details,
  transaction history, token metadata, DeFi activities, transfers, portfolio, and decoded
  account data. Supports security analysis of on-chain programs including Ed25519 signature
  verification patterns, CPI call graphs, and instruction-level inspection.
  Use this skill when: user asks about a Solana account/wallet/address, wants to look up
  a Solana transaction, needs token info or holder data, asks to analyze a Solana program
  for vulnerabilities, wants to track wallet activity, mentions Solscan, asks about
  airdrop claims, or needs to inspect Ed25519/secp256k1 precompile usage in transactions.
  Also trigger for: "check this address", "what did this wallet do", "analyze this program",
  "is this contract safe", "trace this transaction", "show me token holders".
metadata: { "openclaw": { "requires": { "bins": ["curl", "python3"], "env": ["SOLSCAN_API_KEY"] }, "primaryEnv": "SOLSCAN_API_KEY" } }
---

# Solscan Explorer

Query Solana on-chain data via **Solscan Pro API v2** + **Solana RPC** fallback.
Analyze accounts, transactions, tokens, and smart contract security.

## Quick Reference

| Topic                        | Reference File                                  |
|------------------------------|-------------------------------------------------|
| API endpoints & usage        | `{baseDir}/references/api-endpoints.md`         |
| **30+ Vulnerability classes** | `{baseDir}/references/vuln-checklist.md`       |
| Security analysis guide      | `{baseDir}/references/security-analysis.md`     |
| CLI helper script            | `{baseDir}/scripts/solscan.sh`                  |
| Python vulnerability scanner | `{baseDir}/scripts/analyze.py`                  |

**Read `{baseDir}/references/api-endpoints.md` before making any API call.**

## Authentication

```bash
# Solscan Pro API — requires API key in header
export SOLSCAN_API_KEY="your-key-here"

# All requests use:
curl -H "token: $SOLSCAN_API_KEY" -H "accept: application/json" \
  "https://pro-api.solscan.io/v2.0/..."

# Fallback: Solana RPC (free, no key needed)
curl -X POST "https://api.mainnet-beta.solana.com" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["ADDRESS",{"encoding":"jsonParsed"}]}'
```

## Workflow

### 1. Account Investigation
```
User: "Check this Solana address: Abc123..."
→ Run: bash {baseDir}/scripts/solscan.sh account-detail <address>
→ Run: bash {baseDir}/scripts/solscan.sh account-transactions <address>
→ Summarize: account type, balance, recent activity, programs interacted with
```

### 2. Transaction Analysis
```
User: "What happened in this transaction?"
→ Run: bash {baseDir}/scripts/solscan.sh tx-detail <signature>
→ Parse: instructions, token balance changes, SOL changes, program logs
→ Flag: Ed25519/secp256k1 precompile usage, unusual CPI patterns
```

### 3. Token Research
```
User: "Tell me about this token"
→ Run: bash {baseDir}/scripts/solscan.sh token-meta <mint-address>
→ Run: bash {baseDir}/scripts/solscan.sh token-holders <mint-address>
→ Report: supply, decimals, authority status, top holders, concentration risk
```

### 4. Security Audit (30+ vuln classes)
```
User: "Is this program safe? Analyze for vulnerabilities"
→ Read: {baseDir}/references/vuln-checklist.md (V-001 ~ V-092)
→ Run: python3 {baseDir}/scripts/analyze.py full-scan <address>
→ Covers: Ed25519 bypass, CPI hijack, account revival, log injection,
   type cosplay, owner reassignment, Token-2022 risks, reinitialization,
   duplicate accounts, lamport CPI bug, ATA blocking, and 20+ more
```

## Dual-Source Strategy

Always try **Solscan Pro API first** (richer parsed data). If rate-limited or key
unavailable, **fall back to Solana RPC** (raw but always available).

| Data needed              | Solscan endpoint            | RPC fallback                     |
|--------------------------|-----------------------------|----------------------------------|
| Account overview         | `account/detail`            | `getAccountInfo`                 |
| Transaction list         | `account/transactions`      | `getSignaturesForAddress`        |
| Transaction detail       | `transaction/detail`        | `getTransaction`                 |
| Token metadata           | `token/meta`                | `getAccountInfo` (mint account)  |
| Token holders            | `token/holders`             | *(no direct equivalent)*         |
| DeFi activities          | `account/defi-activities`   | *(no direct equivalent)*         |
| Decoded account data     | `account/data-decoded`      | `getAccountInfo` + manual parse  |
| Portfolio / balances     | `account/portfolio`         | `getTokenAccountsByOwner`        |

## Output Format

For account investigations, present:

```
## Account: <address>
### Type: [Wallet / Program / Token Account / PDA]
### SOL Balance: X.XX SOL
### Token Holdings: [list top tokens]
### Recent Activity:
- <timestamp> | <tx_type> | <description>
### Risk Flags: [if any]
### Programs Interacted: [list with frequency]
```

For security analysis, see `{baseDir}/references/security-analysis.md`.
