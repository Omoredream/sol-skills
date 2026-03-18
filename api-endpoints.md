# Solscan API Endpoints Reference

## Table of Contents
1. [Authentication](#1-authentication)
2. [Account APIs](#2-account-apis)
3. [Transaction APIs](#3-transaction-apis)
4. [Token APIs](#4-token-apis)
5. [NFT APIs](#5-nft-apis)
6. [Block & Chain APIs](#6-block--chain-apis)
7. [Solana RPC Fallback](#7-solana-rpc-fallback)
8. [Rate Limits & Error Handling](#8-rate-limits--error-handling)

---

## 1. Authentication

### Solscan Pro API v2
```
Base URL: https://pro-api.solscan.io/v2.0
Auth Header: token: {SOLSCAN_API_KEY}
```

All requests:
```bash
curl -s -H "accept: application/json" \
  -H "token: $SOLSCAN_API_KEY" \
  "https://pro-api.solscan.io/v2.0/{endpoint}?{params}"
```

### Solana RPC (free fallback)
```
URL: https://api.mainnet-beta.solana.com
Method: POST, Content-Type: application/json
```

---

## 2. Account APIs

### account/detail
Get account overview: SOL balance, type, owner program.
```bash
GET /v2.0/account/detail?address={ADDRESS}
```
Response fields: `lamports`, `owner`, `executable`, `type`, `rent_epoch`

### Account Data Decoded
Get decoded account data (Anchor IDL parsed).
```bash
GET /v2.0/account/data-decoded?address={ADDRESS}
```
Useful for inspecting on-chain state of program accounts.

### account/transfer
Get token/SOL transfer history with rich filtering.
```bash
GET /v2.0/account/transfer?address={ADDRESS}&activity_type[]={TYPE}&page={N}&page_size={N}
```
Activity types: `ACTIVITY_SPL_TRANSFER`, `ACTIVITY_SPL_BURN`, `ACTIVITY_SPL_MINT`,
`ACTIVITY_SPL_CREATE_ACCOUNT`, `ACTIVITY_SPL_CLOSE_ACCOUNT`

Optional filters: `token=`, `from=`, `to=`, `exclude_from=`, `exclude_to=`,
`amount[]=`, `block_time[]=`, `sort_by=block_time`, `sort_order=desc`, `value[]=`

### account/defi-activities
Get indexed DeFi activities (swaps, LP, staking).
```bash
GET /v2.0/account/defi-activities?address={ADDRESS}&page={N}&page_size={N}
```
Optional: `platform[]=`, `activity_type[]=` (e.g., `ACTIVITY_AGG_TOKEN_SWAP`)

### account/balance-change-activities
Get balance change events.
```bash
GET /v2.0/account/balance-change-activities?address={ADDRESS}&page={N}&page_size={N}
```
Optional: `token=`, `amount[]=`, `block_time[]=`

### account/transactions
Get raw transaction signatures.
```bash
GET /v2.0/account/transactions?address={ADDRESS}&before={SIGNATURE}&limit={N}
```
Returns tx signatures with block_time and status.

### account/portfolio
Get full token portfolio for a wallet.
```bash
GET /v2.0/account/portfolio?address={ADDRESS}
```
Returns: native SOL balance + all SPL token holdings with USD values.

### account/token-accounts
Get all token accounts owned by an address.
```bash
GET /v2.0/account/token-accounts?address={ADDRESS}&type={TOKEN_TYPE}&page={N}&page_size={N}
```
Types: `token` (fungible) or `nft`

### account/stake
Get staking information.
```bash
GET /v2.0/account/stake?address={ADDRESS}&page={N}&page_size={N}
```

### account/metadata
Get account label/tag info.
```bash
GET /v2.0/account/metadata?address={ADDRESS}
```

### account/metadata-multi
Batch metadata lookup (up to 100 addresses).
```bash
GET /v2.0/account/metadata-multi?address[]={ADDR1}&address[]={ADDR2}
```

---

## 3. Transaction APIs

### transaction/detail
Get full parsed transaction (most useful endpoint).
```bash
GET /v2.0/transaction/detail?tx={SIGNATURE}
```
Returns: token/SOL balance changes, parsed instructions, DeFi activities, inner CPIs.

### transaction/detail-multi
Batch transaction detail (up to 20 signatures).
```bash
GET /v2.0/transaction/detail-multi?tx[]={SIG1}&tx[]={SIG2}
```

### transaction/actions
Get human-readable actions (transfers, swaps, NFT activities).
```bash
GET /v2.0/transaction/actions?tx={SIGNATURE}
```

### transaction/actions-multi
Batch actions (up to 50 signatures).
```bash
GET /v2.0/transaction/actions-multi?tx[]={SIG1}&tx[]={SIG2}
```

---

## 4. Token APIs

### token/meta
Get token metadata: name, symbol, icon, decimals, supply, authority.
```bash
GET /v2.0/token/meta?address={MINT_ADDRESS}
```

### token/meta-multi
Batch token metadata (multiple mints).
```bash
GET /v2.0/token/meta-multi?address[]={MINT1}&address[]={MINT2}
```

### token/transfer
Get token transfer history.
```bash
GET /v2.0/token/transfer?address={MINT_ADDRESS}&page={N}&page_size={N}
```
Optional: `activity_type[]`, `from=`, `to=`, `amount[]`, `block_time[]`

### token/holders
Get current token holder list.
```bash
GET /v2.0/token/holders?address={MINT_ADDRESS}&page={N}&page_size={N}
```
Returns: owner address, amount, percentage of supply.

### token/price (latest)
```bash
GET /v2.0/token/price?address={MINT_ADDRESS}
```

### token/price (historical)
```bash
GET /v2.0/token/price/historical?address={MINT_ADDRESS}&time_from={UNIX}&time_to={UNIX}
```

### token/list
List tokens sorted by various criteria.
```bash
GET /v2.0/token/list?sort_by=market_cap&sort_order=desc&page={N}&page_size={N}
```

### token/trending
Get trending tokens on Solscan.
```bash
GET /v2.0/token/trending?limit={N}
```

### token/latest
Get recently created tokens.
```bash
GET /v2.0/token/latest?limit={N}
```

### token/top
Get top tokens by market cap.
```bash
GET /v2.0/token/top?limit={N}
```

### token/defi-activities
Get DeFi activities for a specific token.
```bash
GET /v2.0/token/defi-activities?address={MINT_ADDRESS}&page={N}&page_size={N}
```

### token/markets
Get market data for a token.
```bash
GET /v2.0/token/markets?address={MINT_ADDRESS}&page={N}&page_size={N}
```

---

## 5. NFT APIs

### nft/news
Get latest NFT mints.
```bash
GET /v2.0/nft/news?page={N}&page_size={N}
```
Optional: `filter=` (e.g., `filter=created`)

### nft/activities
Get NFT activities (sales, listings, transfers).
```bash
GET /v2.0/nft/activities?page={N}&page_size={N}
```
Optional: `collection=`, `activity_type[]=`

### nft/collection/lists
Get NFT collection rankings.
```bash
GET /v2.0/nft/collection/lists?sort_by=floor_price&sort_order=desc&page={N}&page_size={N}
```

### nft/collection/items
Get items in a specific collection.
```bash
GET /v2.0/nft/collection/items?collection={COLLECTION_ID}&page={N}&page_size={N}
```

---

## 6. Block & Chain APIs

### block/detail
```bash
GET /v2.0/block/detail?block={SLOT_NUMBER}
```

### block/transactions
```bash
GET /v2.0/block/transactions?block={SLOT_NUMBER}&page={N}&page_size={N}
```

### block/last
```bash
GET /v2.0/block/last?limit={N}
```

### chaininfo
```bash
GET /v2.0/chaininfo
```
Returns: TPS, block height, total supply, etc.

---

## 7. Solana RPC Fallback

When Solscan API is unavailable, use these RPC methods directly:

### getAccountInfo
```bash
curl -s https://api.mainnet-beta.solana.com -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getAccountInfo",
       "params":["ADDRESS",{"encoding":"jsonParsed"}]}'
```

### getSignaturesForAddress
```bash
curl -s https://api.mainnet-beta.solana.com -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getSignaturesForAddress",
       "params":["ADDRESS",{"limit":20}]}'
```

### getTransaction
```bash
curl -s https://api.mainnet-beta.solana.com -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getTransaction",
       "params":["SIGNATURE",{"encoding":"jsonParsed","maxSupportedTransactionVersion":0}]}'
```

### getTokenAccountsByOwner
```bash
curl -s https://api.mainnet-beta.solana.com -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getTokenAccountsByOwner",
       "params":["ADDRESS",{"programId":"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"},
                 {"encoding":"jsonParsed"}]}'
```

### getProgramAccounts
```bash
curl -s https://api.mainnet-beta.solana.com -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getProgramAccounts",
       "params":["PROGRAM_ID",{"encoding":"jsonParsed",
                 "filters":[{"dataSize":SIZE}]}]}'
```

---

## 8. Rate Limits & Error Handling

### Solscan Pro API
- Free tier: 10M Computing Units (CU), all endpoints cost 100 CU each
- Error `{"error_message":"Token is missing"}` → API key not provided
- Error `{"error_message":"Rate limit exceeded"}` → switch to RPC fallback
- HTTP 429 → rate limited, back off and retry

### Solana RPC
- Public endpoint has soft rate limits (~100 req/10s per IP)
- Error `-32429` → rate limited
- Use `commitment: "confirmed"` for faster responses
- Use `commitment: "finalized"` for guaranteed data

### Retry Strategy
```
1. Try Solscan Pro API
2. If 429 or error → wait 1s → retry once
3. If still failing → fall back to Solana RPC
4. If RPC also limited → wait 2s → retry with backoff
```
