#!/usr/bin/env bash
# solscan.sh — CLI wrapper for Solscan Pro API v2 + Solana RPC fallback
# Usage: bash solscan.sh <command> <args...>
#
# Environment:
#   SOLSCAN_API_KEY  — Solscan Pro API key (required for Pro endpoints)
#   SOLANA_RPC_URL   — Custom RPC URL (default: https://api.mainnet-beta.solana.com)
#
# Commands:
#   account-detail <address>
#   account-transactions <address> [--limit N] [--before SIGNATURE]
#   account-transfers <address> [--limit N] [--type TYPE]
#   account-defi <address> [--limit N]
#   account-portfolio <address>
#   account-token-accounts <address>
#   account-decoded <address>
#   tx-detail <signature>
#   tx-actions <signature>
#   token-meta <mint>
#   token-holders <mint> [--limit N]
#   token-price <mint>
#   token-trending [--limit N]
#   token-latest [--limit N]
#   block-last [--limit N]
#   chaininfo
#   rpc-account <address>
#   rpc-signatures <address> [--limit N]
#   rpc-transaction <signature>
#   rpc-token-accounts <address>

set -euo pipefail

SOLSCAN_BASE="https://pro-api.solscan.io/v2.0"
RPC_URL="${SOLANA_RPC_URL:-https://api.mainnet-beta.solana.com}"
API_KEY="${SOLSCAN_API_KEY:-}"

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { echo -e "${GREEN}[+]${NC} $*" >&2; }
warn()  { echo -e "${YELLOW}[!]${NC} $*" >&2; }
error() { echo -e "${RED}[-]${NC} $*" >&2; }

# --- Solscan Pro API ---

solscan_get() {
    local endpoint="$1"
    if [[ -z "$API_KEY" ]]; then
        warn "SOLSCAN_API_KEY not set, falling back to RPC"
        return 1
    fi
    local url="${SOLSCAN_BASE}/${endpoint}"
    info "GET $url"
    local response
    response=$(curl -sf -H "accept: application/json" -H "token: $API_KEY" "$url" 2>/dev/null) || {
        warn "Solscan API request failed for: $endpoint"
        return 1
    }
    # Check for error response
    if echo "$response" | python3 -c "import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get('success',True) else 1)" 2>/dev/null; then
        echo "$response"
    else
        warn "Solscan API error: $(echo "$response" | python3 -c "import sys,json; print(json.load(sys.stdin).get('error_message','unknown'))" 2>/dev/null)"
        return 1
    fi
}

# --- Solana RPC ---

rpc_call() {
    local method="$1"
    local params="$2"
    info "RPC: $method"
    curl -sf "$RPC_URL" \
        -H "Content-Type: application/json" \
        -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$method\",\"params\":$params}" 2>/dev/null
}

# --- Pretty printers ---

pp_json() {
    python3 -m json.tool 2>/dev/null || cat
}

pp_account_detail() {
    python3 -c "
import json, sys
data = json.load(sys.stdin)
d = data.get('data', data.get('result', {}).get('value', {}))
if not d:
    print('Account not found or empty')
    sys.exit(0)
if isinstance(d, dict):
    owner = d.get('owner', '?')
    exe = d.get('executable', False)
    lamports = d.get('lamports', 0)
    print(f'Owner:      {owner}')
    print(f'Executable: {exe}')
    print(f'SOL:        {lamports/1e9:.9f}')
    if 'data' in d and isinstance(d['data'], dict) and 'parsed' in d['data']:
        parsed = d['data']['parsed']
        print(f'Type:       {parsed.get(\"type\", \"?\")}')
        info = parsed.get('info', {})
        for k, v in info.items():
            if isinstance(v, (str, int, float, bool)):
                print(f'  {k}: {v}')
" 2>/dev/null
}

pp_signatures() {
    python3 -c "
import json, sys, datetime
data = json.load(sys.stdin)
results = data.get('data', data.get('result', []))
if not isinstance(results, list):
    results = results if results else []
for tx in results[:50]:
    ts = tx.get('block_time', tx.get('blockTime', 0))
    if ts:
        dt = datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')
    else:
        dt = '?'
    sig = tx.get('tx_hash', tx.get('signature', '?'))
    err = tx.get('err')
    status = 'FAIL' if err else 'OK'
    print(f'{dt} | {status} | {sig[:60]}...')
print(f'--- Total shown: {min(len(results), 50)} ---')
" 2>/dev/null
}

pp_transaction() {
    python3 -c "
import json, sys
data = json.load(sys.stdin)
result = data.get('data', data.get('result', {}))
if not result:
    print('Transaction not found')
    sys.exit(0)

meta = result.get('meta', {})
tx = result.get('transaction', {}).get('message', {})

# Programs
print('=== Instructions ===')
for ix in tx.get('instructions', []):
    pid = ix.get('programId', ix.get('program_id', '?'))
    if 'ComputeBudget' in str(pid):
        continue
    itype = ''
    if 'parsed' in ix:
        itype = ix['parsed'].get('type', '')
    print(f'  {pid}')
    if itype:
        print(f'    -> {itype}')

# Logs
logs = meta.get('logMessages', [])
if logs:
    print()
    print('=== Key Logs ===')
    for log in logs:
        if any(k in log for k in ['Instruction:', 'Program log:', 'invoke', 'success', 'failed']):
            if 'ComputeBudget' not in log:
                print(f'  {log}')

# Balance changes
pre = meta.get('preBalances', [])
post = meta.get('postBalances', [])
keys = tx.get('accountKeys', [])
if pre and post:
    print()
    print('=== SOL Changes ===')
    for i, key in enumerate(keys):
        if i < len(pre) and i < len(post):
            diff = post[i] - pre[i]
            if diff != 0:
                pk = key.get('pubkey', str(key)) if isinstance(key, dict) else str(key)
                print(f'  {pk[:44]} : {diff/1e9:+.6f} SOL')

# Token changes
pre_tb = meta.get('preTokenBalances', [])
post_tb = meta.get('postTokenBalances', [])
if pre_tb or post_tb:
    print()
    print('=== Token Changes ===')
    pre_map = {(t.get('accountIndex'), t.get('mint')): t for t in pre_tb}
    post_map = {(t.get('accountIndex'), t.get('mint')): t for t in post_tb}
    all_keys = set(list(pre_map.keys()) + list(post_map.keys()))
    for k in sorted(all_keys):
        pre_amt = pre_map.get(k, {}).get('uiTokenAmount', {}).get('uiAmountString', '0')
        post_amt = post_map.get(k, {}).get('uiTokenAmount', {}).get('uiAmountString', '0')
        mint = k[1] or '?'
        owner = (post_map.get(k) or pre_map.get(k, {})).get('owner', '?')
        if pre_amt != post_amt:
            print(f'  {owner[:20]}... | {mint[:20]}... | {pre_amt} -> {post_amt}')
" 2>/dev/null
}

pp_token_meta() {
    python3 -c "
import json, sys
data = json.load(sys.stdin)
d = data.get('data', data.get('result', {}).get('value', {}).get('data', {}).get('parsed', {}).get('info', {}))
if not d:
    print('Token not found')
    sys.exit(0)
for k in ['name', 'symbol', 'decimals', 'supply', 'mintAuthority', 'freezeAuthority',
          'holder', 'market_cap', 'price', 'icon', 'address']:
    if k in d:
        print(f'{k}: {d[k]}')
" 2>/dev/null
}

# --- Command dispatch ---

CMD="${1:-help}"
shift || true

case "$CMD" in

    # === Solscan Pro API ===

    account-detail)
        ADDR="${1:?Usage: solscan.sh account-detail <address>}"
        solscan_get "account/detail?address=$ADDR" | pp_json || {
            info "Falling back to RPC..."
            rpc_call "getAccountInfo" "[\"$ADDR\",{\"encoding\":\"jsonParsed\"}]" | pp_account_detail
        }
        ;;

    account-transactions)
        ADDR="${1:?Usage: solscan.sh account-transactions <address>}"
        LIMIT="${2:-20}"
        solscan_get "account/transactions?address=$ADDR&limit=$LIMIT" | pp_signatures || {
            info "Falling back to RPC..."
            rpc_call "getSignaturesForAddress" "[\"$ADDR\",{\"limit\":$LIMIT}]" | pp_signatures
        }
        ;;

    account-transfers)
        ADDR="${1:?Usage: solscan.sh account-transfers <address>}"
        LIMIT="${2:-20}"
        solscan_get "account/transfer?address=$ADDR&page_size=$LIMIT" | pp_json || {
            warn "No RPC fallback for transfers endpoint"
        }
        ;;

    account-defi)
        ADDR="${1:?Usage: solscan.sh account-defi <address>}"
        LIMIT="${2:-20}"
        solscan_get "account/defi-activities?address=$ADDR&page_size=$LIMIT" | pp_json
        ;;

    account-portfolio)
        ADDR="${1:?Usage: solscan.sh account-portfolio <address>}"
        solscan_get "account/portfolio?address=$ADDR" | pp_json || {
            info "Falling back to RPC..."
            rpc_call "getTokenAccountsByOwner" "[\"$ADDR\",{\"programId\":\"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA\"},{\"encoding\":\"jsonParsed\"}]" | pp_json
        }
        ;;

    account-token-accounts)
        ADDR="${1:?Usage: solscan.sh account-token-accounts <address>}"
        solscan_get "account/token-accounts?address=$ADDR&type=token&page_size=50" | pp_json || {
            info "Falling back to RPC..."
            rpc_call "getTokenAccountsByOwner" "[\"$ADDR\",{\"programId\":\"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA\"},{\"encoding\":\"jsonParsed\"}]" | pp_json
        }
        ;;

    account-decoded)
        ADDR="${1:?Usage: solscan.sh account-decoded <address>}"
        solscan_get "account/data-decoded?address=$ADDR" | pp_json
        ;;

    tx-detail)
        SIG="${1:?Usage: solscan.sh tx-detail <signature>}"
        solscan_get "transaction/detail?tx=$SIG" | pp_json || {
            info "Falling back to RPC..."
            rpc_call "getTransaction" "[\"$SIG\",{\"encoding\":\"jsonParsed\",\"maxSupportedTransactionVersion\":0}]" | pp_transaction
        }
        ;;

    tx-actions)
        SIG="${1:?Usage: solscan.sh tx-actions <signature>}"
        solscan_get "transaction/actions?tx=$SIG" | pp_json
        ;;

    token-meta)
        MINT="${1:?Usage: solscan.sh token-meta <mint-address>}"
        solscan_get "token/meta?address=$MINT" | pp_token_meta || {
            info "Falling back to RPC..."
            rpc_call "getAccountInfo" "[\"$MINT\",{\"encoding\":\"jsonParsed\"}]" | pp_token_meta
        }
        ;;

    token-holders)
        MINT="${1:?Usage: solscan.sh token-holders <mint-address>}"
        LIMIT="${2:-20}"
        solscan_get "token/holders?address=$MINT&page_size=$LIMIT" | pp_json
        ;;

    token-price)
        MINT="${1:?Usage: solscan.sh token-price <mint-address>}"
        solscan_get "token/price?address=$MINT" | pp_json
        ;;

    token-trending)
        LIMIT="${1:-10}"
        solscan_get "token/trending?limit=$LIMIT" | pp_json
        ;;

    token-latest)
        LIMIT="${1:-10}"
        solscan_get "token/latest?limit=$LIMIT" | pp_json
        ;;

    block-last)
        LIMIT="${1:-5}"
        solscan_get "block/last?limit=$LIMIT" | pp_json
        ;;

    chaininfo)
        solscan_get "chaininfo" | pp_json
        ;;

    # === Raw Solana RPC (always available) ===

    rpc-account)
        ADDR="${1:?Usage: solscan.sh rpc-account <address>}"
        rpc_call "getAccountInfo" "[\"$ADDR\",{\"encoding\":\"jsonParsed\"}]" | pp_account_detail
        ;;

    rpc-signatures)
        ADDR="${1:?Usage: solscan.sh rpc-signatures <address>}"
        LIMIT="${2:-20}"
        rpc_call "getSignaturesForAddress" "[\"$ADDR\",{\"limit\":$LIMIT}]" | pp_signatures
        ;;

    rpc-transaction)
        SIG="${1:?Usage: solscan.sh rpc-transaction <signature>}"
        rpc_call "getTransaction" "[\"$SIG\",{\"encoding\":\"jsonParsed\",\"maxSupportedTransactionVersion\":0}]" | pp_transaction
        ;;

    rpc-token-accounts)
        ADDR="${1:?Usage: solscan.sh rpc-token-accounts <address>}"
        rpc_call "getTokenAccountsByOwner" "[\"$ADDR\",{\"programId\":\"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA\"},{\"encoding\":\"jsonParsed\"}]" | pp_json
        ;;

    # === Help ===

    help|--help|-h|*)
        cat << 'EOF'
Solscan Explorer CLI — Query Solana blockchain data

USAGE:
  bash solscan.sh <command> <args...>

ENVIRONMENT:
  SOLSCAN_API_KEY    Solscan Pro API key (required for Pro endpoints)
  SOLANA_RPC_URL     Custom RPC URL (default: mainnet-beta)

COMMANDS:
  Account:
    account-detail <addr>          Account overview
    account-transactions <addr>    Transaction history
    account-transfers <addr>       Token/SOL transfers
    account-defi <addr>            DeFi activities
    account-portfolio <addr>       Full token portfolio
    account-token-accounts <addr>  Token account list
    account-decoded <addr>         Decoded account data

  Transaction:
    tx-detail <sig>                Full parsed transaction
    tx-actions <sig>               Human-readable actions

  Token:
    token-meta <mint>              Token metadata
    token-holders <mint>           Holder list
    token-price <mint>             Current price
    token-trending                 Trending tokens
    token-latest                   Newly created tokens

  Chain:
    block-last                     Latest blocks
    chaininfo                      Network stats

  RPC (no API key needed):
    rpc-account <addr>             getAccountInfo
    rpc-signatures <addr>          getSignaturesForAddress
    rpc-transaction <sig>          getTransaction
    rpc-token-accounts <addr>      getTokenAccountsByOwner

EOF
        ;;
esac
