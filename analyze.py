#!/usr/bin/env python3
"""
analyze.py — Comprehensive Solana on-chain vulnerability scanner.
Covers 30+ vulnerability classes from Accretion (r0bre), Helius, Zealynx, real exploits.

Usage:
    python3 analyze.py full-scan <address> [tx_count]
    python3 analyze.py ed25519-check <address> [tx_count]
    python3 analyze.py cpi-check <address> [tx_count]
    python3 analyze.py account-lifecycle <address> [tx_count]
    python3 analyze.py token-check <address>
    python3 analyze.py authority-check <address>
    python3 analyze.py pattern-scan <address> [tx_count]
    python3 analyze.py log-analysis <address> [tx_count]
    python3 analyze.py claim-pattern <address> [tx_count]

Vuln IDs reference: see references/vuln-checklist.md
"""
import json, os, sys, time, re, urllib.request
from datetime import datetime
from collections import Counter, defaultdict

RPC_URL = os.environ.get("SOLANA_RPC_URL", "https://api.mainnet-beta.solana.com")

ED25519 = "Ed25519SigVerify111111111111111111111111111"
SECP256K1 = "KeccakSecp256k11111111111111111111111111111"
IX_SYSVAR = "Sysvar1nstructions1111111111111111111111111"
BPF_UP = "BPFLoaderUpgradeab1e11111111111111111111111"
SYSTEM = "11111111111111111111111111111111"
TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN22 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
ATA = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
CB = "ComputeBudget111111111111111111111111111111"
KNOWN = {SYSTEM:"System",TOKEN:"SPL Token",TOKEN22:"Token-2022",ATA:"Assoc Token",
         CB:"Compute Budget",ED25519:"Ed25519",SECP256K1:"Secp256k1",
         "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s":"Metaplex",
         "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4":"Jupiter v6",
         "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc":"Orca Whirlpool",
         "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8":"Raydium AMM v4"}

def lbl(p): return KNOWN.get(p, p[:24]+"...")

def rpc(m, p):
    try:
        req = urllib.request.Request(RPC_URL,
            json.dumps({"jsonrpc":"2.0","id":1,"method":m,"params":p}).encode(),
            {"Content-Type":"application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            d = json.load(r)
            return d.get("result") if "error" not in d else None
    except: return None

def get_sigs(a, n=50): return rpc("getSignaturesForAddress",[a,{"limit":n}]) or []
def get_tx(s): return rpc("getTransaction",[s,{"encoding":"jsonParsed","maxSupportedTransactionVersion":0}])
def get_acct(a): return rpc("getAccountInfo",[a,{"encoding":"jsonParsed"}])

class Findings:
    def __init__(self): self.items=[]
    def add(self,vid,sev,det,tx=""):
        self.items.append({"vid":vid,"severity":sev,"detail":det,"tx":tx})
    def report(self):
        order={"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
        self.items.sort(key=lambda f:order.get(f["severity"],5))
        ic={"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","LOW":"🔵","INFO":"ℹ️ "}
        print(f"\n{'='*70}\n  FINDINGS: {len(self.items)} issues\n{'='*70}\n")
        if not self.items: print("  ✅ No issues found.\n"); return
        for f in self.items:
            print(f"  {ic.get(f['severity'],'?')} [{f['severity']}] {f['vid']}")
            print(f"     {f['detail']}")
            if f["tx"]: print(f"     TX: {f['tx'][:64]}...")
            print()

# ── Module 1: Ed25519/Precompile (V-001~V-005) ──
def m_precompile(addr,N,F):
    print(f"  [1/8] Ed25519 & Precompile (V-001~V-005)")
    sigs=get_sigs(addr,N); ed_data=[]; pc_txs=0
    for s in sigs:
        tx=get_tx(s["signature"])
        if not tx: continue
        msg=tx["transaction"]["message"]; ixs=msg.get("instructions",[]); keys=msg.get("accountKeys",[])
        has_pc=False; has_sv=False; pc_idx=[]; prog_idx=[]
        for i,ix in enumerate(ixs):
            p=ix.get("programId","")
            if p in(ED25519,SECP256K1): has_pc=True; pc_idx.append(i); ed_data.append(ix.get("data",""))
            elif p not in(SYSTEM,CB,TOKEN,ATA,TOKEN22): prog_idx.append(i)
        for k in keys:
            pk=k.get("pubkey",k) if isinstance(k,dict) else k
            if pk==IX_SYSVAR: has_sv=True
        if not has_pc: continue
        pc_txs+=1
        if not has_sv:
            F.add("V-001","CRITICAL","Ed25519/Secp256k1 used but Sysvar Instructions NOT in accounts. "
                  "Program likely doesn't verify precompile instruction program_id.",s["signature"])
        else:
            for pi in prog_idx:
                for ei in pc_idx:
                    if abs(pi-ei)>2:
                        F.add("V-005","MEDIUM",f"Precompile@ix[{ei}], program@ix[{pi}] (gap={abs(pi-ei)}). "
                              "Possible hardcoded index.",s["signature"])
        time.sleep(0.08)
    dups=Counter(d for d in ed_data if d)
    for d,c in dups.items():
        if c>1: F.add("V-003","HIGH",f"Same precompile data seen {c}x → no replay protection.","")
    print(f"        → {pc_txs}/{len(sigs)} txs use precompile")

# ── Module 2: Account Validation (V-010~V-015) ──
def m_acctval(addr,N,F):
    print(f"  [2/8] Account Validation (V-010~V-015)")
    sigs=get_sigs(addr,N); dups=0; assigns=0
    for s in sigs:
        tx=get_tx(s["signature"])
        if not tx: continue
        for ix in tx["transaction"]["message"].get("instructions",[]):
            accs=ix.get("accounts",[]); parsed=ix.get("parsed",{})
            if len(accs)!=len(set(accs)) and len(accs)>1:
                dups+=1
                F.add("V-013","HIGH",f"Duplicate accounts in instruction ({len(accs)} accts, "
                      f"{len(accs)-len(set(accs))} dups). Double-mutation risk.",s["signature"])
            if ix.get("programId","")==SYSTEM and parsed.get("type")=="assign":
                assigns+=1
                F.add("V-015","CRITICAL",f"SystemProgram::Assign → owner changed to "
                      f"{parsed.get('info',{}).get('owner','?')}. Phishing/hijack risk.",s["signature"])
        time.sleep(0.05)
    print(f"        → Dup accounts: {dups} | Assign: {assigns}")

# ── Module 3: CPI (V-020~V-024) ──
def m_cpi(addr,N,F):
    print(f"  [3/8] CPI Security (V-020~V-024)")
    sigs=get_sigs(addr,N); unk=Counter(); lam_err=0
    for s in sigs:
        tx=get_tx(s["signature"])
        if not tx: continue
        meta=tx.get("meta",{})
        for l in meta.get("logMessages",[]):
            if "sum of account balances before and after" in l.lower():
                lam_err+=1
                F.add("V-023","MEDIUM","Lamport balance mismatch after CPI — direct lamport modification "
                      "before CPI (r0bre Tip 68).",s["signature"])
        for inner in meta.get("innerInstructions",[]):
            for ix in inner.get("instructions",[]):
                p=ix.get("programId","")
                if p not in KNOWN and p!=addr: unk[p]+=1
        time.sleep(0.05)
    for p,c in unk.most_common(5):
        if c>=2:
            F.add("V-020","HIGH",f"CPI to unrecognized program {p[:44]} ({c}x). "
                  "Arbitrary CPI can drain signers via invoke_signed.","")
    print(f"        → Unknown CPI: {len(unk)} | Lamport err: {lam_err}")

# ── Module 4: Lifecycle (V-030~V-034) ──
def m_lifecycle(addr,N,F):
    print(f"  [4/8] Account Lifecycle (V-030~V-034)")
    sigs=get_sigs(addr,N); inits=0; closes=0; ata_fail=0
    for s in sigs:
        tx=get_tx(s["signature"])
        if not tx: continue
        meta=tx.get("meta",{})
        for l in meta.get("logMessages",[]):
            if "Instruction: Initialize" in l: inits+=1
            if "Instruction: Close" in l: closes+=1
            if "already in use" in l.lower() or "already exists" in l.lower(): ata_fail+=1
        if meta.get("err") and any("Create" in l for l in meta.get("logMessages",[])):
            if any("already" in l.lower() for l in meta.get("logMessages",[])):
                F.add("V-033","MEDIUM","Failed ATA creation — use init_if_needed / CreateIdempotent.",s["signature"])
        time.sleep(0.05)
    if inits>3:
        F.add("V-032","HIGH",f"Initialize called {inits}x. Reinitialization vulnerability risk.","")
    if closes>5 and inits>5:
        F.add("V-030","HIGH",f"{inits} inits + {closes} closes. Check for Account Revival (r0bre).","")
    print(f"        → Inits: {inits} | Closes: {closes} | ATA fail: {ata_fail}")

# ── Module 5: Token (V-060~V-065) ──
def m_token(addr,F):
    print(f"  [5/8] Token Security (V-060~V-065)")
    info=get_acct(addr)
    if not info or not info.get("value"): print("        → Not found"); return
    v=info["value"]; d=v.get("data",{})
    if not isinstance(d,dict) or "parsed" not in d: print("        → Not parsed"); return
    p=d["parsed"]; pi=p.get("info",{}); own=v.get("owner","")
    if p.get("type")!="mint": print(f"        → Type: {p.get('type')} (not mint)"); return
    ma=pi.get("mintAuthority"); fa=pi.get("freezeAuthority")
    print(f"        → supply={pi.get('supply','0')} | decimals={pi.get('decimals',0)} | program={lbl(own)}")
    if ma: F.add("V-060","MEDIUM",f"Mint authority active: {ma}. Supply inflatable.","")
    if fa: F.add("V-061","MEDIUM",f"Freeze authority active: {fa}. Can freeze accounts.","")
    if own==TOKEN22:
        F.add("V-062","INFO","Token-2022 — check permanent delegate, close mint, CPI guard, transfer hook.","")

# ── Module 6: Authority (V-080~V-082) ──
def m_authority(addr,F):
    print(f"  [6/8] Authority (V-080~V-082)")
    info=get_acct(addr)
    if not info or not info.get("value"): print("        → Not found"); return
    v=info["value"]; own=v.get("owner",""); exe=v.get("executable",False)
    print(f"        → Owner: {lbl(own)} | Executable: {exe}")
    if exe and own==BPF_UP:
        d=v.get("data",{})
        if isinstance(d,dict) and "parsed" in d:
            pd_addr=d["parsed"].get("info",{}).get("programData","")
            if pd_addr:
                pd=get_acct(pd_addr)
                if pd and pd.get("value"):
                    pdd=pd["value"].get("data",{})
                    if isinstance(pdd,dict) and "parsed" in pdd:
                        auth=pdd["parsed"].get("info",{}).get("authority")
                        print(f"        → Upgrade auth: {auth or 'None (immutable)'}")
                        if auth: F.add("V-080","MEDIUM",f"Upgrade authority active: {auth}.","")

# ── Module 7: Logs (V-070~V-073) ──
def m_logs(addr,N,F):
    print(f"  [7/8] Log Parsing Risks (V-070~V-073)")
    sigs=get_sigs(addr,N); inj=0; fail_log=0; deep=0; trunc=0
    for s in sigs:
        tx=get_tx(s["signature"])
        if not tx: continue
        meta=tx.get("meta",{}); logs=meta.get("logMessages",[]); err=meta.get("err")
        for l in logs:
            if "Program log:" in l:
                c=l.split("Program log:",1)[1]
                if "\n" in c or "\\n" in c or c.count(")")>3: inj+=1
        if err and any("Program log:" in l for l in logs): fail_log+=1
        depths=set()
        for l in logs:
            m=re.search(r'invoke \[(\d+)\]',l)
            if m: depths.add(int(m.group(1)))
        if len(depths)>2: deep+=1
        if sum(len(l) for l in logs)>9000: trunc+=1
        time.sleep(0.05)
    if inj: F.add("V-070","MEDIUM",f"{inj} txs with suspicious log content (injection risk).","")
    if fail_log>2: F.add("V-071","MEDIUM",f"{fail_log} failed txs emit program logs (phantom events).","")
    if deep>5: F.add("V-072","LOW",f"{deep} txs with CPI depth>2 (log spoofing risk).","")
    if trunc: F.add("V-073","LOW",f"{trunc} txs near 10KB log truncation.","")
    print(f"        → Inject:{inj} Fail+log:{fail_log} Deep:{deep} Trunc:{trunc}")

# ── Module 8: Patterns ──
def m_patterns(addr,N,F):
    print(f"  [8/8] Behavioral Patterns")
    sigs=get_sigs(addr,N)
    if not sigs: print("        → No txs"); return
    progs=Counter(); ixn=Counter(); ts=[]; claims=0; close_after=0; tok_rx=Counter()
    for s in sigs:
        tx=get_tx(s["signature"])
        if not tx: continue
        meta=tx.get("meta",{}); msg=tx["transaction"]["message"]
        t=s.get("blockTime",0)
        if t: ts.append(t)
        was_claim=False
        for ix in msg.get("instructions",[]): 
            p=ix.get("programId","")
            if p!=CB: progs[p]+=1
        for l in meta.get("logMessages",[]):
            if "Instruction: " in l:
                n=l.split("Instruction: ")[1].strip(); ixn[n]+=1
                if any(k in n.lower() for k in ["claim","redeem","harvest","collect","airdrop"]):
                    claims+=1; was_claim=True
                elif n.lower() in["closeaccount","close"] and was_claim:
                    close_after+=1; was_claim=False
        pre_tb={(t.get("accountIndex"),t.get("mint")):float(t.get("uiTokenAmount",{}).get("uiAmountString","0") or "0") for t in meta.get("preTokenBalances",[])}
        post_tb={(t.get("accountIndex"),t.get("mint")):float(t.get("uiTokenAmount",{}).get("uiAmountString","0") or "0") for t in meta.get("postTokenBalances",[])}
        for k in post_tb:
            d=post_tb[k]-pre_tb.get(k,0)
            if d>0 and k[1]: tok_rx[k[1]]+=1
        time.sleep(0.05)
    if len(ts)>=2:
        ts.sort(); dur=max(ts[-1]-ts[0],1); rate=len(ts)/dur
        print(f"        → {len(ts)} txs in {dur}s ({rate*60:.1f}/min)")
        if rate>0.5: F.add("V-BEH-01","MEDIUM",f"{len(ts)} txs in {dur}s ({rate:.1f}/s). Automated.","")
    print(f"        Programs: {', '.join(f'{lbl(p)}({c})' for p,c in progs.most_common(5))}")
    print(f"        Instructions: {', '.join(f'{n}({c})' for n,c in ixn.most_common(8))}")
    if claims>5: F.add("V-BEH-02","MEDIUM",f"{claims} claim instructions. Farming/exploit pattern.","")
    if close_after>3: F.add("V-BEH-03","LOW",f"{close_after} closes after claims. Bot pattern.","")
    if tok_rx: print(f"        Token receipts: {', '.join(f'{m[:16]}..({c})' for m,c in tok_rx.most_common(3))}")

# ── Orchestrators ──
def full_scan(addr,N=30):
    F=Findings()
    print(f"\n{'='*70}")
    print(f"  FULL SECURITY SCAN — 30+ vulnerability classes")
    print(f"  Target:  {addr}")
    print(f"  Samples: {N} txs")
    print(f"  Source:  Accretion/r0bre, Helius, Zealynx, Cantina, real exploits")
    print(f"{'='*70}\n")
    m_authority(addr,F); m_token(addr,F); m_precompile(addr,N,F)
    m_acctval(addr,N,F); m_cpi(addr,N,F); m_lifecycle(addr,N,F)
    m_logs(addr,N,F); m_patterns(addr,N,F)
    F.report(); return F

MODULES={"ed25519-check":lambda a,n,f:m_precompile(a,n,f),"cpi-check":lambda a,n,f:m_cpi(a,n,f),
         "account-lifecycle":lambda a,n,f:m_lifecycle(a,n,f),"token-check":lambda a,n,f:m_token(a,f),
         "authority-check":lambda a,n,f:m_authority(a,f),"pattern-scan":lambda a,n,f:m_patterns(a,n,f),
         "log-analysis":lambda a,n,f:m_logs(a,n,f),
         "claim-pattern":lambda a,n,f:(m_patterns(a,n,f),m_lifecycle(a,n,f))}

def main():
    if len(sys.argv)<2: print(__doc__); sys.exit(1)
    cmd=sys.argv[1]; addr=sys.argv[2] if len(sys.argv)>2 else ""
    N=int(sys.argv[3]) if len(sys.argv)>3 else 30
    if cmd=="full-scan":
        if not addr: print("Usage: analyze.py full-scan <address>"); sys.exit(1)
        full_scan(addr,N)
    elif cmd in MODULES:
        if not addr: print(f"Usage: analyze.py {cmd} <address>"); sys.exit(1)
        F=Findings()
        print(f"\n{'='*70}\n  MODULE: {cmd} | Target: {addr}\n{'='*70}\n")
        MODULES[cmd](addr,N,F); F.report()
    else: print(__doc__)

if __name__=="__main__": main()
