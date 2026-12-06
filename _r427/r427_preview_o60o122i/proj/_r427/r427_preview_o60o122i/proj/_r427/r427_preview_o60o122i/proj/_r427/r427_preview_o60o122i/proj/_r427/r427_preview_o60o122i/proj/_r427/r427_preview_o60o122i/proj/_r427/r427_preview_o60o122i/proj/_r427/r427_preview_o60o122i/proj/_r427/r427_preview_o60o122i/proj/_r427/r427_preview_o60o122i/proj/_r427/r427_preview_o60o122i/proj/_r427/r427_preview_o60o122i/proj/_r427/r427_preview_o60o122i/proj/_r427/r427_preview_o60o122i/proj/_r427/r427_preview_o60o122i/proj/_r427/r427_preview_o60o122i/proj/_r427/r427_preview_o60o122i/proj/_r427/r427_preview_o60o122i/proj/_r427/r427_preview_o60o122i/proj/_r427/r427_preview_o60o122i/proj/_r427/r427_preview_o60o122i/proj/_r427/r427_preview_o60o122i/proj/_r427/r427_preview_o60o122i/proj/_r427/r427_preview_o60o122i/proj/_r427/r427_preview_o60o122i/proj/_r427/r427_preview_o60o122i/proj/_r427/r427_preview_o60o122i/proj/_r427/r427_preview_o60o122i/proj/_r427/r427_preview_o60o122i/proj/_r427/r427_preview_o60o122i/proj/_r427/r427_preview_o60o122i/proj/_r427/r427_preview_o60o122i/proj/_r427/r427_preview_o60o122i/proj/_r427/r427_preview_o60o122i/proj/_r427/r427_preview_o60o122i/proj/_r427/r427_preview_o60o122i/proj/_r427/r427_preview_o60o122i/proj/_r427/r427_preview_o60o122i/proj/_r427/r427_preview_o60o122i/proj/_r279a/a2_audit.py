#!/usr/bin/env python3
# R279-H-AUDIT : independent recomputation, streamed from insn.tsv (no .text detail=True)
import sys, hashlib, os
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd, u32, u8, SECS, EXE
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
TEXT_LO, TEXT_HI = 0x401000, 0x401000+0x3df38d

# ---- PASS 1: strict function starts = in-.text call/jmp targets ----
STARTS=set()
nrow=0
with open(TSV,'r',errors='replace') as f:
    for ln in f:
        p=ln.rstrip('\n').split('\t')
        nrow+=1
        if len(p)<4: continue
        m=p[2]
        if m=='call' or m=='jmp' or m.startswith('j') or m=='loop':
            o=p[3]
            if o.startswith('0x'):
                try: t=int(o,16)
                except: continue
                if TEXT_LO<=t<TEXT_HI: STARTS.add(t)
print("=== ENV  insn.tsv rows=%d  strict_fn_starts=%d"%(nrow,len(STARTS)))

SORTED=sorted(STARTS)
import bisect
def next_start(a):
    i=bisect.bisect_right(SORTED,a)
    return SORTED[i] if i<len(SORTED) else TEXT_HI

# ---- PASS 2: collect instructions for wanted ranges ----
WANT=[0x410a60,0x410b90,0x410c30,0x410c20,0x410100,0x4104c0,0x4101f0,0x410800,0x4105a0,0x410410,0x410be0,0x410250,0x7fb260,0x7fafc0,0x4c9150,0x7c8b3d]
# plus all 13 vtables' slots 25/26 + slot11/12 funcs are subsets; unknown until read -> do a third pass if needed
FUNCS={}
def buckets(addrs):
    rngs=[]
    for a in addrs:
        rngs.append((a, next_start(a)))
    return rngs
rngs=buckets(sorted(set(WANT)))
def in_rng(x):
    for lo,hi in rngs:
        if lo<=x<hi: return lo
    return None
with open(TSV,'r',errors='replace') as f:
    for ln in f:
        p=ln.rstrip('\n').split('\t')
        if len(p)<4: continue
        a=int(p[0],16)
        b=in_rng(a)
        if b is not None: FUNCS.setdefault(b,[]).append((a,p[1],p[2],p[3]))

def show(fn,maxn=10**9):
    L=FUNCS.get(fn,[])
    out=[]
    for a,by,m,o in L[:maxn]:
        out.append("%x: %-22s %s %s"%(a,by,m,o))
    return "\n   ".join(out)
def calls_of(fn):
    return [(a,o) for a,by,m,o in FUNCS.get(fn,[]) if m=='call']
def ncall(fn,tgt):
    return sum(1 for a,o in calls_of(fn) if o=='0x%x'%tgt)
def immret(fn):
    L=FUNCS.get(fn,[])
    for a,by,m,o in L:
        if m=='mov' and o.startswith('eax, 0x'): return int(o.split('0x')[1],16)
        if m=='xor' and o in ('eax, eax',): return 0
        if m=='ret': break
    return None

print("\n=== P1  0x410a60 (vtable 0x7e2000 slot25 +0x64)  extent 0x410a60..0x%x  n=%d"
      %(next_start(0x410a60),len(FUNCS.get(0x410a60,[]))))
print("   calls:", [(hex(a),o) for a,o in calls_of(0x410a60)])
print("   ReadString 0x528a10 x%d | WriteString 0x528660 x%d | 0x526b00 x%d"
      %(ncall(0x410a60,0x528a10),ncall(0x410a60,0x528660),ncall(0x410a60,0x526b00)))
print("   full disasm:\n   "+show(0x410a60))

print("\n=== P2  0x410b90 (slot26 +0x68)  extent 0x410b90..0x%x  n=%d"
      %(next_start(0x410b90),len(FUNCS.get(0x410b90,[]))))
print("   calls:", [(hex(a),o) for a,o in calls_of(0x410b90)])
print("   WriteString 0x528660 x%d | ReadString 0x528a10 x%d | 0x5257c0 x%d"
      %(ncall(0x410b90,0x528660),ncall(0x410b90,0x528a10),ncall(0x410b90,0x5257c0)))
print("   full disasm:\n   "+show(0x410b90))
for nm,f in (("P1 0x410a60",0x410a60),("P2 0x410b90",0x410b90)):
    L=FUNCS.get(f,[])
    print("   [%s] all call imm targets in order: %s"%(nm,[o for a,o in calls_of(f)]))

print("\n=== P8  0x410c30 extent 0x410c30..0x%x n=%d"%(next_start(0x410c30),len(FUNCS.get(0x410c30,[]))))
print("   "+show(0x410c30))
print("\n=== P8b 0x4101f0 extent 0x4101f0..0x%x"%next_start(0x4101f0))
print("   "+show(0x4101f0))
print("\n=== P7b 0x410100 extent 0x410100..0x%x"%next_start(0x410100))
print("   "+show(0x410100))
print("\n=== P7c 0x4104c0 (slot18) extent 0x4104c0..0x%x"%next_start(0x4104c0))
print("   "+show(0x4104c0))
print("\n=== P9  0x410800 extent 0x410800..0x%x n=%d"%(next_start(0x410800),len(FUNCS.get(0x410800,[]))))
print("   "+show(0x410800))
print("\n=== 0x410c20 (slot24) extent 0x410c20..0x%x"%next_start(0x410c20))
print("   "+show(0x410c20))
print("\n=== 0x4c9150 (shared no-op) : %s"%show(0x4c9150))
print("=== 0x7c8b3d : %s"%show(0x7c8b3d))
