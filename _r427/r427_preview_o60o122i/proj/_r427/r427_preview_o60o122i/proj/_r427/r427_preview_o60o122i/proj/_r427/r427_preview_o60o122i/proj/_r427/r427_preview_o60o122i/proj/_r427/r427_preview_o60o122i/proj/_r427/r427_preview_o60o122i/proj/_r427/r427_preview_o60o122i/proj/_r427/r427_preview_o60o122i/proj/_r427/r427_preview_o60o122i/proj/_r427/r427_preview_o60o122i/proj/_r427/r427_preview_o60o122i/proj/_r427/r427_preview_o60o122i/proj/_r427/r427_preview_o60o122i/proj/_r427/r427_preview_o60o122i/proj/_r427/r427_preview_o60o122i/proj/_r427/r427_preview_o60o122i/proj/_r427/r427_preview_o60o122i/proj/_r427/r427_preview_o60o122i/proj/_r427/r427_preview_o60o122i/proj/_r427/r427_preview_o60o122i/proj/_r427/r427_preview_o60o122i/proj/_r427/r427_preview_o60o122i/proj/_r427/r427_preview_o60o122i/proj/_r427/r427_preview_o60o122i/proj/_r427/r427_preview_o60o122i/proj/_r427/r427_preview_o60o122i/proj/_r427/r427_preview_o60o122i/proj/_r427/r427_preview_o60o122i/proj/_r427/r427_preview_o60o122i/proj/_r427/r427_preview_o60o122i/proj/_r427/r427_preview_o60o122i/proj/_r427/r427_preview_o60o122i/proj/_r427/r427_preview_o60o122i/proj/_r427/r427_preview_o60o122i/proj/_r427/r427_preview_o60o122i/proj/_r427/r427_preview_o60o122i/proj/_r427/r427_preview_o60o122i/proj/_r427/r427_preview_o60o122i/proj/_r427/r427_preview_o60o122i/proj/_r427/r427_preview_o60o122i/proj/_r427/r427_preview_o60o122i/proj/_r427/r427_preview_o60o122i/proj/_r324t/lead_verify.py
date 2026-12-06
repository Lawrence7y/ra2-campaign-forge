#!/usr/bin/env python3
# Lead rule-D independent recomputation for R324T cards A and B.
# Method differs from executors: Capstone decode of PE bytes at the exact addresses,
# plus separate graph construction with explicit edge labels. All counts recomputed.
import os, sys, re, hashlib, bisect
from collections import deque

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
A_LO, A_HI = 0x5C0000, 0x5C2000
B_LO, B_HI = 0x7C91D0, 0x7C92D0
BASE = 0x400000

def sha(p):
    h = hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda: f.read(1<<20), b''): h.update(c)
    return h.hexdigest()

pe = open(PE,'rb').read()

def at(va, n=16): return pe[va-BASE:va-BASE+n]

# TSV row map for two windows, one streaming pass.
addr = {}
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
    for line in f:
        p=line.rstrip('\r\n').split('\t')
        if len(p)!=4: continue
        try: a=int(p[0],16)
        except ValueError: continue
        if A_LO<=a<=A_HI or B_LO<=a<=B_HI:
            addr[a]=(p[1],p[2],p[3])

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    have_cs=True
except Exception as e:
    have_cs=False

def dis(va):
    if not have_cs: return None
    for i in md.disasm(at(va), va):
        return (i.mnemonic, i.op_str, i.size)
    return None

# ---------- CARD A ----------
pairs = [
 (1,0x5c0703,'esp',0x5c06e1,'edx',[0x5c0651,0x5c0666,0x5c079e]),
 (2,0x5c0703,'esp',0x5c074d,'edx',[0x5c0651,0x5c0666,0x5c079e]),
 (3,0x5c076f,'esp',0x5c074d,'edx',[0x5c0651,0x5c0666,0x5c079e]),
 (4,0x5c06ea,'esp',0x5c06e1,'edx',[0x5c0651,0x5c0666,0x5c079e]),
 (5,0x5c06ea,'esp',0x5c074d,'edx',[0x5c0651,0x5c0666,0x5c079e]),
 (6,0x5c0756,'esp',0x5c06e1,'edx',[0x5c0651,0x5c0666,0x5c079e]),
 (7,0x5c0756,'esp',0x5c074d,'edx',[0x5c0651,0x5c0666,0x5c079e]),
 (8,0x5c171b,'esi',0x5c16ce,'eax',[0x5c1677]),
 (9,0x5c171b,'esi',0x5c16ce,'eax',[0x5c1677]),
]
REG=re.compile(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b')
def classify(mn, ops):
    p=ops.split(',',1)
    if len(p)<2: return ('other',set(),'')
    a,b=p[0].strip(),p[1].strip()
    areg = REG.fullmatch(a); bregs=set(REG.findall(b))
    if '[' in a and areg is None: return ('mem_store','',set())
    if areg and '[' in b: return ('mem_load',areg.group(1),bregs) if mn=='mov' else ('other','',set())
    if areg and mn in ('mov','lea'): return ('reg2reg',areg.group(1),bregs)
    return ('other',set(),'')

genuine = 0
genuine_by_pair=[]
for pid,st,sb,ind,ib,aliases in pairs:
    g=0
    for al in aliases:
        d=dis(al)
        if d is None: print('NODECODE',hex(al)); continue
        mn,ops,size=d
        cls,dst,src=classify(mn,ops)
        ge = (cls=='reg2reg' and sb in src and dst==ib and al<ind)
        if ge: g+=1
        print('A PAIR=%d ALIAS=0x%08x bytes=%s mn=%s ops=%s cls=%s dst=%s src=%s genuine=%s' % (
            pid,al,at(al,size).hex(),mn,ops,cls,dst,sorted(src),ge))
    genuine_by_pair.append(g); genuine+=g
print('A GENUINE_BY_PAIR',genuine_by_pair)
print('A GENUINE_TOTAL',genuine)

# ---------- CARD B ----------
brows = sorted(a for a in addr if B_LO<=a<=B_HI)
rets=[a for a in brows if dis(a) and dis(a)[0].startswith('ret')]
print('B RETS',[hex(x) for x in rets], 'ROWS',len(brows))
jump=[]
for a in brows:
    d=dis(a)
    if not d: continue
    mn,ops,size=d
    if a>rets[0] and (mn.startswith('jmp') or mn.startswith('je') or mn.startswith('jne') or mn.startswith('j') or mn.startswith('call')):
        m=re.fullmatch(r'(?:0x)?([0-9a-fA-F]{6,8})',ops.strip())
        if m:
            t=int(m.group(1),16)
            if t<B_HI: jump.append((a,t,mn))
targs=sorted(set(t for _,t,_ in jump))
print('B JUMPS',len(jump),'TARGETS',len(targs),[hex(x) for x in targs])

def edges(a):
    d=dis(a)
    if not d: return []
    mn,ops,size=d
    out=[]
    if mn.startswith('ret'): return out
    if mn=='jmp':
        m=re.fullmatch(r'(?:0x)?([0-9a-fA-F]{6,8})',ops.strip())
        if m: out.append((int(m.group(1),16),'UNCOND_TAKEN'))
        return out
    if re.match(r'^j',mn):
        m=re.fullmatch(r'(?:0x)?([0-9a-fA-F]{6,8})',ops.strip())
        if m: out.append((int(m.group(1),16),'TAKEN_COND'))
        # fall-through via next decoded row
        i=bisect.bisect_right(brows,a)
        if i<len(brows): out.append((brows[i],'FALLTHROUGH'))
        return out
    i=bisect.bisect_right(brows,a)
    if i<len(brows): out.append((brows[i],'FALLTHROUGH'))
    return out

pairsB=[(t,r) for t in targs for r in rets[1:]]
reach=[]; zero_paths=[]
for t,r in pairsB:
    q=deque([(t,[t],[])]); seen={t}; found=None
    while q:
        u,path,labs=q.popleft()
        if u==r: found=(path,labs); break
        for v,lab in edges(u):
            if v not in seen and v in addr:
                seen.add(v); q.append((v,path+[v],labs+[lab]))
    if found:
        reach.append((t,r))
        if not any(l=='TAKEN_COND' for l in found[1]): zero_paths.append((t,r,found))
print('B PAIRS',len(pairsB),'REACH',len(reach),'ZERO_COND_PATHS',len(zero_paths))
for t,r,(path,labs) in zero_paths[:5]:
    print('B ZERO_PATH',hex(t),hex(r),'HOPS',len(path)-1,'LABELS',labs[:20])
print('B SHA_TSV',sha(TSV))
print('B SHA_PE',sha(PE))
print('B CAPSTONE',have_cs)
