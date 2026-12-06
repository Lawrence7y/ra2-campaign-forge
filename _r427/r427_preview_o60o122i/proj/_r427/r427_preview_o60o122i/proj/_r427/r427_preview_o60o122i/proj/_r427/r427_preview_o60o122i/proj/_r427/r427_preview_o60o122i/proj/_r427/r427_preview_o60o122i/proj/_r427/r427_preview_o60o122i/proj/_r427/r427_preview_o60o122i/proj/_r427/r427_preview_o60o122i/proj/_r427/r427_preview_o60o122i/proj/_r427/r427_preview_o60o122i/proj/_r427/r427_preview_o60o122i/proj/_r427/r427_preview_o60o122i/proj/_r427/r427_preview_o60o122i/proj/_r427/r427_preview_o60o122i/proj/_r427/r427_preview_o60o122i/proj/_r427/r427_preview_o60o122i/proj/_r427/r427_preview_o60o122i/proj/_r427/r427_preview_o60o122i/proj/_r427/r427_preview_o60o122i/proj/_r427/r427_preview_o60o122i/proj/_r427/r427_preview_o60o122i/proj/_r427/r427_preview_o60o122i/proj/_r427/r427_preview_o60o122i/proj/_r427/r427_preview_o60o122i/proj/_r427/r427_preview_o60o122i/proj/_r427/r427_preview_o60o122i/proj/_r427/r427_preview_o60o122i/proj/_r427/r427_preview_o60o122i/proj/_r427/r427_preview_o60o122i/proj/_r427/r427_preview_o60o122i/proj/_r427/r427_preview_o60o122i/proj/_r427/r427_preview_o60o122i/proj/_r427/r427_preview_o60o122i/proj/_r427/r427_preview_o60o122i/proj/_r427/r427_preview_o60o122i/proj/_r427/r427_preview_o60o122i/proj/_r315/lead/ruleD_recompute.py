#!/usr/bin/env python3
"""R315 lead rule-D independent recomputation. Streams TSV once; bounded PE reads."""
import hashlib
from array import array
from collections import Counter
from pathlib import Path
import pefile

TSV = Path('_r281_lead/insn.tsv'); EXE = Path('ra2bench/gamemd.exe'); SYM = Path('out/reverse/symbols.json')
EXP = {str(TSV):'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
       str(EXE):'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
       str(SYM):'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'}
out=[]
def emit(s=''): out.append(s); print(s)
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda: f.read(1<<20), b''): h.update(b)
    return h.hexdigest()
for p,e in EXP.items():
    got=sha(p); emit(f'HASH {p} {got} {"PASS" if got==e else "FAIL"}')

windows = [(0x7d4b92,0x7d4bce),(0x7d48a0,0x7d48c5),(0x7d4a60,0x7d4a85),
           (0x7d4a10,0x7d4b91),(0x7d482c,0x7d4974),(0x7d5a2e,0x7d5a67)]
tokens = ['0x87cba4','0x87cba0','0x87cb20','0x7d140b','0x7d4a0e','0x7d4b92','0x7d4a0f','0x7d4b93']
addrs=array('I'); isret=bytearray(); calls=Counter(); tok=Counter(); n=0; cr=0; rows=[]
with open(TSV,'rb') as f:
    for raw in f:
        n+=1; cr+=raw.count(b'\r')
        p=raw.decode('utf-8','replace').rstrip('\n').split('\t')
        if len(p)<4: continue
        try: a=int(p[0],16)
        except ValueError: continue
        addrs.append(a); isret.append(1 if p[2]=='ret' else 0)
        m,o=p[2],p[3]
        if m=='call' and o.strip().startswith('0x'):
            try: calls[int(o.strip(),16)]+=1
            except ValueError: pass
        for t in tokens:
            if t in o: tok[t]+=1
        if any(lo<=a<=hi for lo,hi in windows): rows.append((a,p[1],m,o))
emit(f'TSV physical rows {n} CR {cr}')
for t in tokens: emit(f'TOKEN {t} {tok[t]}')
emit(f'DIRECT_CALL 0x7d4b92={calls[0x7d4b92]} 0x7d4a0e={calls[0x7d4a0e]} 0x7d4a0f={calls[0x7d4a0f]} 0x7d4b93={calls[0x7d4b93]} 0x7d140b={calls[0x7d140b]}')
def body(start,endret):
    lo=next((i for i,a in enumerate(addrs) if a==start),None)
    if lo is None: return -1,[]
    for i in range(lo,n):
        if addrs[i]>endret: return -2,[]
        if isret[i]: return i-lo+1,[(addrs[j]) for j in range(lo,i+1)]
    return -3,[]
for start,end in [(0x7d4b92,0x7d4bce),(0x7d4a10,0x7d4b91),(0x7d482c,0x7d4974),(0x7d5a2e,0x7d5a67)]:
    cnt,_=body(start,end); emit(f'BODY 0x{start:x} rows {cnt}')
# Strict bodies by address membership
def inbody(a,start,endret):
    idx=next((i for i,x in enumerate(addrs) if x==start),None)
    if idx is None: return False
    for i in range(idx,n):
        if addrs[i]>endret: return False
        if addrs[i]==a: return True
        if isret[i]: return False
    return False
# 0x7d4a7b is beyond 0x7d4974
emit('CONTROL NEG-B2 0x7d482c_strict_contains_0x7d4a7b '+('YES' if inbody(0x7d4a7b,0x7d482c,0x7d4974) else 'NO'))
emit('CONTROL POS-B1 0x7d4a10_strict_calls_0x7d140b '+('YES' if inbody(0x7d4a6e,0x7d4a10,0x7d4b91) else 'NO'))
emit('CONTROL POS-B2 0x7d4a10_strict_pushes_+0x50_at_0x7d4a75 '+('YES' if inbody(0x7d4a75,0x7d4a10,0x7d4b91) else 'NO'))
emit('SIBLING 0x7d5a2e_strict_compares_+0_at_0x7d5a3d '+('YES' if inbody(0x7d5a3d,0x7d5a2e,0x7d5a67) else 'NO'))
emit('CONTROL NEG-B1 fake_start_0x7d4a0f_direct_calls '+str(calls[0x7d4a0f]))
emit('CONTROL NEG-A1 fake_target_0x7d4b93_direct_calls '+str(calls[0x7d4b93]))
for a,b,m,o in sorted(rows):
    if (0x7d4b92<=a<=0x7d4bce) or (0x7d48a0<=a<=0x7d48c5) or (0x7d4a60<=a<=0x7d4a85):
        emit(f'ROW 0x{a:08x} {b} {m} {o}')
pe=pefile.PE(str(EXE),fast_load=True)
BASE=pe.OPTIONAL_HEADER.ImageBase
def off(va):
    r=va-BASE
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+r-s.VirtualAddress
    return None
with open(EXE,'rb') as f: exe=f.read()
for va in [0x7d4b92,0x7d4b96,0x7d4ba9,0x7d4bbb,0x7d4bce,0x7d48bd,0x7d4a7b,0x7d4a0e,0x7d4a6e,0x7d4a75,0x7d482c,0x7d4974,0x7d140b]:
    o=off(va)
    emit(f'PEANCHOR 0x{va:x} off {o} {exe[o:o+8].hex() if o is not None else "N_A"}')
Path('_r315/lead/ruleD_recompute.txt').write_text('\n'.join(out)+'\n',encoding='utf-8')
