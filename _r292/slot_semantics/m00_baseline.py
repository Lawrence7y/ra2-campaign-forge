#!/usr/bin/env python3
import hashlib, os, struct
ROOT='/home/t628/projects/ra2-campaign-forge'
INSN=f'{ROOT}/_r281_lead/insn.tsv'
EXE=f'{ROOT}/ra2bench/gamemd.exe'
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda:f.read(1<<20),b''): h.update(b)
    return h.hexdigest()[:8]
lines=0
with open(INSN,'rb') as f:
    for _ in f: lines+=1
print('sha insn',sha(INSN),'lines',lines)
print('sha exe',sha(EXE),'sha sym',sha(f'{ROOT}/out/reverse/symbols.json'))
# build address index for anchors only
idx={}
with open(INSN,encoding='utf-8',errors='replace') as f:
    for i,line in enumerate(f,1):
        p=line.rstrip('\n').split('\t')
        if len(p)>=4 and p[0] in {'5d79d0','5d79be','5d7864','5d786d','5d79b5','5d7bbd','7b5230','5d8730','5d8900','5d8550','7eed20'}:
            idx.setdefault(p[0],[]).append((i,p))
for a in ['5d79d0','5d79be','5d7864','5d786d','5d79b5','5d7bbd','7b5230','5d8730','5d8900','5d8550']:
    for ln,p in idx.get(a,[])[:2]:
        print(a,'line',ln,'|'.join(p[:4]))
# PE raw bytes at key RVAs using pefile
import pefile
pe=pefile.PE(EXE)
ib=pe.OPTIONAL_HEADER.ImageBase
def win(va,n):
    rva=va-ib
    d=pe.get_data(rva,n)
    return d.hex() if d else 'NONE'
for va,n in [(0x5d79d0,16),(0x5d8550,32),(0x5d8900,16),(0x5d8730,16),(0x7eed1c,32),(0x7b5230,32)]:
    print(f'win {va:#x} {win(va,n)}')
