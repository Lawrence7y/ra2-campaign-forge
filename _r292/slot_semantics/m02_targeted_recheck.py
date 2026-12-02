#!/usr/bin/env python3
import re
ROOT='/home/t628/projects/ra2-campaign-forge'
rows=[]; idx={}
with open(f'{ROOT}/_r281_lead/insn.tsv',encoding='utf-8',errors='replace') as f:
    for i,line in enumerate(f):
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        try: a=int(p[0],16)
        except ValueError: continue
        rows.append((a,p[1],p[2],p[3],i+1)); idx[a]=len(rows)-1
# slot2 boundary: stop after last ret before first gap/nop
b=[]; j=idx[0x5d8730]
while j<len(rows):
    if b and rows[j][0]!=b[-1][0]+len(b[-1][1])//2: break
    b.append(rows[j]); j+=1
    if rows[j-1][2]=='nop': break
# truncate after last ret
b=b[:max(i for i,r in enumerate(b) if r[2]=='ret')+1]
print('SLOT2_BOUNDARY count',len(b),'last',hex(b[-1][0]), 'first_ret',hex([r for r in b if r[2]=='ret'][0][0]))
# 5d5bba context
for target in [0x5d5b6a,0x5d5bba]:
    j=idx.get(target)
    if j is None: print('MISS',hex(target)); continue
    print(f'CONTEXT_{target:#x}')
    for r in rows[max(0,j-8):j+9]: print(f'  {r[0]:#x}\t{r[1]}\t{r[2]}\t{r[3]}')
# callee depth2 this+0 vtable writes: simple check for each callee body
def body(start):
    j=idx.get(start)
    if j is None: return []
    out=[]
    while j<len(rows):
        if out and rows[j][0]!=out[-1][0]+len(out[-1][1])//2: break
        out.append(rows[j]); j+=1
        if rows[j-1][2]=='nop' or rows[j-1][2]=='ret' and j<len(rows) and rows[j][0]!=out[-1][0]+len(out[-1][1])//2: break
    return out
callees=[0x7caf30,0x7c8e17,0x7c91d0,0x7c8b3d,0x7c9442,0x7c93e8]
for c in callees:
    cb=body(c)
    vt=[(hex(r[0]),r[3]) for r in cb if r[2]=='mov' and re.search(r'\[[^\]]+\]',r[3]) and re.search(r',\s*0x7e[0-9a-f]{4}\s*$',r[3])]
    print(f'CALLEE {c:#x} insns={len(cb)} vtimm_this0={vt}')
# controls: direct write forms at 0xabfda0+0x28
p28=[(hex(r[0]),r[1],r[2],r[3]) for r in rows if re.search(r'\[0xabfda0\s*\+\s*0x28\]',r[3])]
print('ABFD_A0_PLUS28_DIRECT',len(p28),p28[:5])
