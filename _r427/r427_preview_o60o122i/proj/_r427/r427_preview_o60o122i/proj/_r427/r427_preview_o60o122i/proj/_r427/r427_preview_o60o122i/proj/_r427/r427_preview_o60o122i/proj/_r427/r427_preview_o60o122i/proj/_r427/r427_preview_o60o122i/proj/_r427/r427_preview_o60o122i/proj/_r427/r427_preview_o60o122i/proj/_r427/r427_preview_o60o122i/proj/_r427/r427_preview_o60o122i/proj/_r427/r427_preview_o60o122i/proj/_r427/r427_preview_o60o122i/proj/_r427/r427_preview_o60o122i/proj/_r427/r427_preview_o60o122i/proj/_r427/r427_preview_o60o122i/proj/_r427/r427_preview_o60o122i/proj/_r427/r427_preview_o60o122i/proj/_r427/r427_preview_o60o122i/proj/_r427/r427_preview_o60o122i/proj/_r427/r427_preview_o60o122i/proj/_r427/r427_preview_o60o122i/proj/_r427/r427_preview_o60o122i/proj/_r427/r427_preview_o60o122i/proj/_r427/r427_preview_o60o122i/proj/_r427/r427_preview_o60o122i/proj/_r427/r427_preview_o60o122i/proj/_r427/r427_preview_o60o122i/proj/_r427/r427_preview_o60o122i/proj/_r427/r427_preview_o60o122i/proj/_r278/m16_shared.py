# -*- coding: utf-8 -*-
"""R278 m16: how widely is the xor/ret stub family shared + who else writes 0x410580/0x410590."""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,rd,SECS,txt
out=[]
def P(*a): out.append(' '.join(str(x) for x in a))
pe_secs=[(nm,va0,vs,raw,rawsz) for nm,va0,vs,raw,rawsz in SECS]
def in_rdata(va):
    nm,va0,vs,raw,rawsz=sec_of(va); return nm
P('sections:',[(n,hex(a),hex(v)) for n,a,v,r,rs in SECS])
def slots_equal(tgt):
    res=[]
    for nm,va0,vs,raw,rawsz in SECS:
        if nm not in ('.rdata','.data'): continue
        for va in range(va0,va0+vs-4,4):
            if u32(va)==tgt: res.append((va,nm))
    return res
for tgt in (0x4c9150,0x410580,0x410590):
    r=slots_equal(tgt)
    P('=== value',hex(tgt),'as a dword in .rdata/.data :',len(r))
    P('   locations (first 30):',[(hex(a),n) for a,n in r[:30]])
# distinct tables: for each occurrence, the preceding dword must be a COL -> it is a slot of some vtable
def is_col(c):
    if c is None or c%4: return False
    td=u32(c+0xc); pchd=u32(c+0x10)
    if td is None: return False
    if u32(td)!=0x7f9594: return False
    if pchd is None or u32(pchd+8) is None: return False
    return 1<=u32(pchd+8)<=80
P('=== which occurrences are the FIRST slot of a table owned by a COL ===')
for tgt in (0x4c9150,0x410580,0x410590):
    r=slots_equal(tgt)
    owners=[]
    for a,nm in r:
        # find table start: walk back while previous dword is COL-ish text pointer
        pass
    # simpler: for each occurrence treat as candidate T+4 for T=a-4
    P('  ',hex(tgt))
    firstslots=[]
    for a,nm in r:
        # is a-4 itself preceded by a COL at a-8? that means table starts at a-4 (slot0)
        prev=u32(a-4)
        if is_col(prev):
            firstslots.append(a-4)
    P('     tables where this value is slot0 (u32(T-4)==COL):',[(hex(t),hex(u32(t-12)) if u32(t-12) else '') for t in firstslots])
    P('     count:',len(firstslots))
open('/home/t628/projects/ra2-campaign-forge/_r278/m16_shared.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
