#!/usr/bin/env python3
import sys, struct, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
TB,TVS=0x401000,0x3df38d; TOFF=sec_of(TB)[1]
TEXT=B[TOFF:TOFF+TVS]
md=Cs(CS_ARCH_X86,CS_MODE_32)
mds=Cs(CS_ARCH_X86,CS_MODE_32); mds.skipdata=True
GLOBALS=[0xac4b80,0xac4ccc,0xac4c6c,0xac4cf4,0xac4cf5,0xac4c38,0xac4bf0,0xac4c68,0xac4cb0]
# prefilter lite
cand=[(a,mn,ops) for a,sz,mn,ops in mds.disasm_lite(TEXT,TB) if not mn.startswith('.') and ('0xac4b80' in ops or '0xac4c' in ops or '0xac4bf' in ops)]
print('textual candidates=%d'%len(cand))
md.detail=True
rows=collections.defaultdict(list)
for a,mn,ops in cand:
    o=a-TB
    try: ins=next(md.disasm(TEXT[o:o+15],a))
    except StopIteration: continue
    for k,op in enumerate(ins.operands):
        if op.type==X86_OP_MEM and op.mem.base==0 and op.mem.disp in GLOBALS:
            kind='write' if (k==0 and ins.mnemonic in ('mov','movzx','add','sub','or','and','xor')) else 'read'
            rows[op.mem.disp].append((ins.address,ins.mnemonic,ins.op_str,kind))
for g in GLOBALS:
    rs=rows.get(g,[])
    print('\n=== 0x%x : %d sites (read=%d write=%d) ==='%(g,len(rs),sum(1 for r in rs if r[3]=='read'),sum(1 for r in rs if r[3]=='write')))
    for a,mn,ops,k in rs: print('   %08x %-7s %-36s %s'%(a,mn,ops,k))
