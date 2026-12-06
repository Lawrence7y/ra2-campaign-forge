# -*- coding: utf-8 -*-
# 3944 constructor functions -> absolute-global write slots -> cluster by address region
import pefile, struct, sys
from capstone import *
from capstone.x86 import *
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Name.decode().rstrip('\0')) for s in pe.sections]
def r2o(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+rs: return pr+(va-v)
    return None
def extent(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+vs: return n
    return '?'
def rd(va,n):
    o=r2o(va); return data[o:o+n] if o is not None else b''
tbln=(0x815da4-0x812000)//4
E=list(struct.unpack_from('<%dI'%tbln,data,r2o(0x812000)))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
WR={'mov','movl','fst','fstp','fstl','fstpl','fsts','fstps','fist','fistp','fistl','fistpl','fisttp','fstp'}
def scan(entry, limit):
    insns=[]
    o=r2o(entry)
    if o is None: return insns,0
    ln=min(limit-entry, 0x2000)
    for i in md.disasm(data[o:o+ln], entry):
        insns.append(i)
        if i.mnemonic in ('ret','retn') or i.mnemonic.startswith('ret'): break
    return insns,ln
rows=[]; total_ins=0
for k in range(1,tbln):
    s=E[k]; e=E[k+1] if k+1<tbln else 0x816000
    insns,ln=scan(s,e)
    total_ins+=len(insns)
    wr=[]; rdm=[]; calls=[]; imm=[]
    for ins in insns:
        m=ins.mnemonic
        # skip junk decodes
        for op in ins.operands:
            if op.type==X86_OP_MEM and op.mem.base==0 and op.mem.index==0:
                d=op.mem.disp
                if not (0x400000<=d<0xc00000): continue
                isdst = WR and (ins.operands.index(op)==0) if False else None
                if (op is ins.operands[0]) and (m in WR or (m.startswith('mov') and len(ins.operands)>=2 and ins.operands[-1].type in (X86_OP_REG,X86_OP_IMM))):
                    wr.append(d)
                else:
                    rdm.append(d)
        if m in ('call','jmp') and ins.operands and ins.operands[0].type==X86_OP_IMM:
            calls.append(ins.operands[0].imm)
    rows.append((k,s,e-s,len(insns),sorted(set(wr)),sorted(set(rdm)),calls))
print("table entries (non-null):",tbln-1,"total insns:",total_ins)
W=[]
for r in rows: W+= [(x,r[0]) for x in r[4]]
from collections import defaultdict
bycluster=defaultdict(set)
for x,k in W:
    bycluster[x>>8].add(k)
print("distinct write slots:",len({x for x,_ in W}), "distinct slot-owners:",len(W))
print("=== slot page clusters (>=64B bucket) : pages ===")
pg=defaultdict(list)
for p,ks in sorted(bycluster.items()): pg[p]=sorted(ks)
for p,ks in sorted(pg.items()):
    print("  page 0x%06x00  nslots=%3d  idx %d..%d  (count %d)"%(p,len({x for x,k in W if x>>8==p}),min(ks),max(ks),len(ks)))
print("=== per-index summary (idx, entry, size, nins, nwr, wr slots hex) ===")
for r in rows:
    print("%4d 0x%08x %4d %3d wr=%d %s"%(r[0],r[1],r[2],r[3],len(r[4]),' '.join('%08x'%x for x in r[4])))
