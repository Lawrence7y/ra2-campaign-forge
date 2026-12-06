# -*- coding: utf-8 -*-
import pefile,struct,hashlib
from collections import defaultdict,Counter
from capstone import *
from capstone.x86 import *
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Name.decode().rstrip('\0')) for s in pe.sections]
def r2o(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+rs: return pr+(va-v)
tbln=(0x815da4-0x812000)//4
E=list(struct.unpack_from('<%dI'%tbln,data,r2o(0x812000)))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
DL,DH=0x7e1000,0xc00000
def parse(s,e,cap=0x4000):
    o=r2o(s); out=[]
    for i in md.disasm(data[o:o+min(e-s,cap)],s):
        out.append(i)
        if i.mnemonic.startswith('ret'): break
    return out
def sig(ins):
    tok=[]
    for i in ins:
        t=[i.mnemonic]
        for op in i.operands:
            if op.type==X86_OP_MEM:
                m=op.mem
                t.append('D' if (m.base==0 and m.index==0 and DL<=m.disp<DH) else 'M%x/%x/%d/%x'%(m.base,m.index,m.scale,m.disp))
            elif op.type==X86_OP_IMM:
                v=op.imm; t.append('D' if DL<=v<DH else ('K%x'%v if 0x401000<=v<DH else 'I%x'%v))
            elif op.type==X86_OP_REG: t.append('R%d'%op.reg)
            else: t.append('?')
        tok.append(' '.join(t))
    return hashlib.sha256('|'.join(tok).encode()).hexdigest()[:8]
def slots(ins):
    w=[]
    for i in ins:
        if not i.operands: continue
        d=i.operands[0]
        if d.type==X86_OP_MEM and d.mem.base==0 and d.mem.index==0 and DL<=d.mem.disp<DH:
            if i.mnemonic.startswith(('fst','fist')) or i.mnemonic.startswith('mov'): w.append(d.mem.disp)
    return w
I={}
for k in range(1,tbln):
    s=E[k]; e=E[k+1] if k+1<tbln else 0x816000
    ins=parse(s,e); I[k]=(s,ins,sig(ins),slots(ins))
UNIT=['1c653082','66a9ac4d','66a9ac4d','d9404a93','d9404a93','d9404a93','d537233f','952b2a35','180ff474','5a23253f','f56efa76','74f05d1b','e18c6cc5']
heads=[k for k in range(1,tbln) if I[k][2]==UNIT[0] and all(I.get(k+j,(0,0,'',0))[2]==UNIT[j] for j in range(13))]
print("units:",len(heads))
rows=[]
for h in heads:
    K=[];  # slot per unit index 1..13 kept as list of lists
    per=[]
    for j in range(13): per.append(I[h+j][3])
    flat=[x for p in per for x in p]
    rows.append((h,per,flat))
print("=== per-unit slot layout (idx7 slot, idx8 slot, idx9 slot, idx10 slot, min..max) ===")
prev=None
for h,per,flat in rows[:12]:
    print(" unit %4d  1:%s 2:%s 3:%s 4:%s 5:%s 6:%s 7:%s 8:%s 9:%s 10:%s 11:%s 12:%s 13:%s"%(h,
        per[0],per[1],per[2],per[3],per[4],per[5],per[6],per[7],per[8],per[9],per[10],per[11],per[12]))
# base = slot of idx2 (the A/60 value)
bases=[per[1][0] for h,per,flat in rows]
d=[b-a for a,b in zip(bases,bases[1:])]
print("=== idx2 slot baselines: n=%d  min=0x%x max=0x%x"%(len(bases),min(bases),max(bases)))
print("   diffs:",d[:30])
print("   diff histogram:",Counter(d).most_common(8))
# relative offsets within unit: base-relative
rel=set()
for h,per,flat in rows:
    b=per[1][0]
    rel.add(tuple(sorted(x-b for x in flat)))
print("=== distinct base-relative offset sets:",len(rel))
for r in list(rel)[:3]: print("   ",r)
# leftovers
cov=set()
for h in heads:
    for j in range(13): cov.add(h+j)
left=[k for k in range(1,tbln) if k not in cov]
ls=Counter(I[k][2] for k in left)
print("=== leftovers:",len(left),"classes:",len(ls))
print("   class sizes:",ls.most_common(10))
# For leftover class dc074ca5 (312 in whole table)
dc=[k for k in range(1,tbln) if I[k][2]=='dc074ca5']
print("=== class dc074ca5 (n=%d) idx list first 30: %s"%(len(dc),dc[:30]))
print("   slots of first 3:",[I[k][3] for k in dc[:3]])
print("   their step hist:",Counter(b-a for a,b in zip(dc,dc[1:])).most_common(6))
# class 85e4aea1 (single instruction)
g=[k for k in range(1,tbln) if I[k][2]=='85e4aea1']
print("=== class 85e4aea1 (n=%d) idx: %s"%(len(g),g))
print("   ins:",[(hex(I[k][0]),[(i.mnemonic,i.op_str) for i in I[k][1]]) for k in g[:3]])
