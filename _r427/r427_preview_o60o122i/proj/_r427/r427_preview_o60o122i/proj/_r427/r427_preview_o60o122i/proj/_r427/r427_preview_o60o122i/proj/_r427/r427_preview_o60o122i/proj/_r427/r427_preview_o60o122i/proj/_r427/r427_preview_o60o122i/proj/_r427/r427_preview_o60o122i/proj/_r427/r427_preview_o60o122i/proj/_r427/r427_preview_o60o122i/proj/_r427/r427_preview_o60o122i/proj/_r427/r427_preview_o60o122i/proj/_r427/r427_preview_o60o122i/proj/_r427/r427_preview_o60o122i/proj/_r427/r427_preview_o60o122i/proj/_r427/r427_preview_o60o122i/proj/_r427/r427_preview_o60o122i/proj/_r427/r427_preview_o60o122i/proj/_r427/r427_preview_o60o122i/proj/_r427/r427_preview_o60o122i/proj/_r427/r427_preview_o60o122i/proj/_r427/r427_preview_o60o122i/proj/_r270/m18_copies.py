# -*- coding: utf-8 -*-
# 关键：.rdata 有 252 份 60.0 与 252 份 pi/180 的独立副本，每个单元一组。验证一一对应。
import pefile,struct
from collections import Counter,defaultdict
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
def parse(s,e,cap=0x4000):
    o=r2o(s); out=[]
    for i in md.disasm(data[o:o+min(e-s,cap)],s):
        out.append(i)
        if i.mnemonic.startswith('ret'): break
    return out
def sigof(ins):
    t=[]
    for i in ins:
        q=[i.mnemonic]
        for op in i.operands:
            if op.type==X86_OP_MEM:
                m=op.mem
                q.append('D' if (m.base==0 and m.index==0 and 0x7e1000<=m.disp<0xc00000) else 'M%x/%x/%d'%(m.base,m.index,m.scale))
            elif op.type==X86_OP_IMM:
                v=op.imm; q.append('D' if 0x7e1000<=v<0xc00000 else 'I%x'%v)
            elif op.type==X86_OP_REG: q.append('R%d'%op.reg)
        t.append(' '.join(q))
    return '|'.join(t)
I={}
for k in range(1,tbln):
    s=E[k]; e=E[k+1] if k+1<tbln else 0x816000
    ins=parse(s,e); I[k]=(s,ins,sigof(ins))
heads=[k for k in range(1,tbln) if all(I.get(k+j,(0,0,''))[2]==I[1+j][2] for j in range(13))]
print("units:",len(heads))
def rdc(ins):
    """rdata const addresses in instruction order, per instruction"""
    out=[]
    for i in ins:
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==0 and op.mem.index==0 and 0x7e1000<=op.mem.disp<0x812000:
                out.append(op.mem.disp)
    return out
# per unit: the "60.0" const at idx2, and the pi/180 const at idx4/5/6
c60=[]; crad=[]; cup=[]
for h in heads:
    a=r2o(E[h+1]); ins=I[h+1][1]
    c60.append(rdc(ins)[0])
    ins4=I[h+3][1]; ins5=I[h+4][1]; ins6=I[h+5][1]
    r4=rdc(ins4); r5=rdc(ins5); r6=rdc(ins6)
    crad.append((r4[1] if len(r4)>1 else None, r5[1] if len(r5)>1 else None, r6[1] if len(r6)>1 else None))
print("=== idx2 60.0-const address per unit ===")
for h,c in list(zip(heads,c60))[:10]: print("   head %4d -> 0x%08x"%(h,c))
print("   distinct:",len(set(c60)), " min 0x%08x max 0x%08x"%(min(c60),max(c60)))
ds=[b-a for a,b in zip(c60,c60[1:])]
print("   diffs hist:",Counter(ds).most_common(8))
print("=== idx4/5/6 pi/180-const addresses ===")
for h,c in list(zip(heads,crad))[:8]: print("   head %4d -> %s"%(h,[hex(x) if x else None for x in c]))
allrad=[x for t in crad for x in t if x]
print("   distinct rad consts: %d  min 0x%08x max 0x%08x"%(len(set(allrad)),min(allrad),max(allrad)))
# Are the three (idx4/5/6) always the SAME address within a unit?
same=sum(1 for t in crad if t[0]==t[1]==t[2])
print("   units where idx4/5/6 share one rad const: %d / %d"%(same,len(crad)))
# do units share rad const with each other?
perUnitFirst={}
print("=== .rdata region 0x7e16f8..0x7e1b00 : all 8-byte doubles, classify ===")
import math
o=r2o(0x7e16f8)
for i in range(0,0x400,8):
    va=0x7e16f8+i
    v=struct.unpack('<d',data[o+i:o+i+8])[0]
    tag=''
    if v==60.0: tag='60.0'
    elif abs(v-0.017453292519943295)<1e-18: tag='pi/180'
    print("   0x%08x  %r %s"%(va,v,tag))
