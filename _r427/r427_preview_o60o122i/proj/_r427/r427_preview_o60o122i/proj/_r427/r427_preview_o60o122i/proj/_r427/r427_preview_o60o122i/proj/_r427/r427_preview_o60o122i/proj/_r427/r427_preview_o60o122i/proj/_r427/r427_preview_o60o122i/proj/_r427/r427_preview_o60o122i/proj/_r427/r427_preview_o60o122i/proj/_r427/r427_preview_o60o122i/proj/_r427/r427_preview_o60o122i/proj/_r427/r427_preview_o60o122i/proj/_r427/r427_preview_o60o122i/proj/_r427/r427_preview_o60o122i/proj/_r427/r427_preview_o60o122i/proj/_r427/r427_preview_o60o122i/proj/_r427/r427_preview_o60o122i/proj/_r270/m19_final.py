# -*- coding: utf-8 -*-
# 收口验证：252 单元 x 13 函数，除数据地址外逐字节全同；rdata 252 组私有常量副本一一对应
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
DL,DH=0x7e1000,0xc00000
def parse(s,e,cap=0x4000):
    o=r2o(s); out=[]
    for i in md.disasm(data[o:o+min(e-s,cap)],s):
        out.append(i)
        if i.mnemonic.startswith('ret'): break
    return out
def key(ins):
    """structural key: mnemonics + operand classes, data addrs erased"""
    t=[]
    for i in ins:
        q=[i.mnemonic]
        for op in i.operands:
            if op.type==X86_OP_MEM:
                m=op.mem
                q.append('D' if (m.base==0 and m.index==0 and DL<=m.disp<DH) else 'M%x/%x/%d'%(m.base,m.index,m.scale))
            elif op.type==X86_OP_IMM:
                q.append('D' if DL<=op.imm<DH else 'I%x'%op.imm)
            elif op.type==X86_OP_REG: q.append('R%d'%op.reg)
            else: q.append('?')
        t.append(' '.join(q))
    return '|'.join(t)
I={}
for k in range(1,tbln):
    s=E[k]; e=E[k+1] if k+1<tbln else 0x816000
    ins=parse(s,e); I[k]=(s,ins,key(ins))
TK=[I[1+j][2] for j in range(13)]
heads=[k for k in range(1,tbln) if all(I.get(k+j,(0,0,''))[2]==TK[j] for j in range(13))]
print("M19-1 units=%d  (13-func template, all-matched)"%len(heads))
print("M19-2 coverage=%d  leftover=%d"%(len(heads)*13, (tbln-1)-len(heads)*13))
# data-slot offsets relative to unit min, per unit -> identical shape?
shapes=Counter()
for h in heads:
    ws=[]
    for j in range(13):
        for i in I[h+j][1]:
            if i.operands and i.operands[0].type==X86_OP_MEM and i.operands[0].mem.base==0 and i.operands[0].mem.index==0:
                d=i.operands[0].mem.disp
                if DL<=d<DH and (i.mnemonic.startswith('fst') or i.mnemonic.startswith('fist') or i.mnemonic.startswith('mov')):
                    ws.append(d)
    mn=min(ws); shapes[tuple(x-mn for x in ws)]+=1
print("M19-3 units=%d  distinct data-slot offset shapes=%d  top=%s"%(len(heads),len(shapes),shapes.most_common(2)))
# rdata private pairs
RD=pe.sections[1]; b=data[RD.PointerToRawData:RD.PointerToRawData+RD.SizeOfRawData]
c60=struct.pack('<d',60.0); crad=struct.pack('<d',0.017453292519943295)
pairs=[]; p=0
while True:
    p=b.find(c60,p)
    if p<0: break
    if b[p+8:p+16]==crad: pairs.append(0x7e1000+p)
    p+=1
print("M19-4 rdata private (60.0,pi/180) adjacent pairs = %d  == units %d : %s"%(len(pairs),len(heads),len(pairs)==len(heads)))
# do the 252 units reference exactly these 252 pair-heads at idx2?
idx2=[]
for h in heads:
    ins=I[h+1][1]
    for i in ins:
        if i.operands and i.operands[0].type==X86_OP_MEM:
            d=i.operands[0].mem.disp
            if 0x7e1000<=d<0x812000: idx2.append(d); break
print("M19-5 units referencing a pair-head at idx2: %d / %d ; set equality=%s"%(len(set(idx2)),len(heads),set(idx2)==set(pairs)))
# leftover composition
cov=set()
for h in heads:
    for j in range(13): cov.add(h+j)
left=[k for k in range(1,tbln) if k not in cov]
lr=Counter(I[k][2] for k in left)
print("M19-6 leftover=%d  classes=%d  top5=%s"%(len(left),len(lr),[(c,n) for c,n in lr.most_common(5)]))
# ret-only functions
ret_only=[k for k in range(1,tbln) if len(I[k][1])==1 and I[k][1][0].mnemonic.startswith('ret')]
print("M19-7 single-ret ctor entries=%d : %s"%(len(ret_only),ret_only))
