# -*- coding: utf-8 -*-
"""R279 m11: 0x7e2250（1728 视图，9 槽）的槽目标与主表 0x7e22a4（341 槽）的关系，
以及这些目标是否以「调整 this 的 thunk」形态开头（sub ecx,1728 / sub [esp+4],1728）。
这是判定 1728 视图是否真为 AircraftClass 基类子对象视图的**可失败判据**：
 若 1728 是子对象偏移，则其槽目标要么与主表同槽目标相同，要么是 sub-this thunk；
 若 1728 只是一个碰巧的普通指针偏移，两组槽目标应无系统性对应。"""
import sys,struct,collections
sys.path.insert(0,'_r279')
from common import B,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
OUT=[]
def p(*a):
    s=' '.join(str(x) for x in a); print(s,flush=True); OUT.append(s)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=True
V1728=0x7e2250; VMAIN=0x7e22a4
N1,N2=9,341
S1=[dw(V1728+4*k) for k in range(N1)]
S2=[dw(VMAIN+4*k) for k in range(N2)]
p('K0 1728-view slots',[hex(x) for x in S1])
p('K0 main-view slot count',len([x for x in S2 if x and sec_of(x)[0]=='.text']))
mainpos={}
for i,f in enumerate(S2):
    mainpos.setdefault(f,[]).append(i)
p('K1 slot targets of 1728-view that also appear in main table:',
  sum(1 for f in S1 if f in mainpos),'/',N1)
for i,f in enumerate(S1):
    p('   slot %d target %s  main-table slots %s'%(i,hex(f) if f else None,mainpos.get(f)))
# thunk form check for every target of both tables
def head(f,n=8):
    nm,o=sec_of(f)
    return B[o:o+n].hex(' ')
p('K2 head bytes of 1728-view targets:')
for i,f in enumerate(S1):
    p('   slot %d %s %s'%(i,hex(f),head(f)))
# does any target start with sub ecx, imm (81 e9 imm32 / 83 e9 imm8) or sub [esp+4],imm
def thunkimm(f):
    nm,o=sec_of(f); raw=B[o:o+12]
    if raw[0]==0x81 and raw[1]==0xe9: return ('sub ecx,imm32',struct.unpack_from('<i',B,o+2)[0])
    if raw[0]==0x83 and raw[1]==0xe9: return ('sub ecx,imm8',struct.unpack_from('<b',B,o+2)[0])
    # 81 6c 24 dd imm32 : ModRM=6c(mod01,reg5=sub,rm4) SIB=24 disp8 dd imm32 at +4
    if raw[0]==0x81 and raw[1]==0x6c and raw[2]==0x24: return ('sub [esp+disp8],imm32',struct.unpack_from('<i',B,o+4)[0],raw[3])
    if raw[0]==0x83 and raw[1]==0x6c and raw[2]==0x24: return ('sub [esp+disp8],imm8',struct.unpack_from('<b',B,o+4)[0],raw[3])
    if raw[0]==0x2d: return ('sub eax,imm32',struct.unpack_from('<i',B,o+1)[0])
    return None
p('K3 thunk-form heads among 1728-view targets:')
for i,f in enumerate(S1):
    p('   slot %d %s -> %s'%(i,hex(f),thunkimm(f)))
# how many targets in BOTH tables are thunk-form
th2=[(i,S2[i],thunkimm(S2[i])) for i in range(N2) if S2[i] and thunkimm(S2[i])]
p('K4 thunk-form entries in main table:',len(th2),'of',N2)
for x in th2[:12]: p('   slot %d %s %s'%(x[0],hex(x[1]),x[2]))
# cross-table relationship: are the 1728 targets a prefix/subset of main table?
p('K5 1728 targets sorted-by-address subset of main targets:',set(S1)<=set(S2))
p('K5 1728 targets prefix of main table:',S1==S2[:N1])
# also compare with OTHER AircraftClass views (1/1/6 slots) — are they prefixes of main?
for vt,n in ((0x7e2278,1),(0x7e2280,1),(0x7e2288,6)):
    s=[dw(vt+4*k) for k in range(n)]
    p('K6 view %s slots %s prefix-of-main %s subset-of-main %s thunks %s'%(
        hex(vt),[hex(x) for x in s],s==S2[:n],set(s)<=set(S2),[thunkimm(x) for x in s if x]))
open('_r279/m11.txt','w').write('\n'.join(OUT)+'\n')
