# -*- coding: utf-8 -*-
"""R209-s16 m172：B 定界器诊断（A=Q 但 B!=Q 的样本逐条查区间与终止指令）"""
import sys,json,bisect,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; r2o=P.r2o
MDL=Cs(CS_ARCH_X86,CS_MODE_32); MD=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']; TLO,THI,TRO,TRS=T['lo'],T['hi_file'],T['rawptr'],T['rawsize']
STARTS=set(); pending=False
for base in range(TRO,TRO+TRS,0x10000):
    blk=RAW[base:base+0x10000]; va0=TLO+(base-TRO)
    for i in MDL.disasm_lite(blk,va0):
        a,size,mn=i[0],i[1],i[2]
        ispad=(i[3]=='nop') or mn=='int3' or RAW[r2o(a)]==0x90
        if pending and not ispad: STARTS.add(a); pending=False
        if mn.startswith('ret') or mn=='jmp' or mn=='int3': pending=True
STARTS.add(TLO); STARTS=sorted(STARTS)
def ns(a):
    k=bisect.bisect_right(STARTS,a); return STARTS[k] if k<len(STARTS) else THI
d=json.load(open('_r209/m171.json'))
fl=d['flips']
print('总翻转=%d'%len(fl))
qb=[f for f in fl if d['detail']['%08x'%int(f,16)][0]=='Q']
print('A=Q 但 B!=Q 的个数=%d'%len(qb))
for h in qb[:8]:
    f=int(h,16); lim=ns(f)
    o=r2o(f)
    ins=list(MD.disasm(RAW[o:o+8*600],f,count=600))
    keep=[i for i in ins if i.address<lim]
    terms=[(hex(i.address),i.mnemonic,i.op_str) for i in keep if i.mnemonic.startswith('ret') or i.mnemonic=='jmp' or i.mnemonic=='int3']
    print('\n%s  next_start=%s  区间指令=%d'%(h,hex(lim),len(keep)))
    print('   区间内终止指令 %d 条: 前3=%s 后3=%s'%(len(terms),terms[:3],terms[-3:]))
    print('   detail A=%s/%d B=%s/%d'%(d['detail']['%08x'%int(h,16)][0],d['detail']['%08x'%int(h,16)][2],d['detail']['%08x'%int(h,16)][1],d['detail']['%08x'%int(h,16)][3]))
    # 该函数 A 口径的 ret 0xc 地址之后是不是紧接了下个函数
    A=list(MD.disasm(RAW[o:o+8*600],f))
    ar=None
    for i in A:
        if i.mnemonic.startswith('ret'): ar=i; break
    print('   A 首 ret@%s %s %s ; 其后 16B=%s'%(hex(ar.address),ar.mnemonic,ar.op_str,RAW[r2o(ar.address+ar.size):r2o(ar.address+ar.size)+16].hex()))
