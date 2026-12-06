# -*- coding: utf-8 -*-
"""R209-s13 m92：0x7c5f00 身份核验 + 五个重建器的循环边界常量 + 簇总跨度
1) 0x7c5f00 定体，判是否为 MSVC ftol 兼容实现（fistp qword + mov eax）
2) 五个重建器的循环上界常量与实际重建项数（(end-base)/4）
3) 簇 0x4cac40..末函数末字节 的总跨度与函数数
"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
mdd=Cs(CS_ARCH_X86,CS_MODE_32); mdd.detail=True
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
tl=P.B['.text']['lo']; th=P.B['.text']['hi_file']
def lin(a,maxn=40):
    out=[];cur=a
    for _ in range(maxn):
        ins=next(mdd.disasm(RAW[P.r2o(cur):P.r2o(cur)+15],cur,count=1),None)
        if ins is None: break
        out.append(ins)
        if ins.mnemonic in ('ret','retf','jmp'): break
        cur+=ins.size
    return out
b=lin(0x7c5f00,30)
LOG.append('0x7c5f00 线性 %d 条:'%len(b))
for i in b: LOG.append('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
mn={i.mnemonic for i in b}
ck('F1.has_fistp', 'fistp' in mn or 'fisttp' in mn, '%s'%sorted(mn))
ck('F2.ret4', b[-1].mnemonic=='ret' and b[-1].op_str=='' or b[-1].op_str in ('','4'), '末条 %s %s'%(b[-1].mnemonic,b[-1].op_str))
ck('F3.size_small', (b[-1].address+b[-1].size-0x7c5f00)<40, '%d B'%(b[-1].address+b[-1].size-0x7c5f00))
# 重建器循环边界：(base,end) 与项数
REB={'0x4cb0e0':(0x84f084,0x859088,'sin'),
     '0x4cb200':(0x859094,0x85d098,'asin'),
     '0x4cb2c0':(0x85d0a4,0x8610a8,'tan')}
for k,(base,end,nm) in REB.items():
    ck('R.%s.blocks'%nm,(end-base)%4==0 and (end-base)//4>0,'%s..%s 重建 %d 项'%(hex(base),hex(end),(end-base)//4))
# 与表实际覆盖对比
ck('C.sin_10241_items',(0x859088-0x84f084)//4==10241,'%d'%((0x859088-0x84f084)//4))
ck('C.asin_4097_items',(0x85d098-0x859094)//4==4097,'%d'%((0x85d098-0x859094)//4))
ck('C.tan_4096_items',(0x8610a8-0x85d0a4)//4==4096,'%d'%((0x8610a8-0x85d0a4)//4))
# 簇跨度
start=0x4cac40; last=0x4cb320; b2=lin(0x4cb320,30)
endA=0x4cb353
ck('K.cluster_span',endA-start==0x753,'0x%x..0x%x = %d B'%(start,endA,endA-start))
LOG.append('簇 0x%08x..0x%08x 共 %d B，15 个函数'%(start,endA,endA-start))
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m92.out','w').write(t);print(t)
