# -*- coding: utf-8 -*-
"""R228 m6：0x7ed480 全部 14 引用点 + 0x7ed9bc 5 引用点上下文 + 构造器完整体"""
import sys, struct, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]; IDX={a:k for k,a in enumerate(ADDR)}
CALLT={int(o,16) for a,sz,mn,o in INS if mn=='call' and o.startswith('0x')}
def ctx(a,before=3,after=10):
    k=IDX.get(a)
    if k is None:
        j=bisect.bisect_right(ADDR,a)-1; k=j
    lo=max(0,k-before); out=[]
    for x in range(lo,min(len(INS),k+after)):
        ad,sz,mn,ops=INS[x]
        mark='>>' if ad==a else '  '
        out.append("%s %08x %-8s %s"%(mark,ad,mn,ops))
    return out
def aligned(a): return IDX.get(a)

print("== A 0x7ed480 全部字节命中与指令归属 ==")
for t in (0x7ed480,0x7ed9bc):
    pat=struct.pack('<I',t); blob=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
    pos=[]; st=0
    while True:
        k=blob.find(pat,st)
        if k<0: break
        pos.append(k); st=k+1
    print("\n### %08x 字节命中 %d 次"%(t,len(pos)))
    for k in pos:
        va=TEXT_VA0+k
        j=bisect.bisect_right(ADDR,va)-1
        # 指令起点 -> 该立即数是否在指令内且为 mov imm
        ok = INS[j][0]<=va<INS[j][0]+INS[j][1] and INS[j][2]=='mov' and ('0x%x'%t) in INS[j][3]
        print("  @%08x 归属指令 %08x %s %s  %s"%(va,INS[j][0],INS[j][2],INS[j][3],'IMM32' if ok else 'OTHER'))
        if not ok:
            for l in ctx(va): print("     "+l)

print("\n== B 0x7632a0..0x763330（0x7ed9bc 构造器）==")
for ad,sz,mn,ops in INS:
    if 0x763280<=ad<=0x763330: print("   %08x %-8s %s"%(ad,mn,ops))

print("\n== C 0x7632a0 函数入口定位（向前找分界）==")
k=IDX[0x763313] if 0x763313 in IDX else bisect.bisect_right(ADDR,0x763313)-1
back=[]
for x in range(k,-1,-1):
    ad,sz,mn,ops=INS[x]
    if DATA[f2o(ad+sz):f2o(ad+sz)+1] in (b'\x90',b'\xcc') and mn.startswith('ret'):
        print("   分界 %08x %s %s"%(ad,mn,ops)); break
print("\n== D 0x75e9c0..0x75ea60 与 0x75ec40..0x75ecd0 ==")
for lo,hi in ((0x75e9c0,0x75ea60),(0x75ec40,0x75ecd0)):
    print("  --- [%08x,%08x)"%(lo,hi))
    for ad,sz,mn,ops in INS:
        if lo<=ad<hi: print("   %08x %-8s %s"%(ad,mn,ops))
