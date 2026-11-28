# -*- coding: utf-8 -*-
"""R228 m19：call-centric 配对（键名 = 调用前最近 push 立即数；目标 = 调用后首条写 [esi+0xfN] 的 al）"""
import sys, struct
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def cstr(a,n=100):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
def rng(lo,hi):
    a=[i for i,x in enumerate(INS) if x[0]>=lo][0]
    b=[i for i,x in enumerate(INS) if x[0]>=hi][0]
    return a,b
k0,k1=rng(0x6f108a,0x6f1542)
rows=[]
for x in range(k0,k1):
    ad,sz,mn,ops=INS[x]
    if mn=='call' and ops in ('0x5295f0','0x5276d0','0x529560','0x5275c0'):
        key=None
        for y in range(x-1,max(k0,x-8),-1):
            if INS[y][2]=='push' and INS[y][3].startswith('0x') and 0x7e0000<=int(INS[y][3],16)<0x900000:
                s=cstr(int(INS[y][3],16),80)
                if s.isprintable() and len(s)>2: key=(int(INS[y][3],16),s); break
        # 目标 = 调用后 10 条内首条写 [esi+0xfN] 或 [esi+0xN]
        dst=None; val=None
        for y in range(x+1,min(len(INS),x+12)):
            mn2,ops2=INS[y][2],INS[y][3]
            if mn2=='mov' and 'ptr [esi + 0x' in ops2 and ops2.split(',')[0].endswith(']'):
                dst=ops2.split('ptr ')[1].split(',')[0].strip(); val=ops2.split(', ')[1]; break
        rows.append((ad,ops,key,dst,val))
print("== 调用式配对（%d 条）=="%len(rows))
for ad,fn,key,dst,val in rows:
    print("  %08x call %-9s key=%-30r dst=%-22s val=%s"%(ad,fn,key[1] if key else None,dst,val))
print("\n== 只取 offset>=0xf0 的目标 ==")
for ad,fn,key,dst,val in rows:
    if dst and dst.replace('[esi + ','').replace(']','').startswith('0xf'):
        print("  %s <- %-32r (@%08x, call %s, val=%s)"%(dst,key[1] if key else None,ad,fn,val))
