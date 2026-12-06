# -*- coding: utf-8 -*-
"""R209-s17 m194：补齐落盘所需证据
 A 同质族成员 0x6bee50 完整体逐条（39 条 / 体长）
 B 116 块中非族块（39 块）清单与 IID 数
 C 2 处裸字节 F3A7 不被 skipdata 解码的地址与上下文
 D 未在 .rdata 找到的 F2A7 单例
 E 族虚表槽 1 与 槽 5 的解释（0x80808/0x809cb8 等）"""
import sys,struct,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM
RAW=P.RAW; r2o=P.r2o; dw=P.dw
MD=Cs(CS_ARCH_X86,CS_MODE_32); MD.detail=True
MDL=Cs(CS_ARCH_X86,CS_MODE_32); MDL.skipdata=True
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
tb=RAW[r2o(TLO):r2o(THI)]
def gd(va):
    o=r2o(va); d1,d2,d3=struct.unpack_from('<IHH',RAW,o); b=RAW[o+8:o+16]
    return '{%08X-%04X-%04X-%s-%s}'%(d1,d2,d3,b[:2].hex().upper(),b[2:].hex().upper())
print('=== A 0x6bee50 完整体（族成员 slot0）===')
o=r2o(0x6bee50)
for i in MD.disasm(RAW[o:o+0x100],0x6bee50):
    print('  %08x %-18s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print('=== B 非族块 ===')
# 复算块
pairs=[]; le=None; lea=None
a=TLO
while a<THI:
    end=min(a+0x10000,THI); o=r2o(a); o2=r2o(end)
    for addr,size,mn,ops in MDL.disasm_lite(RAW[o:o2 if o2 is not None else len(RAW)],a):
        if addr<a: continue
        if mn=='mov' and ops.startswith('edi, 0x'):
            try: le=int(ops.split(', ')[1],16); lea=addr
            except: le=None
        if 'cmpsd' in mn and le is not None and RLO<=le<RHI and addr-lea<24: pairs.append((addr,le,lea))
    a=end
pairs.sort(); blocks=[]; cur=[pairs[0]]
for p in pairs[1:]:
    if p[0]-cur[-1][0]>0x80: blocks.append(cur); cur=[p]
    else: cur.append(p)
blocks.append(cur)
pat=b'\x8b\xc1\xc7\x40\x04\x00\x00\x00\x00\xc7\x00'
ctors=[];j=tb.find(pat)
while j>=0:
    va=TLO+j; vt=struct.unpack_from('<I',tb,j+11)[0]
    if tb[j+15]==0xc3: ctors.append((va,vt))
    j=tb.find(pat,j+1)
fam=[c for c in ctors if 0x7f3768<=c[1]<=0x7f3e88]
fam_s0=[va+0x10 for va,vt in fam]
nonfam=[]
for b in blocks:
    hit=any(b[0][0]-0x60<=s0<=b[-1][0]+0x60 for s0 in fam_s0)
    if not hit: nonfam.append(b)
print('总块=%d 族块=%d 非族块=%d'%(len(blocks),len(blocks)-len(nonfam),len(nonfam)))
cnt=collections.Counter(len(b) for b in nonfam)
print('非族块规模分布:',dict(cnt))
for b in nonfam:
    print('  %08x..%08x n=%d  %s'%(b[0][0],b[-1][0],len(b),' '.join(gd(e) for c,e,m in b)))
print()
print('=== C 全部 F3A7 裸字节 vs skipdata 解码集 ===')
rawF3A7=[]; j=tb.find(b'\xf3\xa7')
while j>=0: rawF3A7.append(TLO+j); j=tb.find(b'\xf3\xa7',j+1)
dec=set()
a=TLO
while a<THI:
    end=min(a+0x10000,THI); o=r2o(a); o2=r2o(end)
    for addr,size,mn,ops in MDL.disasm_lite(RAW[o:o2 if o2 is not None else len(RAW)],a):
        if addr<a: continue
        if 'cmpsd' in mn: dec.add(addr)
    a=end
miss=[x for x in rawF3A7 if x not in dec]
print('裸字节=%d 解码=%d 缺=%d %s'%(len(rawF3A7),len(dec),len(miss),[hex(x) for x in miss]))
for x in miss:
    o=r2o(x)
    print('   %08x 上下文 -8..+8: %s'%(x,RAW[o-8:o+8].hex()))
    for i in MD.disasm(RAW[o-16:o+8],x-16):
        print('      %08x %-14s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print('=== D F2A7 单例 0x6e63ea ===')
o=r2o(0x6e63ea)
for i in MD.disasm(RAW[o-2:o+6],0x6e63e8):
    print('   %08x %-12s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print('=== E 族虚表槽解释 0x7f3768 (10 dword) ===')
o=r2o(0x7f3768)
for k in range(10):
    v=dw(0x7f3768+4*k)
    print('   [+%02x] %08x -> %s'%(4*k,v,P.where(v)))
