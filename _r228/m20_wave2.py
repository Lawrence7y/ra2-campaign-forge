# -*- coding: utf-8 -*-
"""R228 m20：0x7f6bf4=WaveClass 表族（122 项）中是否含工厂 0x7c2590 + 三个二级基表 0x7f6bd8/bd0/bc8 归属"""
import sys, struct
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1, IMAGEBASE, SECS
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
def ptrs(lo,hi):
    out=[]
    a=lo
    while a<hi:
        v=dwh(a)
        if sec_of(v)!='.text': break
        out.append((a,v)); a+=4
    return out
print("== A 0x7f6bf4 表（WaveClass 主视图）==")
L=ptrs(0x7f6bf4,0x7f6dd8)
print("  项数=%d 首=%08x 末=%08x 后邻 %08x=%08x(%s)"%(len(L),L[0][1],L[-1][1],0x7f6dd8,dwh(0x7f6dd8),sec_of(dwh(0x7f6dd8))))
idx=[i for i,(a,v) in enumerate(L) if v==0x7c2590]
print("  含 0x7c2590 ?",idx)
print("  slot0..3:",[hex(v) for a,v in L[:4]])
print("\n== B 三个二级基表 ==")
for t in (0x7f6bd8,0x7f6bd0,0x7f6bc8):
    pre=dwh(t-4)
    L2=ptrs(t,t+0x40)
    print("  %08x: 前驱 %08x (%s) TD名=%r  连续 .text 项=%d %s"%(
        t,pre,sec_of(pre),cstr(pre+8,60) if sec_of(pre)=='.data' else '',len(L2),[hex(v) for a,v in L2]))
print("\n== C 0x7f6bf4 前驱 COL 全字段 ==")
c=0x80d418
for i,nm in enumerate(('sig','mdisp','cdOffset','pTD','pCHD')):
    v=dwh(c+4*i); print("  %s = %08x (%s)"%(nm,v,sec_of(v) if sec_of(v) else '-'))
print("  名 =",cstr(dwh(c+12)+8,80))
print("\n== D WaveClass 是否有 0x7c2590 相关的写点（mov [esi],0x7f6bf4 的 5 处）==")
pat=struct.pack('<I',0x7f6bf4)
blob=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
pos=[];s=0
while True:
    k=blob.find(pat,s)
    if k<0: break
    pos.append(TEXT_VA0+k); s=k+1
print("  字节命中 %d 处: %s"%(len(pos),[hex(x) for x in pos]))
