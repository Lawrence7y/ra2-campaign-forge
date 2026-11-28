# -*- coding: utf-8 -*-
"""R228 m17：0x7f6bf4=WaveClass 与工厂 0x7c2590 的 vftable 写入 + TeamTypeClass +0xf0..+0xf7 字段名映射"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
IDX={i[0]:k for k,i in enumerate(INS)}
print("== A 工厂 0x7c2590 体内写入的 .rdata vftable 常量 ==")
k=IDX[0x7c2590]
for x in range(k,min(len(INS),k+1400)):
    ad,sz,mn,ops=INS[x]
    if ad>=0x7c2c60: break
    if mn=='mov' and ', 0x7' in ops and ']' in ops.split(',')[0]:
        try: v=int(ops.split(', ')[1],16)
        except: continue
        if 0x7e0000<=v<0x900000:
            pre=dwh(v-4)
            print("  %08x %-44s -> vftable %08x 前驱 COL %08x %r"%(ad,ops,v,pre,cstr(pre+8,60) if sec_of(pre)=='.data' else ''))
print("\n== B WaveClass COL 主视图槽 ==")
# 0x7f6bf4 前驱 0x80d418 = COL; 后续 122 项
print("  COL 0x80d418 mdisp=%d pCHD=%08x"%(struct.unpack('<i',struct.pack('<I',dwh(0x80d418+4)))[0],dwh(0x80d418+16)))
print("\n== C TeamTypeClass +0xf0..+0xf7 字段名（从 0x6f108a 的 push/read 序列）==")
k=IDX[0x6f108a]
cur=None
for x in range(k,len(INS)):
    ad,sz,mn,ops=INS[x]
    if ad>=0x6f1542: break
    if mn=='push' and ops.startswith('0x'):
        v=int(ops,16)
        if 0x7e0000<=v<0x900000:
            s=cstr(v,60)
            if s and s.isprintable() and len(s)>2: cur=(v,s)
    if mn=='mov' and '[esi + 0xf' in ops:
        print("  %08x %-44s   最近字面量=%s"%(ad,ops,cur))
