# -*- coding: utf-8 -*-
"""R228 m18：0x6f108a 内 [esi+0xf0..0xf7] 每个字段与 INI 键名的精确配对（读-键-写三段式）"""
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
k0=[i for i,x in enumerate(INS) if x[0]==0x6f108a][0]
k1=[i for i,x in enumerate(INS) if x[0]==0x6f1542][0]
print("== A 键名字面量按出现顺序 ==")
seq=[]
for x in range(k0,k1):
    ad,sz,mn,ops=INS[x]
    if mn=='push' and ops.startswith('0x') and 0x7e0000<=int(ops,16)<0x900000:
        v=int(ops,16); s=cstr(v,80)
        if s.isprintable() and len(s)>2: seq.append((ad,s))
for ad,s in seq: print("  %08x %r"%(ad,s))
print("  字面量总数 =",len(seq))
print("\n== B 每字段的『读->键->写』配对 ==")
# 对每个 [esi+0xfN] 写点，回溯最近的 3 个 push 立即数
res={}
for x in range(k0,k1):
    ad,sz,mn,ops=INS[x]
    if mn=='mov' and ops.startswith('byte ptr [esi + 0xf') and ops.split(',')[0].endswith(']'):
        off=ops.split('+')[1].split(']')[0].strip()
        keys=[]
        for y in range(x-1,max(k0,x-9),-1):
            mn2,ops2=INS[y][2],INS[y][3]
            if mn2=='push' and ops2.startswith('0x') and 0x7e0000<=int(ops2,16)<0x900000:
                s=cstr(int(ops2,16),80)
                if s.isprintable() and len(s)>2: keys.append(s)
        res.setdefault(off,[]).append((ad,keys[0] if keys else None))
for off in sorted(res,key=lambda t:int(t,16)):
    for ad,key in res[off]:
        print("  +0x%s <- %r   (@%08x)"%(off,key,ad))
print("\n== C 同一函数内 +0xf0/+0xf1 站点 ==")
for x in range(k0,k1):
    ad,sz,mn,ops=INS[x]
    if '[esi + 0xf0]' in ops or '[esi + 0xf1]' in ops:
        print("  %08x %-6s %s"%(ad,mn,ops))
print("\n== D 反控：这些键名在别处也出现吗（全 .text push 该地址的次数）==")
for addr in (0x843008,0x842ffc,0x842fc8,0x842fac,0x842fe4,0x81a7ec):
    pat=struct.pack('<I',addr)
    blob=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
    print("  %08x %-32r push 次数=%d"%(addr,cstr(addr,40),blob.count(pat)))
