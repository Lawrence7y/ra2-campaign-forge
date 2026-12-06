# -*- coding: utf-8 -*-
"""R227 m17：默认分派器 0x7bf240 的 9 分支表 + case5/case3 处理器语义（是否=按长度读入缓冲区），
以及修正 m16 的 op_str 比较自错（op_str 不含助记符），重新核 VQHD 字段映射。"""
import sys, struct
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
def dump(a0,a1,mark=()):
    for i in md.disasm(DATA[f2o(a0):f2o(a1)],a0):
        print("  %s %08x %-8s %-36s %s"%('=>' if i.address in mark else '  ',i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print("== A 0x7bf240 分派器前 0x60 B ==")
dump(0x7bf240,0x7bf2a4,{0x7bf240})
print("\n== B 跳转表 0x7bf374 的 9 项 ==")
T=[]
for k in range(9):
    v=struct.unpack('<I',DATA[f2o(0x7bf374)+4*k:f2o(0x7bf374)+4*k+4])[0]; T.append(v)
    print("   [%d] %08x sec=%s"%(k,v,sec_of(v) if v else '-'))
print("\n== C 表地址在分派器体内的引用 ==")
for i in md.disasm(DATA[f2o(0x7bf240):f2o(0x7bf2a4)],0x7bf240):
    if '0x7bf374' in i.op_str: print("   %08x %-8s %s"%(i.address,i.mnemonic,i.op_str))
print("\n== D case5 处理器 ==")
t5=T[5] if len(T)>5 else None
if t5 and sec_of(t5)==' .text'.strip(): dump(t5,t5+0x60,{t5})
print("\n== E case3 处理器 ==")
t3=T[3] if len(T)>3 else None
if t3: dump(t3,t3+0x60,{t3})
print("\n== F 修正 m16：VQHD 字段映射（op_str 已含操作数，不需补助记符）==")
A,B=0x7c2590,0x7c2c60
got={i.address:(i.mnemonic,i.op_str) for i in md.disasm(DATA[f2o(A):f2o(B)],A)}
exp=[(0x7c2825,'mov','dx, word ptr [esi]'),(0x7c2828,'mov','word ptr [ebx], dx'),
     (0x7c282b,'mov','ax, word ptr [esi + 4]'),(0x7c282f,'mov','dword ptr [ebx + 0x10], eax'),
     (0x7c2832,'mov','cx, word ptr [esi + 6]'),(0x7c2836,'mov','word ptr [ebx + 2], cx'),
     (0x7c283a,'mov','dx, word ptr [esi + 8]'),(0x7c283e,'mov','word ptr [ebx + 4], dx'),
     (0x7c2842,'movzx','ax, byte ptr [esi + 0x20]'),(0x7c2847,'mov','word ptr [ebx + 0xc], ax'),
     (0x7c284b,'movzx','cx, byte ptr [esi + 0xc]'),(0x7c2850,'mov','word ptr [ebx + 0xe], cx')]
ok=0
for a,m,o in exp:
    g=got.get(a); good = g==(m,o)
    print("  %s %08x %-6s %-30s | %s"%('OK' if good else 'NG',a,m,o,g))
    ok+=good
print("  matched %d/%d"%(ok,len(exp)))
