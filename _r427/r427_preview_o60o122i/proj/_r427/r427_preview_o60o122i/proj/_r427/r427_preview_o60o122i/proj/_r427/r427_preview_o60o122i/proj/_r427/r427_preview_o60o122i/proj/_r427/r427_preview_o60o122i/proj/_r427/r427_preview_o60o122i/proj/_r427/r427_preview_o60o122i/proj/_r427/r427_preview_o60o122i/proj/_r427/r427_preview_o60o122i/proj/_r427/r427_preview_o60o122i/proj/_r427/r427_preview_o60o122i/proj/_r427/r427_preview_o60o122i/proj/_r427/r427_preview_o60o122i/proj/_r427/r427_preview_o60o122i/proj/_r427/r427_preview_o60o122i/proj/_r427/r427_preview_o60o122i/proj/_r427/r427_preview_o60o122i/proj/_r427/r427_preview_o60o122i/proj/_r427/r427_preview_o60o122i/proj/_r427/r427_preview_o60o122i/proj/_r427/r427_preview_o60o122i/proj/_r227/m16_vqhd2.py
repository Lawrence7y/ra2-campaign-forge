# -*- coding: utf-8 -*-
"""R227 m16：VQHD 42 字节头落 obj+0xe8 的字段映射自洽性核验（反证 f2/f3 来自文件读而非代码写）。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
A,B=0x7c2590,0x7c2c60
INS=[(i.address,i.size,i.mnemonic,i.op_str,i.bytes) for i in md.disasm(DATA[f2o(A):f2o(B)],A)]
print("== A 0x7c27b0..0x7c2830（chunk 分派 + VQHD 读入）==")
for a,s,m,o,bs in INS:
    if 0x7c27b0<=a<0x7c2830: print("  %08x %-8s %-32s %s"%(a,m,o,bs.hex()))
print("\n== B 基址 esi(=ebx+0xe8) 的读取与目标字段映射 ==")
mapping=[
 (0x7c2825,'mov dx, word ptr [esi]','word[obj+0] ← hdr+0x00'),
 (0x7c2828,'mov word ptr [ebx], dx',''),
 (0x7c282b,'mov ax, word ptr [esi + 4]',''),
 (0x7c282f,'mov dword ptr [ebx + 0x10], eax','dword[obj+0x10] ← zero-ext word(hdr+0x04)'),
 (0x7c2832,'mov cx, word ptr [esi + 6]',''),
 (0x7c2836,'mov word ptr [ebx + 2], cx','word[obj+2] ← hdr+0x06'),
 (0x7c283a,'mov dx, word ptr [esi + 8]',''),
 (0x7c283e,'mov word ptr [ebx + 4], dx','word[obj+4] ← hdr+0x08'),
 (0x7c2842,'movzx ax, byte ptr [esi + 0x20]',''),
 (0x7c2847,'mov word ptr [ebx + 0xc], ax','word[obj+0xc] ← hdr+0x20'),
 (0x7c284b,'movzx cx, byte ptr [esi + 0xc]',''),
 (0x7c2850,'mov word ptr [ebx + 0xe], cx','word[obj+0xe] ← hdr+0x0c'),
]
got={a:(m,o) for a,s,m,o,bs in INS}
ok=0
for a,exp,note in mapping:
    g=got.get(a)
    good = g is not None and g[1]==exp
    print("  %s %08x 期望 %-30s 实测 %-30s %s"%('OK' if good else 'NG',a,exp,g[1] if g else 'MISSING',note))
    ok+=good
print("  mapping matched %d/%d"%(ok,len(mapping)))
print("\n== C 0x7be670 的 idiv 除数/被除数 = 头部字节（偏移换算）==")
for obj_off,hdr_off,what in ((0xee,0x06,'word'),(0xf0,0x08,'word'),(0xf2,0x0a,'byte'),(0xf3,0x0b,'byte')):
    print("  obj+0x%03x = obj+0xe8 + 0x%02x = VQHD + 0x%02x (%s)"%(obj_off,obj_off-0xe8,hdr_off,what))
print("\n== D 0x7c2812..0x7c281a 读调用实参 ==")
for a,s,m,o,bs in INS:
    if 0x7c280c<=a<0x7c2822: print("  %08x %-8s %-32s %s"%(a,m,o,bs.hex()))
