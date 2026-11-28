# -*- coding: utf-8 -*-
"""R228 m21：0x7f6bf4 真实连续 .text 指针区跨度（核 R227「122 项 [0x7f6bf4,0x7f6dd8)」）"""
import sys, struct
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def span(vt):
    lo=vt
    while sec_of(dwh(lo-4))=='.text': lo-=4
    hi=vt
    while sec_of(dwh(hi))=='.text': hi+=4
    return lo,hi
for vt in (0x7f6bf4,0x7ed480,0x7ed9bc,0x7f47d0):
    lo,hi=span(vt)
    print("%08x : 区=[%08x,%08x) 项=%d 前邻=%08x(%s) 后邻=%08x(%s)"%(
        vt,lo,hi,(hi-lo)//4,dwh(lo-4),sec_of(dwh(lo-4)),dwh(hi),sec_of(dwh(hi))))
print("\n== 0x7f6bf4 区逐 4 字节（末 12 项）==")
lo,hi=span(0x7f6bf4)
n=(hi-lo)//4
for a in range(hi-48,hi,4): print("  %08x = %08x"%(a,dwh(a)))
print("\n== R227 记的边界 0x7f6dd8 处 ==")
print("  0x7f6dd8 = %08x (%s)"%(dwh(0x7f6dd8),sec_of(dwh(0x7f6dd8))))
print("  0x7f6ddc = %08x (%s)"%(dwh(0x7f6ddc),sec_of(dwh(0x7f6ddc))))
print("  => R227 的 122 项实为 %d 项；R227 边界 0x7f6dd8 是区内第 %d 项"%((hi-lo)//4,(0x7f6dd8-lo)//4))
