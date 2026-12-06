# -*- coding: utf-8 -*-
"""谁把 0x7ea024 / 0x7ea044 / 0x7ea0xx 与 0xa83c98 / 0x8b4120 的 vfptr 装进去（文件镜像为 0 的验证）。"""
import sys, re, struct, json
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
S=[x for x in P.SECS if x['name']=='.text'][0]
TLO=S['lo']; T=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
def find_imm(v):
    pat=struct.pack('<I',v); out=[]; i=T.find(pat)
    while i>=0:
        out.append(TLO+i); i=T.find(pat,i+1)
    return out
def find_disp(addr):
    pat=struct.pack('<I',addr); out=[]; i=T.find(pat)
    while i>=0:
        out.append(TLO+i); i=T.find(pat,i+1)
    return out
for v in (0x7ea024,0x7ea044,0x7e9ca4,0x7e9cc4,0x7e4dd8,0x7e4db8):
    hits=find_imm(v)
    print('imm 0x%x -> %d hits %s'%(v,len(hits),[hex(x) for x in hits[:8]]))
for a in (0x8b4120,0x8b4124,0x8b4130,0xa83c98,0xa83c9c,0xa83ca8):
    hits=find_disp(a)
    print('disp 0x%x -> %d hits'%(a,len(hits)))
print()
print('=== .data/.bss 区：0x8b4100..0x8b4140 与 0xa83c90..0xa83cb0 原始字节 ===')
for base,n in ((0x8b4100,0x40),(0xa83c90,0x30)):
    o=P.r2o(base)
    print('0x%x @%s: %s'%(base,P.where(base+4),P.RAW[o:o+n].hex() if o else 'no-file'))
