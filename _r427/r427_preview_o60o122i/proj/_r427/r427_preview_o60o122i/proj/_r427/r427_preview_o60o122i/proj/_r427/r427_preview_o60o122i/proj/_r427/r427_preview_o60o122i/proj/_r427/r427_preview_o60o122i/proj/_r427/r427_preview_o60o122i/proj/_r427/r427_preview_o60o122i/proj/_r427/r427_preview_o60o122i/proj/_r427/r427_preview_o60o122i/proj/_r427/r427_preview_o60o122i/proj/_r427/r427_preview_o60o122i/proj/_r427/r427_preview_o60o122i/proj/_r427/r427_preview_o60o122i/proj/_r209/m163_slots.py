# -*- coding: utf-8 -*-
"""R209-s16 m163：0x414290 所在 vtable/COL 定位 + 三个被调函数的语义切片 + GUID 16B 全镜像普查"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; r2o=P.r2o; dw=P.dw
MD=Cs(CS_ARCH_X86,CS_MODE_32)
# ---- 1) GUID 16 字节全镜像普查 ----
g=bytes.fromhex('1C500F82394FD2119B7000104B972FE8')
hits=[]; i=RAW.find(g)
while i>=0:
    hits.append(i); i=RAW.find(g,i+1)
def off2va(o):
    for s in P.SECS:
        if s['rawptr']<=o<s['rawptr']+s['rawsize']: return s['lo']+(o-s['rawptr']),s['name']
    return None,None
print('GUID16 raw occurrences:',len(hits),[ (hex(off2va(h)[0]) if off2va(h)[0] else h, off2va(h)[1]) for h in hits])
# ---- 2) 0x414290 在 vtable 中的位置 ----
cols={}
o=P.B['.rdata']['rawptr']; end=o+P.B['.rdata']['rawsize']
while o<end-24:
    td=dw(o+12) if o+16<=end else None
    cd=dw(o+16) if o+20<=end else None
    if td and cd and P.where(td) in ('.data','.rdata') and P.where(cd)=='.rdata':
        nm=P.cstr(td+8,240)
        if nm and nm[:3] in (b'.?A',b'.?V',b'.?U'):
            cols[o]=nm.decode('latin1')
def va_of_off(o):
    return P.B['.rdata']['lo']+(o-P.B['.rdata']['rawptr'])
# 找含 0x414290 的 slot 序列
tgt=struct.pack('<I',0x414290)
res=[]
o=P.B['.rdata']['rawptr']
i=RAW.find(tgt,o,end)
while i>=0:
    res.append(va_of_off(i)); i=RAW.find(tgt,i+1,end)
print('0x414290 as rdata dword at:',[hex(x) for x in res])
# 对每个位置：回溯其所在的 COL 链（vt = 槽起 -4？按既有结论 vt=slot+4，COL 在表前）
for s in res:
    # 向前找最近的 COL 指针（dword 指向 .rdata 且为 COL）
    for back in range(0,0x400,4):
        p=dw(s-back)
        if p in cols:
            print('  slot@%08x -> back %d  COL=%08x  class=%s  vt_candidate=%08x'%(s,back,p,cols[p],s-back-4))
            break
# ---- 3) 三个被调函数切片 ----
for f in (0x410260,0x410300,0x410310):
    ob=r2o(f); print('==== %s'%hex(f))
    n=0
    for ins in MD.disasm(RAW[ob:ob+300],f):
        print('   %08x %-16s %s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str)); n+=1
        if ins.mnemonic.startswith('ret') or n>=40: break
