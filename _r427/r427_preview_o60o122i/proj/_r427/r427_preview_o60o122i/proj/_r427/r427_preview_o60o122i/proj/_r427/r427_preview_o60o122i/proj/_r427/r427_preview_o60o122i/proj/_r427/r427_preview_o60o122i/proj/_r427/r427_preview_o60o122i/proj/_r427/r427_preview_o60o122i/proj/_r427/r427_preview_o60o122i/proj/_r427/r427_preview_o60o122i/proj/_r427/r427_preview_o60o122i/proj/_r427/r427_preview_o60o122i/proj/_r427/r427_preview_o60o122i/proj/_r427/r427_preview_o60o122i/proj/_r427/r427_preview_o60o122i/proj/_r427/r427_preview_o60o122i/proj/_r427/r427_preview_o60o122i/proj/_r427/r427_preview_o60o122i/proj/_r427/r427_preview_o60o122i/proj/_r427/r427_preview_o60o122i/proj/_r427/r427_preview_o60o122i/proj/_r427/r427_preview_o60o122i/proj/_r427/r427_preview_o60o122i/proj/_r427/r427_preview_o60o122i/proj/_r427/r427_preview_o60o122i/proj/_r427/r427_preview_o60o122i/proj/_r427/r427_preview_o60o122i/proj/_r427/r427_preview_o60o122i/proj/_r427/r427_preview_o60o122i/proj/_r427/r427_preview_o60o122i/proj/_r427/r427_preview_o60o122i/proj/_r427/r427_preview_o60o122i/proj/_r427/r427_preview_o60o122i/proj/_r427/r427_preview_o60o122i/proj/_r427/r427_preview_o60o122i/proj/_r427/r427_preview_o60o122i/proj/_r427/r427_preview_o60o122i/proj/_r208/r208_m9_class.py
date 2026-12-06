# -*- coding: utf-8 -*-
"""R208 m9：为 0xf2/0xf3 使用面所属函数定位 vftable 槽 -> RTTI 类名（含槽偏移）+ 0x7c91d0/0x410170 定性
正控：已知 0x6f06e0 属 TeamTypeClass，其 vftable 0x7f47d0 必须被本方法解析为 TeamTypeClass
反控：不存在的地址 0x12345678 必须解析为 NO_VTABLE"""
import sys, struct
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dw(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n); return DATA[o:e] if e>o else DATA[o:o+n]
def tdname(td):
    if sec_of(td) is None: return None
    nm=cstr(td+8,200)
    return nm.decode('latin1') if nm.startswith(b'.?A') else None
# 收集所有 vftable：扫描 .rdata/.data，对每个 dword 位置 i，检查 [i-4] 是指向 COL 的指针（COL.td 名字可解）
VT={}   # slot_addr -> (vftable_base, classname)
hits=[]
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=list(struct.unpack_from('<%dI'%cnt,DATA,raw))
    for k in range(1,cnt):
        if sec_of(w[k])!='.text': continue
        # 向前回扫 60 槽找 vftable 基址（base-4 是 COL）
        for j in range(k-1,max(-1,k-61),-1):
            col=w[j]
            if sec_of(col)!='.rdata': continue
            try:
                sig,off,ncd,td,rcd=struct.unpack_from('<5I',DATA,f2o(col))
            except Exception: continue
            nm=tdname(td)
            if nm:
                VT[base+4*k]=(base+4*(j+1),nm,k-j-1)
                break
print('vftable 槽总数',len(VT))
TARGETS=[0x6f06e0,0x6f1357,0x6f1595,0x408080,0x7bd6b0,0x7bd9e9,0x7be670,0x7c3710,0x7c2654,0x6f1c40,0x12345678]
for t in TARGETS:
    if t in VT:
        b,nm,idx=VT[t]; print(' %s -> vftable %s 类 %s 槽[%d]'%(hex(t),hex(b),nm,idx))
    else:
        found=[(hex(k),VT[k][1],VT[k][2]) for k in VT if k>t and k<=t+0x800]
        print(' %s -> NO_VTABLE  后续槽样本 %s'%(hex(t),found[:6]))
print('\n=== 0x7c91d0 体（复制/填充判定）===')
g=Cs(CS_ARCH_X86,CS_MODE_32)
for a in range(0x7c91d0,0x7c91d0+0x90):
    pass
ds=list(g.disasm(bytes(DATA[f2o(0x7c91d0):f2o(0x7c91d0)+0x90]),0x7c91d0))
for i in ds[:30]: print('   %s %-12s %s'%(hex(i.address),i.mnemonic,i.op_str))
print('\n=== 0x410170 体前 20 条 ===')
ds=list(g.disasm(bytes(DATA[f2o(0x410170):f2o(0x410170)+0x80]),0x410170))
for i in ds[:20]: print('   %s %-12s %s'%(hex(i.address),i.mnemonic,i.op_str))
