# -*- coding: utf-8 -*-
"""R279 m8: 把 m4/m5 的 8 个「[reg+0x6c0] 取 vptr → 按该表槽调用」站点接回 AircraftClass。
要回答：这 8 个站点所在的函数，是否同时出现 AircraftClass 五张视图 vptr 的装表？
若是，则「读侧位移 1728 = 该类的次视图偏移」得到与写侧独立的对齐证据
（写侧 R276 已实测 0x413da2 [esi+1728]←0x7e2250）。
判别观察：若读侧站点与 AircraftClass 装表同函数，则同函数窗口内应至少出现
0x7e22a4 / 0x7e2288 / 0x7e2280 / 0x7e2278 / 0x7e2250 之一；
若只出现 1728 位移而无任何 AircraftClass vptr，则该位移可能是别的类。
反控：同样统计非 AircraftClass 的高频位移桶（如 0x2c / 0x48）所在函数里
是否出现它们各自类的 vptr —— 用于确认「同函数出现同类 vptr」不是普遍现象。"""
import sys,struct,collections,re
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
OUT=[]
def p(*a):
    s=' '.join(str(x) for x in a); print(s,flush=True); OUT.append(s)
SITES=[0x4177ba,0x4180e0,0x4182bf,0x418657,0x41868e,0x4197dd,0x41aa30,0x4d019e]
AC_VT=[0x7e22a4,0x7e2288,0x7e2280,0x7e2278,0x7e2250]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=True
def fstart(a):
    """walk back to byte after previous padding/ret, bounded 0x600"""
    nm,o=sec_of(a)
    j=o-1
    while j>max(0,o-0x600):
        if B[j] in (0xcc,) and B[j-1] in (0xc3,0xcc,0x90,0x00,0xc2):
            return (a-(o-j))+1
        if B[j]==0xc3 and B[j+1] in (0xcc,0x90):
            return (a-(o-j))+1
        j-=1
    return None
p('A0 site -> containing-function start (padding heuristic) and window scan:')
hits=0
for a in SITES:
    fs=fstart(a)
    if fs is None:
        p('   0x%x  no boundary found'%a); continue
    nm,o=sec_of(fs)
    ins=list(md.disasm(B[o:o+0x600],fs))
    vts=[]; end=None
    for i in ins:
        if i.mnemonic.startswith('.'): continue
        if i.mnemonic=='ret' or i.mnemonic=='jmp' and False: end=i.address; break
        try: ops=i.operands
        except Exception: continue
        if i.mnemonic=='mov' and len(ops)==2 and ops[0].type==3 and ops[1].type==2:
            imm=ops[1].imm
            if imm in AC_VT: vts.append((i.address,imm))
    if vts: hits+=1
    p('   0x%x funcStart 0x%x AC-vptr stores in function: %s'%(
        a,fs,[(hex(x),hex(y)) for x,y in vts] or 'none'))
p('A1 sites whose containing function also stores an AircraftClass vptr:',hits,'/',len(SITES))
# control: high-frequency non-AircraftClass buckets, does their function store some vptr?
import collections as C
ctl=[0x2c,0x48,0x84,0x1b8]
md2=Cs(CS_ARCH_X86,CS_MODE_32); md2.detail=False; md2.skipdata=True
p('A2 control: for each control disp, sample the first 8 sites of mov r,[base+disp] and report'
  ' whether that containing function stores ANY .rdata vtable-looking immediate (0x7e1000..0x7fbfff):')
TEXT_BASE,TEXT_VS,RAW=0x401000,0x3df38d,0x1000
for cd in ctl:
    sites=[]
    for pos in range(0,TEXT_VS,64*1024):
        n=min(64*1024,TEXT_VS-pos)
        for ins in md.disasm(B[RAW+pos:RAW+pos+n],TEXT_BASE+pos):
            if ins.mnemonic.startswith('.'): continue
            try: ops=ins.operands
            except Exception: continue
            if not ops: continue
            if ins.mnemonic=='mov' and len(ops)==2 and ops[0].type==1 and ops[1].type==3:
                m=ops[1].mem
                if m.index==0 and m.base!=0 and m.disp==cd:
                    sites.append(ins.address)
        if len(sites)>=8: break
    anyc=0
    for a in sites[:8]:
        fs=fstart(a)
        if fs is None: continue
        nm,o=sec_of(fs)
        found=False
        for i in md.disasm(B[o:o+0x600],fs):
            if i.mnemonic.startswith('.'): continue
            try: ops=i.operands
            except Exception: continue
            if i.mnemonic=='mov' and len(ops)==2 and ops[0].type==3 and ops[1].type==2:
                if 0x7e1000<=ops[1].imm<0x7fc000: found=True; break
        if found: anyc+=1
    p('   ctrl disp',cd,'sampled',len(sites[:8]),'with any vptr-looking store in function',anyc)
# byte dump of the write-side anchor for cross-check
p('A3 write-side anchor bytes 0x413d87..0x413da8:')
o=sec_of(0x413d87)[1]; p('   ',B[o:o+0x22].hex(' '))
open('_r279/m8.txt','w').write('\n'.join(OUT)+'\n')
