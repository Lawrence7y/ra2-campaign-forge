# -*- coding: utf-8 -*-
"""R279 m10: 把 8 个 [reg+0x6c0] 读侧站点与其附近的 AircraftClass 装表关联（窗口口径，
不做函数边界推断，避免边界启发式的误差）。窗口 ±0x400 内是否出现五张视图 vptr 的
mov-imm32 装表；并给窗口内所有 vptr 装表的位移与目标，便于人工判断。
反控：对同样的 8 个站点，检查窗口内是否出现「非本类」的 vptr 装表数量分布。"""
import sys,struct,collections,re
sys.path.insert(0,'_r279')
from common import B,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
OUT=[]
def p(*a):
    s=' '.join(str(x) for x in a); print(s,flush=True); OUT.append(s)
SITES=[(0x4177ba,0x4177c7,12),(0x4180e0,0x4180ed,24),(0x4182bf,0x4182cc,24),
       (0x418657,0x418664,24),(0x41868e,0x41869b,24),(0x4197dd,0x4197ea,24),
       (0x41aa30,0x41aa3d,28),(0x4d019e,0x4d01ab,32)]
AC={0x7e22a4:0,0x7e2288:4,0x7e2280:8,0x7e2278:12,0x7e2250:1728}
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=True
W=0x400
hits=0
for la,ca,cd in SITES:
    lo=la-W; hi=la+W
    nm,o=sec_of(lo)
    ins=list(md.disasm(B[o:o+(hi-lo)],lo))
    stores=[]
    for i in ins:
        if i.mnemonic.startswith('.'): continue
        try: ops=i.operands
        except Exception: continue
        if i.mnemonic!='mov' or len(ops)!=2: continue
        if ops[0].type!=3 or ops[1].type!=2: continue
        if ops[1].imm in AC:
            m=ops[0].mem
            stores.append((i.address,hex(ops[1].imm),AC[ops[1].imm],
                           ins_reg:=i.reg_name(m.base), m.disp))
    if any(x[1]=='0x7e2250' for x in stores): hits+=1
    p('S 0x%x(call 0x%x disp=%d slot=%d): AC vptr stores in +-%#x window: %d'%(
        la,ca,cd,cd//4,W,len(stores)))
    for x in stores[:8]:
        p('     store@0x%x vt=%s mdisp=%d via [%s+%d]'%(x[0],x[1],x[2],x[3],x[4]))
p('T0 sites whose window contains a store of the 1728-view vptr 0x7e2250:',hits,'/',len(SITES))
# control: same windows, count ALL vptr stores in .rdata 0x7e1000..0x7fc000
tot=0
p('T1 all vptr-looking (0x7e1000..0x7fc000) stores in the same 8 windows:')
for la,ca,cd in SITES:
    lo=la-W; hi=la+W
    nm,o=sec_of(lo)
    c=0
    for i in md.disasm(B[o:o+(hi-lo)],lo):
        if i.mnemonic.startswith('.'): continue
        try: ops=i.operands
        except Exception: continue
        if i.mnemonic=='mov' and len(ops)==2 and ops[0].type==3 and ops[1].type==2:
            if 0x7e1000<=ops[1].imm<0x7fc000: c+=1
    tot+=c
    p('   0x%x -> %d'%(la,c))
p('T1 total vptr-looking stores',tot)
# byte anchor for the write-side (R276) and one read-side site, side by side
p('T2 write-side 0x413d87..0x413da8:',B[sec_of(0x413d87)[1]:sec_of(0x413d87)[1]+0x22].hex(' '))
p('T2 read-side  0x4d019e..0x4d01b2:',B[sec_of(0x4d019e)[1]:sec_of(0x4d019e)[1]+0x14].hex(' '))
open('_r279/m10.txt','w').write('\n'.join(OUT)+'\n')
