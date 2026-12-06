# -*- coding: utf-8 -*-
"""House 值域家族完整定案：0x510d10 registrar 的调用者（间接 call [0x7e14a4] 无法直接定位调用点，改查 0x510d10 是否被地址引用——已测 0 处 ⇒ 静态无调用者）
补：0x510d10 的 ecx 来源若为 0x475540 的 [esp+4] 则 registrar 可能完全死代码。
同时确认 0x475540 与 0x475610 的形参布局（ret 0xc 三参）与 0x6f10xx / 0x6f16xx 两处 INI 键名。"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def show(lo,n,name):
    print('=== %s [0x%x,+0x%x)'%(name,lo,n))
    for i in list(md.disasm(P.RAW[P.r2o(lo):P.r2o(lo)+n],lo)):
        s=''
        for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
            c=P.cstr(int(tok,16))
            if c: s=' ; "%s"'%c.decode('latin1')
        print('  %04x %-20s %-38s%s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
show(0x6f10c0,0x60,'loader house read ctx')
show(0x6f1600,0x60,'writer house write ctx')
# strings for House key
for a in (0x817854,0x81784c):
    print('  0x%x = %r'%(a,P.cstr(a)))
# find "House" key string
i=0; hits=[]
while True:
    j=P.RAW.find(b'House\0',i,0x87e000)
    if j<0: break
    va=None
    for s in P.SECS:
        if s['rawsize'] and s['rawptr']<=j<s['rawptr']+s['rawsize']: va=s['lo']+(j-s['rawptr'])
    hits.append(va); i=j+1
print('  "House" strings at',[hex(x) for x in hits if x][:20])
