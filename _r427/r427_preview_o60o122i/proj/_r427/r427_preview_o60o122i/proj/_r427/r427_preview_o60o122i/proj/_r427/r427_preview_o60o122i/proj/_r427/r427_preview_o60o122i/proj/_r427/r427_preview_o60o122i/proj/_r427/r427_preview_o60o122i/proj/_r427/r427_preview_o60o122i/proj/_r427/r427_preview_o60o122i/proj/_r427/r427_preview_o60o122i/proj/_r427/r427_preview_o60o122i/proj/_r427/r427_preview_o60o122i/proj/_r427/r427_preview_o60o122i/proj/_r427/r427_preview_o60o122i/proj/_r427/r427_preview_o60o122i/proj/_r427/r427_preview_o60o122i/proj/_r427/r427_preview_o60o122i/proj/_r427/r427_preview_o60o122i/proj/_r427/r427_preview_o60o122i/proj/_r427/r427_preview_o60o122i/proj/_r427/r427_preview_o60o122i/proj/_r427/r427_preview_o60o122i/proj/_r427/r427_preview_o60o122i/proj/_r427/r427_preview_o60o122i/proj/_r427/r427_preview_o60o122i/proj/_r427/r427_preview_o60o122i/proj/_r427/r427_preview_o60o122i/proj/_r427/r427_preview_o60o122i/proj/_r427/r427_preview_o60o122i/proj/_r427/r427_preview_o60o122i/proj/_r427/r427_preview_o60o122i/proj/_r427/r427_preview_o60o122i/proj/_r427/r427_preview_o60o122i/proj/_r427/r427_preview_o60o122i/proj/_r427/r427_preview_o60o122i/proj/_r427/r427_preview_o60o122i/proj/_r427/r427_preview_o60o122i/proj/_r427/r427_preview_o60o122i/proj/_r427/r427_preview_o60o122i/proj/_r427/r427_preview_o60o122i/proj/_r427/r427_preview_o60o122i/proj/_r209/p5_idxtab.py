# -*- coding: utf-8 -*-
"""③d 0x510fb0（name→House 索引）全 231 条 + 0x5117d0 + 调用点计数 + 0x825000..0x825070 字符串实测。"""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('=== strings 0x825000..0x825080')
for a in range(0x825000,0x825080,0x10):
    c=P.cstr(a,0x10)
    print('  0x%x %r'%(a,c))
print('=== 0xa83c9c/0xa83ca8 raw init dwords')
o=P.r2o(0xa83c9c)
print('  sec_of=',P.sec_of(0xa83c9c),' r2o=',o)
import struct
for v in (0xa83c9c,0xa83ca8):
    o2=P.r2o(v)
    print('   [0x%x] raw=%s'%(v, ('0x%08x'%struct.unpack_from('<I',P.RAW,o2)[0]) if o2 is not None else 'VIRT-ONLY(no raw)'))
for s2 in P.SECS: print('   sec',s2['name'],hex(s2['lo']),hex(s2['hi_file']),hex(s2['hi_virt']))
def ins_of(entry,cap=0x1000):
    seen=set(); work=[entry]; ins={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); ins[a]=i
            mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j') and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
            a+=i.size
    return ins
def show(t,cap,name='',lim=999):
    ins=ins_of(t,cap); ks=sorted(ins)
    rts=[(hex(a),ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')]
    print('='*10,'%s 0x%x ins=%d [0x%x,0x%x) rets=%d %s'%(name,t,len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size,len(rts),rts))
    for a in ks[:lim]:
        i=ins[a]; s=''
        for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
            c=P.cstr(int(tok,16))
            if c: s=' ; "%s"'%c.decode('latin1')
        print('  %04x %-20s %-40s%s'%(a,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
show(0x510fb0,0x300,'NAME2IDX',80)
show(0x5117d0,0x600,'IDX2PTR?')
