# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
def hx(va,n=0x40):
    o=P.r2o(va)
    if o is None: return '<no raw>'
    b=P.RAW[o:o+n]
    return ' '.join('%02x'%x for x in b)
def dump_td(td,label):
    print('== %s td=0x%x raw=%s'%(label,td,hx(td,0x24)))
    for k in range(0,0x24,4):
        v=P.dw(td+k); extra=''
        if P.r2o(v or 0):
            s=P.cstr(v,80)
            if s and all(32<=c<127 for c in s): extra=repr(s)
        print('   +0x%02x = 0x%x %s'%(k,v or 0,extra))
    chd=P.dw(td+0x14) or P.dw(td+0x10)
    return td
for td,lab in ((0x825268,'House(vt 0x7eab58)'),(0x825238,'contA 0x7eac08'),(0x825190,'contB 0x7eabe8'),
               (0x8250f8,'contC 0x7eabc8'),(0x823618,'obj[0xa83c98]init 0x7ea064'),(0x8235e8,'0x7ea084'),(0x842d28,'TeamTypeClass ref')):
    dump_td(td,lab)
print('CHD 0x8030c8 raw',hx(0x8030c8,0x50))
for k in range(0,0x40,4): print('  chd+0x%02x = 0x%x'%(k,P.dw(0x8030c8+k) or 0))
