# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw
def cstr(va,n=200):
    o=r2o(va)
    if o is None: return None
    e=RAW.find(b'\0',o,o+n)
    return RAW[o:e].decode('ascii','replace')
def rtti(vt):
    col=dw(vt-4)
    if not col: return ('no COL',None,None)
    o=r2o(col)
    if o is None: return ('COL unmapped 0x%x'%col,None,None)
    sig,off,cd,td,chd=struct.unpack_from('<IIIII',RAW,o)
    return ('col=0x%x sig=%d off=%d cd=%d td=0x%x chd=0x%x'%(col,sig,off,cd,td,chd), cstr(td+16), cstr(td+16) )
print("=== 0x7ea564 RTTI ===")
print(rtti(0x7ea564))
print("td raw:", RAW[r2o(0x823ef8):r2o(0x823ef8)+0x30])
print("=== vtable extent scan @0x7ea564 ===")
# find where the vtable ends: next dword not a .text ptr
T=P.B['.text']
n=0
while True:
    v=dw(0x7ea564+n*4)
    if v is None or not (T['lo']<=v<T['hi']): break
    n+=1
print("slots ending in .text:",n,"terminator dword=0x%08x"%(dw(0x7ea564+n*4) or 0))
for i in range(0,n):
    print('   [%-2d] 0x%08x'%(i,dw(0x7ea564+i*4)))
print("=== prev vtable (0x7ea564-?) neighbours dwords before ===")
for i in range(1,12):
    a=0x7ea564-i*4
    print('  0x%x = 0x%08x  %s'%(a,dw(a) or 0, cstr(dw(a)) if dw(a) and 0x800000<=dw(a)<0x900000 else ''))
