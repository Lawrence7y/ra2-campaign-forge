# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
T=P.B['.text']; TD=P.B['.rdata']
def name(td):
    o=r2o(td+8)
    if o is None: return None
    e=RAW.find(b'\0',o,o+300)
    return RAW[o:e].decode('ascii','replace')
print("== vt 0x7ea564 extent (file-backed .text slots) ==")
n=0
while True:
    v=dw(0x7ea564+n*4)
    if v is None or not (T['lo']<=v<T['hi_file']):
        print('  stop at slot %d: dword=0x%08x sec=%s'%(n,v or 0,sec(v) if v else '-'))
        break
    n+=1
print('  total slots =',n)
for i in range(n):
    a=dw(0x7ea564+i*4)
    print('   [%-2d] +0x%02x = 0x%08x %s'%(i,i*4,a,sec(a)))
print("== vt-8 / vt-4 / vt ==")
for d in (8,4,0):
    print('  0x%x = 0x%08x'%(0x7ea564-d,dw(0x7ea564-d) or 0))
col=dw(0x7ea564-4); o=r2o(col)
sig,off,cd,td,chd=struct.unpack_from('<IIIII',RAW,o)
print('  COL 0x%x sig=%d off=%d cd=%d td=0x%x chd=0x%x'%(col,sig,off,cd,td,chd))
print('  TD name at td+8 =',name(td))
print('  TD+0=',hex(dw(td)), ' TD+4=',hex(dw(td+4)))
ocd=r2o(cd); print('  CD(cd=0x%x) sig=%d type=0x%x numBase=%d'%(cd,)+ (),) if False else None
print('  CD bytes:',RAW[r2o(cd):r2o(cd)+12].hex() if r2o(cd) else 'unmapped')
print('  CHD bytes:',RAW[r2o(chd):r2o(chd)+16].hex() if r2o(chd) else 'unmapped')
if r2o(chd):
    cs,attr,nb=struct.unpack_from('<III',RAW,r2o(chd))
    print('  CHD sig=%d attr=0x%x numBase=%d'%(cs,attr,nb))
    for i in range(min(nb,6)):
        bc=dw(chd+12+4*i); print('    base[%d] CD=0x%x TDname=%s'%(i,bc,name(dw(bc+12)) if dw(bc+12) else None))
print("== full-mirror dword == 0x7ea564 sites ==")
tgt=0x7ea564; hits=[]
for i in range(0,len(RAW)-4):
    if struct.unpack_from('<I',RAW,i)[0]==tgt:
        hits.append((i,P.sec_of(0x400000+0) , ))
print('  raw-offset hits:',[hex(h[0]) for h in hits])
