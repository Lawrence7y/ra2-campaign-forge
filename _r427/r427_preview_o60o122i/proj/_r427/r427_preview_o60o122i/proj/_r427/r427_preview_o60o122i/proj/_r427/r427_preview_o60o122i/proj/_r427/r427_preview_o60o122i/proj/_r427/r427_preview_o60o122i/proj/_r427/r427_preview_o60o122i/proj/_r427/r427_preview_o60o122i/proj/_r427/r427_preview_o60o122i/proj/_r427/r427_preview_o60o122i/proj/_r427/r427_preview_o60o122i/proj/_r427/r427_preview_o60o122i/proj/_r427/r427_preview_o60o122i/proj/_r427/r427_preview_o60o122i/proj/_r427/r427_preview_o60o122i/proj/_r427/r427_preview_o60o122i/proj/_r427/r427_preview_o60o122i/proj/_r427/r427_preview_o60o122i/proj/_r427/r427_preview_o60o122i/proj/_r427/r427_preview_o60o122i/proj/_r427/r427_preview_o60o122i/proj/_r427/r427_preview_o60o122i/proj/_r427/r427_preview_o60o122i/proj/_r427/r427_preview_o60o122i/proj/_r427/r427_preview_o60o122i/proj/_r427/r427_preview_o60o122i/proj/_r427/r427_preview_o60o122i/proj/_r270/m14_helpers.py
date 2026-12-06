# -*- coding: utf-8 -*-
import pefile,struct,math
from capstone import *
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Name.decode().rstrip('\0')) for s in pe.sections]
def r2o(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+rs: return pr+(va-v)
md=Cs(CS_ARCH_X86,CS_MODE_32)
for start,name,n in ((0x4cac40,'0x4cac40',0x60),(0x7c8fb0,'0x7c8fb0',0x60),(0x7c5f00,'0x7c5f00',0x40)):
    print("### %s"%name)
    o=r2o(start)
    for i in md.disasm(data[o:o+n],start):
        print("   %08x  %-8s %s"%(i.address,i.mnemonic,i.op_str))
        if i.mnemonic.startswith('ret'): break
    print()
# verify idx1 arithmetic exactly
C=256.0
print("pow(256,2)=",math.pow(256,2), " *2 =",2*math.pow(256,2), " sqrt =",math.sqrt(2*math.pow(256,2)))
print("matches R268 0x87e1a0 = 362.03867196751236 :", math.sqrt(2*math.pow(256,2))==362.03867196751236)
# idx7
r90=math.radians(90); r60=math.radians(60)
print("idx7: tan(r90-r60)=",math.tan(r90-r60), "*C=",math.tan(r90-r60)*math.sqrt(131072), "*0.5=",math.tan(r90-r60)*math.sqrt(131072)*0.5)
print("   trunc ->", int(math.tan(r90-r60)*math.sqrt(131072)*0.5), " (R268 W=104)")
# idx8,9
W=104.0
print("idx8: atan(W/256) rad=",math.atan(W/256)," deg=",math.degrees(math.atan(W/256)))
print("idx9: atan(2W/362.0386) rad=",math.atan(2*W/math.sqrt(131072))," deg=",math.degrees(math.atan(2*W/math.sqrt(131072))))
print("idx10: trunc(4W+0.5)=",int(4*W+0.5))
