# R278: (1) xyr driver 0x10025f70 full body + caller of 0x10025fc0 + DllMain gate;
# (2) confirm the runtime gate that makes 0x10026000 not executed on this sample.
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
D=open('ra2bench/XYR.dll','rb').read()
pe=struct.unpack_from('<I',D,0x3c)[0]
nsec=struct.unpack_from('<H',D,pe+6)[0]; optsz=struct.unpack_from('<H',D,pe+20)[0]
IB=struct.unpack_from('<I',D,pe+0x34)[0]
secs=[]
for i in range(nsec):
    o=pe+0x18+optsz+i*0x28
    nm=D[o:o+8].rstrip(b'\0').decode('latin1')
    vs,va,rs,pr=struct.unpack_from('<IIII',D,o+8)
    secs.append((nm,IB+va,vs,rs,pr))
T=[s for s in secs if s[0]=='.text'][0]; TV,TS,TP=T[1],T[2],T[4]
md=Cs(CS_ARCH_X86,CS_MODE_32)
for va,n,lab in ((0x10025f70,0x50,'driver 10025f70'),(0x1000bb90,0x40,'user DllMain 1000bb90')):
    print('--- %s ---'%lab)
    for ins in md.disasm(D[TP+(va-TV):TP+(va-TV)+n],va):
        print('  %08x %-8s %s'%(ins.address,ins.mnemonic,ins.op_str))
print('--- E8 callers of 0x10025fc0 ---')
body=D[TP:TP+TS]
for i in range(len(body)-5):
    if body[i]!=0xe8: continue
    rel=struct.unpack_from('<i',body,i+1)[0]; src=TV+i
    if ((src+5+rel)&0xffffffff)==0x10025fc0:
        print('   %08x bytes=%s'%(src,D[TP+(src-TV):TP+(src-TV)+5].hex(' ')))
