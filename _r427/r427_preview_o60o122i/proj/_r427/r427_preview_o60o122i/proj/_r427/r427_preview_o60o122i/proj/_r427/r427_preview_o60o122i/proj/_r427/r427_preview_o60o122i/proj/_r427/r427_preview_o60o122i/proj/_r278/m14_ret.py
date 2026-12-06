# R278: on the empty-entry input (dword2==dword3), what does 0x10025c80 return?
# Static: enumerate every path that reaches the record-processing and see the return value.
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
def dump(va,n,label):
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    print('--- %s %08x ---'%(label,va))
    for ins in md.disasm(D[TP+(va-TV):TP+(va-TV)+n],va):
        print('  %08x %-8s %s'%(ins.address,ins.mnemonic,ins.op_str))
dump(0x10025fc0,0x60,'caller of 0x10025f70 / 0x10026000 (driver)')
dump(0x10025f03,0x40,'empty-entries reject branch')
