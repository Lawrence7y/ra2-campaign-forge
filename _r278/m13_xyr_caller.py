# R278: who calls 0x10026000, and what gates it (data-dependent vs static reachability).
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
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis1(va):
    for ins in md.disasm(D[TP+(va-TV):TP+(va-TV)+16],va): return ins
for tgt in (0x10026000,0x10025c80):
    print('== E8 callers of %08x =='%tgt)
    body=D[TP:TP+TS]
    for i in range(len(body)-5):
        if body[i]!=0xe8: continue
        rel=struct.unpack_from('<i',body,i+1)[0]; src=TV+i
        if ((src+5+rel)&0xffffffff)==tgt:
            print('   call site %08x  bytes=%s'%(src,D[TP+(src-TV):TP+(src-TV)+5].hex(' ')))
            # print enclosing context 8 insns before
            a=src-32
            for ins in md.disasm(D[TP+(a-TV):TP+(a-TV)+40],a):
                mark='  <<<' if ins.address==src else ''
                print('      %08x %-8s %s%s'%(ins.address,ins.mnemonic,ins.op_str,mark))
