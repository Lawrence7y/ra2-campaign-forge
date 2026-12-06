# -*- coding: utf-8 -*-
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T0,T1=P.B['.text']['lo'],P.B['.text']['hi_file']; raw=P.RAW
blob=raw[P.r2o(T0):P.r2o(T1)]
def brute_arm(disp):
    out=set()
    for i in range(len(blob)-8):
        if blob[i]==0xFF and 0x50<=blob[i+1]<=0x57 and blob[i+2]==disp: out.add(T0+i)
        if blob[i]==0xFF and 0x90<=blob[i+1]<=0x97 and struct.unpack_from('<i',blob,i+2)[0]==disp: out.add(T0+i)
        if blob[i]==0xFF and blob[i+1] in (0x54,0x55,0x56,0x57) and blob[i+2]==0x24 and blob[i+3]==disp: out.add(T0+i)
        if blob[i]==0xFF and blob[i+1] in (0x94,0x95,0x96,0x97) and blob[i+2]==0x24 and struct.unpack_from('<i',blob,i+3)[0]==disp: out.add(T0+i)
    return out
def modrm_arm(disp):
    out=set()
    for i in range(len(blob)-8):
        if blob[i]!=0xFF: continue
        m=blob[i+1]
        if (m>>3)&7!=2: continue
        mod=m>>6; rm=m&7
        if mod==0: continue
        if rm==4:
            d=struct.unpack_from('<b',blob,i+3)[0] if mod==1 else struct.unpack_from('<i',blob,i+3)[0]
        else:
            d=struct.unpack_from('<b',blob,i+2)[0] if mod==1 else struct.unpack_from('<i',blob,i+2)[0]
        if d==disp: out.add(T0+i)
    return out
def lands(a,disp):
    for k in range(1,16):
        st=a-k; o=P.r2o(st)
        if o is None: continue
        for i in md.disasm(raw[o:o+64],st):
            if i.address==a:
                return (i.mnemonic=='call' and re.search(r'\[[a-z0-9]+ \+ 0x%x\]'%disp,i.op_str) is not None)
            if i.address>a: break
    return False
for disp in (0x64,0x68):
    b=brute_arm(disp); m=modrm_arm(disp); u=b|m
    real=sum(1 for a in u if lands(a,disp))
    print('disp=0x%02x brute=%d modrm=%d union=%d REAL=%d FAKE=%d  b-m=%d m-b=%d'%(disp,len(b),len(m),len(u),real,len(u)-real,len(b-m),len(m-b)))
