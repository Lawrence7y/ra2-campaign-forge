# R278 positive/negative controls for the census claims.
import struct,collections
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
S='ra2bench/gamemd.exe'; IB=0x400000
pe=pefile.PE(S,fast_load=True); D=open(S,'rb').read()
secs=[(x.Name.decode('latin1').rstrip('\x00'), x.VirtualAddress+IB, x.Misc_VirtualSize, x.SizeOfRawData, x.PointerToRawData) for x in pe.sections]
ts=[x for x in secs if x[0]=='.text'][0]; TVA,TRAW,TRS=ts[1],ts[4],ts[3]
code=D[TRAW:TRAW+TRS]
# 1) instruction-address uniqueness under the two coverage conventions
def addrs(skipdata,chunk):
    md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=skipdata
    A=[]
    if chunk:
        for off in range(0,len(code),chunk):
            for (a,sz,mn,op) in md.disasm_lite(code[off:off+chunk],TVA+off): A.append(a)
    else:
        for (a,sz,mn,op) in md.disasm_lite(code,TVA): A.append(a)
    return A
A=addrs(True,64*1024); B=addrs(False,64*1024); Cc=addrs(True,0)
for nm,X in (('skipdata 64KB',A),('no-skipdata 64KB',B),('skipdata single-shot',Cc)):
    print('%s: n=%d distinct=%d dup=%d'%(nm,len(X),len(set(X)),len(X)-len(set(X))))
# reproduce form C (m15 loop) address set and measure true dedup coverage
md=Cs(CS_ARCH_X86,CS_MODE_32)
S2=set(); pos=TVA
while pos<TVA+TRS:
    blob=D[TRAW+pos-TVA:TRAW+pos-TVA+0x10000]
    got=False; last=None
    for (a,sz,mn,op) in md.disasm_lite(blob,pos):
        got=True; last=a+sz; S2.add((a,sz))
    if not got: pos+=1
    else: pos=last
cov=sum(sz for a,sz in S2)
print('form-C loop (lite): insns_emitted counted elsewhere; distinct addr/len pairs=%d bytes=%d cover=%.2f%%'%(len(S2),cov,100.0*cov/len(code)))
S3=set(A)
print('form-C distinct sites == skipdata-site set? %s (only_in_C=%d only_in_A=%d)'%(
    S2==S3,len(S2-S3),len(S3-S2)))
# 2) ctor body uniqueness (the "outside body" filter denominator)
def rd(va,n):
    for nm,v,vs,rs,pr in secs:
        if v<=va<v+rs: return D[pr+(va-v):pr+(va-v)+n]
    return b''
md2=Cs(CS_ARCH_X86,CS_MODE_32)
entries=list(struct.unpack('<3944I', rd(0x812004,3944*4)))
print('ctor entry table: n=%d distinct=%d min=%08x max=%08x'%(len(entries),len(set(entries)),min(entries),max(entries)))
bodies=[]
for e in entries:
    end=e; ok=False
    for ins in md2.disasm(rd(e,0x400),e):
        end=ins.address+ins.size; ok=True
        if ins.mnemonic=='ret': break
    bodies.append((e,end,ok))
print('bodies: decoded=%d ; terminated_by_ret=%d'%(sum(1 for b in bodies if b[2]),sum(1 for b in bodies if b[2])))
bodies.sort()
ov=0
for i in range(1,len(bodies)):
    if bodies[i][0]<bodies[i-1][1]: ov+=1
print('overlapping consecutive bodies=%d'%ov)
