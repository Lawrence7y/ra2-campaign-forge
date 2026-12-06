import pefile, capstone
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=open(PE,'rb').read()
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return t[3]+(va-t[1])
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
import gc
TEXT=0x401000; END=0x7e1000; CH=0x10000
a=TEXT; out=[]
md.skipdata=True
while a<END:
    e=min(a+CH,END); blob=data[va2off(a):va2off(a)+CH+16]
    for i in md.disasm(blob,a):
        if i.address>=e: break
        if i.id==0: continue
        for op in i.operands:
            if op.type==capstone.x86.X86_OP_MEM and op.mem.disp==0x2d and op.mem.index==0 and op.mem.base!=0:
                out.append((i.address,i.mnemonic,i.op_str,'W' if op.access&capstone.CS_AC_WRITE else 'R'))
    a=e; gc.collect()
print('total [reg+0x2d] sites=%d'%len(out))
sel=[x for x in out if 0x69d000<=x[0]<0x69e000 or 0x6cf000<=x[0]<0x6d1000 or 0x723000<=x[0]<0x724000]
for x in sel: print('  %08x %-6s %-34s %s'%x)
print('  (only TabClass/723eXX neighbourhood shown; full list in m41_full.txt)')
open('_r286/m41_full.txt','w').write('\n'.join('%08x %s %s %s'%x for x in out))
