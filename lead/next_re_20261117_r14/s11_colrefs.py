"""R249 s11 (main): final reachability question -- are the 1214 COL units referenced by any absolute
address anywhere (immediate/pointer), or only implicitly via the vt-4 layout?
Plus: detail-disassemble the 6 strict mov reg,[reg-4] sites (bounded, 6 addresses only)."""
import sys, collections, struct, pefile, capstone
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
EXE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True)
SEC=[(s.Name.rstrip(b'\0').decode(),0x400000+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=open(EXE,'rb').read()
def sec_off(o):
    for n,va,vs,pr,sr in SEC:
        if pr<=o<pr+sr: return n,va+(o-pr)
    return '?',None
COL=set(COLS); VT=set()
for td,vs in VTS.items():
    for v in vs: VT.add(v)
print('COL units %d ; vtable VAs %d'%(len(COL),len(VT)))
for label,S in (('COL',COL),('VT',VT)):
    hits=collections.Counter(); srcs=collections.Counter()
    for i in range(len(data)//4):
        v=struct.unpack_from('<I',data,4*i)[0]
        if v in S:
            s,_=sec_off(4*i); srcs[s]+=1; hits[v]+=1
    print('%s: referenced objects %d/%d ; refs %d ; sources %s'%(label,len(hits),len(S),sum(hits.values()),dict(srcs)))
# the strict sites, disassembled with detail (6 addresses only)
_,tva,tvs,tpr,tsr=[x for x in SEC if x[0]=='.text'][0]
md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail=True
sites=[0x40b7a1,0xffffffff]
# recompute strictly
CH=0x10000; strict=[]
for base in range(tva,tva+tvs,CH):
    off=tpr+(base-tva)
    for r in capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32).disasm_lite(data[off:off+CH],base):
        a,s,mn,ops=r
        if mn=='mov' and ',' in ops:
            d,ss=[x.strip() for x in ops.split(',',1)]
            if d.startswith('e') and ss==('dword ptr ['+d+' - 4]'): strict.append(a)
print('\nstrict mov reg,[reg-4] sites: %d -> %s'%(len(strict),[hex(x) for x in strict]))
for a in strict:
    o=tpr+(a-tva)
    print(' site %08x:'%a)
    for i in md.disasm(data[o-8:o+24], a-8):
        print('   %08x %-24s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
