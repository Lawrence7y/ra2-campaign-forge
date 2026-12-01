import pefile,struct
from capstone import *
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
def off(va): return pe.get_offset_from_rva(va-ib)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
txt=pe.sections[0]; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]; tva=ib+txt.VirtualAddress
def fstart(va):
    o=va-tva
    while o>1:
        if seg[o-1]==0xcc and seg[o-2]==0xcc: return tva+o
        o-=1
    return 0
for site in (0x10025a80,0x10025cfa):
    fs=fstart(site)
    print('=== site %#x  function start %#x ==='%(site,fs))
    c=0
    for i in md.disasm(seg[fs-tva:fs-tva+0x260], fs):
        mark='  <<<' if i.address==site else ''
        print('   %#010x %-24s %s %s%s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str,mark)); c+=1
        if c>45: break
    print()
print('=== callers of those functions ===')
def callers(t):
    r=[]
    for i in range(len(seg)-5):
        if seg[i]==0xe8 and tva+i+5+struct.unpack_from('<i',seg,i+1)[0]==t: r.append(tva+i)
    return r
for f in (fstart(0x10025a80),fstart(0x10025cfa)):
    print('  fn %#x callers %s'%(f,[hex(x) for x in callers(f)]))
print()
print('=== 0x727444 occurrences in both DLLs and both EXEs ===')
import re
for p in ('ra2bench/XYR.dll','ra2bench/xwis.dll','ra2bench/gamemd.exe','ra2bench/game.exe'):
    b=open(p,'rb').read()
    hits=[m.start() for m in re.finditer(b'\x44\x74\x72\x00',b)]
    print('  %-22s %d hits %s'%(p,len(hits),[hex(h) for h in hits[:8]]))
