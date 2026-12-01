import pefile,struct
from capstone import *
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
# baseline reloc RVAs
rel=set()
for b in pe.DIRECTORY_ENTRY_BASERELOC:
    for en in b.entries: rel.add(en.rva)
print('reloc count',len(rel))
for site in (0x168c,0x1698,0x1f01,0xba40,0xba49,0xbaf4,0xbb15,0xbb30,0xbb4b,0xedf2):
    print('  site RVA %#x  reloc-present=%s  reloc range neighbours=%s'%(site, site in rel, sorted(x for x in rel if abs(x-site)<12)[:4]))
print()
txt=pe.sections[0]; tva=ib+txt.VirtualAddress; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
# disassemble from the real function start (nearest cc-cc pad before site)
def fstart(rva_off):
    i=rva_off
    while i>1:
        if seg[i-1]==0xcc and seg[i-2]==0xcc: return i
        i-=1
    return 0
for site in (0x168c,0xba40,0xedf2,0x1f01):
    s=fstart(site-0x0)
    print('--- site RVA %#x, function start offset %#x (VA %#x) ---'%(site,s,tva+s))
    c=0
    for i in md.disasm(seg[s:s+0x120], tva+s):
        print('   %#010x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>18: break
