# R278: the 5 sites that (c) counts but (b) misses -- what operand form are they?
import json,re,sys
sys.path.insert(0,'_r275')
from common import B,sec_of,dw,raw_span,TIVFT
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import pefile
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True)
s=[x for x in pe.sections if x.Name.decode('latin1').rstrip('\x00')=='.text'][0]
TVA=0x400000+s.VirtualAddress
code=B[s.PointerToRawData:s.PointerToRawData+s.Misc_VirtualSize]
COLS={}
nr=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if int.from_bytes(B[o:o+4],'little')!=TIVFT or not nr.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        n=tdname(dw(c+0xc))
        if n: COLS[c]=n
VTS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        if dw(va-4) in COLS: VTS[va]=dw(va-4)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
imms={'0x%x'%v:v for v in VTS}
PAT_HEX=re.compile(r'^dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+))?\]$')
extra=[]
for off in range(0,len(code),64*1024):
    for (a,sz,mn,op) in md.disasm_lite(code[off:off+64*1024],TVA+off):
        if mn!='mov' or ', ' not in op: continue
        pp=op.split(', ')
        if len(pp)!=2 or imms.get(pp[1]) is None: continue
        d=pp[0]
        if d.startswith('dword ptr [') and not PAT_HEX.match(d):
            extra.append((a,d,pp[1]))
print('delta sites (mem dest, not hex-only-regex): %d'%len(extra))
for a,d,imm in extra:
    va=VTS[int(imm,16)]
    print('  %08x  mov %-30s , %s   -> class %s coloff %s'%(a,d,imm,COLS[va],dw(va+ -4)))
    # dump bytes
    o=0x1000+a-0x401000
    print('           bytes: %s'%B[o:o+sz if False else o+10].hex(' '))
# control: how many mem-dest movs with a vtable imm have indexed addressing overall
md2=Cs(CS_ARCH_X86,CS_MODE_32); md2.detail=True
