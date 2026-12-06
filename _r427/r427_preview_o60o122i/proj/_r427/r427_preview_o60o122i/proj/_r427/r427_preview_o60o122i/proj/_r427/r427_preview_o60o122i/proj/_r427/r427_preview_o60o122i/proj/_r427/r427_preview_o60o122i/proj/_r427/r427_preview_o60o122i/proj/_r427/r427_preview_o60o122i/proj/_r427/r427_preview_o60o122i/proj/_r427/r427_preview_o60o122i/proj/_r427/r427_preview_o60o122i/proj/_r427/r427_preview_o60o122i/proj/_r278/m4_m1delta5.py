# R278: the exact 5 sites where convention (c) exceeds convention (b): mem-dest vtable stores
# whose address expression is not [base] or [base + disp] (indexed / two-register forms).
import json,re,sys
sys.path.insert(0,'_r275')
from common import B,sec_of,dw,raw_span,TIVFT
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import pefile
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True)
s=[x for x in pe.sections if x.Name.decode('latin1').rstrip('\x00')=='.text'][0]
TVA=0x400000+s.VirtualAddress
code=B[s.PointerToRawData:s.PointerToRawData+s.Misc_VirtualSize]
COLS={}; nr=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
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
PAT_ANY=re.compile(r'^dword ptr \[(\w+)(?: \+ (\w+))?\]$')
odd=[]
for off in range(0,len(code),64*1024):
    for (a,sz,mn,op) in md.disasm_lite(code[off:off+64*1024],TVA+off):
        if mn!='mov' or ', ' not in op: continue
        pp=op.split(', ')
        if len(pp)!=2 or imms.get(pp[1]) is None: continue
        d=pp[0]
        if d.startswith('dword ptr [') and not PAT_ANY.match(d):
            odd.append((a,sz,d,pp[1]))
print('mem-dest vtable stores with non [base(+disp)] address: %d'%len(odd))
for a,sz,d,imm in odd:
    o=s.PointerToRawData+(a-TVA)
    print('  %08x  mov %-34s , %-10s bytes=%s class=%s'%(a,d,imm,B[o:o+sz].hex(' '),COLS.get(VTS[int(imm,16)],'?')))
# control: same "odd" form count for movs with any imm (not just vtable) -> shows the form is rare overall
md2=Cs(CS_ARCH_X86,CS_MODE_32); md2.skipdata=True
tot_odd=0; tot_odd_vt=0
for off in range(0,len(code),64*1024):
    for (a,sz,mn,op) in md2.disasm_lite(code[off:off+64*1024],TVA+off):
        if mn!='mov' or ', ' not in op: continue
        pp=op.split(', ')
        if len(pp)!=2: continue
        d=pp[0]
        if d.startswith('dword ptr [') and not PAT_ANY.match(d):
            tot_odd+=1
            if imms.get(pp[1]) is not None: tot_odd_vt+=1
print('control: all odd mem-dest movs=%d, of which vtable imm=%d'%(tot_odd,tot_odd_vt))
