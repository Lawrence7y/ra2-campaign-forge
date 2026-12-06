# R278: resolve the M1 discrepancy with subagent A: 4951 vs 4138 must hinge on WHICH vtable set
# is used as the immediate whitelist (census 1214 from bytes vs symbols.json 954).
import json,re,sys,collections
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
CENSUS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        if dw(va-4) in COLS: CENSUS[va]=dw(va-4)
SYMS=set(int(c['vtable_va'],16) for c in json.load(open('out/reverse/symbols.json'))['classes'].values() if c.get('vtable_va'))
print('census=%d symbols=%d sym_in_census=%d census_only=%d'%(len(CENSUS),len(SYMS),len(SYMS&set(CENSUS)),len(set(CENSUS)-SYMS)))
PAT_HEX=re.compile(r'^dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+))?\]$')
PAT_SIGNED=re.compile(r'^dword ptr \[(\w+)(?: ([+-]) (\w+))?\]$')
def count(whitelist, pat, label):
    imms={'0x%x'%v:v for v in whitelist}
    md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
    tot=0; esp=0
    for off in range(0,len(code),64*1024):
        for (a,sz,mn,op) in md.disasm_lite(code[off:off+64*1024],TVA+off):
            if mn!='mov' or ', ' not in op: continue
            pp=op.split(', ')
            if len(pp)!=2: continue
            if imms.get(pp[1]) is None: continue
            m=pat.match(pp[0])
            if not m: continue
            tot+=1
            if m.group(1)=='esp': esp+=1
    print('  %-42s total=%-5d esp=%d'%(label,tot,esp))
print('M1 recount by whitelist x regex:')
count(set(CENSUS),PAT_HEX,   'census 1214, hex-only  (R275 origin)')
count(set(CENSUS),PAT_SIGNED,'census 1214, hex+dec+signed (authoritative)')
count(SYMS,PAT_HEX,          'symbols 954, hex-only')
count(SYMS,PAT_SIGNED,       'symbols 954, hex+dec+signed')
