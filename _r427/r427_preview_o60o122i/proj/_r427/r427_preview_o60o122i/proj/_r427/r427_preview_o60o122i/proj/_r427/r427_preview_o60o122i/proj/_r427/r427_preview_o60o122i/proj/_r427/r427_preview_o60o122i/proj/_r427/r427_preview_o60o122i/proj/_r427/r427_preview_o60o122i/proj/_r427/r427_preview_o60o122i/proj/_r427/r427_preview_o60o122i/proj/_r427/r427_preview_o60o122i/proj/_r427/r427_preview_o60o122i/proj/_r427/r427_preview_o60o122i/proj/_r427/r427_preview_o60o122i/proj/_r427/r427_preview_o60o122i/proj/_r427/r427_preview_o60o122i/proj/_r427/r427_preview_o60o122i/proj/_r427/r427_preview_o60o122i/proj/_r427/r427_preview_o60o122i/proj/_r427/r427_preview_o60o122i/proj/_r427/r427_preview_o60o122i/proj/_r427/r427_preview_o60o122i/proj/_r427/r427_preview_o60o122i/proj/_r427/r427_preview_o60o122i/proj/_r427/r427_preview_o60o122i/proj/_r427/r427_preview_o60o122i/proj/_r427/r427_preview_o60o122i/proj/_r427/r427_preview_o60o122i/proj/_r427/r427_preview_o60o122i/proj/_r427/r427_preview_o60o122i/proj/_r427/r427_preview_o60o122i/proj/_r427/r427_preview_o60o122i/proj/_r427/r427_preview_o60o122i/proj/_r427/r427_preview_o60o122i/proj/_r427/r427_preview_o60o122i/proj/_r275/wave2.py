import struct,sys,re,collections
sys.path.insert(0,'_r275')
from common import B,sec_of,dw,raw_span,TIVFT
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
COLS={};VTS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: COLS[c]=dict(name=core(n),off=dw(c+4),td=td)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        q=dw(va-4)
        if q in COLS: VTS[va]=q
FAM=collections.defaultdict(list)
for v,q in VTS.items(): FAM[COLS[q]['name']].append(v)
for k in FAM: FAM[k].sort()
print('WaveClass family:')
for v in FAM['WaveClass']: print('   vt=0x%06x COL=0x%06x off=%d'%(v,VTS[v],COLS[VTS[v]]['off']))
code=B[0x1000:0x1000+0x3df38d]
ins=[]
for off in range(0,len(code),64*1024):
    for t in md.disasm_lite(code[off:off+64*1024],0x401000+off): ins.append(t)
targets={v:'Wave' for v in FAM['WaveClass']}
imms={'0x%x'%v:v for v in targets}
PAT=re.compile(r'^dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+))?\]$')
for i,(a,sz,mn,op) in enumerate(ins):
    if mn!='mov' or ', ' not in op: continue
    pp=op.split(', ')
    if len(pp)!=2: continue
    v=imms.get(pp[1])
    if v is None: continue
    m=PAT.match(pp[0])
    if not m: continue
    print('  %08x %-22s %s %s  (COL off=%d)'%(a,B[0x1000+a-0x401000:0x1000+a-0x401000+sz].hex(' '),mn,op,COLS[VTS[v]]['off']))
