import struct,sys,json,re,collections
sys.path.insert(0,'_r275')
from common import B,sec_of,dw,raw_span,TIVFT
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
COLS={}; VTS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: COLS[c]=dict(name=core(n),off=dw(c+4))
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        p=dw(va-4)
        if p in COLS: VTS[va]=p
FAM=collections.defaultdict(list)
for v,p in VTS.items(): FAM[COLS[p]['name']].append(v)
for k in FAM: FAM[k].sort()
S={k:c for k,c in json.load(open('out/reverse/symbols.json'))['classes'].items() if c.get('vtable_va')}
print('### 12 classes where symbols.json vt is NOT family-max:')
n=0
for k,c in S.items():
    v0=int(c['vtable_va'],16); fs=FAM[k]
    if v0==fs[-1]: continue
    n+=1
    print('  %-30s symbols vt=0x%06x family=%s'%(k,v0,[hex(x) for x in fs]))
    print('       per-member (vt, COL, offset):',[(hex(x),hex(VTS[x]),COLS[VTS[x]]['off']) for x in fs])
    print('       symbols col_va=0x%06x'%int(c['col_va'],16))
print('total',n)
print()
print('### Are those families CONSTRUCTED anywhere (any store of any member)?')
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=B[0x1000:0x1000+0x3df38d]
imms={'0x%x'%v:v for v in VTS}
cnt=collections.Counter()
CH=64*1024
for off in range(0,len(code),CH):
    for (a,sz,mn,op) in md.disasm_lite(code[off:off+CH],0x401000+off):
        if mn!='mov' or ', ' not in op: continue
        v=imms.get(op.split(', ')[-1])
        if v is None: continue
        cnt[COLS[VTS[v]]['name']]+=1
for k,c in S.items():
    v0=int(c['vtable_va'],16)
    if v0==FAM[k][-1]: continue
    fs=FAM[k]
    print('  %-30s stores per member=%s total=%d'%(k,[cnt.get(COLS[VTS[x]]['name'],0) for x in fs],sum(cnt.get(COLS[VTS[x]]['name'],0) for x in fs)))
