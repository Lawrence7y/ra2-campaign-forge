# R278 M1 recount under FULL coverage: three parse conventions for vtable install stores.
import json,struct,re,collections,sys
sys.path.insert(0,'_r275')
from common import B,sec_of,dw,raw_span,TIVFT
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import pefile
S='ra2bench/gamemd.exe'
pe=pefile.PE(S,fast_load=True)
s=[x for x in pe.sections if x.Name.decode('latin1').rstrip('\x00')=='.text'][0]
TVA=0x400000+s.VirtualAddress; TRAW=s.PointerToRawData; TRS=s.Misc_VirtualSize
code=B[TRAW:TRAW+TRS]
# --- rebuild census exactly as R275 MAIN.py M1 (same helpers) ---
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
COLS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: COLS[c]=n
VTS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        q=dw(va-4)
        if q in COLS: VTS[va]=q
sym=json.load(open('out/reverse/symbols.json'))['classes']
SYM=set(int(c['vtable_va'],16) for k,c in sym.items() if c.get('vtable_va'))
print('census COLs=%d vtables=%d symbols=%d sym_in_census=%d census_minus_sym=%d'%(
    len(COLS),len(VTS),len(SYM),len(SYM&set(VTS)),len(set(VTS)-SYM)))
# --- full-coverage linear scan (skipdata) ---
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
ins=[]
CH=64*1024
for off in range(0,len(code),CH):
    for t in md.disasm_lite(code[off:off+CH],TVA+off): ins.append(t)
print('linear insns=%d (reference 1392706)'%len(ins))
PAT_HEX=re.compile(r'^dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+))?\]$')   # R275 original
PAT_ANY=re.compile(r'^dword ptr \[(\w+)(?: \+ (\w+))?\]$')            # R276 fix: hex or decimal
imms={'0x%x'%v:v for v in VTS}
A=B=C=0; Aesp=Besp=Cesp=0; AB_only=[]
Cmem=0; Creg=0; Caesp=0
for (a,sz,mn,op) in ins:
    if mn!='mov' or ', ' not in op: continue
    pp=op.split(', ')
    if len(pp)!=2: continue
    if imms.get(pp[1]) is None: continue
    d=pp[0]
    mA=PAT_HEX.match(d); mB=PAT_ANY.match(d)
    if mA:
        A+=1
        if mA.group(1)=='esp': Aesp+=1
    elif mB:
        B+=1
        if mB.group(1)=='esp': Besp+=1
        if not d.startswith('dword ptr ['): pass
    # capstone-authoritative: operand parse of the same text form
    if d.startswith('dword ptr ['):
        Cmem+=1
        m=re.match(r'^dword ptr \[(\w+)(?: \+ [^\]]+)?\]$',d)
        if m and m.group(1)=='esp': Caesp+=1
    else:
        Creg+=1
print('--- M1 three conventions (full coverage, census vtables=%d) ---'%len(VTS))
print('  (a) R275 original regex  hex-only disp : %d   esp-base %d'%(A,Aesp))
print('  (b) R276 fixed regex     hex+decimal   : %d   esp-base %d'%(A+B,Aesp+Besp))
print('  (c) mem-dest dword ptr[...] (any base)  : %d   esp-base %d   (reg-dest movs excluded: %d)'%(Cmem,Caesp,Creg))
print('  history: 4951 / esp 1112 ; 5724 / esp 1188')
# delta decomposition: which displacements were dropped by hex-only regex
dispA=collections.Counter(); dispB=collections.Counter()
for (a,sz,mn,op) in ins:
    if mn!='mov' or ', ' not in op: continue
    pp=op.split(', ')
    if len(pp)!=2 or imms.get(pp[1]) is None: continue
    d=pp[0]
    if PAT_HEX.match(d):
        m=PAT_HEX.match(d); dispA[(m.group(1),m.group(2))]+=1
    else:
        m=PAT_ANY.match(d)
        if m: dispB[(m.group(1),m.group(2))]+=1
print('  dropped-by-hex-only sites: %d'%(A+B-A))
print('  dropped disp histogram (base,disp):',dict(sorted(dispB.items(),key=lambda x:-x[1])[:12]))
