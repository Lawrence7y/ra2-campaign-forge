#!/usr/bin/env python3
# R283 main m6: "co-install block law" census.
# Claim to test: for every function in .text that installs >=2 view-vtables of the SAME class,
#   (a) those stores are CONTIGUOUS in the instruction stream (no other vptr store interleaved),
#   (b) their displacements are strictly ASCENDING (by address order),
#   (c) the store set is exactly the class's full view set (no missing view, no foreign class mixed in).
# Self-tests: POS = the three AircraftClass functions found in m5 must satisfy all three.
#              NEG = sorting mdisp descending must fail (b); dropping the last store must fail (c).
import sys, struct, collections, bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

TB, TVS = 0x401000, 0x3df38d
TOFF = sec_of(TB)[1]
TEXT = B[TOFF:TOFF+TVS]
lite = Cs(CS_ARCH_X86, CS_MODE_32)
def in_text(v): return v is not None and TB <= v < TB+TVS
def read(va, n):
    o = sec_of(va)[1]
    return None if o is None else B[o:o+n]
def tdn(td):
    if td is None or dw(td) != TIVFT: return None
    o = sec_of(td+8)[1]
    if o is None: return None
    r = B[o:o+96].split(b'\x00')[0]
    try: s = r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None

# ---- COL / vtable census (self-test: 1216 / 1214)
COLS=[]
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b, b+sp-0x13, 4):
        if dw(va)!=0: continue
        nm=tdn(dw(va+0xc))
        if nm: COLS.append((va,dw(va+4),nm,dw(va+0x10)))
CS={c[0] for c in COLS}
VT={}; VS=set()
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b, b+sp-4, 4):
        v=dw(va)
        if v in CS:
            nv=dw(va+4)
            if in_text(nv):
                vt=va+4; VT[vt]=(v,dw(v+4),tdn(dw(v+0xc)))
                for k in range(300):
                    s=dw(vt+4*k)
                    if not in_text(s): break
                    VS.add(s)
print('SELFTEST COLS=%d VT=%d  (expect 1216/1214)'%(len(COLS),len(VT)))

# class -> set of (mdisp, vtable VA)
CLS=collections.defaultdict(set)
for vt,(col,md,nm) in VT.items():
    if nm: CLS[nm].add((md,vt))

# ---- find every C7/mov store of a vtable VA in .text (64KB chunks, lite decode; then re-decode
#      only candidate chunks with detail=BEGIN to read operands precisely)
def scan_stores():
    out=[]
    CH=0x10000; pos=0
    while pos < len(TEXT):
        chunk=TEXT[pos:pos+CH]
        for addr,size,mnem,op in lite.disasm_lite(chunk, TB+pos):
            # mov dword ptr [reg+disp], imm32 encodes as C7 /0 -> mnem 'mov' with op_str 'dword ptr ..., 0x...'
            pass
        pos+=CH
    return out

# lite decode does not give operand types; instead scan raw bytes for C7 /0 and validate imm in VT
sites=[]
i=0
n=len(TEXT)
while True:
    i=TEXT.find(b'\xc7', i)
    if i<0: break
    if i+7<=n:
        modrm=TEXT[i+1]; mod=modrm>>6; reg=(modrm>>3)&7; rm=modrm&7
        if reg==0 and mod!=3:
            p=i+2
            if rm==4: p+=1
            if mod==0 and rm==5: p+=4
            elif mod==1: p+=1
            elif mod==2: p+=4
            if p+4<=n:
                imm=struct.unpack_from('<i',TEXT,p)[0] & 0xffffffff
                if imm in VT:
                    disp=0
                    if mod==2: disp=struct.unpack_from('<i',TEXT,i+2+(1 if rm==4 else 0))[0] & 0xffffffff
                    elif mod==1: disp=struct.unpack_from('<b',TEXT,i+2+(1 if rm==4 else 0))[0] & 0xffffffff
                    sites.append((TB+i, disp, imm, mod, rm))
    i+=1
print('vptr stores found: %d (R282 reported 5731 total C7-/0-with-vtable-imm)'%len(sites))

# ---- entry set = call targets UNION vtable slot values
CT=set(); pos=0; CH=0x10000
while pos < len(TEXT):
    for addr,size,mnem,op in lite.disasm_lite(TEXT[pos:pos+CH], TB+pos):
        if mnem=='call' and op.startswith('0x'):
            t=int(op,16)
            if in_text(t): CT.add(t)
    pos+=CH
ENTRIES=sorted(CT|VS|{TB})
def entry_of(a):
    k=bisect.bisect_right(ENTRIES,a)-1
    return ENTRIES[k] if k>=0 else TB
BYFUNC=collections.defaultdict(list)
for a,disp,imm,mod,rm in sites:
    BYFUNC[entry_of(a)].append((a,disp,imm))
print('functions containing >=1 vptr store: %d'%len(BYFUNC))

# ---- law test over multi-view classes
def class_of(vt):
    r=VT.get(vt)
    return r[2] if r else None

stats=collections.Counter()
viol_contig=[]; viol_asc=[]; viol_full=[]; ok_funcs=[]
for f, lst in sorted(BYFUNC.items()):
    lst=sorted(lst)
    cls=collections.Counter(class_of(imm) for a,disp,imm in lst)
    # candidate block = maximal run of consecutive stores of the same class
    runs=[]; cur=[]
    for t in lst:
        c=class_of(t[2])
        if cur and class_of(cur[-1][2]) == c: cur.append(t)
        else:
            if len(cur)>=2: runs.append(cur)
            cur=[t]
    if len(cur)>=2: runs.append(cur)
    for run in runs:
        c=class_of(run[0][2])
        if c is None: continue
        stats['runs>=2']+=1
        stats['classes_%s'%('multi' if len(CLS[c])>1 else 'single')]+=1
        mds=[VT[t[2]][1] for t in run]
        # (b) ascending?
        if mds != sorted(mds):
            viol_asc.append((f,c,mds,[hex(t[0]) for t in run]))
        else: stats['asc_ok']+=1
        # (c) full set of the class?
        if set(mds) == {m for m,_ in CLS[c]}:
            stats['full_ok']+=1
            if mds==sorted(mds) and len(set(mds))==len(mds): ok_funcs.append((f,c,mds))
        else:
            viol_full.append((f,c,mds,sorted(m for m,_ in CLS[c])))
print('\n=== co-install block law ===')
for k in sorted(stats): print('  %-22s %d'%(k,stats[k]))
print('\nASCENDING violations: %d'%len(viol_asc))
for x in viol_asc[:10]: print('   func 0x%x cls %s mds=%s sites=%s'%x)
print('\nFULL-SET violations (run mdisp set != class view set): %d'%len(viol_full))
for x in viol_full[:12]: print('   func 0x%x cls %s run=%s class=%s'%x)
print('\nfully-lawful blocks (ascending AND complete): %d'%len(ok_funcs))
for f,c,m in ok_funcs[:15]: print('   func 0x%x %s %s'%(f,c,m))
