#!/usr/bin/env python3
# R292 lead recalc: independent single-pass verification of card A/B core claims.
import hashlib, re, struct, sys
import pefile

ROOT='/home/t628/projects/ra2-campaign-forge'
TSV=ROOT+'/_r281_lead/insn.tsv'
PEP=ROOT+'/ra2bench/gamemd.exe'
OUT=ROOT+'/_r292/r292p/lead_recalc.txt'

blob=open(PEP,'rb').read()
pe_sha=hashlib.sha256(blob).hexdigest()
pe=pefile.PE(PEP,fast_load=True)
IB=pe.OPTIONAL_HEADER.ImageBase
SECS=[(s.Name.rstrip(b'\x00').decode(),s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in pe.sections]
def r2o(va):
    rva=va-IB
    for n,v,sz,pr in SECS:
        if v<=rva<v+sz: return pr+(rva-v)
    return None
def rd(va,n):
    o=r2o(va); return blob[o:o+n] if o is not None else b''

lines_out=[]
def emit(s=''): lines_out.append(str(s))
checks=[]
def chk(name,cond,detail=''):
    ok=bool(cond); checks.append(ok)
    emit(('PASS' if ok else 'FAIL')+' '+name+(' | '+str(detail) if detail else ''))

# one streaming pass over TSV
rows=[]
nrows=0
sorted_ok=True
prev=None
with open(TSV,'r',newline='') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)!=4: continue
        a=int(p[0],16); b=p[1].lower(); m=p[2]; o=p[3]
        nrows+=1
        if prev is not None and a<=prev: sorted_ok=False
        prev=a
        rows.append((a,b,m,o))
idx=[r[0] for r in rows]

def addr_range(lo,hi):
    import bisect
    i=bisect.bisect_left(idx,lo); j=bisect.bisect_right(idx,hi)
    return rows[i:j]

def find(a):
    import bisect
    i=bisect.bisect_left(idx,a)
    return rows[i] if i<len(rows) and rows[i][0]==a else None

emit('=== R292 LEAD RECALC ===')
emit('EXE sha256 '+pe_sha)
emit('ImageBase 0x%x sections %d'%(IB,len(SECS)))
emit('insn.tsv rows %d'%nrows)
emit('sections '+' '.join('%s:0x%x/0x%x'%(n,v,sz) for n,v,sz,pr in SECS))
chk('EXE sha256 73201cc0...f67476',pe_sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('insn.tsv 1392706 rows',nrows==1392706,nrows)
chk('insn.tsv strictly ascending',sorted_ok)

# ---- core addresses bytes ----
chk('bytes 0x5d5c23 install c707f41a7e00',rd(0x5d5c23,6).hex()=='c707f41a7e00',rd(0x5d5c23,6).hex())
chk('bytes 0x5d6826 install c706f41a7e00',rd(0x5d6826,6).hex()=='c706f41a7e00',rd(0x5d6826,6).hex())
chk('bytes 0x7e1af4 vptr dword 0x40e4a0',struct.unpack('<I',rd(0x7e1af4,4))[0]==0x40e4a0,hex(struct.unpack('<I',rd(0x7e1af4,4))[0]))

# ---- function interval boundaries 0x5d5b60, 0x5d67b0 ----
def nearest_ret_before(a):
    import bisect
    i=bisect.bisect_left(idx,a)
    while i>=0:
        if rows[i][2].lower()=='ret': return rows[i][0]
        i-=1
    return None
def nearest_ret_after(a):
    import bisect
    i=bisect.bisect_right(idx,a)
    while i<len(rows):
        if rows[i][2].lower()=='ret': return rows[i][0]
        i+=1
    return None

for start in (0x5d5b60,0x5d67b0):
    pr=nearest_ret_before(start); nr=nearest_ret_after(start)
    emit('func 0x%x nearest_ret_before=%s next_ret=%s'%(start,hex(pr) if pr else None,hex(nr) if nr else None))

# direct call/jmp references to starts via operand text operand like 0x5d5b60
def operand_refs(target):
    tok='0x%x'%target
    pat=re.compile(r'(?<![0-9a-f])'+re.escape(tok)+r'(?![0-9a-f])')
    return [(a,m,o) for a,b,m,o in rows if pat.search(o) and m.lower() in ('call','jmp')]
for start in (0x5d5b60,0x5d67b0):
    refs=operand_refs(start)
    emit('refs to 0x%x as call/jmp operand: %d'%(start,len(refs)))
    for a,m,o in refs[:20]: emit('  %08x %s %s'%(a,m,o))

# raw E8/E9 rel32 references in PE bytes
def raw_rel_refs(target):
    hits=[]
    for va in range(0x401000,0x7ffff0):
        o=r2o(va)
        if o is None: continue
        op=blob[o]
        if op not in (0xe8,0xe9): continue
        rel=struct.unpack('<i',blob[o+1:o+5])[0]
        if va+5+rel==target: hits.append(va)
    return hits
# full image scan is ~4MB and only reads 5 bytes each; acceptable
for start in (0x5d5b60,0x5d67b0):
    refs=raw_rel_refs(start)
    emit('raw E8/E9 refs to 0x%x: %d'%(start,len(refs)))

# ---- stores to [reg+0x38] inside intervals ----
def stores_plus38(lo,hi):
    out=[]
    for a,b,m,o in addr_range(lo,hi):
        ml=m.lower()
        if not any(ml.startswith(x) for x in ('mov','movzx','movsx','xor','add','sub','inc','dec','or','and','lea')): continue
        # destination is first operand in Intel syntax
        dst=o.split(',')[0] if ',' in o else o
        if re.search(r'\[[^\]]*\+?0x38\]',dst,re.I):
            out.append((a,b,m,o))
    return out
A=stores_plus38(0x5d5b60,0x5d5d1d)
B=stores_plus38(0x5d67b0,0x5d688d)
emit('stores [reg+0x38] in A interval: %d'%len(A))
for r in A: emit('  %08x %s %s %s'%(r[0],r[1],r[2],r[3]))
emit('stores [reg+0x38] in B interval: %d'%len(B))
for r in B: emit('  %08x %s %s %s'%(r[0],r[1],r[2],r[3]))
chk('0x5d5c23 installs vptr into [edi]',find(0x5d5c23) is not None and '0x7e1af4' in find(0x5d5c23)[3] and '[edi]' in find(0x5d5c23)[3])
chk('0x5d6826 installs vptr into [esi]',find(0x5d6826) is not None and '0x7e1af4' in find(0x5d6826)[3] and '[esi]' in find(0x5d6826)[3])
chk('A +0x38 result store at 0x5d5c32',any(r[0]==0x5d5c32 for r in A))
chk('B +0x38 result store at 0x5d6839',any(r[0]==0x5d6839 for r in B))

# ---- lazy path sequence 0x5d67b0..0x5d67d0 ----
emit('--- lazy path 0x5d67b0..0x5d67d0 ---')
for a,b,m,o in addr_range(0x5d67b0,0x5d67d0):
    emit('%08x %-14s %-8s %s'%(a,b,m,o))
chk('cmp [edi+0x38],0 at 0x5d67bd',find(0x5d67bd) is not None and '0x38' in find(0x5d67bd)[3],find(0x5d67bd))

# ---- 0x7c8e17 call references and push 0x58 patterns ----
TARGET=0x7c8e17
pat=re.compile(r'(?<![0-9a-f])0x7c8e17(?![0-9a-f])')
callrefs=[(a,b,m,o) for a,b,m,o in rows if pat.search(o) and m.lower()=='call']
emit('exact call refs to 0x7c8e17: %d'%len(callrefs))
chk('0x7c8e17 call count 2832 (R291P baseline)',len(callrefs)==2832,len(callrefs))
# 0x7c8e18 off-by-one
pat18=re.compile(r'(?<![0-9a-f])0x7c8e18(?![0-9a-f])')
chk('0x7c8e18 exact operand count 0',sum(1 for r in rows if pat18.search(r[3]))==0)

# negative controls
p1=re.compile(r'(?<![0-9a-f])0x7e1af5(?![0-9a-f])')
chk('0x7e1af5 exact operand count 0',sum(1 for r in rows if p1.search(r[3]))==0)
# store to [reg+0x39] in either interval
def stores_off(lo,hi,off):
    out=[]
    for a,b,m,o in addr_range(lo,hi):
        dst=o.split(',')[0] if ',' in o else o
        if re.search(r'\[[^\]]*\+0x%x\]'%off,dst,re.I): out.append(a)
    return out
chk('no [reg+0x39] store in A/B',len(stores_off(0x5d5b60,0x5d5d1d,0x39))+len(stores_off(0x5d67b0,0x5d688d,0x39))==0)

# ---- call sites context ----
for a in (0x5d5bf9,0x5d67c9):
    emit('--- context around call 0x%x ---'%a)
    for r in addr_range(a-12,a+8):
        emit('%08x %-14s %-8s %s'%r)
    chk('call at 0x%x targets 0x7c8e17'%a,find(a) is not None and '0x7c8e17' in find(a)[3],find(a))

emit('--- 0x7c8e17 body prologue ---')
for r in addr_range(0x7c8e17,0x7c8e17+0x60):
    emit('%08x %-14s %-8s %s'%r)

emit('')
emit('SELF-CHECK %d PASS / %d FAIL'%(sum(checks),len(checks)-sum(checks)))
open(OUT,'w',encoding='utf-8',newline='').write('\n'.join(lines_out)+'\n')
print('PASS',sum(checks),'FAIL',len(checks)-sum(checks),'OUT',OUT)
sys.exit(0 if all(checks) else 1)
