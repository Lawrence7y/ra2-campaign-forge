#!/usr/bin/env python3
# R292 lead recalc part 2: 0x7c8e17 true body, 0x7c9442 target, call-site arg prep.
import hashlib, re, struct, sys
import pefile

ROOT='/home/t628/projects/ra2-campaign-forge'
TSV=ROOT+'/_r281_lead/insn.tsv'
PEP=ROOT+'/ra2bench/gamemd.exe'
OUT=ROOT+'/_r292/r292p/lead_recalc2.txt'
blob=open(PEP,'rb').read()
pe=pefile.PE(PEP,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
SECS=[(s.Name.rstrip(b'\x00').decode(),s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in pe.sections]
def r2o(va):
    rva=va-IB
    for n,v,sz,pr in SECS:
        if v<=rva<v+sz: return pr+(rva-v)
    return None
def rd(va,n):
    o=r2o(va); return blob[o:o+n] if o is not None else b''

rows=[]; nrows=0
with open(TSV,'r',newline='') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)!=4: continue
        rows.append((int(p[0],16),p[1].lower(),p[2],p[3])); nrows+=1
idx=[r[0] for r in rows]
import bisect
def rng(lo,hi):
    return rows[bisect.bisect_left(idx,lo):bisect.bisect_right(idx,hi)]
def find(a):
    i=bisect.bisect_left(idx,a)
    return rows[i] if i<len(rows) and rows[i][0]==a else None

L=[]; CK=[]
def emit(s=''): L.append(str(s))
def chk(n,c,d=''):
    ok=bool(c); CK.append(ok); emit(('PASS' if ok else 'FAIL')+' '+n+(' | '+str(d) if d else ''))

emit('=== R292 LEAD RECALC PART 2 ===')
emit('EXE sha256 '+hashlib.sha256(blob).hexdigest()+' rows '+str(nrows))

# exact body of 0x7c8e17 to first ret
emit('--- 0x7c8e17 body (through first ret) ---')
body=[]
for r in rng(0x7c8e17,0x7c8e40):
    emit('%08x %-14s %-8s %s'%r)
    body.append(r)
    if r[2].lower()=='ret': break
chk('0x7c8e17 first instruction push 1',body[0][1]=='6a01',body[0])
chk('0x7c8e17 call target 0x7c9442',any('0x7c9442' in r[3] for r in body))
chk('0x7c8e17 body ends ret at 0x7c8e24',body[-1][0]==0x7c8e24,hex(body[-1][0]))
chk('0x7c8e17 body 6 instructions',len(body)==6,len(body))
# nearest ret before
i=bisect.bisect_left(idx,0x7c8e17); pr=None
while i>=0:
    if rows[i][2].lower()=='ret': pr=rows[i][0]; break
    i-=1
emit('nearest ret before 0x7c8e17: '+hex(pr) if pr else 'none')
chk('nearest preceding ret exists (function boundary)',pr is not None)

# bytes at 0x7c8e17..0x7c8e24 from PE
b=rd(0x7c8e17,14).hex()
emit('PE bytes 0x7c8e17..0x7c8e24: '+b)
chk('PE bytes match TSV body',b=='6a01ff742408e8200600005959c3',b)

# 0x7c9442 prologue and first ret
emit('--- 0x7c9442 prologue (40 insns) ---')
t=[]
for r in rng(0x7c9442,0x7c9442+0x100):
    emit('%08x %-14s %-8s %s'%r)
    t.append(r)
    if len(t)>=40: break
chk('0x7c9442 present in TSV',find(0x7c9442) is not None)
# count exact call refs to 0x7c9442
p=re.compile(r'(?<![0-9a-f])0x7c9442(?![0-9a-f])')
c9442=sum(1 for r in rows if p.search(r[3]) and r[2].lower()=='call')
emit('exact call refs to 0x7c9442: %d'%c9442)

# full arg prep at 0x5d5bf9: 40 insns before
emit('--- arg prep before 0x5d5bf9 (40 insns) ---')
for r in rng(0x5d5bf9-60,0x5d5bf9+8):
    emit('%08x %-14s %-8s %s'%r)
# full arg prep at 0x5d67c9: from func start
emit('--- arg prep at lazy call 0x5d67c9 (from func start) ---')
for r in rng(0x5d67b0,0x5d67e0):
    emit('%08x %-14s %-8s %s'%r)

# push 0x58 count before 0x7c8e17 calls
callrefs=[(a,m,o) for a,b2,m,o in rows if re.search(r'(?<![0-9a-f])0x7c8e17(?![0-9a-f])',o) and m.lower()=='call']
emit('total call refs 0x7c8e17: %d'%len(callrefs))
chk('call refs count 2832',len(callrefs)==2832,len(callrefs))

emit('')
emit('SELF-CHECK %d PASS / %d FAIL'%(sum(CK),len(CK)-sum(CK)))
open(OUT,'w',encoding='utf-8',newline='').write('\n'.join(L)+'\n')
print('PASS',sum(CK),'FAIL',len(CK)-sum(CK),'OUT',OUT)
sys.exit(0 if all(CK) else 1)
