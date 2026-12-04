#!/usr/bin/env python3
"""R307B lead independent rule-D recomputation.
Answers Q1 (reader field profiles) and Q2 (87c2a8 array relation) from raw corpus.
One TSV streaming pass. Bounded PE reads. No gamemd launch, no whole-text detail.
"""
import hashlib, struct, collections, re, json, sys
import pefile
from pathlib import Path

BASE = Path('/home/t628/projects/ra2-campaign-forge')
TSV = BASE / '_r281_lead/insn.tsv'
PEF = BASE / 'ra2bench/gamemd.exe'
SYM = BASE / 'out/reverse/symbols.json'
OUT = BASE / 'lead/next_re_20261117_r14/_r307b/lead_ruleD_recompute.txt'
IB = 0x400000

def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b: break
            h.update(b)
    return h.hexdigest()

res = []
def w(s=''):
    res.append(str(s))

out=[]  # TSV rows in memory index only line strings (1.39M) - fine within budget
rows=[]
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for raw in f:
        rows.append(raw.rstrip('\n'))
w('R307B_LEAD_RULE_D')
w('HASH_TSV '+sha(TSV))
w('HASH_PE '+sha(PEF))
w('HASH_SYMBOLS '+sha(SYM))
w('CORPUS_ROWS '+str(len(rows)))

# parse address index (sorted) for body reconstruction
addr=[]
for line in rows:
    p=line.split('\t',3)
    if len(p)>=4:
        try: addr.append(int(p[0],16))
        except ValueError: addr.append(-1)
    else: addr.append(-1)

# classify b78bc4 rows
b78=[]
for i,line in enumerate(rows):
    p=line.split('\t',3)
    if len(p)>=4 and 'b78bc4' in p[3].lower():
        b78.append((i,p[0],p[1],p[2],p[3]))
w('B78BC4_ROWS '+str(len(b78)))
for i,a,b,mn,op in b78:
    kind='STORE' if mn.lower()=='mov' and b.startswith('a3') else 'LOAD'
    w(f'B78_ROW {a} {b} {mn} {op} {kind}')
w('POS_B78_WRITERS '+str(sum(1 for x in b78 if x[2].startswith('a3'))))
# negative control
fake=sum(1 for line in rows if 'b78bc5' in line.lower())
w('NEG_B78BC5_ROWS '+str(fake))

# body reconstruction: nearest preceding ret, first following ret, cap 200
retidx=[]
for i,line in enumerate(rows):
    p=line.split('\t',3)
    if len(p)>=3 and p[2].lower().startswith('ret'):
        retidx.append(i)
import bisect
def body(idx, cap=200):
    j=bisect.bisect_left(retidx, idx)
    start=retidx[j-1]+1 if j>0 else 0
    end=retidx[j] if j<len(retidx) else len(rows)
    return rows[start:min(end, start+cap)], start, end-start

OFFPAT=re.compile(r'\[(?:[a-z]{3})(?: \+ ([a-z]{3}\*[\d]+) )?\+ 0x([0-9a-f]+)\]')
def field_offsets(body_rows, ptr_reg):
    offs=set()
    scale=set()
    for l in body_rows:
        p=l.split('\t',3)
        if len(p)<4: continue
        op=p[3].lower()
        # field access pattern: [reg + 0xNN]
        for m in re.finditer(r'\[([^\]]+)\]', op):
            inner=m.group(1)
            if ptr_reg not in inner: continue
            for hx in re.findall(r'0x([0-9a-f]+)', inner):
                offs.add(int(hx,16))
            for sc in re.findall(r'([a-z]{3})\s*\*\s*(\d+)', inner):
                scale.add(sc[0]+'*'+sc[1])
        if '['+ptr_reg+']' in op: offs.add(0)
    return sorted(offs), sorted(scale)

profiles=collections.Counter()
site_profiles={}
for i,a,b,mn,op in b78:
    if mn.lower()!='mov' or not b.startswith('a1'): continue
    dstreg='eax'
    br,st,ln=body(i)
    offs,sc=field_offsets(br,dstreg)
    has_call=any(l.split('\t',3)[2].lower()=='call' if len(l.split('\t',3))>=3 else False for l in br)
    has_test=any(re.search(r'\b(test|cmp)\b', l.split('\t',3)[2].lower()) if len(l.split('\t',3))>=3 else False for l in br)
    prof=(tuple(offs),tuple(sc),has_call,has_test)
    profiles[prof]+=1
    site_profiles[a]=prof
w('Q1_READERS '+str(sum(1 for x in b78 if x[3].lower()=='mov' and x[2].startswith('a1'))))
w('Q1_PROFILE_HISTOGRAM')
for prof,cnt in profiles.most_common():
    w(f'PROFILE offs={prof[0]} scale={prof[1]} call={prof[2]} cmp={prof[3]} count={cnt}')
for a,prof in sorted(site_profiles.items()):
    w(f'SITE {a} offs={prof[0]} scale={prof[1]} call={prof[2]} cmp={prof[3]}')

# Q2: 87c2a8 rows and bodies
c2a8=[]
for i,line in enumerate(rows):
    p=line.split('\t',3)
    if len(p)>=4 and '87c2a8' in p[3].lower():
        c2a8.append((i,p[0],p[1],p[2],p[3]))
w('C2A8_ROWS '+str(len(c2a8)))
for i,a,b,mn,op in c2a8:
    br,st,ln=body(i)
    idxsrc=[]
    bound14=False; b78in=False; bf50in=False
    for l in br:
        p=l.split('\t',3)
        if len(p)<4: continue
        po=p[3].lower()
        if re.search(r'\beax\b', po):
            idxsrc.append((p[0],p[2],p[3]))
        if '0x14' in po and ('cmp' in p[2].lower()): bound14=True
        if 'b78bc4' in po: b78in=True
        if '87bf50' in po: bf50in=True
    w(f'C2A8_SITE {a} bodylen={ln} idx_eax_rows={idxsrc[:12]} bound14={bound14} b78bc4_in_body={b78in} bf50_in_body={bf50in}')
w('NEG_C2A9_ROWS '+str(sum(1 for line in rows if '87c2a9' in line.lower())))

# PE anchors bounded reads
pe=pefile.PE(str(PEF))
secs=[]
for s in pe.sections:
    secs.append((IB+s.VirtualAddress, s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData, s.Name.rstrip(b'\0').decode('latin1')))
data=PEF.read_bytes()
def anchor(va,n=24):
    for va_full,rva,ptr,rs,nm in secs:
        if va_full<=va<va_full+rs:
            off=ptr+(va-va_full)
            return off, data[off:off+n].hex()
    return None,''

w('PE_ANCHORS')
for a in ['7cd991','7cd9fc','7cda04','7cda5c','7d3419','7d57d8']:
    off,hx=anchor(int(a,16))
    w(f'ANCHOR {a} off={off} bytes={hx}')
# symbols check
sym=json.load(open(SYM))
m=[]
for cn,cv in sym['classes'].items():
    vt=cv.get('vtable_va','')
    if vt and int(vt,16)==0x87bf50: m.append(('vtable',cn))
    for vf in cv.get('vfuncs',[]):
        if int(vf,16)==0x87bf50: m.append(('vfunc',cn))
w('SYMBOLS_87BF50_MATCHES '+str(m))

b='\n'.join(res)+'\n'
assert '\r' not in b and chr(96) not in b
OUT.write_bytes(b.encode())
print(f'wrote {OUT} bytes={len(b)} checks={len(res)}')
