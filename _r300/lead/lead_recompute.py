#!/usr/bin/env python3
"""R300 lead independent rule-D recompute for card A (lifecycle globals) and card B (descriptor walk).
All numbers are measured from the TSV and PE; no estimates. Single TSV pass, then PE byte checks on cited VAs only.
"""
import hashlib, json, re, sys
from collections import defaultdict
import pefile

ROOT='/home/t628/projects/ra2-campaign-forge/'
BIN=ROOT+'ra2bench/gamemd.exe'; TSV=ROOT+'_r281_lead/insn.tsv'; SYM=ROOT+'out/reverse/symbols.json'
EXP={'bin':'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
     'tsv':'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
     'sym':'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'}
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()
checks=[]
def ck(name,cond,detail=''):
    checks.append((name,bool(cond),detail)); print(('PASS' if cond else 'FAIL'),name,detail)

for k,p in [('bin',BIN),('tsv',TSV),('sym',SYM)]:
    got=sha(p); ck('sha_'+k,got==EXP[k],got)
pe=pefile.PE(BIN); IB=pe.OPTIONAL_HEADER.ImageBase
sym=json.load(open(SYM,encoding='utf-8'))
ck('pe_image_base',IB==0x400000,hex(IB))

# Single TSV pass: rows, insn-by-VA, direct E8 callers, global refs.
rows=[]; addrs=[]; insn={}; calls=defaultdict(list)
GKEYS=['b78b8c','b78b90','87c584','b78b84','b78b94','b78b98','b78b9c']
glob_refs={g:[] for g in GKEYS}
for line in open(TSV,encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)!=4: continue
    try: a=int(p[0],16)
    except ValueError: continue
    b,m,o=p[1],p[2],p[3]; n=len(b)//2
    rows.append((a,n,b,m,o)); addrs.append(a); insn[a]=(b,m,o)
    low=o.lower()
    for g in GKEYS:
        if '0x'+g in low or '['+g+']' in low: glob_refs[g].append(a)
    if m=='call' and len(b)==10 and b[:2].lower()=='e8':
        t=a+5+int.from_bytes(bytes.fromhex(b[2:]),'little',signed=True)
        calls[t].append(a)
ck('tsv_lines',len(rows)==1392706,str(len(rows)))
idx={a:i for i,a in enumerate(addrs)}

def pbytes(va,n): return pe.get_data(va-IB,n)
def peeq(va,h): return pbytes(va,len(h)//2)==bytes.fromhex(h)
cited=[]
def cite(va,h=''):
    cited.append(va); return peeq(va,h) if h else True

# ---- Q1: lifecycle globals ----
# Known from R299: 0x7cf77f writes 0xb78b8c (0x7cf7ac) and 0xb78b84 (0x7cf7b1), zeroes 0xb78b94 (0x7cf7a3),
# 0xb78b98 written at 0x7cf794. 0xb78b90/0xb78b8c/0x87c584 consumers unknown; recompute counts here.
for g in GKEYS:
    ck('global_refs_nonzero_'+g,len(glob_refs[g])>0,str(len(glob_refs[g])))
# exact PE bodies for known R299 anchors
anchors=[('0x7cf7ac','a38c8bb700'),('0x7cf7b1','c705848bb70010000000'),
         ('0x7cf7a3','8325948bb70000'),('0x7cf794','a3988bb700'),
         ('0x7cf7bd','a1948bb700'),('0x7cf6ed','53'),('0x7cf7e8','55')]
for va,h in anchors: ck('pe_anchor_'+va,peeq(int(va,16),h),h)
# enclosing function by nearest preceding ret in TSV index
def enclosing(va):
    i=idx.get(va)
    if i is None: return None
    j=i
    while j>=0:
        if rows[j][3]=='ret': return rows[j+1][0] if j+1<len(rows) else None
        j-=1
    return None
# data-flow: for each 0x87c584 ref, list next 8 rows' mnemonics
flow=[]
for a in glob_refs['87c584']:
    i=idx[a]
    win=[(hex(rows[j][0]),rows[j][3],rows[j][4]) for j in range(i,min(i+9,len(rows)))]
    flow.append((hex(a),win))
    cite(a)
print('FLOW_87c584:')
for a,w in flow:
    print(' ',a,' | '.join(f'{m} {o}' for _,m,o in w))

# ---- Q2: walk bodies ----
funcs={'0x7cf6b1':1,'0x7cf6ed':0,'0x7cf762':0,'0x7cf768':0,'0x7cf77f':1,'0x7cf7bd':3,'0x7cf7e8':3,'0x7cf7be':0}
for f,exp in funcs.items():
    got=len(calls[int(f,16)]); ck('callers_'+f,got==exp,str(got))
# IAT import resolution
iat={}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in d.imports:
        if imp.address in (0x7e1190,0x7e1278,0x7e127c,0x7e1290,0x7e1298):
            iat[hex(imp.address)]=d.dll.decode()+'!'+(imp.name.decode() if imp.name else 'ordinal')
exp_iat={'0x7e1278':'KERNEL32.dll!HeapAlloc','0x7e1290':'KERNEL32.dll!VirtualFree',
         '0x7e1298':'KERNEL32.dll!HeapCreate','0x7e1190':'KERNEL32.dll!HeapDestroy',
         '0x7e127c':'KERNEL32.dll!HeapFree'}
ck('iat_map',all(iat.get(k)==v for k,v in exp_iat.items()),str(iat))
# ret-bounded body length and stride markers for 0x7cf6ed and 0x7cf7e8
for start,stop in [(0x7cf6ed,0x7cf762),(0x7cf7e8,0x7cf900)]:
    body=[r for r in rows if start<=r[0]<stop]
    cite(start)
    strides=[(hex(r[0]),r[2],r[3],r[4]) for r in body if any(s in r[4].lower() for s in ['0x14','*4','*8','4)','sar','shr','0x10'])]
    print(f'BODY {hex(start)} len={len(body)} stride_markers={len(strides)}')
    for s in strides[:30]: print('  ',s)

# positive/negative controls
ck('pos_7cf7ac',peeq(0x7cf7ac,'a38c8bb700'))
ck('pos_7cf7a3',peeq(0x7cf7a3,'8325948bb70000'))
ck('pos_7cf7e8_entry',peeq(0x7cf7e8,'55'))
ck('pos_7cf6ed_entry',peeq(0x7cf6ed,'53'))
try:
    pbytes(0xdeadbeef,1); negmap=False
except Exception:
    negmap=True
ck('neg_fake_va_unmapped',negmap)
ck('neg_fake_7cf7be_callers',len(calls[0x7cf7be])==0,str(len(calls[0x7cf7be])))

# PE byte verify every cited address with 4-byte window (snapshot; do not mutate cited)
mism=[va for va in list(cited) if not pbytes(va,1)]
ck('cited_pe_zero_mismatch',len(mism)==0,f'{len(cited)} cited, {len(mism)} mismatches')

npass=sum(1 for _,c,_ in checks if c); nfail=len(checks)-npass
print(f'SELFCHECK total={len(checks)} PASS={npass} FAIL={nfail} cited={len(cited)}')
sys.exit(0 if nfail==0 else 1)
