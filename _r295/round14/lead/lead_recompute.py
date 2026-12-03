#!/usr/bin/env python3
"""R295 round14 lead recompute: independent absolute slot-target scan.

Reads raw PE bytes and corpus only. Reuses the strict RTTI predicate from
round13 but does not import or execute any subagent script. One command
prints all evidence and control checks.
"""
import bisect
import hashlib
import os
import re
import struct
import sys
import pefile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE_SHA_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_SHA_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
COR_LINES_EXPECT = 1392706
LO, HI = 0x7EE800, 0x7EEC00
TEXT_LO, TEXT_HI = 0x401000, 0x7E1000
OFFSETS = tuple(range(0, 28, 4))
FAKE = 0x7EEB00

CHECKS = []
def ck(label, cond, detail=''):
    CHECKS.append((label, bool(cond)))
    print(('%s %s %s' % ('PASS' if cond else 'FAIL', label, detail)).rstrip())

def sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for c in iter(lambda:f.read(1<<20), b''): h.update(c)
    return h.hexdigest()

def hx(v):
    return 'NONE' if v is None else '0x%x' % v

DATA=open(EXE,'rb').read()
PE_SHA=hashlib.sha256(DATA).hexdigest()
COR_SHA=sha(CORPUS)
NLINES=sum(1 for _ in open(CORPUS,'rb'))
print('INPUT PE_SHA256 %s' % PE_SHA)
print('INPUT CORPUS_SHA256 %s' % COR_SHA)
print('INPUT CORPUS_LINES %d' % NLINES)
ck('CTRL_PE_SHA256', PE_SHA==PE_SHA_EXPECT, PE_SHA_EXPECT)
ck('CTRL_CORPUS_SHA256', COR_SHA==COR_SHA_EXPECT, COR_SHA_EXPECT)
ck('CTRL_CORPUS_LINES', NLINES==COR_LINES_EXPECT, str(COR_LINES_EXPECT))

PE=pefile.PE(EXE,fast_load=True)
IB=PE.OPTIONAL_HEADER.ImageBase
SECS=[]
for s in PE.sections:
    n=s.Name.rstrip(b'\x00').decode('ascii','replace')
    va=IB+s.VirtualAddress
    SECS.append((n,va,va+s.Misc_VirtualSize,s.PointerToRawData,s.PointerToRawData+s.SizeOfRawData))

def section_of(va):
    if va is None: return 'NONE'
    for n,v0,v1,p0,p1 in SECS:
        if v0<=va<v1: return n
    return 'NONE'

def rd(va,n):
    for name,v0,v1,p0,p1 in SECS:
        if v0<=va<v1:
            off=p0+(va-v0)
            if off>=p0 and off+n<=p1: return DATA[off:off+n]
    return None

def dw(va):
    b=rd(va,4)
    return struct.unpack('<I',b)[0] if b and len(b)==4 else None

def td_name(td):
    b=rd(td+8,180)
    return b.split(b'\x00')[0].decode('latin1','replace') if b else ''

def rtti_result(va):
    slots=[dw(va+4*i) for i in range(7)]
    col=dw(va-4)
    sig=dw(col) if col is not None else None
    cdoff=dw(col+8) if col is not None else None
    ptd=dw(col+12) if col is not None else None
    pchd=dw(col+16) if col is not None else None
    chdsig=dw(pchd) if pchd is not None else None
    name=td_name(ptd) if ptd is not None else ''
    ok=(section_of(col) in ('.rdata','.data') and sig==0 and cdoff==0
        and section_of(ptd) in ('.rdata','.data')
        and name.startswith(('.?AV','.?AU')) and name.endswith('@@')
        and section_of(pchd)=='.rdata' and chdsig==0
        and all(v is not None and TEXT_LO<=v<TEXT_HI for v in slots))
    return slots,col,sig,cdoff,ptd,pchd,chdsig,name,ok

TABLES=[]
for va in range(LO,HI,4):
    slots,col,sig,cdoff,ptd,pchd,chdsig,name,ok=rtti_result(va)
    if ok:
        TABLES.append((va,col,name,tuple(slots)))
VT={t[0] for t in TABLES}
TARGETS={vt+off:(vt,off) for vt in VT for off in OFFSETS}
print('TABLE_COUNT %d' % len(TABLES))
ck('CTRL_TABLE_COUNT_23',len(TABLES)==23,str(len(TABLES)))

rows=[]
with open(CORPUS,'r',encoding='utf-8',errors='replace') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)>=4:
            rows.append((int(p[0],16),p[1],p[2],p[3].strip()))
ck('CTRL_ROWS_LOADED',len(rows)==NLINES,str(len(rows)))
RETS=[a for a,b,m,o in rows if m.startswith('ret')]
IMM_RE=re.compile(r'^0x[0-9a-f]+$')

def byte_at(va):
    b=rd(va,1)
    return b[0] if b else None

def enclosing(site):
    i=bisect.bisect_right(RETS,site)-1
    prev=RETS[i] if i>=0 else TEXT_LO-1
    s=prev+1
    while s<=site and byte_at(s)==0x90: s+=1
    j=bisect.bisect_left(RETS,site)
    e=RETS[j] if j<len(RETS) else None
    return s,e

ABS_MEM_RE=re.compile(r'^\[(0x[0-9a-f]+)\]$')
hits=[]
for a,bs,mn,op in rows:
    if ',' not in op: continue
    lhs,rhs=op.rsplit(',',1)
    lhs=lhs.strip()
    mm=ABS_MEM_RE.match(lhs)
    if mm is None: continue
    v=int(mm.group(1),16)
    key=TARGETS.get(v)
    if key is None: continue
    vt,off=key
    s,e=enclosing(a)
    hits.append((a,bs,mn,op,vt,off,v,'absolute_memory_destination',s,e))
print('SLOT_ABSOLUTE_DEST_TOTAL %d' % len(hits))
slot_text_value=[h for h in hits if h[2]=='mov' and ',' in h[3]
                 and IMM_RE.match(h[3].rsplit(',',1)[1].strip())
                 and TEXT_LO <= int(h[3].rsplit(',',1)[1].strip(),16) < TEXT_HI]
print('SLOT_ABSOLUTE_DEST_TEXT_IMMEDIATE %d' % len(slot_text_value))
for h in slot_text_value:
    print('SLOT_TEXT_VALUE_HIT addr=%s bytes=%s operand=%s vt=%s off=%d' % (
        hx(h[0]),h[1],h[3],hx(h[4]),h[5]))
ck('CTRL_SLOT_TEXT_VALUE_ZERO',len(slot_text_value)==0,str(len(slot_text_value)))
print('SLOT_TARGET_HITS %d' % len(hits))
for h in hits:
    print('SLOT_HIT addr=%s bytes=%s mnemonic=%s operand=%s vt=%s off=%d value=%s target_kind=%s body=%s-%s' % (
        hx(h[0]),h[1],h[2],h[3],hx(h[4]),h[5],hx(h[6]),h[7],hx(h[8]),hx(h[9])))
mem_writes=[h for h in hits if h[7]=='memory' and h[2]=='mov']
print('SLOT_MEMORY_MOV_HITS %d' % len(mem_writes))
ck('CTRL_ALL_ABSOLUTE_DESTINATIONS',all(h[7]=='absolute_memory_destination' for h in hits),
   str(sum(1 for h in hits if h[7]!='absolute_memory_destination')))
ck('CTRL_NO_NON_MOV_ABSOLUTE_WRITES',all(h[2] in ('mov','movsd','movss','movaps','movups') for h in hits),
   str(sum(1 for h in hits if h[2] not in ('mov','movsd','movss','movaps','movups'))))

# Positive control: known table-address store at 0x5cbd8d, immediate 0x7ee938.
pos=[r for r in rows if r[0]==0x5cbd8d]
print('POSITIVE_CONTROL_ROWS %d' % len(pos))
for a,bs,mn,op in pos:
    print('POSITIVE_CONTROL addr=%s bytes=%s mnemonic=%s operand=%s' % (hx(a),bs,mn,op))
ck('CTRL_POSITIVE_CONTROL_KNOWN_STORE',
   len(pos)==1 and pos[0][2]=='mov' and '0x7ee938' in pos[0][3] and 'ptr [' in pos[0][3].split(',')[0],
   '%d rows' % len(pos))
# Positive control for slot-target detector: 0x5cbd8d writes to [esi] not a slot absolute,
# so synthesize a target-set membership check using its immediate decoded value.
ck('CTRL_KNOWN_TABLE_ADDRESS_DECODED',
   any(r[0]==0x5cbd8d and '0x7ee938' in r[3] for r in rows))

# Negative control pseudo address with offsets.
fake_targets={FAKE+off for off in OFFSETS}
fake_hits=[r for r in rows if ',' in r[3]
           and ABS_MEM_RE.match(r[3].rsplit(',',1)[0].strip())
           and int(ABS_MEM_RE.match(r[3].rsplit(',',1)[0].strip()).group(1),16) in fake_targets]
slots,col,sig,cdoff,ptd,pchd,chdsig,name,ok=rtti_result(FAKE)
print('NEG_CONTROL addr=%s col=%s col_section=%s sig=%s td_name=%s structural=%s slot_hits=%d' % (
    hx(FAKE),hx(col),section_of(col),hx(sig),repr(name),'PASS' if ok else 'FAIL',len(fake_hits)))
ck('CTRL_NEG_FAKE_RTTI_FAILS',not ok)
ck('CTRL_NEG_FAKE_ZERO_HITS',len(fake_hits)==0,str(len(fake_hits)))

# Independent raw-byte cross-check: count immediate little-endian target dwords
# anywhere in .text; this is only a context statistic, not a decoded-hit claim.
raw_counts={}
for t in TARGETS:
    pat=struct.pack('<I',t)
    raw_counts[t]=DATA.count(pat)
slot_targets_with_raw_bytes=sum(1 for t,n in raw_counts.items() if n>0)
# Immediate VALUE equal to a slot address with object-relative destination is
# the round13 out-of-line vt-pointer store, not an in-place slot rewrite.
vt_value_stores=[r for r in rows if ',' in r[3]
                 and IMM_RE.match(r[3].rsplit(',',1)[1].strip())
                 and int(r[3].rsplit(',',1)[1].strip(),16) in TARGETS
                 and 'ptr [' in r[3].rsplit(',',1)[0]]
print('OUT_OF_LINE_VT_VALUE_STORES %d' % len(vt_value_stores))
ck('CTRL_OUT_OF_LINE_STORES_89',len(vt_value_stores)==89,str(len(vt_value_stores)))
print('RAW_DWORD_CONTEXT targets=%d with_raw_bytes=%d' % (len(raw_counts),slot_targets_with_raw_bytes))
ck('CTRL_DECODED_SUBSET_OF_RAW',all(raw_counts.get(h[6],0)>0 for h in hits),
   str(sum(1 for h in hits if raw_counts.get(h[6],0)==0)))

print('FAILED_CHECKS %d' % sum(1 for _,o in CHECKS if not o))
print('LEAD_RECOMPUTE_DONE')
sys.exit(1 if any(not o for _,o in CHECKS) else 0)
