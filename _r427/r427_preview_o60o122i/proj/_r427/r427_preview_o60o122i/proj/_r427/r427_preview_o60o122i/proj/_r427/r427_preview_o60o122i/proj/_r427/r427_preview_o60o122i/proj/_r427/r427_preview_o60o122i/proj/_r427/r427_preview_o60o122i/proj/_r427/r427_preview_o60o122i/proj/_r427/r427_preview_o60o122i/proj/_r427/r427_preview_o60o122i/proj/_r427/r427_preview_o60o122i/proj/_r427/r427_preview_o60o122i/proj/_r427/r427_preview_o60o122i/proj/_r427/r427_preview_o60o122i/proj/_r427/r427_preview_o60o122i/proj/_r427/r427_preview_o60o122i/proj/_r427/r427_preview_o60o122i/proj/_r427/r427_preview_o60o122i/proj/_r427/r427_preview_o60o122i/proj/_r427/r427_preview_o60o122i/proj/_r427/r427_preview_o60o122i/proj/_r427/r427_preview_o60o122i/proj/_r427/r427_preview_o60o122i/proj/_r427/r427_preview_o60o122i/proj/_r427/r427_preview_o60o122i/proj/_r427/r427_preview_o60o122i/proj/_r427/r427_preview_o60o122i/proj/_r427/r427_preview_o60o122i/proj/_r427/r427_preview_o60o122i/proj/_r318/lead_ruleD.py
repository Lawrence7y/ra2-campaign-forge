#!/usr/bin/env python3
"""R318 lead rule-D: one streaming TSV pass plus bounded PE reads. Prints all evidence for cards A and B."""
import hashlib, re, sys
from pathlib import Path
import pefile

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
TSV=ROOT/'_r281_lead/insn.tsv'
EXE=ROOT/'ra2bench/gamemd.exe'
SYM=ROOT/'out/reverse/symbols.json'
IMAGE_BASE=0x400000
HASHES={'insn':'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
        'exe':'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
        'sym':'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'}
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()
hashes={k:sha(p) for k,p in [('insn',TSV),('exe',EXE),('sym',SYM)]}
print('HASH insn',hashes['insn'],hashes['insn']==HASHES['insn'])
print('HASH exe ',hashes['exe'],hashes['exe']==HASHES['exe'])
print('HASH sym ',hashes['sym'],hashes['sym']==HASHES['sym'])

TOKENS=['0x87c584','0xb78b9c','0x7e1278','0xb782c8','0x7d06e8','0x7d06be',
        '0x87c585','0xb78b9d','0x7e1279','0xb782c9','0x7d06e9']
def token_re(t): return re.compile(r'(?<![0-9a-fA-F])'+re.escape(t)+r'(?![0-9a-fA-F])')
TR={t:token_re(t) for t in TOKENS}
CALL_TARGETS=[0x7c946e,0x7cd9f5,0x7cfb13,0x7cda56,0x7d06e8,0x7d06be]
BODY_STARTS=[0x7c946e,0x7cd9f5,0x7cfb13,0x7cda56,0x7d06e8,0x7d06be]

rows=[]
with open(TSV,encoding='utf-8',errors='replace') as f:
    for line in f:
        s=line.rstrip('\n')
        if not s.strip(): continue
        p=s.split('\t')
        if len(p)!=4: continue
        try: a=int(p[0],16)
        except ValueError: continue
        rows.append((a,p[1],p[2],p[3]))
print('CORPUS rows',len(rows),'physical_lines',sum(1 for _ in open(TSV,encoding='utf-8',errors='replace')))

# token census
for t in TOKENS:
    hits=[r for r in rows if TR[t].search(r[3])]
    print(f'TOKEN {t} count={len(hits)}')
    for a,b,m,o in hits[:20]: print(f'  {a:08x} {b:<20} {m:<8} {o}')

# direct call xrefs: operands contain exact token of call target (call rel32 rendered as 0x........)
for tgt in CALL_TARGETS:
    tok='0x'+format(tgt,'x')
    rx=re.compile(r'(?<![0-9a-fA-F])'+re.escape(tok)+r'(?![0-9a-fA-F])')
    hits=[r for r in rows if r[2]=='call' and rx.search(r[3])]
    print(f'CALLXREF 0x{tgt:08x} count={len(hits)}',[f'{a:08x}' for a,_,_,_ in hits])

# strict bodies
def body(start,cap=256):
    idx=None
    for i,r in enumerate(rows):
        if r[0]==start: idx=i; break
    if idx is None: return []
    out=[]
    for r in rows[idx:idx+cap]:
        out.append(r)
        if r[2]=='ret': break
    return out
for st in BODY_STARTS:
    b=body(st)
    print(f'BODY 0x{st:08x} rows={len(b)} last={b[-1][0]:08x} lastmn={b[-1][2]}')
    for a,by,m,o in b: print(f'  {a:08x} {by:<20} {m:<8} {o}')

# PE import resolution and bounded bytes
pe=pefile.PE(str(EXE))
print('PE imagebase',hex(pe.OPTIONAL_HEADER.ImageBase),'sections',len(pe.sections))
def va_to_off(va):
    for s in pe.sections:
        if s.VirtualAddress <= va-IMAGE_BASE < s.VirtualAddress+s.Misc_VirtualSize:
            return s.Name.rstrip(b'\0').decode(), (va-IMAGE_BASE)-s.VirtualAddress+s.PointerToRawData
    return None,None
def pe_bytes(va,n=16):
    sec,off=va_to_off(va)
    if off is None: return sec,None,None
    with open(EXE,'rb') as f:
        f.seek(off); d=f.read(n)
    return sec,off,d.hex()
for va in [0x7c946e,0x7d06e8,0xb782c8,0x7e1278]:
    sec,off,hx=pe_bytes(va,16)
    print(f'PEBYTES 0x{va:08x} sec={sec} off={off} hex={hx}')
# import table IAT 0x7e1278
found=False
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll=entry.dll.decode(errors='replace')
    for imp in entry.imports:
        if imp.address==0x7e1278:
            print(f'IMPORT 0x7e1278 dll={dll} name={imp.name.decode(errors="replace") if imp.name else "ordinal"} hint={imp.hint}')
            found=True
if not found: print('IMPORT 0x7e1278 NOT FOUND in IAT')

# controls
def tokcount(t): return len([r for r in rows if TR[t].search(r[3])])
print('CONTROL POS-A1 row at 0x7c946e',[ (a,m,o) for a,b,m,o in rows if a==0x7c946e])
print('CONTROL POS-A2 cmp at 0x7c9473',[ (a,m,o) for a,b,m,o in rows if a==0x7c9473])
print('CONTROL POS-A2 calliat at 0x7c94b3',[ (a,m,o) for a,b,m,o in rows if a==0x7c94b3])
print('CONTROL POS-B1 row at 0x7d06e8',[ (a,m,o) for a,b,m,o in rows if a==0x7d06e8])
print('CONTROL POS-B2 call at 0x7d06f5',[ (a,m,o) for a,b,m,o in rows if a==0x7d06f5])
for t in ['0x87c585','0xb78b9d','0x7e1279','0xb782c9','0x7d06e9']:
    print('NEG',t,tokcount(t))
