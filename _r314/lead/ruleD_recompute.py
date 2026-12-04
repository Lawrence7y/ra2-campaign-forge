#!/usr/bin/env python3
"""R314 lead rule-D independent recomputation. Streams TSV once; bounded PE reads."""
import hashlib, struct
from array import array
from collections import Counter
from pathlib import Path
import pefile

TSV = Path('_r281_lead/insn.tsv'); EXE = Path('ra2bench/gamemd.exe'); SYM = Path('out/reverse/symbols.json')
EXP = {str(TSV):'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
       str(EXE):'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
       str(SYM):'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'}
out=[]
def emit(s=''): out.append(s); print(s)
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda: f.read(1<<20), b''): h.update(b)
    return h.hexdigest()
for p,e in EXP.items():
    got=sha(p); emit(f'HASH {p} {got} {"PASS" if got==e else "FAIL"}')

windows = [(0x7d140b,0x7d1472),(0x7dcec2,0x7dceda),(0x7d482c,0x7d4974),(0x7d48a0,0x7d48c0),
           (0x7d4a60,0x7d4a80),(0x7d4b92,0x7d4bce)]
ins = [f'0x{x:x}' for x in [0x410d38,0x410d58,0x410d7c,0x410d8c,0x410d9a,0x410dae,0x410dc0,
                            0x7e12ac,0x7e12b8,0x87cb20,0x87cba0,0x7d1472,0x7d4b92,0x7d4b93]]
padded = [f'0x{x:08x}' for x in [0x410d38,0x410d58,0x410d7c,0x410d8c,0x410d9a,0x410dae,0x410dc0]]
addrs=array('I'); isret=bytearray(); xrefs=Counter(); tok=Counter(); n=0; cr=0; wrows=[]
with open(TSV,'rb') as f:
    for raw in f:
        n+=1; cr+=raw.count(b'\r')
        p=raw.decode('utf-8','replace').rstrip('\n').split('\t')
        if len(p)<4: continue
        try: a=int(p[0],16)
        except ValueError: continue
        addrs.append(a); isret.append(1 if p[2]=='ret' else 0)
        m,o=p[2],p[3]
        if m in ('call','jmp') and o.strip().startswith('0x'):
            try: xrefs[int(o.strip(),16)]+=1
            except ValueError: pass
        for t in ins:
            if t in o: tok[t]+=1
        for t in padded:
            if t in o: tok['PAD:'+t]+=1
        if any(lo<=a<=hi for lo,hi in windows): wrows.append((a,p[1],m,o))
emit(f'TSV physical rows {n} CR {cr}')
for t in ins+['PAD:'+t for t in padded]: emit(f'TOKEN {t} {tok[t]}')
emit(f'XREF call_or_jmp 0x7d1472={xrefs[0x7d1472]} 0x7d4b92={xrefs[0x7d4b92]} 0x7d4b93={xrefs[0x7d4b93]}')
def body(start,endret):
    lo=0
    for i,a in enumerate(addrs):
        if a==start: lo=i; break
    else: return -1
    for i in range(lo,n):
        if addrs[i]>endret: return -2
        if isret[i]: return i-lo+1
    return -3
emit(f'BODY 0x7d140b rows {body(0x7d140b,0x7d1471)}')
emit(f'BODY 0x7d482c rows {body(0x7d482c,0x7d4974)}')
emit(f'BODY 0x7d4b92 rows {body(0x7d4b92,0x7d4bce)}')
for a,b,m,o in sorted(wrows):
    if (0x7d48b0<=a<=0x7d48c0) or (0x7d4a60<=a<=0x7d4a80) or a in (0x7d140b,0x7d141b,0x7d143f,0x7d1467,0x7dcec2,0x7dceda,0x7d4b92,0x7d4bce,0x7d4974):
        emit(f'ROW 0x{a:08x} {b} {m} {o}')
pe=pefile.PE(str(EXE),fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
BASE=pe.OPTIONAL_HEADER.ImageBase
def off(va):
    r=va-BASE
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+r-s.VirtualAddress
    raise ValueError(hex(va))
def read(va,l=8):
    with open(EXE,'rb') as f: f.seek(off(va)); return f.read(l).hex()
iat={}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    dll=d.dll.decode()
    for imp in d.imports:
        nm=imp.name.decode() if imp.name else f'ord{imp.ordinal}'
        iat[imp.address]=(dll,nm,imp.hint, BASE+imp.hint_name_table_rva if imp.hint_name_table_rva is not None else -1)
emit(f'PE ImageBase=0x{BASE:x} descriptors={len(pe.DIRECTORY_ENTRY_IMPORT)} iat_entries={len(iat)}')
for va in [0x7e12ac,0x7e12b8,0x7e1200,0x7e11d0,0x7e12b4]:
    held=struct.unpack('<I',bytes.fromhex(read(va))[:4])[0]
    rec=iat.get(va)
    emit(f'IAT 0x{va:08x} disk_dword=0x{held:08x} rec={rec} hintname_bytes={read(rec[3],32) if rec else "NONE"}')
for va in [0x410d38,0x410d58,0x410d7c,0x410d8c,0x410d9a,0x410dae,0x410dba,0x410dc0]:
    hit=[f'{dll}!{nm}@{hv:x}' for (dll,nm,hv,hva),slot in [(r,k) for k,r in iat.items()] if hva==va]
    emit(f'HINTNAME_VA 0x{va:08x} matches={hit} bytes={read(va,24)}')
for va in [0x7d140b,0x7d141b,0x7d143f,0x7d1467,0x7dcec2,0x7dceda,0x7d4888,0x7d48a0,0x7d48bd,0x7d4a7b,0x7d4b92]:
    emit(f'ANCHOR 0x{va:08x} off=0x{off(va):x} bytes={read(va)}')
with open(EXE,'rb') as f: blob=f.read()
for hint in (676,17938):
    pat=struct.pack('<H',hint)+b'TlsGetValue\x00'
    emit(f'TlsGetValue hint={hint} present={pat in blob} pattern={pat.hex()}')
Path('_r314/lead/ruleD_recompute.txt').write_bytes(('\n'.join(out)+'\n').encode())
