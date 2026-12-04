#!/usr/bin/env python3
# One streaming TSV pass, bounded PE reads, independent lead rule-D check.
import hashlib, pefile, bisect, re
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
TSV=ROOT/'_r281_lead/insn.tsv'; PE=ROOT/'ra2bench/gamemd.exe'; SYM=ROOT/'out/reverse/symbols.json'
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
hashes={str(p.name):sha(p) for p in (TSV,PE,SYM)}
rows=[]
for line in TSV.open(encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)>=4:
        try: rows.append((int(p[0],16),p[1],p[2],p[3]))
        except ValueError: pass
print('HASHES',hashes)
print('TSV_ROWS',len(rows))
# anchors: all operand refs to slot family and indirect globals
SLOTS=[0x87c2a8,0x87c2ac,0x87c2cc,0x87c2dc,0x87c2ec]
GLBS=[0x7e11e4,0x7e11e8,0x7e11ec,0x7e11f4]
def refs(v):
    key=hex(v).lower()[2:]
    return [(a,b,m,o) for a,b,m,o in rows if key in o.lower().replace('0x','')]
for s in SLOTS:
    r=refs(s); print(f'SLOT {s:#x} n={len(r)}', ' '.join(f'{a:#x}:{m}:{o}' for a,b,m,o in r[:12]))
for g in GLBS:
    r=refs(g); print(f'GLOBAL {g:#x} n={len(r)}', ' '.join(f'{a:#x}:{m}:{o}' for a,b,m,o in r[:12]))
# PE loader and byte-anchored body helper
pe=pefile.PE(str(PE)); data=PE.read_bytes(); ib=pe.OPTIONAL_HEADER.ImageBase
def pe_file_off(va):
    r=va-ib
    for sec in pe.sections:
        if sec.VirtualAddress<=r<sec.VirtualAddress+max(sec.Misc_VirtualSize,sec.SizeOfRawData):
            off=sec.PointerToRawData+r-sec.VirtualAddress
            return off if off+16<=len(data) else None
    return None
# strict body 7cd989
byaddr={a:(a,b,m,o) for a,b,m,o in rows}
start=0x7cd989
addrs=sorted(byaddr)
seq=[]
idx=bisect.bisect_left(addrs,start)
while idx < len(addrs):
    r=byaddr[addrs[idx]]; seq.append(r)
    # stop at the first decoded ret at or after the entry; TSV has no 7cd98c row
    if r[2]=='ret': break
    idx+=1
print('BODY_7CD989_LEN',len(seq))
for r in seq: print('%08x\t%s\t%s\t%s'%r)
# exclusion and push set, one published predicate
def lasthex(o):
    m=re.findall(r'0x[0-9a-fA-F]+',o)
    return int(m[-1],16) if m else -1
excl={lasthex(o) for a,b,m,o in seq if m=='cmp' and '87c2' in o.lower() and a<0x7cd9bc}
post={lasthex(o) for a,b,m,o in seq if m=='push' and '87c2' in o.lower() and a>0x7cd9c0}
print('EXCLUSION_SET', [hex(x) for x in sorted(excl)])
print('POST_PUSH_SET', [hex(x) for x in sorted(post)])
print('SET_MATCH', excl==post=={0x87c2ac,0x87c2cc,0x87c2dc,0x87c2ec})
print('INDIR_CALLEE_SAME', sum(1 for a,b,m,o in seq if m=='call' and 'edi' in o)==5)
# writers in range with strict body attribution
writes=[]
for a,b,m,o in rows:
    if m in ('mov','or','and','add','sub','xor') and '87c2' in o.lower():
        dst=o.split(',')[0].lower()
        if '[' in dst and '87c2' in dst: writes.append((a,m,o))
print('RANGE_WRITERS',len(writes))
for w in writes[:20]: print('%08x\t%s\t%s'%w)
# PE byte anchors
def fo(va):
    r=va-ib
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            off=s.PointerToRawData+r-s.VirtualAddress
            return off if off+16<=len(data) else None
    return None
for va in (0x7cd98b,0x7cd99c,0x7cd9bc,0x7cd9d2,0x7cda38,0x7cda4b,0x7cda4d,0x7cda5c,0x7cda63):
    o=fo(va); print('PE %08x off %s bytes %s'%(va,hex(o) if o else 'NONE',data[o:o+16].hex() if o else 'BSS_OR_OOR'))
for va in SLOTS:
    o=fo(va); print('PE DATA %08x off %s bytes %s'%(va,hex(o) if o else 'NONE',data[o:o+8].hex() if o else 'BSS_OR_OOR'))
# controls
fake=refs(0x87c2ad)
fakeg=refs(0x7e11e5)
print('NEG_FAKE_SLOT',len(fake),'NEG_FAKE_GLOBAL',len(fakeg))
pos=sum(1 for a,b,m,o in seq if m=='cmp' and '87c368' in o.lower())
print('POS_LOOP_END_CMP',pos)
