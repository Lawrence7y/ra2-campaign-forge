# -*- coding: utf-8 -*-
"""R278 S3: AbstractTypeClass registry container (0xa8e960 family) + base ctor/dtor semantics.
Measures the container vtable RTTI, the add/remove protocol and all absolute references."""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,u8,rd,dis
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
ROWS=[(int(p[0],16),p[2],p[3]) for p in (ln.rstrip('\n').split('\t') for ln in open(TSV))]
BY={a:(m,o) for a,m,o in ROWS}
out=[];P=F=0
def chk(t,c,d=''):
    global P,F
    out.append(('PASS ' if c else 'FAIL ')+t+' '+d)
    if c: P+=1
    else: F+=1
def in_raw(va):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return False
    off=raw+(va-va0); return raw<=off<raw+rawsz
def cstr(va,n=96):
    if not in_raw(va): return None
    nm,va0,vs,raw,rawsz=sec_of(va); off=raw+(va-va0)
    e=_data.find(b'\0',off)
    if e<0 or e-off>n: return None
    return _data[off:e]
def rtti(vt):
    c=u32(vt-4)
    if c is None: return None
    ptd=u32(c+0xc)
    return cstr(ptd+8,80) if ptd else None
def body(lo,hi,cap=400):
    b=[(a,m,o) for a,m,o in ROWS if lo<=a<hi]
    return b[:cap]
out.append('== U1: registry container 0xa8e960.. object bytes and vtable RTTI ==')
for va in (0xa8e960,0xa8e964,0xa8e968,0xa8e96c,0xa8e970,0xa8e974,0xa8e978,0xa8e97c):
    out.append('  %x raw=%s u32=%s'%(va,in_raw(va),u32(va)))
out.append('  NOTE: None = beyond .data raw (=BSS, loader zero-fill)')
out.append('== U2: who writes [0xa8e968] vtable and with which immediate ==')
h=[]
for a,m,o in ROWS:
    if '0xa8e96' in o or '0xa8e97' in o: h.append((a,m,o))
for a,m,o in h: out.append('   %06x %-6s %s'%(a,m,o))
chk('U2-count-refs', len(h)>0, 'n=%d'%len(h))
out.append('== U3: base ctor 0x410170 / dtor 0x4101c0 / 0x4101f0 ==')
for lo,hi,name in ((0x410170,0x4101c0,'0x410170 base ctor'),(0x4101c0,0x4101f0,'0x4101c0'),(0x4101f0,0x410260,'0x4101f0')):
    out.append('  --- %s'%name)
    for a,m,o in body(lo,hi,60):
        out.append('    %06x %-6s %s'%(a,m,o))
        if m=='ret': break
out.append('== U4: vtable immediates written by 0x410170 / 0x4101c0 / 0x4101f0 ==')
for lo,hi in ((0x410170,0x4101c0),(0x4101c0,0x4101f0),(0x4101f0,0x410260)):
    for a,m,o in body(lo,hi):
        if m.startswith('mov') and '0x7' in o and re.search(r'\[e[c-s]x\]|\], 0x7',o):
            out.append('   %06x %-6s %s'%(a,m,o))
out.append('== U5: RTTI of every vtable immediate seen in 0x410800-family ==')
seen=set()
for a,m,o in ROWS:
    if 0x410170<=a<0x410c30 and m.startswith('mov'):
        for mm in re.finditer(r'0x(7e[0-9a-f]{4})',o):
            seen.add(int(mm.group(1),16))
for vt in sorted(seen):
    out.append('   %x -> %r'%(vt,rtti(vt)))
chk('U5-has-Campaign', any(v==0x7e4a28 or (rtti(v) or b'')==b'.?AVCampaignClass@@' for v in seen), 'seen=%d'%len(seen))
out.append('')
out.append('SELFTEST PASS=%d FAIL=%d'%(P,F))
open('/home/t628/projects/ra2-campaign-forge/_r278/m03_registry.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
