#!/usr/bin/env python3
# R282 main: annotate .rdata window around the 4 vptrs written by ctor 0x4105a0; find direct refs to 0x4105a0 in .text.
import sys, struct
sys.path.insert(0,'_r279')
from common import B, SECS, TIVFT, sec_of, dw

def tdn(td):
    if td is None or dw(td)!=TIVFT: return None
    o=sec_of(td+8)[1]
    if o is None: return None
    r=B[o:o+96].split(b'\x00')[0]
    try: s=r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None

def in_text(va): return va is not None and 0x401000 <= va < 0x401000+0x3df38d
def iscol(va):
    if va is None or not (0x7e1000 <= va < 0x7e1000+0x30074): return None
    if dw(va)!=0: return None
    nm=tdn(dw(va+0xc))
    return (nm, dw(va+4)) if nm else None

print('=== .rdata window 0x7e1ed0..0x7e1f70 ===')
for va in range(0x7e1ef0, 0x7e1f70, 4):
    v=dw(va)
    tag=''
    if in_text(v): tag='CODE'
    c=iscol(v)
    if c: tag='COL name=%s mdisp=%s'%(c[0],c[1])
    elif v is not None and 0x7e1000<=v<0x7e1000+0x30074 and not in_text(v): tag='rdata'
    print('  0x%x: 0x%08x  %s'%(va, v if v is not None else 0, tag))

print('=== padding check before 0x4105a0 (is it a function start?) ===')
o=sec_of(0x410570)[1]
print('  bytes 0x410570..0x4105a0:', B[o:o+0x30].hex(' '))

print('=== direct refs to 0x4105a0 / 0x410580 / 0x410590 / 0x4105e0 in .text ===')
tb=sec_of(0x401000)[1]; text=B[tb:tb+0x3df38d]
import collections
res=collections.defaultdict(list)
for tgt in (0x4105a0,0x410580,0x410590,0x4105e0,0x410260,0x410210):
    pat=struct.pack('<I',tgt)
    start=0
    while True:
        i=text.find(pat,start)
        if i<0: break
        va=0x401000+i
        ctx=text[max(0,i-8):i+8]
        res[tgt].append((va,ctx.hex(' ')))
        start=i+1
    print('  0x%x : %d raw occurrences'%(tgt,len(res[tgt])))
    for va,ctx in res[tgt][:8]:
        print('      @0x%x  ctx %s'%(va,ctx))
