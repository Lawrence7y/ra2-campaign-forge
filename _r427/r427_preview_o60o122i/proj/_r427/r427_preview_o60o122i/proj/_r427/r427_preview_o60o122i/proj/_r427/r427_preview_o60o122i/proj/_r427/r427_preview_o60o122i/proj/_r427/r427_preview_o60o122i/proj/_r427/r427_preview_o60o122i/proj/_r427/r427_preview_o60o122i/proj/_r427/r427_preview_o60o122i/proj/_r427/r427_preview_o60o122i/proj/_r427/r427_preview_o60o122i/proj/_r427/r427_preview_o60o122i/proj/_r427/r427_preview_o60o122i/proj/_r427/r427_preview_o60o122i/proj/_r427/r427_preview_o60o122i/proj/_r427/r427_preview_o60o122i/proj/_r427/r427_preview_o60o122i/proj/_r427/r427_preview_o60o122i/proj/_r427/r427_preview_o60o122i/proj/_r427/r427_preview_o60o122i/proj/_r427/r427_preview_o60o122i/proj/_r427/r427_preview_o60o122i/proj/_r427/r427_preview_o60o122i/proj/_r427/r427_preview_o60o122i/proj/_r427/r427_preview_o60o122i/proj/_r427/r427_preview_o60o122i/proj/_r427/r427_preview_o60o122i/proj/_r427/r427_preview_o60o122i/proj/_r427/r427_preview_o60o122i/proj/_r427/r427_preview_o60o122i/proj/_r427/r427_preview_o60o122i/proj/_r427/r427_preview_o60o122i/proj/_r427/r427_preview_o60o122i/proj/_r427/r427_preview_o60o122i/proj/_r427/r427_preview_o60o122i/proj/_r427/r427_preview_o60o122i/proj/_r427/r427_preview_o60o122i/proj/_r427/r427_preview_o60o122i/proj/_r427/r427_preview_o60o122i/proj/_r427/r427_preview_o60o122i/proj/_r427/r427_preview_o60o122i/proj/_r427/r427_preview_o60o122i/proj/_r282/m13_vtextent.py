#!/usr/bin/env python3
# R282 main: NEW FACT candidate -- vtable extents are delimited by COL-pointer slots.
# Law V1: for every 4-aligned dword slot S in .rdata/.data holding a COL VA, the vtable starts at S+4
# and ends at the next such COL-pointer slot; every dword strictly inside [start,end) is a vtable slot.
# Test: (a) count vtables & slot-count histogram; (b) fraction of slots that are .text VAs;
# (c) fraction that are 0 or non-code (report values with counts); (d) controls.
import sys, struct, collections
sys.path.insert(0,'_r279')
from common import B, TIVFT, sec_of, dw, raw_span

def tdn(td):
    if td is None or dw(td)!=TIVFT: return None
    o=sec_of(td+8)[1]
    if o is None: return None
    r=B[o:o+96].split(b'\x00')[0]
    try: s=r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None

COLS=[]
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-0x14+1,4):
        if dw(va)!=0: continue
        nm=tdn(dw(va+0xc))
        if nm: COLS.append((va,dw(va+4),nm,dw(va+0x10)))
CS={c[0] for c in COLS}
# collect COL-pointer slots
slots=[]
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-4,4):
        v=dw(va)
        if v in CS: slots.append(va)
slots.sort()
print('COL_POINTER_SLOTS %d   COLs %d'%(len(slots),len(COLS)))
# vtable = slot+4 .. next slot (must be same segment & contiguous-ish)
nxt={slots[i]:slots[i+1] for i in range(len(slots)-1)}
VT=[]
for s in slots[:-1]:
    start=s+4; end=nxt[s]
    if end<=start: continue
    VT.append((start,end,dw(s)))
print('VTABLE_EXTENTS %d'%len(VT))
def iscode(v): return v is not None and 0x401000<=v<0x401000+0x3df38d
hist=collections.Counter(); nslots=0; good=0; bads=collections.Counter(); badsamples=[]
for start,end,col in VT:
    n=(end-start)//4; hist[n]+=1; nslots+=n
    for k in range(n):
        v=dw(start+4*k)
        if iscode(v): good+=1
        else:
            bads[v]+=1
            if len(badsamples)<12: badsamples.append((hex(start+4*k),hex(v) if v is not None else None, tdn(dw(col+0xc))))
print('TOTAL_SLOTS %d  IN_TEXT %d  NON_TEXT %d'%(nslots,good,nslots-good))
print('SLOTCOUNT_HISTO (n->vtables):', sorted(hist.items())[:30])
print('  max slots %d  min %d'%(max(hist),min(hist)))
print('NON_TEXT_VALUE_TOP10:', bads.most_common(10))
print('NON_TEXT_SAMPLES:', badsamples)
print('=== controls ===')
print(' POS: vtable 0x7e1f50 extent ->', [(hex(s),hex(e),((e-s)//4)) for s,e,c in VT if s==0x7e1f50])
print(' POS: vtable 0x7e1f24 extent ->', [(hex(s),hex(e),((e-s)//4)) for s,e,c in VT if s==0x7e1f24])
print(' NEG: extend by +4 must add a COL-pointer (not code): check each such slot')
extra=0
for s,e,c in VT:
    v=dw(e)
    if v in CS: extra+=1
print('   vtables whose slot at end holds a COL VA: %d / %d'%(extra,len(VT)))
