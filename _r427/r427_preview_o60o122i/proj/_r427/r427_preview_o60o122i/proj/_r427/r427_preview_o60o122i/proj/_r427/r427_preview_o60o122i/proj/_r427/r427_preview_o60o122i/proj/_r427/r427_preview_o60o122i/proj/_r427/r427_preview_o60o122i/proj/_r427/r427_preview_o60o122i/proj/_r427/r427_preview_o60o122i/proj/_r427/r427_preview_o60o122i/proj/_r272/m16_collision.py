#!/usr/bin/env python3
# R272 m16: why do 7 of the 258 IAT cells happen to hold values that equal a ctor-table
# entry address?  Chance-alignment test:
#   Under the correct reading (value = IMAGE_IMPORT_BY_NAME RVA), the values are
#   uniformly scattered RVAs inside the .rdata import-name blob, so the number of cells
#   whose VALUE also happens to equal a ctor entry should follow the ctor-entry density
#   inside that blob's address window.
#   expected = 258 * (ctor entries inside window) / (aligned dwords inside window)
# Compare with the observed count. Also give the base rate for the whole .text.
import struct, collections
S='ra2bench/gamemd.exe'; IB=0x400000
D=open(S,'rb').read()
import pefile
pe=pefile.PE(S,fast_load=True)
secs=[(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress+IB, s.Misc_VirtualSize,
       s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
def rd(va,n):
    for nm,v,vs,rs,pr in secs:
        if v<=va<v+rs: o=pr+(va-v); return D[o:o+n]
    return b''
def u32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
entries=list(struct.unpack('<3944I', rd(0x812004,3944*4)))
eset=set(entries)
vals=[u32(0x7e10d0+4*i) for i in range(162)]+[u32(0x7e1394+4*i) for i in range(96)]
obs=[v for v in vals if v in eset]
lo,hi=min(vals),max(vals)
inside=[e for e in entries if lo<=e<=hi]
ndw=(hi-lo)//4+1
exp_=len(vals)*len(inside)/ndw
print('# observed cells whose VALUE equals a ctor entry: %d -> %s'%(len(obs),[hex(x) for x in obs]))
print('# value window [%08x,%08x] = %d aligned dwords'%(lo,hi,ndw))
print('# ctor entries inside that window: %d  (density %.3f per dword)'%(len(inside),len(inside)/ndw))
print('# expected count under random placement = %.2f ; observed = %d'%(exp_,len(obs)))
# whole-.text base rate for comparison
print('# whole-.text base rate: %d entries / %d dwords = %.4f ; expected if cells were spread over .text = %.2f'
      %(len(entries), (0x401000+0x3e0000-0x403ce0)//4, len(entries)/((0x401000+0x3e0000-0x403ce0)/4),
        len(vals)*len(entries)/((0x401000+0x3e0000-0x403ce0)/4)))
# the 7 collisions: show both readings side by side
print('# the 7 collisions, two readings:')
for i,v in enumerate(vals):
    if v in eset:
        cell=(0x7e10d0+4*i) if i<162 else (0x7e1394+4*(i-162))
        hn=v+IB
        hint=struct.unpack('<H',rd(hn,2))[0]
        nm=rd(hn+2,48).split(b'\x00')[0]
        print('   cell=%08x value=%08x | as code: ctor idx %4d | as RVA+IB: %08x hint=%d name=%s'
              %(cell,v,entries.index(v),hn,hint,nm.decode('latin1')))
print('# decisive asymmetry: value+IB must resolve to a hint/name for every cell')
ok=0; bad=[]
for i,v in enumerate(vals):
    hn=v+IB
    hint=struct.unpack('<H',rd(hn,2))[0]
    nm=rd(hn+2,48).split(b'\x00')[0]
    if len(nm)>=3 and all(32<=c<127 for c in nm): ok+=1
    else: bad.append((hex(v),nm))
print('   cells with printable hint/name after +IB: %d/%d ; failures=%d'%(ok,len(vals),len(bad)))
print('   under the code-address reading there is NO reason for that rate; under the RVA reading it is forced.')
