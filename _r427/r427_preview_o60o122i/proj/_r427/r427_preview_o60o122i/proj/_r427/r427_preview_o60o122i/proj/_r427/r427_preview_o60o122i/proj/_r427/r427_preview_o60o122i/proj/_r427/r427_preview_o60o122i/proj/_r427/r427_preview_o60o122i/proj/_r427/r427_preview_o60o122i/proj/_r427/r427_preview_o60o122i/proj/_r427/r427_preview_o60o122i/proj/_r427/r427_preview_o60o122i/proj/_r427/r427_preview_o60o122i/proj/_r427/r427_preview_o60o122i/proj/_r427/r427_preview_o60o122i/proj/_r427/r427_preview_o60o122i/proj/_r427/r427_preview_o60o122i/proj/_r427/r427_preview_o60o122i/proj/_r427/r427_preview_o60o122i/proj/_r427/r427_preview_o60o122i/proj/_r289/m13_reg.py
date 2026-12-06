import sys,struct,re
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
rows=[l.rstrip('\n').split('\t') for l in open('_r281_lead/insn.tsv')]
def r32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
def refs(g):
    s='0x%x'%g
    return [r for r in rows if s in r[3].split(' ') or s in r[3].replace(',',' ').split()]
def cstr(va,n=64):
    b=rd(va,n)
    return b.split(b'\x00')[0].decode('latin1') if b else ''
print("=== 1 string anchors (self-bug fix: use 0x%x not 0x%08x) ===")
for g in (0x83a9a4,0x83a994,0x83a980,0x889f64,0x846574):
    print("%08x sec=%s str=%r raw=%s"%(g,sec_of(g),cstr(g,80),rd(g,16).hex()))
print("=== 2 re-scan globals with corrected matcher ===")
for g in (0xb1d37c,0xb1d388,0xb1d384,0x7f0c7c):
    h=refs(g)
    print("global %08x refs=%d sec=%s raw=%r"%(g,len(h),sec_of(g),rd(g,4).hex()))
    for r in h[:6]: print("   %s %s %s"%(r[0],r[2],r[3]))
print("=== 3 writers of 0xb1d37c / 0xb1d388 (store forms) ===")
for g in (0xb1d37c,0xb1d388,0xb1d384):
    s='0x%x'%g
    ws=[r for r in rows if r[2] in ('mov','or','and','add','sub','inc','dec','lea','xchg') and r[3].replace(',',' ').split()[0].startswith(('dword','word','byte')) and s in r[3]]
    print("writes to %08x: %d"%(g,len(ws)))
    for r in ws: print("   ",r[0],r[2],r[3])
print("=== 4 0x528a10 body (first 45) ===")
n=0
for a,sz,mn,op in dis(0x528a10,0x200):
    print("%08x %-22s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op)); n+=1
    if mn=='ret' or n>44: break
print("=== 5 0x7c8d20 body (first 25) ===")
n=0
for a,sz,mn,op in dis(0x7c8d20,0x120):
    print("%08x %-22s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op)); n+=1
    if mn=='ret' or n>24: break
