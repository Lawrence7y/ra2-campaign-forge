import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
chd=set()
for secname in ('.rdata','.data'):
    sec=[s for s in lib.SECS if s[0]==secname][0]
    blob=lib.DATA[sec[3]:sec[3]+sec[4]]; lo=sec[5]
    for i in range(0,len(blob)-16,4):
        b=blob[i:i+16]
        if int.from_bytes(b[0:4],'little')!=0: continue
        num=int.from_bytes(b[8:12],'little')
        if not (1<=num<=64): continue
        arr=int.from_bytes(b[12:16],'little')
        if not lib.in_image(arr,4): continue
        b0=lib.dword(arr)
        if not b0 or not lib.in_image(b0,4): continue
        td=lib.dword(b0)
        if not td: continue
        n=lib.cstr(td+8)
        if not n or not n.startswith(b'.?A'): continue
        chd.add((lo+i,td))
cht=set(t for _,t in chd)
miss=sorted(set(P)-cht)
print('CLASS=954 ; CHD-scan TDs=%d ; CLASS without a scanned CHD=%d' % (len(cht),len(miss)))
for t in miss:
    pp=P[t]['chd']
    print('   %-42s td=0x%08x CLASSchd=0x%08x  scanned: %s  [0]=%s num=%s arr=%s'
          % (nm(t)[:42],t,pp, pp in set(a for a,_ in chd), rd32(pp), rd32(pp+8), hex(rd32(pp+12) or 0)))
print()
print('SUMMARY COUNTS (single source of truth for this audit):')
print('  COLS=%d  P=%d  VTS keys=%d  vtables=%d' % (len(COLS),len(P),len(VTS),sum(len(v) for v in VTS.values())))
print('  BCA records=%d  distinct BCA pTD=%d (CLASS %d + nodef %d)' % (sum(P[X]['num'] for X in P),len(CLASS|set(t for X in P for r in P[X]['recs'] if r['ptd'] and r['ptd'] not in CLASS))+len(CLASS),len(CLASS),len(set(t for X in P for r in P[X]['recs'] if r['ptd'] and r['ptd'] not in CLASS))))
