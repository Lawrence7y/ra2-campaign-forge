# R283 m13: .data file-backed boundary -> 0x87f658/0x815e98/0x87de28 are BSS; confirm zero-init semantics
import sys,struct
sys.path.insert(0,'_r279')
from common import B,SECS,sec_of,dw
res=[]
def chk(n,c,got='',exp=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  got=%s exp=%s"%(got,exp) if exp!='' else ("  "+str(got) if got!='' else "")),flush=True)
print("== T1 section table raw-backed bounds ==")
for nm,base,vsz,raw,rsz in SECS:
    print("   %-8s VA %08x..%08x  vsize=%08x rawsize=%08x  rawback-end=%08x"%(nm,base,base+vsz,vsz,rsz,base+min(vsz,rsz)))
fb_end=0x812000+min(0x367be4,0x6c000)
for g in (0x815e98,0x87dd88,0x87de24,0x87de28,0x87de2c,0x87de30,0x87f650,0x87f658,0x87f668,0x87f66c):
    nm,o=sec_of(g)
    print("   %08x : sec=%s fileoff=%s dw=%s"%(g,nm,hex(o) if o else None,('0x%08x'%dw(g)) if dw(g) is not None else 'BSS(zero)'))
print("\n== T2 is 0x87f66x region beyond file-backed .data? ==")
chk("P1 0x87f658 is NOT file-backed (BSS)", sec_of(0x87f658)[1] is None, sec_of(0x87f658), ('.data',None))
chk("P2 0x87f668 is NOT file-backed (BSS)", sec_of(0x87f668)[1] is None, sec_of(0x87f668))
chk("P3 0x815e98 IS file-backed with value 0x87dd88", dw(0x815e98)==0x87dd88, hex(dw(0x815e98) or 0), '0x87dd88')
chk("P4 0x87de2c IS file-backed and zero", dw(0x87de2c)==0, hex(dw(0x87de2c) or 0), '0x0')
chk("P5 0x87dd88 lies in BSS (so object starts zeroed)", sec_of(0x87dd88)[1] is None, sec_of(0x87dd88))
chk("N1 rawback end is 0x818000", fb_end==0x818000, hex(fb_end), '0x818000')
chk("N2 0x815e94 (8 bytes before ptr) is file-backed zero", dw(0x815e94)==0, hex(dw(0x815e94) or 0), '0x0')
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
