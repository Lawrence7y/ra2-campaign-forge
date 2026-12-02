import sys, struct, bisect, re
sys.path.insert(0, '_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
CALLT=sorted(set(int(m.group(1),16) for a in ks for m in [re.match(r'^0x([0-9a-f]+)$',INS[a][1])] if INS[a][0]=='call' and m))
def fent(a):
    i=bisect.bisect_right(CALLT,a)-1; return CALLT[i] if i>=0 else None
print("=== +0x1ed ALL mentions ===")
for a in ks:
    if '+ 0x1ed]' in INS[a][1]:
        print("  %08x fn=%-8s %s %s" % (a, ('%x'%fent(a)) if fent(a) else '?', INS[a][0], INS[a][1]))
print()
print("=== 0x687f10 callers (direct call rel32 operand == 0x687f10) ===")
print("  ", [hex(a) for a in ks if INS[a][0]=='call' and INS[a][1]=='0x687f10'])
print("=== 0x687f10 E8-byte search in whole file ===")
import re as _re
DATA=open('ra2bench/gamemd.exe','rb').read()
hits=[m.start() for m in _re.finditer(b'\xe8', DATA)]
print("   (skipped raw E8 scan; use disasm-based)")
print()
print("=== 0x689e90 function: first 0x60 bytes ===")
for a,sz,mn,op in dis(0x689e90, 0x60):
    print("%08x %-26s %s %s" % (a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
print("=== 0x687f10 insn.tsv window 0x4f56d8..0x4f5700 (correct boundaries) ===")
i=bisect.bisect_left(ks,0x4f56d0)
for k in ks[i:i+14]:
    print("  %08x %-26s %s %s"%(k," ".join("%02x"%b for b in rd(k,8)),INS[k][0],INS[k][1]))
