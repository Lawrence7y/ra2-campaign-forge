import sys, struct, bisect, re
sys.path.insert(0, '_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
def win(a,n,before=10):
    i=bisect.bisect_left(ks,a); return ks[max(0,i-before):i+n]
def ctx(a,before=8,after=10,label=''):
    print("  --- ctx %s" % label)
    for k in win(a,after,before):
        mark='>>' if k==a else '  '
        print("   %s %08x %s %s" % (mark,k,INS[k][0],INS[k][1]))
print("=== 0x50b6f0 body ===")
for a,sz,mn,op in dis(0x50b6f0, 0x40):
    print("%08x %-26s %s %s" % (a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
print("=== 0x68acf9..0x68ad40 (2nd +0x1ec/+0x1ed writer site) ===")
for a,sz,mn,op in dis(0x68acf9, 0x50):
    print("%08x %-26s %s %s" % (a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
print("=== WRITE SITES: byte writes to +0x1ec/+0x1ed/+0x1ee ===")
CALLT=sorted(set(int(m.group(1),16) for a in ks for m in [re.match(r'^0x([0-9a-f]+)$',INS[a][1])] if INS[a][0]=='call' and m))
def fent(a):
    i=bisect.bisect_right(CALLT,a)-1; return CALLT[i] if i>=0 else None
for off in (0x1ec,0x1ed,0x1ee):
    pat='+ 0x%x]'%off
    w=[a for a in ks if INS[a][0]=='mov' and pat in INS[a][1] and INS[a][1].startswith('byte ptr')]
    wd=[a for a in ks if INS[a][0]=='mov' and pat in INS[a][1] and INS[a][1].startswith('dword ptr')]
    print(" offset %#x : byte-writes=%d %s" % (off,len(w),' '.join('%x'%x for x in w)))
    print("             dword-writes=%d %s" % (len(wd),' '.join('%x'%x for x in wd)))
    for a in w+wd:
        print("   [%08x] fn=%s  %s %s" % (a, hex(fent(a)) if fent(a) else '?', INS[a][0], INS[a][1]))
