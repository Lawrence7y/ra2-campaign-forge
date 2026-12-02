import sys, bisect, re
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
CALLT=sorted(set(int(m.group(1),16) for a in ks for m in [re.match(r'^0x([0-9a-f]+)$',INS[a][1])] if INS[a][0]=='call' and m))
def fent(a):
    i=bisect.bisect_right(CALLT,a)-1; return CALLT[i] if i>=0 else None
print("=== +0x1ec readers: split by function; exclude the 4f5x/50xx helper family ===")
rows={}
for a in ks:
    mn,op=INS[a]
    if mn not in ('mov','cmp','test','movzx','or'): continue
    if '+ 0x1ec]' not in op: continue
    if '[esp' in op: continue
    if mn=='mov' and op.split(',')[0].rstrip().endswith('+ 0x1ec]'): continue
    rows.setdefault(fent(a),[]).append((a,op))
print("  distinct functions reading +0x1ec :",len(rows))
for fn in sorted(rows):
    print("   fn %-8s %d reads"%(('%x'%fn) if fn else '?',len(rows[fn])))
