import sys,re
sys.path.insert(0,'_r279')
NEW='_r281/insn2.tsv'
def rows(lo=None,hi=None,p=NEW):
    with open(p) as f:
        for ln in f:
            a,b,m,o=ln.rstrip('\n').split('\t')
            if lo is None or (lo<=a<=hi): yield (a,b,m,o)
S=list(rows('6be5d0','6bea10'))
zer=[(a,o) for a,b,m,o in S if m=='mov' and re.match(r'dword ptr \[0x8[0-9a-f]+\], ebx$',o)]
print("zero stores:",len(zer))
from collections import Counter
c=Counter(re.search(r'\[(0x[0-9a-f]+)\]',o).group(1) for a,o in zer)
for k,v in sorted(c.items()):
    if v>1: print("  DUP",k,v,[a for a,o in zer if k in o])
print("\nall zeroed globals:",sorted(c))
# release set
rel=[(a,o) for a,b,m,o in S if m=='mov' and re.match(r'ecx, dword ptr \[0x8[0-9a-f]+\]$',o)]
relset=[re.search(r'\[(0x[0-9a-f]+)\]',o).group(1) for a,o in rel]
from collections import Counter as C2
print("\nrelease count:",len(relset), "dups:",[k for k,v in C2(relset).items() if v>1])
print("released set - zeroed set:",sorted(set(relset)-set(c)))
# 0x887324 zero store?
print("\n0x887324 rows:",[ (a,m,o) for a,b,m,o in S if '887324' in o])
print("0x887320 rows:",[ (a,m,o) for a,b,m,o in S if '887320' in o])
