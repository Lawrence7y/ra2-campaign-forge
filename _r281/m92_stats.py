import re
NEW='_r281/insn2.tsv'; OLD='_r281_lead/insn.tsv'
def rows(p,lo=None,hi=None):
    with open(p) as f:
        for ln in f:
            a,b,m,o=ln.rstrip('\n').split('\t')
            if lo is None or (lo<=a<=hi): yield (a,b,m,o)
S=list(rows(NEW,'6be5d0','6bea20'))
zer={re.search(r'\[(0x[0-9a-f]+)\]',o).group(1):a for a,b,m,o in S if m=='mov' and re.match(r'dword ptr \[0x8[0-9a-f]+\], ebx$',o)}
rel={re.search(r'\[(0x[0-9a-f]+)\]',o).group(1):a for a,b,m,o in S if m=='mov' and re.match(r'ecx, dword ptr \[0x8[0-9a-f]+\]$',o)}
print("zeroed n=",len(zer),"released n=",len(rel))
print("zeroed-not-released:",sorted(set(zer)-set(rel)))
print("released-not-zeroed:",sorted(set(rel)-set(zer)))
# 4K boundary stats
for tag,p in (("old",OLD),("new",NEW)):
    bs=[a for a,b,m,o in rows(p) if m=='.byte']
    n4=sum(1 for a in bs if int(a,16)%0x1000>=0xff0)
    print(f"{tag}: .byte={len(bs)} near4Kend={n4}")
# old .byte clusters: are they contiguous with the chunk end?
bs=[(a) for a,b,m,o in rows(OLD) if m=='.byte']
print("old .byte sample:",bs[:12])
