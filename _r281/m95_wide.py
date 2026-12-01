import re
NEW='_r281/insn2.tsv'
rows=[]
with open(NEW) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
# find function containing shutdown: walk back from 6be5b9 to previous ret
ix={a:i for i,(a,b,m,o) in enumerate(rows)}
k=ix['6be5b9']
for n in range(k,0,-1):
    if rows[n][2]=='ret':
        print("function start ~",rows[n+1][0]); start=rows[n+1][0]; break
k2=ix['6bea10']
for n in range(k2,len(rows)):
    if rows[n][2] in ('ret','jmp'):
        print("function end ~",rows[n][0],rows[n][2],rows[n][3]); end=rows[n][0]; break
S=[(a,b,m,o) for a,b,m,o in rows if start<=a<=end]
print("window",start,end,"insns",len(S))
rel=[(a,re.search(r'\[(0x[0-9a-f]+)\]',o).group(1)) for a,b,m,o in S if m=='mov' and re.match(r'ecx, dword ptr \[0x8[0-9a-f]+\]$',o)]
zer=[(a,re.search(r'\[(0x[0-9a-f]+)\]',o).group(1)) for a,b,m,o in S if m=='mov' and re.match(r'dword ptr \[0x8[0-9a-f]+\], ebx$',o)]
print("releases",len(rel),"zero-stores",len(zer))
rs={g for a,g in rel}; zs={g for a,g in zer}
print("rel-only",sorted(rs-zs),"zero-only",sorted(zs-rs),"both",len(rs&zs))
print("\nfirst 5 releases:",rel[:5])
print("first 5 zero:",zer[:5])
print("last 3 releases:",rel[-3:])
print("last 3 zero:",zer[-3:])
