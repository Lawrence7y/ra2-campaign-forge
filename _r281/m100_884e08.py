import re
NEW='_r281/insn2.tsv'
rows=[]
with open(NEW) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
ix={a:i for i,(a,b,m,o) in enumerate(rows)}
S=[(a,b,m,o) for a,b,m,o in rows if '6be176'<=a<='6bec44']
rel=[(a,re.search(r'\[(0x[0-9a-f]+)\]',o).group(1)) for a,b,m,o in S if m=='mov' and re.match(r'ecx, dword ptr \[0x8[0-9a-f]+\]$',o)]
zer=[(a,re.search(r'\[(0x[0-9a-f]+)\]',o).group(1)) for a,b,m,o in S if m=='mov' and re.match(r'dword ptr \[0x8[0-9a-f]+\], ebx$',o)]
# 0x884e08 special: zero-store occurs at 6be5d5 which is AFTER release at 6be5b9 -> matched
print("0x884e08 release:",[a for a,g in rel if g=='0x884e08'],"zero:",[a for a,g in zer if g=='0x884e08'])
print("\nzero-only list with sites:")
zs={g for a,g in zer}-{g for a,g in rel}
for g in sorted(zs): print("  ",g,[a for a,x in zer if x==g])
print("\n== 0x534ac0..0x534b60 (日 0x884e08/0e0c/0e10 rebuild) ==")
for a,b,m,o in rows:
    if '534ab0'<=a<='534b60': print("  ",a,m,o)
