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
rs=[g for a,g in rel]; zs=[g for a,g in zer]
print("rel sites",len(rs),"distinct",len(set(rs)),"zero sites",len(zs),"distinct",len(set(zs)))
print("rel-only:",sorted(set(rs)-set(zs)))
print("zero-only:",sorted(set(zs)-set(rs)))
LD={'0x884e38','0x884e18','0x884e14','0x884e28','0x884e24','0x884e3c','0x884e40','0x884e44','0x884e60','0x884e64','0x884dd8','0x87e738','0x884e2c'}
print("\nloader globals released:",sorted(LD&set(rs)))
print("loader globals NOT released:",sorted(LD-set(rs)))
print("\n0x884e08 released at:",[a for a,g in rel if g=='0x884e08'],"zeroed at:",[a for a,g in zer if g=='0x884e08'])
print("\n== loader callers (call 0x530460 / 0x5312a0) ==")
for a,b,m,o in rows:
    if m=='call' and o in ('0x530460','0x5312a0','0x530000','0x5301a0'): print("  ",a,m,o)
print("\n== 0x5308ef..0x530960 (second MAPS branch) ==")
for a,b,m,o in rows:
    if '5308ef'<=a<='530960': print("  ",a,m,o)
