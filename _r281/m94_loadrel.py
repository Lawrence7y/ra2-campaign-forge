import re
NEW='_r281/insn2.tsv'
rows=[]
with open(NEW) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
ix={a:i for i,(a,b,m,o) in enumerate(rows)}
i=ix['530460']; j=ix['531293']
seg=rows[i:j]
# release pattern inside loader: mov ecx,[g]; cmp ecx,ebp; je; mov eax,[ecx]; push 1; call [eax]; mov [g],ebp
pat=[]
for k in range(len(seg)-6):
    a,b,m,o=seg[k]
    if m=='mov' and re.match(r'ecx, dword ptr \[0x8',o):
        w=[seg[k+n][2:4] for n in range(1,7)]
        if w[0][0]=='cmp' and w[1][0]=='je' and w[2][0]=='mov' and w[3][0]=='push' and w[4][0]=='call':
            pat.append((a,o,w))
print("release-then-install sites inside loader:",len(pat))
for a,o,w in pat: print("  ",a,o,"|",w)
print("\n== 0x884e08 refs (full, new corpus) ==")
for a,b,m,o in rows:
    if re.search(r'(^|[\s,\[])0x884e08($|[\s,\]])',o): print("  ",a,m,o)
print("\n== 0x534a80..0x534b60 ==")
for a,b,m,o in rows:
    if '534a80'<=a<='534b60': print("  ",a,m,o)
