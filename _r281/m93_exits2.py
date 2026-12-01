import re
NEW='_r281/insn2.tsv'
rows=[]
with open(NEW) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
ix={a:i for i,(a,b,m,o) in enumerate(rows)}
i=ix['530460']; j=ix['531293']
seg=rows[i:j]
writes=[]
for k,(a,b,m,o) in enumerate(seg):
    mm=re.match(r'dword ptr \[(0x[0-9a-f]+)\], (eax|ebp)$',o)
    if m=='mov' and mm: writes.append((a,mm.group(1),k))
exits=[(k,a) for k,(a,b,m,o) in enumerate(seg) if m=='ret']
for k,a in exits:
    pre=[w for w in writes if w[2]<k]
    names=[w[1] for w in pre]
    print(f"EXIT {a}: writes={len(pre)} globals={names[-6:] if len(names)>6 else names}")
print("\ntotal writes:",len(writes))
print("\n== loader entry: what's at 0x530460 first 8 ==")
for a,b,m,o in seg[:8]: print("  ",a,b,m,o)
print("\n== last exit path: 0x531269..0x531292 ==")
for a,b,m,o in seg[-12:]: print("  ",a,b,m,o)
