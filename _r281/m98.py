import re
NEW='_r281/insn2.tsv'
rows=[]
with open(NEW) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
ix={a:i for i,(a,b,m,o) in enumerate(rows)}
i=ix['530460']; j=ix['531293']; seg=rows[i:j]
w=[]
for k,(a,b,m,o) in enumerate(seg):
    mm=re.match(r'dword ptr \[(0x[0-9a-f]+)\], (eax|ebp)$',o)
    if m=='mov' and mm: w.append((k,a))
ex=[(k,a) for k,(a,b,m,o) in enumerate(seg) if m=='ret']
print("raw write counts per exit:",[sum(1 for k2,_ in w if k2<k) for k,a in ex])
print("exits:",[a for k,a in ex])
