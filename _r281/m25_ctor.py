import re
P='_r281/insn2.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
call=[a for a,b,m,o in rows if m=='call' and o=='0x5b3c20']
print("total call 0x5b3c20:",len(call))
# for each, look at next 6 insns for a store to a global
ix={a:i for i,(a,b,m,o) in enumerate(rows)}
st={}
for a in call:
    i=ix[a]; tgt=None
    for a2,b2,m2,o2 in rows[i+1:i+8]:
        mm=re.match(r'dword ptr \[(0x[0-9a-f]{6,8})\], eax$',o2)
        if m2=='mov' and mm: tgt=mm.group(1); break
    st[a]=tgt
from collections import Counter
print(Counter(st.values()))
grp={}
for a,t in st.items(): grp.setdefault(t,[]).append(a)
for t in sorted(grp,key=str):
    print(f"{t}: n={len(grp[t])} {grp[t]}")
