import re
NEW='_r281/insn2.tsv'
rows=[]
with open(NEW) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
ix={a:i for i,(a,b,m,o) in enumerate(rows)}
i=ix['530460']; j=ix['531293']; seg=rows[i:j]
# ANY store to an absolute global (mov dword ptr [0x8...], <reg or imm>)
st=[]
for k,(a,b,m,o) in enumerate(seg):
    mm=re.match(r'dword ptr \[(0x8[0-9a-f]+)\], ',o)
    if m=='mov' and mm: st.append((k,a,mm.group(1)))
ex=[(k,a) for k,(a,b,m,o) in enumerate(seg) if m=='ret']
print("ALL-store distinct counts per exit:",[len({g for k2,_,g in st if k2<k}) for k,a in ex])
for k,a in ex:
    s=sorted({g for k2,_,g in st if k2<k}); print(f"  exit {a}: n={len(s)} {s}")
print("\nall stored globals in loader:",sorted({g for _,_,g in st}))
print("\nstores to 0x884db8 / 0x884df0 inside loader:",[(a,g) for _,a,g in st if g in ('0x884db8','0x884df0')])
