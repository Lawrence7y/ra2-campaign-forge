import re
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
ix={a:i for i,(a,b,m,o) in enumerate(rows)}
print("== exit context 5 insns before each ret in 0x530460..0x531293 ==")
for a,b,m,o in rows:
    if '5304f0'<=a<='531293' and m=='ret':
        i=ix[a]
        ctx=rows[i-4:i+1]
        print(a,'CTX:', ' | '.join(f"{x[0]}:{x[2]} {x[3]}" for x in ctx))
print("\n== full refs for lifecycle globals ==")
for t in ['0x884de0','0x884de4','0x884de8','0x884df0','0x884df8','0x884dfc','0x884e70','0x884e74','0x884e78','0x884e08','0x887324','0x884e4c','0x884e48']:
    hits=[(a,m,o) for a,b,m,o in rows if re.search(r'(^|[\s,\[])'+re.escape(t)+r'($|[\s,\]])',o)]
    print(f"{t}: {len(hits)}")
    for h in hits: print("    ",h)
