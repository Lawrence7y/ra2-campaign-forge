import re
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
ix={a:i for i,(a,b,m,o) in enumerate(rows)}
print("== exit context for each ret in 0x530460..0x531293 ==")
for a,b,m,o in rows:
    if '5304f0'<=a<='531293' and m=='ret':
        i=ix[a]
        print(a,'CTX:', ' | '.join(f"{x[0]}:{x[2]} {x[3]}" for x in rows[i-5:i+1]))
