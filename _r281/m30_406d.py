import re
P='_r281/insn2.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
ix={a:i for i,(a,b,m,o) in enumerate(rows)}
i=ix['406da0']
print("== 60 before 0x406da0 ==")
for a,b,m,o in rows[i-60:i]: print(a,b,m,o)
print("\n== forward from 0x406da0 to next ret ==")
for a,b,m,o in rows[i:i+40]:
    print(a,b,m,o)
    if m=='ret': break
print("\n== callers of function containing 0x406da0 ==")
