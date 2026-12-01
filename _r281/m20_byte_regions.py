import re
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
nb=[(i,a) for i,(a,b,m,o) in enumerate(rows) if m=='.byte']
print("total .byte lines:",len(nb))
# cluster within 8 instructions
cl=[];cur=[]
for i,a in nb:
    if cur and i-cur[-1][0]<=8: cur.append((i,a))
    else:
        if cur: cl.append(cur)
        cur=[(i,a)]
if cur: cl.append(cur)
print("clusters:",len(cl))
for c in cl:
    print(f"  {c[0][1]}..{c[-1][1]}  n={len(c)}  first3={[rows[i][2]+' '+rows[i][3] for i,_ in c[:3]]}")
