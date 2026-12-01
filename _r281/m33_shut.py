P='_r281/insn2.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
ix={a:i for i,(a,b,m,o) in enumerate(rows)}
for st,pre,post in (('6be0c6',14,10),('6bec33',12,10)):
    i=ix[st]; print("== around",st,"==")
    for a,b,m,o in rows[i-pre:i+post]: print("  ",a,b,m,o)
    print()
print("== function start candidates containing 0x6be0c6 / 0x6bec33 ==")
for target in ('6be0c6','6bec33'):
    i=ix[target]
    for k in range(i,0,-1):
        if rows[k][2]=='ret' and rows[k+1][2] in ('nop','sub','push'):
            print(target,"-> start ~",rows[k+1][0],rows[k+1][2],rows[k+1][3]); break
