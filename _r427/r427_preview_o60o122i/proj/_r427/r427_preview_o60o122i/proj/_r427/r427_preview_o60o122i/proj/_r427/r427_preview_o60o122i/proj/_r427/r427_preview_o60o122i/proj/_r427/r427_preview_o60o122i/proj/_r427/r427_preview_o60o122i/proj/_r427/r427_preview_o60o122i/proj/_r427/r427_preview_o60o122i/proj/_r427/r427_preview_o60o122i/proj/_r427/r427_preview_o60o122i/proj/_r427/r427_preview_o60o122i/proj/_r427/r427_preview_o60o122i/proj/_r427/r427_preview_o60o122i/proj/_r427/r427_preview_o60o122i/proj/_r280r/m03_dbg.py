import re
TSV='_r281_lead/insn.tsv'
rows=[]
for ln in open(TSV):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: a=int(p[0],16)
    except: continue
    rows.append((a,p[1],p[2],p[3].strip()))
rows.sort(); idx={r[0]:i for i,r in enumerate(rows)}
print("total insns",len(rows),"idx[0x6bc08c]",idx.get(0x6bc08c))
i=idx[0x6bc08c]
for j in range(i-14,i+4): print("   %#x %-12s %-7s %s"%(rows[j][0],rows[j][1],rows[j][2],rows[j][3]))
