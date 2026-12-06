ROOT='/home/t628/projects/ra2-campaign-forge'
rows=[]
for ln in open(ROOT+'/_r281_lead/insn.tsv'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: a=int(p[0],16)
    except: continue
    rows.append((a,p[1],p[2],p[3].strip()))
rows.sort(); IDX={r[0]:i for i,r in enumerate(rows)}
def dump(a0,a1,label):
    print("== %s =="%label)
    for a,b,m,o in rows:
        if a0<=a<=a1: print("   %#x %-12s %-7s %s"%(a,b,m,o))
dump(0x48cd90,0x48cde0,"caller 1: 0x48cdd3 region")
dump(0x48cf60,0x48cfb5,"caller 2: 0x48cfaa region")
dump(0x52e5d8,0x52e600,"gate A skip target 0x52e5e3")
dump(0x52d9a0,0x52d9e0,"0x52d9a0 prologue")
dump(0x52db60,0x52dc40,"read-block body 0x52db60..0x52dc40")
