import sys
sys.path.insert(0,'_r279')
insns=[]
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        insns.append((int(p[0],16),p[1],p[2],p[3]))
idx={a:i for i,(a,b,m,o) in enumerate(insns)}
for s,name in ((0x473c50,'slot5 open'),(0x473d10,'slot7 read')):
    print('=== %s %08x ==='%(name,s))
    i=idx[s]; n=0
    while i<len(insns) and n<45:
        a,b,m,o=insns[i]
        print('  %08x %-30s %-8s %-28s'%(a,b,m,o)); i+=1; n+=1
        if m=='ret': break
    print()
