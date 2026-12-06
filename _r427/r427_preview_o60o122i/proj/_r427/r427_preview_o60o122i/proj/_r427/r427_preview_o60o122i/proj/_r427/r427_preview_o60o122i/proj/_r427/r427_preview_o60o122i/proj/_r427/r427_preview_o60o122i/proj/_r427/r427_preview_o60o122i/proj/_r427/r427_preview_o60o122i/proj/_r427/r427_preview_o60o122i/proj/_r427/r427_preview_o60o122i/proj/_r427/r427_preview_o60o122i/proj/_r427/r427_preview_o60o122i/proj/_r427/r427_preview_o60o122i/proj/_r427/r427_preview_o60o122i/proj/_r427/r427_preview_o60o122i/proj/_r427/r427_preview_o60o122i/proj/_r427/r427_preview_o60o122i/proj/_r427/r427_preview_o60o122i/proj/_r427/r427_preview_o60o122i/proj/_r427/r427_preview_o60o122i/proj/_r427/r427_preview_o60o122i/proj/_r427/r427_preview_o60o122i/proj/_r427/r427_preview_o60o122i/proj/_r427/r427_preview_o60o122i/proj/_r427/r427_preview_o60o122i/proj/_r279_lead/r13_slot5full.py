import sys
sys.path.insert(0,'_r279')
insns=[]
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        insns.append((int(p[0],16),p[1],p[2],p[3]))
print('=== full body 0x473c50 (slot5) ===')
started=False
for a,b,m,o in insns:
    if a==0x473c50: started=True
    if started:
        print('  %08x %-30s %-8s %s'%(a,b,m,o))
        if 0x473d10<=a: break
