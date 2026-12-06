import sys
sys.path.insert(0,'_r279')
insns=[]
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        insns.append((int(p[0],16),p[1],p[2],p[3]))
print('=== 0x52dc87 .. 0x52dce8 ===')
for a,b,m,o in insns:
    if 0x52dc87<=a<0x52dce8: print('  %08x %-8s %s'%(a,m,o))
print()
print('=== 0x52e119 .. 0x52e180 ===')
for a,b,m,o in insns:
    if 0x52e119<=a<0x52e180: print('  %08x %-8s %s'%(a,m,o))
