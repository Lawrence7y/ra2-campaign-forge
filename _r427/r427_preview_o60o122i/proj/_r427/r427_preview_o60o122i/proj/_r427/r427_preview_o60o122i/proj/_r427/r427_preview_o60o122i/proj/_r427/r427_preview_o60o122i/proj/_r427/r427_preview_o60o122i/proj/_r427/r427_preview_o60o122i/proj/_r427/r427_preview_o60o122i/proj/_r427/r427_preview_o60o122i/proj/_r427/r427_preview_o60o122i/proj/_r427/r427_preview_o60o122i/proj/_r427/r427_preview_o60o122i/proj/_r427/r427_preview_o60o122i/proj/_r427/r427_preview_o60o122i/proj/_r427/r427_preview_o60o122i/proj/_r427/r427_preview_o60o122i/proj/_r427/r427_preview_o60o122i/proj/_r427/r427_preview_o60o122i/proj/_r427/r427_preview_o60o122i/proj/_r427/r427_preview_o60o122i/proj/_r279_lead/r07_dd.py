import sys
sys.path.insert(0,'_r279')
insns=[]
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        insns.append((int(p[0],16),p[1],p[2],p[3]))
idx={a:i for i,(a,b,m,o) in enumerate(insns)}
print('=== 0x52dcc0 .. 0x52dd60 ===')
for a,b,m,o in insns:
    if 0x52dcc0<=a<0x52dd60: print('  %08x %-8s %s'%(a,m,o))
print()
print('=== 0x52e430 .. 0x52e460 ===')
for a,b,m,o in insns:
    if 0x52e430<=a<0x52e460: print('  %08x %-8s %s'%(a,m,o))
print()
print('=== 0x52db20 .. 0x52db60 (gating region) ===')
for a,b,m,o in insns:
    if 0x52db20<=a<0x52db60: print('  %08x %-8s %s'%(a,m,o))
