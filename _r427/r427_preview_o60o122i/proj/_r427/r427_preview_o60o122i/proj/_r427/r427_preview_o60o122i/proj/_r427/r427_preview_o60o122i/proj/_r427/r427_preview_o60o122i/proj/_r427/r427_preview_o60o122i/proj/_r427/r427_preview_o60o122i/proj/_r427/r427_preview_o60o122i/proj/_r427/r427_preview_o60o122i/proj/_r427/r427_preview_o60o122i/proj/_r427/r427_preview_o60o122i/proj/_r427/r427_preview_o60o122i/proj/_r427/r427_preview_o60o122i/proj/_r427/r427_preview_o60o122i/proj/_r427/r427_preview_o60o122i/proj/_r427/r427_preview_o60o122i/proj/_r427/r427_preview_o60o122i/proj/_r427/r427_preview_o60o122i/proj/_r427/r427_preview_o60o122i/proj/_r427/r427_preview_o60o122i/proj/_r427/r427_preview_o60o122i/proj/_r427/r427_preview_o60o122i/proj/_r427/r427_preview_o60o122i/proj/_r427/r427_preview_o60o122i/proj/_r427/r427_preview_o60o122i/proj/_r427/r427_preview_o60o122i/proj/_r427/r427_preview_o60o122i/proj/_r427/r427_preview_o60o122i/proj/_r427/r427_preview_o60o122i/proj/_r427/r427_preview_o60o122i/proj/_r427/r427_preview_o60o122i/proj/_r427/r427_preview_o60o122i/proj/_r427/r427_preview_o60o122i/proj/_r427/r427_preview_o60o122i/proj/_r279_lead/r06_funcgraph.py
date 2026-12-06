import sys
sys.path.insert(0,'_r279')
insns=[]
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        insns.append((int(p[0],16),p[1],p[2],p[3]))
idx={a:i for i,(a,b,m,o) in enumerate(insns)}
LO,HI=0x52d999,0x52e700
print('=== control transfers inside [%08x,%08x) ==='%(LO,HI))
for a,b,m,o in insns:
    if LO<=a<HI and m.startswith('j') and o.startswith('0x'):
        t=int(o,16)
        tag='IN ' if LO<=t<HI else 'OUT'
        print('  %08x %-6s -> %08x %s'%(a,m,t,tag))
print()
print('=== callers to function entry 0x52d9a0 / 0x52d999 ===')
for a,b,m,o in insns:
    if m in ('call','jmp') and o in ('0x52d9a0','0x52d999'):
        print('  %08x %s %s'%(a,m,o))
