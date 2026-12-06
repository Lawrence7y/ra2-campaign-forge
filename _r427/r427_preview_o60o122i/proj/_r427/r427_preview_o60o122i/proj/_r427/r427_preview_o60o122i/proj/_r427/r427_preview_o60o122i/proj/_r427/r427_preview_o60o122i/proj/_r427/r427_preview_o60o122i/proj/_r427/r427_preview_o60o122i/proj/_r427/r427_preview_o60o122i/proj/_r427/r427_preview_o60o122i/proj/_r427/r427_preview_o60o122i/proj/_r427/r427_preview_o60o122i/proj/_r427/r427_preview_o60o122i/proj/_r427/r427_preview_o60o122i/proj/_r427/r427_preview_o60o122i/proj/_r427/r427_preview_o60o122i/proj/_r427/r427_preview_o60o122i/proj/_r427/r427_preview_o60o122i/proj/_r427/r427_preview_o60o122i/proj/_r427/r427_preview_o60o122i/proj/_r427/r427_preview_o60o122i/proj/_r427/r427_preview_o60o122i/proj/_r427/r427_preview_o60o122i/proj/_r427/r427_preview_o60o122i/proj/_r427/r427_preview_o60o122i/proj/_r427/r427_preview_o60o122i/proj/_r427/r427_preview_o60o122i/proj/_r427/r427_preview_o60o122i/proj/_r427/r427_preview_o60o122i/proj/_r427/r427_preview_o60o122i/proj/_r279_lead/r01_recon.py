import sys, struct
sys.path.insert(0,'_r279')
from n_util import rd, u32, txt

T0,T1=0x401000,0x7e038d
insns=[]
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        insns.append((int(p[0],16), p[1], p[2], p[3]))
print('insns', len(insns))
by={a:(b,m,o) for a,b,m,o in insns}

def callers_of(target):
    out=[]
    for a,b,m,o in insns:
        if m=='call' and o.startswith('0x'):
            try: t=int(o,16)
            except: continue
            if t==target: out.append(a)
    return out

print('=== A. callers of loader 0x52d9a0 ===')
for a in callers_of(0x52d9a0): print('  %08x'%a, by[a])

print()
print('=== B. 15 writer sites of 0xa8eb60: context ===')
sites=[0x4c794e,0x4e1eba,0x55d774,0x5b6ad7,0x5baeca,0x5c4997,0x5c4ba7,0x5e4de1,0x5e74aa,0x69bae7,0x69bb5f,0x6ad734,0x79520a,0x797301,0x797568]
idx={a:i for i,(a,b,m,o) in enumerate(insns)}
for s in sites:
    if s in idx:
        i=idx[s]
        for j in range(max(0,i-3), min(len(insns),i+3)):
            a,b,m,o=insns[j]
            print('  %s %08x %-8s %-28s %s'%('>>' if a==s else '  ',a,b,m,o))
        print('  ---')
    else:
        print('  %08x NOT IN CACHE'%s)
