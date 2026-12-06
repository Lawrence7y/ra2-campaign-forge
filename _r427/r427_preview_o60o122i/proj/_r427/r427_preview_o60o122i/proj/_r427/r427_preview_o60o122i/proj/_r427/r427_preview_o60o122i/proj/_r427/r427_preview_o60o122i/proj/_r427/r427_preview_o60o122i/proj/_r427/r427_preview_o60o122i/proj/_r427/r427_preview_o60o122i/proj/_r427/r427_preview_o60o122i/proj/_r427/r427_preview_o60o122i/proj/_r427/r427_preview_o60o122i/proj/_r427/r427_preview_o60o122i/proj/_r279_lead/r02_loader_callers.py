import sys
sys.path.insert(0,'_r279')
from n_util import rd,u32

insns=[]
with open('_r281_lead/insn.tsv') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        insns.append((int(p[0],16),p[1],p[2],p[3]))
idx={a:i for i,(a,b,m,o) in enumerate(insns)}

def func_start(a):
    """向上找第一个 ret 之后的地址（粗糙但一致）"""
    i=idx[a]
    while i>0:
        if insns[i-1][2]=='ret': return insns[i][0]
        i-=1
    return insns[0][0]

for site in (0x48cdd3,0x48cfaa):
    fs=func_start(site)
    print('=== call site %08x  enclosing func start %08x ==='%(site,fs))
    i=idx[fs]
    # print func until ret depth 0
    depth=0; n=0
    while i<len(insns) and n<400:
        a,b,m,o=insns[i]
        mark='>>' if a==site else '  '
        print('%s %08x %-10s %-8s %s'%(mark,a,b,m,o))
        i+=1; n+=1
        if m=='ret':
            depth+=1
            if depth>=1:
                # stop at first ret of this func
                break
    print()

print('=== refs to 0xa8d58c in 0x48c000-0x48e000 ===')
for a,b,m,o in insns:
    if 0x48c000<=a<0x48e000 and 'a8d58c' in o:
        print('  %08x %-8s %s'%(a,m,o))
