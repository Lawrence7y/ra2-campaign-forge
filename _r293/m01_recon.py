import re,sys
P='_r281_lead/insn.tsv'
ins=[]
with open(P,encoding='utf-8',errors='replace') as f:
    for ln in f:
        p=ln.rstrip('\n').split('\t')
        if len(p)<4: continue
        try: a=int(p[0],16)
        except: continue
        ins.append((a,p[1],p[2],p[3]))
print('total insns',len(ins))
addr2i={a:i for i,(a,_,_,_) in enumerate(ins)}
lo,hi=ins[0][0],ins[-1][0]
print('range %x..%x'%(lo,hi))
def idx(a):
    return addr2i.get(a)
def func_bounds(a):
    i=idx(a)
    if i is None: return None
    s=i
    while s>0:
        prev=ins[s-1]
        if prev[2]=='ret' or prev[2].startswith('ret') or prev[2]=='int3': break
        s-=1
    e=i
    while e<len(ins)-1:
        if ins[e][2].startswith('ret') or ins[e][2]=='int3': break
        e+=1
    return ins[s][0],ins[e][0],e-s+1
for t in (0x5ef240,0x67e440,0x6812d0,0x5d6130,0x67d300,0x67e730,0x686b20):
    b=func_bounds(t)
    print('func@%x ->'%t, ('%x..%x len=%d'%b) if b else 'NA', 'align' , (idx(t) is not None and ins[idx(t)][0]==t))
print('=== writes to 0xa8b238 ===')
w=[]
for a,bs,mn,op in ins:
    if '0xa8b238' in op and (mn in ('mov','movzx','and','or','inc','dec','add','sub','xchg','xor','not') ) and op.split(',')[0].endswith('0xa8b238]'):
        w.append((a,op))
print('count',len(w))
for a,op in w: print('%x\t%s'%(a,op))
print('=== reads count by mnemonic ===')
from collections import Counter
c=Counter()
for a,bs,mn,op in ins:
    if '0xa8b238' in op:
        lhs=op.split(',')[0]
        if lhs.endswith('0xa8b238]'): c['W_'+mn]+=1
        else: c['R_'+mn]+=1
for k,v in sorted(c.items()): print(k,v)
