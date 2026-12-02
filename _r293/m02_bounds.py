P='_r281_lead/insn.tsv'
ins=[]
with open(P,encoding='utf-8',errors='replace') as f:
    for ln in f:
        p=ln.rstrip('\n').split('\t')
        if len(p)<4: continue
        try: a=int(p[0],16)
        except: continue
        ins.append((a,p[1],p[2],p[3]))
addr2i={a:i for i,(a,_,_,_) in enumerate(ins)}
# targets of direct call/jmp
import re
tgt=set()
for a,bs,mn,op in ins:
    if mn in ('call','jmp') and re.match(r'^(call|jmp)\s+0x[0-9a-f]+$',op):
        tgt.add(int(op.split('0x')[1],16))
def fstart(a):
    i=addr2i.get(a)
    if i is None: return None
    s=i
    while s>0:
        pv=ins[s-1]
        if pv[2].startswith('ret') or pv[2]=='int3':
            # ensure padding/next-func: check if this addr is a call target or prologue-like
            return ins[s][0]
        s-=1
    return ins[0][0]
def bounds(a):
    i=addr2i.get(a)
    if i is None: return None
    s=i
    while s>0:
        pv=ins[s-1]
        if pv[2].startswith('ret') or pv[2]=='int3': break
        s-=1
    e=i
    while e<len(ins)-1 and not (ins[e][2].startswith('ret') or ins[e][2]=='int3'): e+=1
    return ins[s][0],ins[e][0],e-s+1
for t in (0x5ef240,0x5ef720,0x5efdab,0x5efdc3,0x67e440,0x67e4e8,0x6812d0,0x5d6130,0x67d300,0x67e730,0x686b20,0x77b532):
    b=bounds(t)
    istgt = t in tgt
    print('%-8x bounds %x..%x len=%-5d is_call_target=%s'%(t,b[0],b[1],b[2],istgt))
print()
def dump(s,e,label):
    print('---',label,'---')
    for a,bs,mn,op in ins:
        if s<=a<=e: print('%x\t%s\t%s'%(a,mn,op))
dump(0x5ef200,0x5ef280,'0x5ef240 window')
dump(0x5efd80,0x5efe10,'0x5efdc3 write ctx')
dump(0x67e440,0x67e4f0,'0x67e440 + 0x67e4e8 write')
dump(0x6812d0,0x681340,'0x6812d0 body')
