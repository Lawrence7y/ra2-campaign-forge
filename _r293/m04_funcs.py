# R293 m04: real function boundary attribution for all 0xa8b238 write sites
import re,json,sys
P='_r281_lead/insn.tsv'
ins=[]
for ln in open(P,encoding='utf-8',errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: a=int(p[0],16)
    except: continue
    ins.append((a,p[1],p[2],p[3].strip()))
N=len(ins)
addr2i={a:i for i,(a,_,_,_) in enumerate(ins)}
# direct call/jmp targets
tgt=set()
for a,bs,mn,op in ins:
    if mn in ('call','jmp','jmp') and re.match(r'^0x[0-9a-f]+$',op):
        tgt.add(int(op,16))
def is_term(mn): return mn.startswith('ret') or mn=='int3' or mn=='jmp'
def fstart(a):
    i=addr2i.get(a)
    if i is None: return None
    s=i
    while s>0:
        pm=ins[s-1]
        if pm[2]=='nop': s-=1; continue
        if is_term(pm[2]): break
        if pm[2] in ('jmp',) : break
        s-=1
    # skip nop padding
    while s<i and ins[s][2]=='nop': s+=1
    return ins[s][0]
def fend(s):
    i=addr2i[s]
    e=i
    while e<N-1:
        if ins[e][2].startswith('ret') or ins[e][2] in ('int3',): return ins[e][0]
        if ins[e][2]=='jmp' and re.match(r'^0x[0-9a-f]+$',ins[e][3]):
            # tail call -> still end of this func body if not fallthrough: treat as end
            nxt=ins[e+1]
            if nxt[2]=='nop' or nxt[0] in tgt or is_term(nxt[2]):
                return ins[e][0]
        e+=1
    return ins[-1][0]
print('== 30 mov write sites to 0xa8b238 ==')
res=[]
for a,bs,mn,op in ins:
    if mn in ('mov','movzx','and','or','xor','inc','dec','add','sub') and '0xa8b238' in op:
        lhs=op.split(',')[0]
        if not lhs.strip().endswith('0xa8b238]'): continue
        rhs=op.split(',',1)[1].strip()
        s=fstart(a); e=fend(s)
        res.append((a,s,e,rhs))
print('count',len(res))
seen={}
for a,s,e,rhs in res:
    print('%x  func %x..%x  val=%s  istarget=%s'%(a,s,e,rhs,s in tgt))
    seen.setdefault(s,[]).append(a)
print('== distinct hosts ==',len(seen))
for s,ws in sorted(seen.items()):
    print('func %x..%x sites=%s'%(s,fend(s),','.join('%x'%x for x in ws)))
print('== prologue-first-6 of each host ==')
for s in sorted(seen):
    i=addr2i[s]
    print('%x: '%s + ' | '.join('%s %s'%(ins[j][2],ins[j][3]) for j in range(i,min(i+6,N))))
