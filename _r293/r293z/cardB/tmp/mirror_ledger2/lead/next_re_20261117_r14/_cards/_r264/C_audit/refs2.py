import pickle,re,json
from collections import defaultdict,Counter
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
slots=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/slots.json'))
S=set(slots['alls']); Sset={}
for k in ('A','B','C','W'):
    for a in slots[k]: Sset[a]=k
import bisect
starts=[0]
for i in range(1,len(ins)):
    pt=ins[i-1][2].strip()
    if pt.startswith(('ret','int3','hlt')) or pt.startswith('jmp'):
        j=i
        while j<len(ins) and ins[j][2].strip().startswith(('nop','int3','hlt')): j+=1
        if j<len(ins): starts.append(j)
starts=sorted(set(starts))
pat=re.compile(r'(?:ds:)?0x([0-9a-f]{5,8})')
WRITE_MN={'fstp','fst','fistp','fist','fstcw','fstsw','mov','movzx'}
def classify(ts):
    mn=ts.split(None,1)[0]
    rest=(ts.split(None,1)[1] if ' ' in ts else '')
    # split operands at top-level commas
    ops=[];depth=0;cur=''
    for ch in rest:
        if ch=='[':depth+=1
        if ch==']':depth-=1
        if ch==',' and depth==0: ops.append(cur);cur=''
        else: cur+=ch
    if cur: ops.append(cur)
    ops=[o.strip() for o in ops]
    if mn.startswith('fst') or mn.startswith('fist'):
        return 'W'
    if mn in ('mov','movzx','movsx','movsxd'):
        dest=ops[0] if ops else ''
        if 'ds:0x' in dest: return 'W'
        if dest.startswith('ds:'): return 'W'
        return 'R'
    return 'R'
refs=defaultdict(list)
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if '0x' not in ts or 'ds:' not in ts: continue
    acc=classify(ts)
    for m in pat.finditer(ts):
        a=int(m.group(1),16)
        if a in S:
            fk=bisect.bisect_right(starts,i)-1
            refs[a].append((v,acc,'%08x'%ins[starts[fk]][0],ts))
hist=Counter(); bad=[]; perkind=defaultdict(Counter)
for a in S:
    r=refs.get(a,[])
    w=sum(1 for x in r if x[1]=='W'); rd=len(r)-w
    hist[(w,rd)]+=1; perkind[Sset[a]][(w,rd)]+=1
    if w!=1: bad.append((a,Sset[a],w,rd,[('%08x'%x[0],x[1],x[2],x[3]) for x in r][:6]))
print("(W,R) hist:",dict(hist))
for k in ('A','B','C','W'): print(k,"hist:",dict(perkind[k]))
print("bad (W!=1):",len(bad))
bad0=[b for b in bad if b[2]==0]; badm=[b for b in bad if b[2]>1]
print("zero-write:",len(bad0),"multi-write:",len(badm))
for b in bad0[:4]: print("ZERO %08x %s W=%d R=%d"%(b[0],b[1],b[2],b[3]),b[4])
for b in badm[:4]: print("MULTI %08x %s W=%d R=%d"%(b[0],b[1],b[2],b[3]),b[4])
json.dump({'%08x'%a:[[x[0],x[1],x[2],x[3]] for x in refs[a]] for a in refs},open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/slot_refs.json','w'))
