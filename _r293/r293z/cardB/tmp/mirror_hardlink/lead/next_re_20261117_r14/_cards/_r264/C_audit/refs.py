import pickle,re,json,struct
from collections import defaultdict,Counter
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
slots=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/slots.json'))
S=set(slots['alls'])
print("slots",len(S))
# function boundaries
import bisect
starts=[0]
for i in range(1,len(ins)):
    pt=ins[i-1][2].strip()
    if pt.startswith(('ret','int3','hlt')) or pt.startswith('jmp'):
        j=i
        while j<len(ins) and ins[j][2].strip().startswith(('nop','int3','hlt')): j+=1
        if j<len(ins): starts.append(j)
starts=sorted(set(starts))
pat=re.compile(r'ds:0x([0-9a-f]{5,8})')
refs=defaultdict(list)
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if 'ds:0x' not in ts: continue
    mn=ts.split(None,1)[0]
    for m in pat.finditer(ts):
        a=int(m.group(1),16)
        if a in S:
            fk=bisect.bisect_right(starts,i)-1
            # access classification
            acc = 'W' if (mn.endswith('stp') or mn=='fst' or (mn=='mov' and re.match(r'(DWORD|WORD|BYTE|QWORD) PTR ds:0x',ts)) or ts.startswith('mov     ds:')) else 'R'
            refs[a].append((v,mn,acc,'%08x'%ins[starts[fk]][0],ts))
print("slots with >=1 ref:",len(refs))
cnt=Counter()
bad=[]
for a in S:
    r=refs.get(a,[])
    w=[x for x in r if x[2]=='W']; rr=[x for x in r if x[2]=='R']
    cnt[(len(w),len(rr))]+=1
    if len(w)!=1: bad.append((a,[ (('%08x'%x[0]),x[1],x[2],x[3]) for x in r]))
print("(Wcount,Rcount) histogram:",dict(cnt))
print("bad count:",len(bad))
for b in bad[:12]: print("BAD %08x"%b[0],b[1])
# negative control: shift each slot +4 / +0x1000
negw=0;negref=0
for a in list(S)[:200]:
    for d in (4,0x1024):
        if (a+d) in S: continue
        if refs.get(a+d): negw+=1
print("neg hits among 200 slots shifted:",negw)
json.dump({"%08x"%a:[list(x) for x in refs[a]] for a in refs},open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/slot_refs.json','w'))
