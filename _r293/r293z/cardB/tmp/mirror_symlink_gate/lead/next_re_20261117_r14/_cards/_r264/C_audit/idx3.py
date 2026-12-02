import pickle,bisect
from collections import defaultdict
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
starts=[0]
for i in range(1,len(ins)):
    pt=ins[i-1][2].strip()
    if pt.startswith(('ret','int3','hlt')) or pt.startswith('jmp'):
        j=i
        while j<len(ins) and ins[j][2].strip().startswith(('nop','int3','hlt')): j+=1
        if j<len(ins): starts.append(j)
starts=sorted(set(starts))
byfunc=defaultdict(list)
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if ts.startswith('call') and ('0x4cad50' in ts or '0x4cade0' in ts):
        fk=bisect.bisect_right(starts,i)-1
        byfunc[ins[starts[fk]][0]].append(('%08x'%v,'tan' if '0x4cad50' in ts else 'atan'))
print("distinct:",len(byfunc),"sites:",sum(len(x) for x in byfunc.values()))
print("multi:",[(('%08x'%f),v) for f,v in byfunc.items() if len(v)>1])
# jmp-preceded boundaries among site funcs
cands=[]
for f,lst in byfunc.items():
    if f==0x401000: continue
    # find instruction index of f
    fi=next(i for i in range(len(ins)) if ins[i][0]==f)
    prev=ins[fi-1]
    if prev[2].strip().startswith('jmp'):
        pk=bisect.bisect_right(starts,fi-1)-1
        pf=ins[starts[pk]][0]
        cands.append(('%08x'%pf,'%08x'%prev[0],prev[2].strip(),'%08x'%f,
                      [x[0] for x in lst],[x[0] for x in byfunc.get(pf,[])]))
print("jmp-preceded site funcs:",len(cands))
for c in cands: print("SPLIT",c)
