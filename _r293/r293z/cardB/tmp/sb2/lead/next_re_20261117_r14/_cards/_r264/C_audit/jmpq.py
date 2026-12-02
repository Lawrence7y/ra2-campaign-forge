import pickle,bisect,re
from collections import defaultdict,Counter
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
va2i={v:i for i,(v,b,t) in enumerate(ins)}
def boundaries(jm):
    st=[0]
    for i in range(1,len(ins)):
        pt=ins[i-1][2].strip()
        if pt.startswith(('ret','int3','hlt')) or (jm and pt.startswith('jmp')):
            j=i
            while j<len(ins) and ins[j][2].strip().startswith(('nop','int3','hlt')): j+=1
            if j<len(ins): st.append(j)
    return sorted(set(st))
stA=boundaries(False)
sites=[]
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if ts=='call   0x4cad50': sites.append((i,'tan'))
    elif ts=='call   0x4cade0': sites.append((i,'atan'))
byfunc=defaultdict(list)
for i,k in sites:
    fk=bisect.bisect_right(stA,i)-1
    byfunc[ins[stA[fk]][0]].append((i,k))
print("ret-only rule: distinct=%d"%len(byfunc),"mult=",dict(Counter(len(v) for v in byfunc.values())))
for f,v in byfunc.items():
    if len(v)>1:
        print("DOUBLE %08x"%f,[('%08x'%ins[i][0],k) for i,k in v])
        # check whether an intervening jmp exists between sites and any other entry
        lo,hi=v[0][0],v[-1][0]
        jmps=[ins[i][2].strip() for i in range(lo,hi) if ins[i][2].strip().startswith('jmp')]
        print("   jmps between:",jmps)
# cross-check: for the 4 jmp-preceded candidate starts, are they call targets?
for t in (0x456ca9,0x5a09ee,0x5a0d8c,0x662cac):
    calls=[('%08x'%v) for i,(v,b,x) in enumerate(ins) if x.strip().startswith('call') and ('0x%x'%t) in x.strip()]
    jmps=[('%08x'%v) for i,(v,b,x) in enumerate(ins) if x.strip().startswith(('jmp','j')) and ('0x%x'%t) in x.strip()]
    prev=ins[va2i[t]-1][2].strip()
    print("start %08x prev=%s calls=%s jmps_to=%s"%(t,prev,calls[:5],jmps[:5]))
