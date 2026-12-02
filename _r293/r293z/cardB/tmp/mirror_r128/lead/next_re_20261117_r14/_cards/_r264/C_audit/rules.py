import pickle,bisect
from collections import Counter,defaultdict
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
sites=[]
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if ts=='call   0x4cad50': sites.append((i,'tan'))
    elif ts=='call   0x4cade0': sites.append((i,'atan'))
def boundaries(term_jmp, term_ret=True, skip_fill=True):
    st=[0]
    for i in range(1,len(ins)):
        pt=ins[i-1][2].strip()
        hit=(pt.startswith(('ret','int3','hlt')) and term_ret) or (pt.startswith('jmp') and term_jmp)
        if hit:
            j=i
            if skip_fill:
                while j<len(ins) and ins[j][2].strip().startswith(('nop','int3','hlt')): j+=1
            if j<len(ins): st.append(j)
    return sorted(set(st))
for jm in (True,False):
    for sf in (True,False):
        st=boundaries(jm,True,sf)
        byfunc=defaultdict(list)
        for i,k in sites:
            fk=bisect.bisect_right(st,i)-1
            byfunc[ins[st[fk]][0]].append(i)
        c=Counter(len(v) for v in byfunc.values())
        print("jmp_split=%s skipfill=%s distinct=%d mult=%s"%(jm,sf,len(byfunc),dict(c)))
# 0x4b6040 region: why same func
a=[i for i,(v,b,t) in enumerate(ins) if v==0x4b6040][0]
print("--- region 0x4b6040..0x4b6160 ---")
for i in range(a,a+120):
    print("%08x %-6d %s"%(ins[i][0],ins[i][1],ins[i][2]))
