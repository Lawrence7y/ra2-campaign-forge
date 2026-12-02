import pickle,bisect,re,struct
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
starts=[0]
for i in range(1,len(ins)):
    pt=ins[i-1][2].strip()
    if pt.startswith(('ret','int3','hlt')) or pt.startswith('jmp'):
        j=i
        while j<len(ins) and ins[j][2].strip().startswith(('nop','int3','hlt')): j+=1
        if j<len(ins): starts.append(j)
starts=sorted(set(starts))
# map va->index
va2i={v:i for i,(v,b,t) in enumerate(ins)}
sites=[]
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if ts=='call   0x4cad50' or ts.startswith('call') and ts.endswith('0x4cad50'): sites.append(i)
print("tan sites",len(sites))
def grp(i):
    # returns (mnemonic, operandA) normalized
    t=ins[i][2]
    parts=t.split(None,1)
    return parts[0], (parts[1] if len(parts)>1 else '')
def shape(site):
    # instructions at offsets -5..+6 relative
    seq=[]
    for k in range(-5,7):
        mn,op=grp(site+k)
        seq.append((mn,op))
    return seq
from collections import Counter
c=Counter(tuple(shape(s)) for s in sites)
for k,n in c.most_common(6):
    print(n, k)
