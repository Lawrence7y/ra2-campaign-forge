import re,array,pickle
PATH='/tmp/text_r264_a.txt'
line_re=re.compile(r'^\s*([0-9a-f]{5,8}):\t([0-9a-f ]+)\t(.*)$')
ins=[]
with open(PATH,'r',errors='replace') as f:
    for ln in f:
        m=line_re.match(ln.rstrip('\n'))
        if not m: continue
        ins.append((int(m.group(1),16),len(m.group(2).split()),m.group(3)))
pickle.dump(ins,open('/tmp/r264c_ins.pkl','wb'),protocol=4)
# boundaries
starts=[0]
for i in range(1,len(ins)):
    pt=ins[i-1][2].strip()
    if pt.startswith(('ret','int3','hlt')) or pt.startswith('jmp'):
        j=i
        while j<len(ins) and ins[j][2].strip().startswith(('nop','int3','hlt')): j+=1
        if j<len(ins): starts.append(j)
starts=sorted(set(starts))
import bisect
def func_of(idx):
    k=bisect.bisect_right(starts,idx)-1
    return ins[starts[k]][0]
sites={'tan':[],'atan':[]}
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if ts.startswith('call'):
        if ts.endswith('0x4cad50') or ' 0x4cad50' in ts: sites['tan'].append(i)
        elif ts.endswith('0x4cade0') or ' 0x4cade0' in ts: sites['atan'].append(i)
print({k:len(v) for k,v in sites.items()})
from collections import Counter
c=Counter()
for k,v in sites.items():
    for i in v: c[func_of(i)]+=1
print("distinct funcs:",len(c))
print("mult:",Counter(c.values()))
print("doubles:",[("%08x"%f,n) for f,n in c.items() if n>1])
print("wrappers entries:",[("%08x"%f) for f in (0x4cad50,0x4cade0)], "in union:", 0x4cad50 in c, 0x4cade0 in c)
# also count via raw byte e8 (should equal call count)
