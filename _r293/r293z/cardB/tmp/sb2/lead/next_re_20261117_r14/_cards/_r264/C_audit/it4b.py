import pickle,pefile,struct,re,json,bisect
from collections import Counter,defaultdict
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe')
va2i={v:i for i,(v,b,t) in enumerate(ins)}
def dump(va,n,label=''):
    print("--- %s %08x ---"%(label,va)); i=va2i[va]
    for k in range(n): print("%08x %s"%(ins[i+k][0],ins[i+k][2]))
dump(0x7c8fb0,80,'7c8fb0 helper')
print("=== all 252 C-writer shapes ===")
C=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))['C']
st=[0]
for i in range(1,len(ins)):
    if ins[i-1][2].strip().startswith(('ret','int3','hlt')):
        j=i
        while j<len(ins) and ins[j][2].strip().startswith(('nop','int3','hlt')): j+=1
        if j<len(ins): st.append(j)
st=sorted(set(st)); fof=lambda i: ins[st[bisect.bisect_right(st,i)-1]][0]
wf={}
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if 'ds:0x' in ts and ts.startswith('fstp'):
        for m in re.finditer(r'ds:0x([0-9a-f]{5,8})',ts):
            a=int(m.group(1),16)
            if a in set(C): wf.setdefault(a,[]).append((v,fof(i)))
print("C write sites:",sum(len(v) for v in wf.values()),"distinct C writers:",len({f for v in wf.values() for _,f in v}))
per=Counter()
for a in C:
    v,f=wf[a][0]
    # body from function start to ret
    i=va2i[f]; seq=[]
    while i<len(ins) and len(seq)<24:
        seq.append(ins[i][2].strip()); 
        if ins[i][2].strip().startswith('ret'): break
        i+=1
    per[tuple(seq)]+=1
print("distinct C-writer bodies:",len(per))
for k,n in per.most_common(3): print(n,k)
print("=== A/B generator bodies (sample record 0) ===")
A=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
for a in (A['A'][0],A['B'][0]):
    i=va2i[a]; 
    # find writer
    for j,(v,b,t) in enumerate(ins):
        if t.strip().startswith('fstp') and ('ds:0x%x'%a) in t: f=fof(j);break
    dump(f,12,'gen for %08x'%a)
