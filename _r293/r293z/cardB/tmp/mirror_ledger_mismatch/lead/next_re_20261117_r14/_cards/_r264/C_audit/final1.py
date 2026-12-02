import pickle,pefile,struct,re,json,bisect,math
from collections import Counter,defaultdict
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
va2i={v:i for i,(v,b,t) in enumerate(ins)}
st=[0]
for i in range(1,len(ins)):
    if ins[i-1][2].strip().startswith(('ret','int3','hlt')):
        j=i
        while j<len(ins) and ins[j][2].strip().startswith(('nop','int3','hlt')): j+=1
        if j<len(ins): st.append(j)
st=sorted(set(st))
fof=lambda i: ins[st[bisect.bisect_right(st,i)-1]][0]
print("=== ITEM1: union under ret-boundary rule ===")
tset={}
for tgt,nm in ((0x4cad50,'tan'),(0x4cade0,'atan')):
    s=[(i,v) for i,(v,b,t) in enumerate(ins) if t.strip()=='call   0x%x'%tgt]
    byf=defaultdict(list)
    for i,v in s: byf[fof(i)].append(v)
    tset[nm]=byf
    print("%s sites=%d funcs=%d mult=%s"%(nm,len(s),len(byf),dict(Counter(len(x) for x in byf.values()))))
U=set(tset['tan'])|set(tset['atan'])
cnt=Counter()
for f in U: cnt[len(tset['tan'].get(f,[]))+len(tset['atan'].get(f,[]))]+=1
print("union funcs=%d sitecount-hist=%s"%(len(U),dict(cnt)))
print("overlap tan&atan funcs:",len(set(tset['tan'])&set(tset['atan'])))
print("double funcs:",[('%08x'%f,[('%08x'%v) for v in tset['tan'].get(f,[])+tset['atan'].get(f,[])]) for f in U if len(tset['tan'].get(f,[]))+len(tset['atan'].get(f,[]))>1])
print("=== ITEM6: pi/180 copies -> readers ===")
raw=open('ra2bench/gamemd.exe','rb').read()
pat=struct.pack('<d',0.017453292519943295); offs=[];i=raw.find(pat)
while i!=-1: offs.append(i); i=raw.find(pat,i+1)
addrs=set()
for o in offs:
    for s in p.sections:
        if s.PointerToRawData<=o<s.PointerToRawData+s.SizeOfRawData:
            addrs.add(base+s.VirtualAddress+(o-s.PointerToRawData)); break
print("copies=%d unique addrs=%d"%(len(offs),len(addrs)))
refs=defaultdict(list)
for i,(v,b,t) in enumerate(ins):
    m=re.search(r'ds:0x([0-9a-f]{5,8})',t)
    if not m: continue
    a=int(m.group(1),16)
    if a in addrs: refs[a].append((v,ins[i][2].strip(),fof(i)))
print("copies with >=1 ds: ref:",len(refs))
noref=sorted(a for a in addrs if a not in refs)
print("copies with 0 ds: ref:",len(noref),['%08x'%a for a in noref])
# windows for 0x7f4fb8 & 0x839530
for a in (0x7f4fb8,0x839530):
    print("-- copy %08x readers:"%a,[('%08x'%v,'%08x'%f,t) for v,t,f in refs.get(a,[])])
# shape-252 functions read which constants
main=[]
for s in [i for i,(v,b,t) in enumerate(ins) if t.strip()=='call   0x4cad50']:
    seq=tuple(ins[s+k][2].split(None,1)[0] for k in range(-5,7))
    if seq==('nop','fld','fsub','sub','fstp','call','fmul','add','fmul','call','mov','ret'): main.append(s)
mainf={fof(s) for s in main}
print("shape-252 funcs=%d"%len(mainf))
# A/B writer funcs of the 252 records
slots=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
def wfunc(a):
    for i,(v,b,t) in enumerate(ins):
        if 'ds:0x%x'%a in t:
            ts=t.strip()
            if ts.split(None,1)[0] in ('fstp','fst'): return fof(i),v,ts
    return None,None,None
for nm in ('A','B','C','W'):
    fl=[wfunc(a) for a in slots[nm][:6]]
    print(nm,"writer sample:",[('%08x'%f) if f else None for f,v,t in fl])
print("=== which pi/180 copies are read by shape-252 funcs? ===")
hit=Counter(); inhit=0
for a,lst in refs.items():
    fs={f for v,t,f in lst}
    if fs & mainf: inhit+=1
    hit[len(lst)]+=1
print("copies whose reader set intersects 252 shape funcs:",inhit,"refcount hist:",dict(hit))
print("=== A/B writer bodies (first record) ===")
def dump(va,n,label=''):
    print("--- %s %08x ---"%(label,va)); i=va2i[va]
    for k in range(n): print("%08x %s"%(ins[i+k][0],ins[i+k][2]))
dump(0x403d70,12,'A writer 403d70')
dump(0x403d90,6,'A writer 403d90')
