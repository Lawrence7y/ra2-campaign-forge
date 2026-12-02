import pickle,pefile,struct,re,json,bisect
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
fof=lambda va: ins[st[bisect.bisect_right(st,va2i[va])-1]][0]
M=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
S={a for k in M for a in M[k]}
rw_tags={a:k for k in M for a in M[k]}
# single pass: writers, readers, pi refs
raw=open('ra2bench/gamemd.exe','rb').read(); pat=struct.pack('<d',0.017453292519943295)
cop=set(); i=raw.find(pat)
while i!=-1:
    for s in p.sections:
        if s.PointerToRawData<=i<s.PointerToRawData+s.SizeOfRawData: cop.add(base+s.VirtualAddress+(i-s.PointerToRawData));break
    i=raw.find(pat,i+1)
wr=defaultdict(list); rd=defaultdict(set); pird=defaultdict(set)
for vi,(v,b,t) in enumerate(ins):
    ts=t.strip(); parts=ts.split(None,1); mn=parts[0]; op=parts[1] if len(parts)>1 else ''
    f=None
    ss=set()
    for m in re.finditer(r'0x([0-9a-f]{5,8})',op):
        a=int(m.group(1),16)
        if a in S: ss.add(a)
        elif a in cop: pird[vi].add(a)
    if not ss: continue
    f=fof(v)
    iswrite = mn in ('fstp','fst') or (mn.startswith('mov') and op.startswith('ds:'))
    for a in ss:
        if iswrite: wr[a].append(f)
        else: rd[f].add(a)
Af={wr[a][0] for a in M['A']}; Bf={wr[a][0] for a in M['B']}
# pi reads per func: rebuild including pi addresses
pifunc=defaultdict(set)
for vi,(v,b,t) in enumerate(ins):
    ts=t.strip()
    hit=set()
    for m in re.finditer(r'ds:0x([0-9a-f]{5,8})',ts):
        a=int(m.group(1),16)
        if a in cop: hit.add(a)
    if hit: pifunc[fof(v)] |= hit
Aset=set().union(*[pifunc[f] for f in Af]); Bset=set().union(*[pifunc[f] for f in Bf])
print("A-gen=%d B-gen=%d C-gen=%d W-gen=%d"%(len(Af),len(Bf),len({wr[a][0] for a in M['C']}),len({wr[a][0] for a in M['W']})))
print("A-gen pi addrs=%d B-gen pi addrs=%d overlap=%d union=%d"%(len(Aset),len(Bset),len(Aset&Bset),len(Aset|Bset)))
print("copies untouched by A/B gen:",len(cop-(Aset|Bset)),['%08x'%a for a in sorted(cop-(Aset|Bset))])
print("A-gen each reads exactly 1 copy:",all(len(pifunc[f])==1 for f in Af),"B-gen:",all(len(pifunc[f])==1 for f in Bf))
print("total pi read sites in A/B gens:",sum(len(pifunc[f]) for f in Af)+sum(len(pifunc[f]) for f in Bf))
print("=== 4 jmp-preceded blocks incoming ===")
for t in (0x456ca9,0x5a09ee,0x5a0d8c,0x662cac):
    src=[('%08x'%v,x.strip()) for i,(v,b,x) in enumerate(ins) if re.search(r'\b0x%x$'%t,x.strip())]
    print("  %08x <- %s"%(t,src))
print("=== C-gen bodies normalized ===")
def norm(t): return re.sub(r'0x[0-9a-f]{5,8}','#',t.strip())
bodies=Counter()
for a in M['C']:
    f=wr[a][0]; i=va2i[f]; seq=[]
    while i<len(ins) and len(seq)<16:
        seq.append(norm(ins[i][2]))
        if ins[i][2].strip().startswith(('ret','jmp')): break
        i+=1
    bodies[' | '.join(seq)]+=1
print("  distinct:",len(bodies))
for k,n in bodies.most_common(2): print("   %d: %s"%(n,k))
