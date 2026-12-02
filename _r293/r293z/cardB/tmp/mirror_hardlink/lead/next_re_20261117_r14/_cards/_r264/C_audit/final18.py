import pickle,pefile,struct,re,json,bisect
from collections import Counter,defaultdict
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
vas=[v for v,b,t in ins]
st=[0]
for i in range(1,len(ins)):
    if ins[i-1][2].strip().startswith(('ret','int3','hlt')):
        j=i
        while j<len(ins) and ins[j][2].strip().startswith(('nop','int3','hlt')): j+=1
        if j<len(ins): st.append(j)
st=sorted(set(st)); va2i={v:i for i,(v,b,t) in enumerate(ins)}
fof=lambda va: ins[st[bisect.bisect_right(st,va2i[va])-1]][0]
M=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
S={a for k in M for a in M[k]}
print("=== A. pi/180 copy sets read by A-gen vs B-gen ===")
raw=open('ra2bench/gamemd.exe','rb').read(); pat=struct.pack('<d',0.017453292519943295)
cop=set(); i=raw.find(pat)
while i!=-1:
    for s in p.sections:
        if s.PointerToRawData<=i<s.PointerToRawData+s.SizeOfRawData: cop.add(base+s.VirtualAddress+(i-s.PointerToRawData));break
    i=raw.find(pat,i+1)
wr=defaultdict(list)
for vi,(v,b,t) in enumerate(ins):
    ts=t.strip(); ts0=ts.split(None,1); mn=ts0[0]; op=ts0[1] if len(ts0)>1 else ''
    if mn in ('fstp','fst') or (mn.startswith('mov') and op.startswith('ds:')):
        for m in re.finditer(r'ds:0x([0-9a-f]{5,8})',op):
            a=int(m.group(1),16)
            if a in S: wr[a].append(fof(v))
Af={wr[a][0] for a in M['A']}; Bf={wr[a][0] for a in M['B']}; Cf={wr[a][0] for a in M['C']}; Wf={wr[a][0] for a in M['W']}
print("  A/B/C/W gen func sets: %d %d %d %d ; pairwise overlap A&B=%d A&C=%d A&W=%d"%(
 len(Af),len(Bf),len(Cf),len(Wf),len(Af&Bf),len(Af&Cf),len(Af&Wf)))
rd=defaultdict(set)
for vi,(v,b,t) in enumerate(ins):
    ts=t.strip()
    for m in re.finditer(r'ds:0x([0-9a-f]{5,8})',ts):
        a=int(m.group(1),16)
        if a in cop: rd[fof(v)].add(a)
Aset=set().union(*[rd[f] for f in Af]); Bset=set().union(*[rd[f] for f in Bf])
print("  A-gen pi addrs=%d B-gen pi addrs=%d intersect=%d union=%d ; copies untouched by A/B=%d %s"%(
 len(Aset),len(Bset),len(Aset&Bset),len(Aset|Bset),len(cop-(Aset|Bset)),['%08x'%a for a in sorted(cop-(Aset|Bset))]))
print("  A-gen reads exactly 1 pi copy each:",all(len(rd[f]&cop)==1 for f in Af),"B-gen:",all(len(rd[f]&cop)==1 for f in Bf))
print("=== B. reachability of the 4 jmp-preceded blocks ===")
for t in (0x456ca9,0x5a09ee,0x5a0d8c,0x662cac):
    src=[]
    for i,(v,b,x) in enumerate(ins):
        ts=x.strip()
        if re.search(r'\b0x%x$'%t,ts): src.append(('%08x'%v,ts))
    print("  block %08x incoming refs=%s"%(t,src))
print("=== C. normalized C-gen body identity ===")
def norm(t): return re.sub(r'0x[0-9a-f]{5,8}','#',t.strip())
cnt=Counter()
for a in M['C']:
    for vi,(v,b,t) in enumerate(ins):
        pass
bodies=Counter()
for a in M['C']:
    f=wr[a][0]; i=va2i[f]; seq=[]
    while i<len(ins) and len(seq)<16:
        seq.append(norm(ins[i][2]))
        if ins[i][2].strip().startswith(('ret','jmp')): break
        i+=1
    bodies[' | '.join(seq).replace('#','#')]+=1
print("  distinct C-gen bodies (normalized):",len(bodies))
for k,n in bodies.most_common(2): print("   %d: %s"%(n,k))
print("=== D. tan/atan wrapper shapes & 252-shape sits ===")
sites=[i for i,(v,b,t) in enumerate(ins) if t.strip()=='call   0x4cad50']
print("  tan sites in shape-252:",sum(1 for s in sites if tuple(ins[s+k][2].split(None,1)[0] for k in range(-5,7))==('nop','fld','fsub','sub','fstp','call','fmul','add','fmul','call','mov','ret')))
print("  startup-table membership of 252 shape starts: 0 (already measured)")
