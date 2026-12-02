import pickle,pefile,struct,re,json,bisect
from collections import Counter,defaultdict
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe')
st=[0]
for i in range(1,len(ins)):
    if ins[i-1][2].strip().startswith(('ret','int3','hlt')):
        j=i
        while j<len(ins) and ins[j][2].strip().startswith(('nop','int3','hlt')): j+=1
        if j<len(ins): st.append(j)
st=sorted(set(st)); fof=lambda i: ins[st[bisect.bisect_right(st,i)-1]][0]
va2i={v:i for i,(v,b,t) in enumerate(ins)}
M=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
S=set(M['A'])|set(M['B'])|set(M['C'])|set(M['W'])
kinds={a:k for k in M for a in M[k]}
wr=defaultdict(list)
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    ts0=ts.split(None,1)
    mn=ts0[0]
    operand=ts0[1] if len(ts0)>1 else ''
    if mn in ('fstp','fst','fistp','fist') or (mn.startswith('mov') and operand.startswith('ds:')):
        for m in re.finditer(r'ds:0x([0-9a-f]{5,8})',operand):
            a=int(m.group(1),16)
            if a in S: wr[a].append((v,fof(i),ts))
print("slots",len(S),"write sites",sum(len(v) for v in wr.values()))
for nm in ('A','B','C','W'):
    print(nm,"writers:",len({wr[a][0][1] for a in M[nm]}),"of",len(M[nm]))
def body(f,maxins=40):
    i=va2i[f]; out=[]
    while i<len(ins) and len(out)<maxins:
        s=ins[i][2].strip(); out.append(s)
        if s.startswith(('ret','jmp')): break
        i+=1
    return out
# A and B generator samples
for nm in ('A','B'):
    for a in M[nm][:2]:
        v,f,ts=wr[a][0]
        print("== %s gen for %08x : func %08x"%(nm,a,f))
        for s in body(f,14): print("    ",s)
# does A/B gen read pi/180 copy?
raw=open('ra2bench/gamemd.exe','rb').read()
pat=struct.pack('<d',0.017453292519943295)
copyset=set()
i=raw.find(pat)
p2=pefile.PE('ra2bench/gamemd.exe'); base=p2.OPTIONAL_HEADER.ImageBase
while i!=-1:
    for s in p2.sections:
        if s.PointerToRawData<=i<s.PointerToRawData+s.SizeOfRawData: copyset.add(base+s.VirtualAddress+(i-s.PointerToRawData));break
    i=raw.find(pat,i+1)
for nm in ('A','B'):
    fs={wr[a][0][1] for a in M[nm]}
    reads=[]
    for vi,(v,b,t) in enumerate(ins):
        ts=t.strip()
        fs_hit=fof(vi) in fs
        for m in re.finditer(r'ds:0x([0-9a-f]{5,8})',ts):
            a=int(m.group(1),16)
            if a in copyset and fs_hit: reads.append(('%08x'%v,a,'%08x'%fof(vi),ts))
    print("%s-gen funcs=%d pi/180 read sites=%d"%(nm,len(fs),len(reads)),reads[:4])
    print("   distinct pi addrs read:",len({r[1] for r in reads}))
# also check the 3 non-shape tan sites' funcs vs C writers, and record ordering A<B<C<W?
bad=[(a) for i in range(len(M['A'])) if not (M['A'][i]<M['B'][i]<M['C'][i]<M['W'][i])]
print("records violating A<B<C<W:",len(bad),bad[:5])
