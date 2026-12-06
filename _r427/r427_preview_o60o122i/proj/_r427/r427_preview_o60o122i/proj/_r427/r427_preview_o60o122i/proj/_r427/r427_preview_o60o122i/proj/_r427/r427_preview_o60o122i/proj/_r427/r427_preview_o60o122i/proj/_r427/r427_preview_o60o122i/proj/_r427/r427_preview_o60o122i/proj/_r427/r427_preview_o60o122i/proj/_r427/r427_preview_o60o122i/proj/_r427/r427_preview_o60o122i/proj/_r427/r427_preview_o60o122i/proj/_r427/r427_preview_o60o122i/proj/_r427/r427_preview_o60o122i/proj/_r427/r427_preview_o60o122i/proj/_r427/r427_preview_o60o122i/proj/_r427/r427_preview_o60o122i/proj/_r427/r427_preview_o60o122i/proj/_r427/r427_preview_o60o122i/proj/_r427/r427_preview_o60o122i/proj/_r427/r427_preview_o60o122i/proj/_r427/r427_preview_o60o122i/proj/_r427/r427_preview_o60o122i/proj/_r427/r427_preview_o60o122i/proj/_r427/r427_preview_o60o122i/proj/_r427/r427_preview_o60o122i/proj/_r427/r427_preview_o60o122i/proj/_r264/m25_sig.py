import re,json,struct,pefile,bisect
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True)
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
TX=[s for s in secs if s[0]=='.text'][0]
TBASE,TVS,TPR,TRS=TX[1],TX[2],TX[3],TX[4]
raw=data[TPR:TPR+TRS]; N=len(raw)
pat=re.compile(r'^  ([0-9a-f]{6,8}):\t([0-9a-f ]{2,40}?)\s+\t(.*)$')
ins=[]
for ln in open('/tmp/text_r264_a.txt',errors='replace'):
    m=pat.match(ln)
    if m: ins.append((int(m.group(1),16),m.group(3).strip()))
ins.sort(); A=[a for a,_ in ins]; M=dict(ins)
fstarts=set()
for i in range(len(ins)-1):
    t=ins[i][1]
    if t=='ret' or t.startswith('ret ') or t=='int3':
        j=i+1
        while j<len(ins) and (ins[j][1] in ('nop','int3')): j+=1
        if j<len(ins): fstarts.add(ins[j][0])
fsl=sorted(fstarts)
def func_of(a):
    k=bisect.bisect_right(fsl,a)-1
    return fsl[k] if k>=0 else None
# e8 scan once
TAN,ATAN=0x4cad50,0x4cade0
sites={'tan':[],'atan':[]}
callers={}
for i in range(N-4):
    if raw[i]==0xe8:
        t=TBASE+i+5+struct.unpack_from('<i',raw,i+1)[0]
        callers.setdefault(t,0); callers[t]+=1
        if t==TAN: sites['tan'].append(TBASE+i)
        elif t==ATAN: sites['atan'].append(TBASE+i)
# data blobs merged index
blobs=[]
for nm,rva,vs,pr,rs in secs:
    if nm in ('.data','.rdata'):
        blobs.append((nm,rva,data[pr:pr+rs]))
def dword_hits(val):
    b=struct.pack('<I',val); out=[]
    for nm,rva,blob in blobs:
        i=blob.find(b)
        while i>=0:
            out.append((nm,rva+i)); i=blob.find(b,i+1)
    return out
def norm(t):
    t=re.sub(r'ds:0x[0-9a-f]+','ds:ABS',t)
    t=re.sub(r'\b0x[0-9a-f]{6,8}\b','ABS',t)
    t=re.sub(r'0x[0-9a-f]+','IMM',t)
    return t
out={}
for nm in ('tan','atan'):
    S=sites[nm]; funcs={}
    for s in S: funcs.setdefault(func_of(s),[]).append(s)
    sigs={}
    for s in S:
        i=bisect.bisect_left(A,s)
        w=[M.get(A[j],'?') for j in range(max(0,i-7),min(len(A),i+7))]
        sigs.setdefault(' | '.join(norm(x) for x in w),[]).append(s)
    z=sum(1 for f in funcs if callers.get(f,0)==0)
    ptr={f:dword_hits(f) for f in funcs}
    ptrn=sum(1 for f,h in ptr.items() if h)
    hist={}
    for f,v in funcs.items(): hist[len(v)]=hist.get(len(v),0)+1
    out[nm]={'sites':len(S),'funcs':len(funcs),'distinct_sigs':len(sigs),
             'funcs_zero_e8':z,'funcs_with_ptr_ref':ptrn,
             'sites_per_func':hist,
             'top':[[len(v),'%08x'%v[0]] for v in sorted(sigs.values(),key=lambda x:-len(x))[:5]],
             'ptrref_sample':[['%08x'%f,h[:3]] for f,h in list(ptr.items())[:4]]}
# sample windows for top sig
for nm in ('tan','atan'):
    s=sites[nm][0]; i=bisect.bisect_left(A,s)
    out['dump_'+nm]=['%08x %s'%(A[j],M[A[j]]) for j in range(max(0,i-9),min(len(A),i+9))]
json.dump(out,open('_r264/m25.json','w'),indent=1)
print(json.dumps(out,indent=1))
