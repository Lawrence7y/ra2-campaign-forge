import re,json,struct,pefile,bisect
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True)
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
TX=[s for s in secs if s[0]=='.text'][0]
TBASE,TVS,TPR,TRS=TX[1],TX[2],TX[3],TX[4]
raw=data[TPR:TPR+TRS]
pat=re.compile(r'^  ([0-9a-f]{6,8}):\t([0-9a-f ]{2,40}?)\s{2,}(.*)$')
ins=[]
for ln in open('/tmp/text_r264_a.txt',errors='replace'):
    m=pat.match(ln)
    if m: ins.append((int(m.group(1),16),m.group(3).strip()))
ins.sort(); A=[a for a,_ in ins]; T={a:t for a,t in ins}
def idx(a): return bisect.bisect_left(A,a)
def sites(target):
    r=[]
    for i in range(len(raw)-4):
        if raw[i]==0xe8 and TBASE+i+5+struct.unpack_from('<i',raw,i+1)[0]==target: r.append(TBASE+i)
    return r
def mnem(t): return t.split()[0] if t else ''
def norm(t):
    # abstract absolute operands
    t=re.sub(r'ds:0x[0-9a-f]+','ds:ABS',t)
    t=re.sub(r'\b0x[0-9a-f]{6,8}\b','ABS',t)
    t=re.sub(r'0x[0-9a-f]+','IMM',t)
    return t
def window(site,before=10,after=14):
    i=idx(site)
    return [T.get(A[j],'?') for j in range(max(0,i-before),min(len(A),i+after))]
def func_start(site):
    i=idx(site)-1
    while i>0:
        if mnem(ins[i][1]) in ('ret','int3'):
            j=i+1
            while j<len(ins) and mnem(ins[j][1]) in ('nop','int3'): j+=1
            return ins[j][0] if j<len(A) else None
        i-=1
    return None
def callers(target):
    r=[]
    for i in range(len(raw)-4):
        if raw[i]==0xe8 and TBASE+i+5+struct.unpack_from('<i',raw,i+1)[0]==target: r.append(TBASE+i)
    return r
out={}
for nm,tgt in (('tan',0x4cad50),('atan',0x4cade0)):
    S=sites(tgt); sigs={}; starts=set(); b1=0;b2=0;b3=0;calls_zero=0
    holes=[]
    for s in S:
        w=window(s)
        sig=' | '.join(norm(x) for x in w)
        sigs[sig]=sigs.get(sig,0)+1
        f=func_start(s); starts.add(f)
        if f: 
            c=len(callers(f))
            if c==0: calls_zero+=1
        # classify by nearest preceding instruction patterns
        i=idx(s)
        pre=[norm(T.get(A[j],'?')) for j in range(i-4,i)]
        if pre==['sub esp,IMM','fstp QWORD PTR [esp]','sub esp,IMM','fstp QWORD PTR [esp]']: b1+=1
    top=sorted(sigs.items(),key=lambda x:-x[1])[:6]
    out[nm]={'sites':len(S),'distinct_funcs':len(starts),'distinct_signatures':len(sigs),
             'top_sigs':[[c,s[:300]] for s,c in top],
             'funcs_with_zero_e8_callers':calls_zero}
print(json.dumps(out,indent=1)[:5000])
json.dump(out,open('_r264/m24.json','w'),indent=1)
