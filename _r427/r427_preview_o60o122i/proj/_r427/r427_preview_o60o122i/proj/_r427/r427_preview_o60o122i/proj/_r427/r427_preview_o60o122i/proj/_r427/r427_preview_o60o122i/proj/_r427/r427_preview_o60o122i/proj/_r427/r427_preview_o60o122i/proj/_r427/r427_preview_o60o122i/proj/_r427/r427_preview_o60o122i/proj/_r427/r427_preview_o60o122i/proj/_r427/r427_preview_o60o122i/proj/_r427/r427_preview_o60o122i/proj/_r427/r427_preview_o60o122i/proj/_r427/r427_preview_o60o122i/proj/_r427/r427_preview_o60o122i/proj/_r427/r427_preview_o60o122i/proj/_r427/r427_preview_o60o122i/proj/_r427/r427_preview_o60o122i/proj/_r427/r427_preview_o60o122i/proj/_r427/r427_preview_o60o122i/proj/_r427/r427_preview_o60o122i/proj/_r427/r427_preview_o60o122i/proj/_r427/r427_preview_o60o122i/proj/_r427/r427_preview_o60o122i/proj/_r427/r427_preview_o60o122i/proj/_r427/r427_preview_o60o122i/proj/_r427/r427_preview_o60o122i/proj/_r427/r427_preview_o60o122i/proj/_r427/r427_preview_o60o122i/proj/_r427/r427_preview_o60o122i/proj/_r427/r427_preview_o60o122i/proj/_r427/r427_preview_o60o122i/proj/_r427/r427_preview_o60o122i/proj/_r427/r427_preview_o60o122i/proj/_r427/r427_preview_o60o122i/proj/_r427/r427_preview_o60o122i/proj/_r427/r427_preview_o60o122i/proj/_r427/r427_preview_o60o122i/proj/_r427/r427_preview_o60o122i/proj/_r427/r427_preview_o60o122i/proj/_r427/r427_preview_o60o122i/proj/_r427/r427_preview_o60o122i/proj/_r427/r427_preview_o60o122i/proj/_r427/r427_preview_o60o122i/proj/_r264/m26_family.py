import re,json,struct,pefile,bisect
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True)
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
def rd(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs): return data[pr+(va-rva):pr+(va-rva)+n]
    return b''
def D(va): return struct.unpack('<d',rd(va,8))[0]
def F32(va): return struct.unpack('<f',rd(va,4))[0]
def U32(va): return struct.unpack('<I',rd(va,4))[0]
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
        while j<len(ins) and ins[j][1] in ('nop','int3'): j+=1
        if j<len(ins): fstarts.add(ins[j][0])
fsl=sorted(fstarts)
def func_of(a):
    k=bisect.bisect_right(fsl,a)-1
    return fsl[k] if k>=0 else None
TAN,ATAN=0x4cad50,0x4cade0
sites={'tan':[],'atan':[]}
for i in range(N-4):
    if raw[i]==0xe8:
        t=TBASE+i+5+struct.unpack_from('<i',raw,i+1)[0]
        if t==TAN: sites['tan'].append(TBASE+i)
        elif t==ATAN: sites['atan'].append(TBASE+i)
# startup table membership
t1=struct.unpack('<%dI'%((0x815da0-0x812004)//4),rd(0x812004,0x815da0-0x812004))
t2=struct.unpack('<4I',rd(0x815dac,16))
ST=set(t1)|set(t2)
# data blob for ptr search
blobs=[(nm,rva,data[pr:pr+rs]) for nm,rva,vs,pr,rs in secs if nm in ('.data','.rdata')]
def dhits(val):
    b=struct.pack('<I',val); o=[]
    for nm,rva,blob in blobs:
        i=blob.find(b)
        while i>=0: o.append((nm,rva+i)); i=blob.find(b,i+1)
    return o
res={}
for nm in ('tan','atan'):
    funcs={}
    for s in sites[nm]: funcs.setdefault(func_of(s),[]).append(s)
    detail=[]
    for f,ss in funcs.items():
        k=bisect.bisect_left(fsl,f); end=fsl[k+1] if k+1<len(fsl) else TBASE+N
        i0=bisect.bisect_left(A,f); i1=bisect.bisect_left(A,end)
        body=[ins[j][1] for j in range(i0,i1)]
        gl=[]; wr=None; consts=[]
        for t in body:
            for m in re.finditer(r'ds:0x([0-9a-f]{6,8})',t):
                g=int(m.group(1),16)
                if not gl or gl[-1]!=g: gl.append(g)
            m=re.match(r'(mov|fstp) +ds:0x([0-9a-f]+),',t)
            if m: wr=int(m.group(2),16)
        # constants read as double operands
        for t in body:
            for m in re.finditer(r'(fld|fmul|fsub|fdiv|fadd) +(?:QWORD PTR )?ds:0x([0-9a-f]{6,8})',t):
                consts.append(int(m.group(2),16))
        detail.append({'f':'%08x'%f,'n':len(ss),'in_startup':f in ST,'ninstr':len(body),
                       'globals':['%08x'%g for g in gl],'write':'%08x'%wr if wr else None,
                       'consts':['%08x'%c for c in consts],
                       'body':body[:14]})
    # signature by body shape
    sig={}
    for d in detail:
        key=' ; '.join(re.sub(r'0x[0-9a-f]+','#',b) for b in d['body'])
        sig.setdefault(key,[]).append(d['f'])
    res[nm]={'sites':len(sites[nm]),'funcs':len(funcs),
             'funcs_in_startup':sum(1 for d in detail if d['in_startup']),
             'n_distinct_bodyshapes':len(sig),
             'shapes':[[len(v),k[:160]] for k,v in sorted(sig.items(),key=lambda x:-len(x[1]))[:4]],
             'writes':len(set(d['write'] for d in detail)),
             'samples':detail[:6]}
# constants values
vals={}
for va in (0x7e1738,0x7e1740,0x7e1728,0x87e190,0x87e1a8,0x87e1a0,0x7e8970,0x8650b8):
    try: vals['%08x'%va]={'dbl':D(va),'hex':rd(va,8).hex()}
    except Exception as e: vals['%08x'%va]=str(e)
res['consts']=vals
# 0x7c5f00 body
i=bisect.bisect_left(A,0x7c5f00)
res['ftol_0x7c5f00']=['%08x %s'%(A[j],M[A[j]]) for j in range(i,min(len(A),i+16))]
# written globals layout: print sorted by address with gaps
json.dump(res,open('_r264/m26.json','w'),indent=1)
print(json.dumps({k:v for k,v in res.items() if k!='samples'},indent=1)[:4500])
