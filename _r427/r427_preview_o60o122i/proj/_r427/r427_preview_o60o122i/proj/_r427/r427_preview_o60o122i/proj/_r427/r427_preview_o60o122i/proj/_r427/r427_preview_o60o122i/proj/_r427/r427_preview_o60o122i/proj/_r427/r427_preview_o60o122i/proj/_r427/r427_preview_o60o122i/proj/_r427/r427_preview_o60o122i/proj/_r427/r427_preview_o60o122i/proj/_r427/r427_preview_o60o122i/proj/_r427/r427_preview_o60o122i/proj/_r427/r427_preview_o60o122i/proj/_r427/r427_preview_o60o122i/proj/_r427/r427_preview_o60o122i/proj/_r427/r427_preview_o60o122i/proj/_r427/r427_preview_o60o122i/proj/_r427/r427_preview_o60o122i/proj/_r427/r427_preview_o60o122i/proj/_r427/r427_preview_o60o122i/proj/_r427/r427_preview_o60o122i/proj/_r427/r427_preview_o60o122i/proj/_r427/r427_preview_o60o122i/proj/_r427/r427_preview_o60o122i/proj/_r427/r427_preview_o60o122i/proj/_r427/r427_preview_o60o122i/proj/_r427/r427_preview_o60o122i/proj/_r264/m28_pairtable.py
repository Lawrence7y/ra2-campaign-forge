import re,json,struct,pefile,bisect
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
def sec_of(va):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+vs: return nm, (vs>rs and va-rva>=rs)
    return None,None
def classify(va):
    nm,bss=sec_of(va)
    if nm is None: return 'unmapped'
    return nm+(':bss' if bss else ':raw')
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
def body(f):
    k=bisect.bisect_left(fsl,f); end=fsl[k+1] if k+1<len(fsl) else TBASE+N
    i0=bisect.bisect_left(A,f); i1=bisect.bisect_left(A,end)
    return [ins[j][1] for j in range(i0,i1)]
TAN,ATAN=0x4cad50,0x4cade0
sites={'tan':[],'atan':[]}
for i in range(N-4):
    if raw[i]==0xe8:
        t=TBASE+i+5+struct.unpack_from('<i',raw,i+1)[0]
        if t==TAN: sites['tan'].append(TBASE+i)
        elif t==ATAN: sites['atan'].append(TBASE+i)
t1=struct.unpack('<%dI'%((0x815da0-0x812004)//4),data[secs[0][3]:secs[0][3]] or b'' if False else pe.get_data(0x812004-IB,0x815da0-0x812004))
t2=struct.unpack('<4I',pe.get_data(0x815dac-IB,16))
ST=set(t1)|set(t2)
res={'entries':{}}
for nm in ('tan','atan'):
    ents=[]
    for s in sites[nm]:
        f=func_of(s); b=body(f)
        gl=[]
        for t in b:
            for m in re.finditer(r'ds:0x([0-9a-f]{6,8})',t):
                g=int(m.group(1),16)
                if g not in gl: gl.append(g)
        wr=[]
        for t in b:
            m=re.match(r'(mov|fstp) +(?:QWORD PTR )?ds:0x([0-9a-f]+),',t)
            if m: wr.append(int(m.group(2),16))
        shape=re.sub(r'0x[0-9a-f]+','#',' ; '.join(x for x in b if x not in ('nop','int3')))
        ents.append({'f':'%08x'%f,'site':'%08x'%s,'inST':f in ST,'globals':['%08x'%g for g in gl],
                     'writes':['%08x'%w for w in wr],'shape':shape,
                     'sect':[classify(g) for g in gl]})
    shapes={}
    for e in ents: shapes.setdefault(e['shape'],[]).append(e['f'])
    res['entries'][nm]={'n':len(ents),'in_ST':sum(1 for e in ents if e['inST']),
                        'n_shapes':len(shapes),
                        'shape_counts':sorted([len(v) for v in shapes.values()],reverse=True)[:8],
                        'shapes':[[len(v),k[:120]] for k,v in sorted(shapes.items(),key=lambda x:-len(x[1]))[:3]],
                        'sects':sorted(set(s for e in ents for s in e['sect'])),
                        'sample':ents[:3]}
    res[nm+'_ents']=ents
json.dump(res,open('_r264/m28.json','w'),indent=1)
print(json.dumps({k:v for k,v in res['entries'].items()},indent=1)[:3500])
