import json,re,struct,collections,bisect,pefile
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True);IB=pe.OPTIONAL_HEADER.ImageBase;data=pe.__data__
secs=[(s.Name.rstrip(b'\0').decode(),IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def rd(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+vs:
            o=pr+(va-rva);return data[o:o+n]
def D(va): return struct.unpack('<d',rd(va,8))[0]
TX=secs[0];TBASE,TVS,TPR,TRS=TX[1],TX[2],TX[3],TX[4]
raw=data[TPR:TPR+TRS];N=len(raw)
ins=[]
for ln in open('/tmp/text_r264_a.txt',errors='replace'):
    m=re.match(r'^  ([0-9a-f]{6,8}):\t([0-9a-f ]{2,40}?)\s+\t(.*)$',ln)
    if m: ins.append((int(m.group(1),16),m.group(3).strip()))
ins.sort();A=[a for a,_ in ins]
def mnem(t): return t.split()[0] if t else ''
fs=set()
for i in range(len(ins)-1):
    if mnem(ins[i][1]) in ('ret','int3'):
        j=i+1
        while j<len(ins) and mnem(ins[j][1]) in ('nop','int3'): j+=1
        if j<len(ins): fs.add(ins[j][0])
fsl=sorted(fs);fidx={f:i for i,f in enumerate(fsl)}
def body(f):
    k=fidx[f];end=fsl[k+1] if k+1<len(fsl) else TBASE+N
    return [ins[j][1] for j in range(bisect.bisect_left(A,f),bisect.bisect_left(A,end))]
def globs(f): return sorted({int(x,16) for t in body(f) for x in re.findall(r'ds:0x([0-9a-f]{6,8})',t)})
d=json.load(open('_r264/m35.json'))
recs=[{'f':int(r['f'],16),'A':int(r['A'],16),'B':int(r['B'],16),'C':int(r['C'],16),'W':int(r['W'],16)} for r in d['recs']]
recs.sort(key=lambda r:r['W'])
Av=[r['A'] for r in recs];hi=max(r['W'] for r in recs)+0x1000
bounds=Av+[hi]
def blk(a):
    for i in range(len(Av)):
        if Av[i]<=a<bounds[i+1]: return i
    return None
blocks=collections.defaultdict(set)
for f in fsl:
    gs=[g for g in globs(f) if Av[0]<=g<hi]
    if not gs: continue
    bs={blk(g) for g in gs}
    if len(bs)==1: blocks[bs.pop()].add(f)
sizes=collections.Counter(len(v) for v in blocks.values())
print('blocks',len(blocks))
print('func-count hist',sizes.most_common(6))
print('blocks with 13 funcs:',sum(1 for v in blocks.values() if len(v)==13))
# NEGATIVE CONTROL 1: shift all A bounds +0x40 -> blocks must fragment (multi-block attribution rises)
def rebuild(shift):
    bd=[a+shift for a in Av]+[hi]
    def b2(a):
        for i in range(len(Av)):
            if bd[i]<=a<bd[i+1]: return i
        return None
    bb=collections.defaultdict(set); multi=0
    for f in fsl:
        gs=[g for g in globs(f) if Av[0]<=g<hi]
        if not gs: continue
        ids={b2(g) for g in gs}
        if len(ids)==1: bb[ids.pop()].add(f)
        else: multi+=1
    return len(bb),multi,collections.Counter(len(v) for v in bb.values())
for sh in (0,0x40,0x80,0x200):
    n,m,h=rebuild(sh)
    print('shift %-5d blocks=%d multi=%d 13-func-blocks=%d'%(sh,n,m,h[13]))
# NEGATIVE CONTROL 2: tan/atan helper called by non-startup funcs? (already: 0) cross-check with wrong targets
def callers(t):
    r=[]
    for i in range(N-4):
        if raw[i]==0xe8 and TBASE+i+5+struct.unpack_from('<i',raw,i+1)[0]==t: r.append(TBASE+i)
    return r
for t in (0x4cad50,0x4cade0,0x4cad51,0x4cad4f,0x4cac40,0x7c8fb0):
    print('callers of %08x = %d'%(t,len(callers(t))))
