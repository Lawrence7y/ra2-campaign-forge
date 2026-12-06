import json,re,struct,collections,bisect,pefile
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True);IB=pe.OPTIONAL_HEADER.ImageBase;data=pe.__data__
secs=[(s.Name.rstrip(b'\0').decode(),IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def rd(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+vs:
            o=pr+(va-rva);return data[o:o+n]
    return b''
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
t1=struct.unpack('<%dI'%((0x815da0-0x812004)//4),rd(0x812004,0x815da0-0x812004))
t2=struct.unpack('<4I',rd(0x815dac,16))
order={}
for i,v in enumerate(list(t1)+list(t2)): order.setdefault(v,i)
ST=set(order)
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
print('blocks=%d'%len(blocks))
stat=collections.Counter(); nst=collections.Counter(); contig=0
for i,v in blocks.items():
    ss=sorted(order[f] for f in v if f in ST)
    nst[len(ss)]+=1
    if ss and ss[-1]-ss[0]+1==len(ss): contig+=1
    stat[len(v)]+=1
print('startup funcs per block hist:',nst.most_common(8))
print('blocks whose startup indices are contiguous:',contig,'/',len(blocks))
print('total funcs assigned:',sum(len(v) for v in blocks.values()))
# region partition
print('region %08x..%08x size=%d'%(Av[0],hi,hi-Av[0]))
gaps=[Av[i+1]-Av[i] for i in range(len(Av)-1)]
print('block sizes: min=%d max=%d sum=%d ; last block size=%d'%(min(gaps),max(gaps),sum(gaps),hi-Av[-1]))
print('blocks with 13 or 14 startup funcs:',sum(1 for v in nst.values() if False))
# the 3 blocks with the odd shapes (non-main 252) - find them
d32=json.load(open('_r264/m32.json'))
shp=collections.Counter(e['shape'] for e in d32['tan_ents'])
main=shp.most_common(1)[0][0]
odd=[e for e in d32['tan_ents'] if e['shape']!=main]
print('tan non-main-shape sites: %d'%len(odd))
for e in odd: print('   func %s site %s shape=%s'%(e['f'],e['site'],e['shape'][:90]))
json.dump({'blocks':len(blocks),'startup_per_block':dict(nst),'contig':contig,
  'total_funcs':sum(len(v) for v in blocks.values()),'region':['%08x'%Av[0],'%08x'%hi],
  'odd_tan':[(str(e['f']),str(e['site'])) for e in odd]},open('_r264/m52.json','w'),indent=1)
