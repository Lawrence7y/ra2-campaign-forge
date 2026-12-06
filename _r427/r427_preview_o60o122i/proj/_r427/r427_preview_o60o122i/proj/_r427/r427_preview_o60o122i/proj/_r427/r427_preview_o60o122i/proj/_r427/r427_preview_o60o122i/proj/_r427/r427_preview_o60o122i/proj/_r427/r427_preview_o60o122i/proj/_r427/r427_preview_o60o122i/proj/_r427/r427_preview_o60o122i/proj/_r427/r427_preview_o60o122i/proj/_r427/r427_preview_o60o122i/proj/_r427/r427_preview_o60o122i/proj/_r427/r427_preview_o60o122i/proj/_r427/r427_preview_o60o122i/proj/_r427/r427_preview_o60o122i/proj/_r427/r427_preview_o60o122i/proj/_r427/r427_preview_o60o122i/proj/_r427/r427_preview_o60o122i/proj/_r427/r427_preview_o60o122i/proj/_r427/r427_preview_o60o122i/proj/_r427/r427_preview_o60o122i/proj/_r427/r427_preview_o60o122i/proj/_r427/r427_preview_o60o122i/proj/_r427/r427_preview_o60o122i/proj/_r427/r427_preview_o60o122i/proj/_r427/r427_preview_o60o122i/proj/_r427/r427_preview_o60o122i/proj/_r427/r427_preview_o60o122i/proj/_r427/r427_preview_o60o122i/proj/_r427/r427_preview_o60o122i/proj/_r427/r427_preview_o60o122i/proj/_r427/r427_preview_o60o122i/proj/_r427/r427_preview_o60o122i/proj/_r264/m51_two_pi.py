import json,re,struct,collections,bisect,pefile
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True);IB=pe.OPTIONAL_HEADER.ImageBase;data=pe.__data__
secs=[(s.Name.rstrip(b'\0').decode(),IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def rd(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+vs:
            o=pr+(va-rva);return data[o:o+n]
def D(va): return struct.unpack('<d',rd(va,8))[0]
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
fsl=sorted(fs)
def func_of(a):
    k=bisect.bisect_right(fsl,a)-1
    return fsl[k] if k>=0 else None
def body(f):
    k=bisect.bisect_left(fsl,f);end=fsl[k+1] if k+1<len(fsl) else 0x7e038d
    return [ins[j] for j in range(bisect.bisect_left(A,f),bisect.bisect_left(A,end))]
# records' A/B producer read set
d=json.load(open('_r264/m39.json'))
used=set()
for r in d['rows']:
    for v in r['A']+r['B']: used.add(int(v,16))
for x in (0x7f4fb8,0x839530):
    hits=[(a,t) for a,t in ins if 'ds:0x%x'%x in t]
    print('copy %08x: value=%.17g ; refs=%d'%(x,D(x),len(hits)))
    for a,t in hits:
        f=func_of(a)
        print('    %08x %s'%(a,t))
        print('       in func %s ; in record-producer set=%s'%(('%08x'%f) if f else None, x in used))
        if f:
            for aa,tt in body(f)[:16]: print('        %08x %s'%(aa,tt))
# context in .rdata around each
for x in (0x7f4fb8,0x839530):
    print('--- context %08x'%x)
    for k in range(-3,5):
        va=x+8*k
        print('   %08x dbl=%r'%(va,D(va)))
