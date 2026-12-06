import json,re,struct,bisect,pefile
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True);IB=pe.OPTIONAL_HEADER.ImageBase;data=pe.__data__
secs=[(s.Name.rstrip(b'\0').decode(),IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def rd(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+vs:
            o=pr+(va-rva);return data[o:o+n]
def D(va): return struct.unpack('<d',rd(va,8))[0]
def F(va): return struct.unpack('<f',rd(va,4))[0]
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
    return [ins[j] for j in range(bisect.bisect_left(A,f),bisect.bisect_left(A,end))]
for f in (0x403e80,0x403e90,0x403eb0,0x403ed0):
    print('=== %08x'%f)
    for a,t in body(f)[:26]:
        if t not in ('nop','int3'): print('   %08x  %s'%(a,t))
print('--- slot values of block 0 (static init zeros in .data bss)')
for va in (0x87e190,0x87e198,0x87e19a,0x87e1a0,0x87e1a8,0x87e1b0,0x87e238,0x87e23c,0x87e240,0x87e248,0x87e260,0x87e268,0x87e270,0x87e274,0x87e278,0x87e27c,0x87e280,0x87e288):
    o,sec=None,None
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+vs: o=pr+(va-rva);sec=(nm,vs,rs,va-rva)
    b=data[o:o+8] if o is not None else b''
    note='bss(beyond raw)' if sec and sec[3]>=sec[2] else 'raw'
    print('   %08x %-16s bytes=%s'%(va,note,b.hex()))
print('--- 0x7e1748 and 0x7e4900 used by sqrt helper / its negative clamp')
for va in (0x7e1748,0x7e4900):
    print('   %08x dbl=%r f32=%r'%(va,D(va),F(va)))
